"""Durable Deeploy operations coordinated by their receiving oracle.

Operation snapshots and node reports are signed, sequence-ordered CStore records.
There is deliberately no distributed lock, election, or automatic takeover.
The receiving oracle resumes its own unfinished operations after restart;
other oracles only aggregate replicated observations for polling.
"""
# The repair schedule of a completed operation is looked up by age in a sorted tuple.
import bisect
import base64
# A size refusal stays the error admission raises when the save that ends its operation is not confirmed.
import contextlib
import copy
import hashlib
import json
import os
import re
import secrets
import threading
from weakref import WeakValueDictionary
# The call path of an error that stops an operation is logged (function names only).
import traceback
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from time import monotonic
# The verified-fingerprint cache keeps insertion order, so its oldest entry can be dropped first.
from collections import OrderedDict
from concurrent.futures import Future

from naeural_core import constants as ct
from .container_allocations import LEGACY_STACK_RAM, preserve_legacy_stack_ram, redistribution_requirements, volume_capacity_rows
from extensions.business.container_apps.volume_capacity import layout_key
from naeural_core.business.deployment_lifecycle import SOURCE_FAILURES, deployment_source_mode
from ratio1.const.base import BCct, dAuth
# The SDK client's error for a secret record a dAuth server refused for its size: it ends a preparation at once.
from ratio1.bc.base import DauthSecretRecordTooLarge
from extensions.business.container_apps.container_utils import (
  configured_image_ref, image_repository,
)
from extensions.utils.memory_formatter import docker_memory_limits
from extensions.utils.per_node_config import iter_overlays, normalize_config, PER_NODE_CONFIG_KEYS
from .selected_secrets import inherit_selections
from .relink_placement import relink_configs, relink_pipeline
from .r1db_tunnel_rotation import (
  R1DB_TUNNEL_ROTATION, R1DB_TUNNEL_ROTATION_PHASE, R1DB_TUNNEL_ROTATIONS, R1DB_TUNNELS_DISCONNECTED,
  R1DB_TUNNEL_FINGERPRINTS, R1DB_TUNNEL_GUARDED_PHASE, R1DB_TUNNEL_WRITE_INTENT,
  R1DBTunnelPreflightError, R1DBTunnelStageObserved,
  r1db_tunnel_access, rotate_r1db_tunnels, tunnel_token_secret,
  failed_r1db_tunnel_fences, require_r1db_fence_coverage, saved_r1db_tunnel_slots,
)
# Share the writer activation and local compatibility reader across Oracle API paths.
from . import r1fs_documents
from .deployment_evidence import canonical_predecessor, relayable_snapshot, terminal_abort_history, StatelessRelinkLookup

from extensions.business.dauth.dauth_registry import get_dauth_registry_internal_peers
# The worker signature tells the restoration gate which runtime binding an instance needs.
from .deeploy_const import DEEPLOY_KEYS, CONTAINERIZED_APPS_SIGNATURES, WORKER_APP_RUNNER_SIGNATURE


OPERATIONS_HKEY = "DEEPLOY_OPERATIONS"
REPLACEMENT_REFUSALS_HKEY = "DEEPLOY_REPLACEMENT_REFUSALS"
NODE_OPERATIONS_HKEY = "DEEPLOY_NODE_OPERATIONS"
SECRET_REVISIONS_HKEY = "DAUTH_JOB_SECRET_REVISIONS"
# The ages after completion, in seconds, at which the coordinator sends the final snapshot of a completed operation
# again as peer repair once its first 600 s (re-sent every 30 s, as before) are over: ages that double from 600 s and
# are at most 1 h apart (600, 1,200, 2,400 and 4,800 s, then every 3,600 s), the last at 84,000 s. Fixed ages after
# each operation's own completion: the sends of operations stay spread as their completion times are, before and
# after a restart.
REPAIR_AGES = (600, 1200, 2400) + tuple(range(4800, 86400, 3600))
# An operation that is not completed and whose snapshot has not changed for this many seconds is re-sent to the peers
# as repair once per this many seconds, no longer every 30 s. An operation that waits for something that never comes
# (a blocked one) keeps the same snapshot for as long as it waits, and every oracle received and answered that
# snapshot about 115 times an hour.
OPEN_REPAIR_SECONDS = 600
COMMAND_RESEND_SECONDS = 10
REVIEWED_START_MAX_LOOKAHEAD = 8  # Leave room for placement reads between sends at the normal cadence.
REVIEWED_START_LOOKAHEAD_MARGIN = 0.25  # Small RPC latency changes should not make a check finish just before the send.
# Extra phase deadlines an ordinary blocked operation may spend waiting for signed evidence.
BLOCKED_RECOVERY_GRACE_PERIODS = 24
STOP_GRACE_SECONDS = 3600
BLOCKED_OPERATION_ENDED = "BLOCKED_OPERATION_ENDED"
CURRENT_PLACEMENT_EDIT_PHASE = "current_placement_edit_v1_"
INDEPENDENT_PLACEMENT_PHASE = "independent_placement_v1_"
# Check for worker receipts that reach an ended paid create after its terminal failure.
ENDED_CREATE_CLEANUP_CHECK_SECONDS = 60
class DeploymentAuthenticationError(ValueError):
  """The reusable read authorization is invalid or expired."""


STATELESS_REPLACEMENT = "stateless_replacement_v1"
FORCE_EDIT_MODE = "force_edit_v1"
STATELESS_FALLBACK_PREPARATION_PREFIX = "stateless_fallback_v1_"
FAILED_CREATE_REPLACEMENT = "failed_create_replacement_v1"
STATELESS_MUTATIONS = (STATELESS_REPLACEMENT, FAILED_CREATE_REPLACEMENT)
QUERY_STATELESS_ABORT = "query_stateless_abort_v1"
REVIEWED_HANDOFF_MUTATIONS = ("same_host_repair_v1", STATELESS_REPLACEMENT)
RESOURCE_REDISTRIBUTION = "resource_redistribution_v1"
# Earlier coordinators must never confirm ordinary retry while this signed hold is live.
RESERVED_FAILED_ROLLOUT = "failed_create_v1_stopping_failed_rollout"


_OPERATION_PHASE_PREFIXES = {
  "same_host_repair_v1": "repair_v1_",
  STATELESS_REPLACEMENT: "stateless_v1_",
  FAILED_CREATE_REPLACEMENT: "failed_create_v1_",
  RESOURCE_REDISTRIBUTION: "resources_v1_",
}
_FALLBACK_JOB_LOCKS = WeakValueDictionary()
_FALLBACK_JOB_LOCKS_GUARD = threading.Lock()


def _fallback_job_lock(network, job_id):
  """Keep fallback admissions serialized within one job on this oracle.

  Parameters
  ----------
  network, job_id
    Local processing scope.

  Returns
  -------
  object
    A lock held only by concurrent admissions for the same job.

  Examples
  --------
  >>> lock = _fallback_job_lock('testnet', 31)
  """
  with _FALLBACK_JOB_LOCKS_GUARD:
    return _FALLBACK_JOB_LOCKS.setdefault((network, str(job_id)), threading.RLock())


def deployment_operation_phase(operation):
  """Read the logical phase of a lifecycle operation.

  Parameters
  ----------
  operation : dict
    Signed deployment snapshot as stored by the coordinator.

  Returns
  -------
  str
    Logical phase used by current code and public progress.

  Examples
  --------
  >>> deployment_operation_phase({"mutation": STATELESS_REPLACEMENT, "phase": "stateless_v1_accepted"})
  'accepted'
  """
  phase = operation["phase"]
  if operation.get("mutation") in (None, "scale_up") and operation.get("predecessor_pointer_signature"):
    phase = phase.removeprefix(INDEPENDENT_PLACEMENT_PHASE)  # Older custody cannot process a move's new predecessor contract.
  if operation.get("current_placement_edit") is True:
    phase = phase.removeprefix(CURRENT_PLACEMENT_EDIT_PHASE)  # Keep older coordinators away from the narrower retirement gate.
  if operation.get(R1DB_TUNNEL_ROTATION) is True:
    rotation_prefix = R1DB_TUNNEL_GUARDED_PHASE if phase.startswith(R1DB_TUNNEL_GUARDED_PHASE) else R1DB_TUNNEL_ROTATION_PHASE
    phase = phase.removeprefix(rotation_prefix)  # Only a coordinator that recognizes the wire phase can advance it.
  if operation.get("stateless_fallback") is True and phase.startswith(STATELESS_FALLBACK_PREPARATION_PREFIX):
    return phase.removeprefix(STATELESS_FALLBACK_PREPARATION_PREFIX)  # Older custody cannot stage this operation.
  return phase.removeprefix(_OPERATION_PHASE_PREFIXES.get(operation.get("mutation"), ""))


def tracks_placement_handoff(operation):
  """Identify updates that can leave work on a different placement.

  Parameters
  ----------
  operation : dict
    Signed deployment operation, including the original and desired placement.

  Returns
  -------
  bool
    Whether a missing worker must be carried into future signed reviews and deletion.

  Examples
  --------
  >>> tracks_placement_handoff(dict(kind="update", nodes=["B"], previous_nodes=["A"]))
  True
  """
  if operation.get("kind") != "update":
    return False
  if operation.get("mutation") in REVIEWED_HANDOFF_MUTATIONS:
    return True  # Reviewed handoffs can leave previous workers running even if the worker set is retained.
  targets, previous = operation.get("nodes"), operation.get("previous_nodes")
  published = operation.get("published_previous_nodes", previous)
  if targets and previous and (set(targets) != set(previous) or set(previous) != set(published)):
    return True
  # Older signed license relinks replaced A by its confirmed new address B in both lists before saving.
  return operation.get("mutation") == "node_relink" and "published_previous_nodes" not in operation


def _historical_operation_identity(record):
  """Check that the operation ID is namespaced to its claimed writer.

  Parameters
  ----------
  record : dict
    An operation snapshot or publication pointer.

  Returns
  -------
  bool
    Whether the signed identity fields have the expected format.

  Examples
  --------
  >>> _historical_operation_identity({})
  False
  """
  if not isinstance(record, dict):
    return False
  writer, source = record.get("coordinator"), record.get("operation_id")
  return (isinstance(writer, str) and bool(writer) and isinstance(source, str)
          and source.startswith(hashlib.sha256(writer.encode()).hexdigest()[:16] + "-")
          and record.get("EE_SENDER") == writer and isinstance(record.get("EE_SIGN"), str)
          and bool(record["EE_SIGN"]))  # Verify the signature separately at the point of use.


def _matches_history_publication(row, pointer):
  """Match a publication to the signed identity fields of its operation.

  Parameters
  ----------
  row, pointer : dict
    An operation snapshot and its proposed publication pointer.

  Returns
  -------
  bool
    Whether both bind the same operation, signing oracle, generation and plan.

  Examples
  --------
  >>> _matches_history_publication({}, {})
  False
  """
  return (_historical_operation_identity(row) and _historical_operation_identity(pointer)
          and pointer.get("job_id") == str(row.get("job_id")) and pointer.get("deleted") is False
          and type(pointer.get("revision")) is int and pointer["revision"] > 0 and type(row.get("target_revision")) is int
          and isinstance(pointer.get("plan_cid"), str) and bool(pointer["plan_cid"])
          and pointer["operation_id"] == row["operation_id"] and pointer["coordinator"] == row["coordinator"]
          and pointer["plan_cid"] == row.get("plan_cid")
          and (pointer["revision"] == row["target_revision"] or (
            pointer["revision"] == row["target_revision"] + 1 and pointer == row.get("restore_publication")
            and isinstance(deploy := row.get("deploy_publication"), dict) and deploy.get("revision") == row["target_revision"]
            and _matches_history_publication(row, deploy)))  # A persisted restore may fence its own earlier deploy generation.
          and (row.get("stateless_fallback") is not True or row.get("replacement_publication") == pointer))


def matches_placement_publication(plugin, operation, pointer, attempt):
  """Verify the exact signed publication issued for a guarded placement attempt.

  Parameters
  ----------
  plugin, operation, pointer : object, dict, dict
    Oracle, authenticated operation and currently visible publication.
  attempt : str
    The deploy or restore attempt whose publication was persisted before custody.

  Returns
  -------
  bool
    True when the current pointer is the signed intent for that attempt.

  Examples
  --------
  >>> matches_placement_publication(None, {}, {}, "deploy")
  False
  """
  return (_matches_history_publication(operation, pointer)  # Bind job, plan, writer and generation before checking the exact pointer.
          and pointer == operation.get(attempt + "_publication")
          and isinstance(pointer.get("pipeline_cid"), str) and bool(pointer["pipeline_cid"])
          and plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid)


def uses_placement_publication(operation):
  """Identify ordinary updates that can restore a predecessor.

  Persist exact custody intents for these updates, including when the same
  oracle owns the current and desired placement.

  Parameters
  ----------
  operation : dict
    Authenticated deployment operation.

  Returns
  -------
  bool
    Whether to record distinct deploy and rollback publication intents.

  Examples
  --------
  >>> uses_placement_publication(dict(kind="update", previous_nodes=["worker"], previous_pipeline_cid="cid"))
  True
  """
  return (operation.get("kind") == "update" and operation.get("mutation") in (None, "scale_up")
          and bool(operation.get("previous_nodes")) and bool(operation.get("previous_pipeline_cid")))


def recovers_placement_publication(plugin, operation, pointer, config):
  """Verify a publication created before its signed intent was saved.

  Parameters
  ----------
  plugin, operation, pointer, config
    Oracle, authenticated operation, visible pointer and planned configuration for finalization.

  Returns
  -------
  bool
    Whether the signed pointer names the canonical configuration for this finalization attempt.

  Examples
  --------
  >>> recovers_placement_publication(None, {}, {}, {})
  False
  """
  if (not _matches_history_publication(operation, pointer) or not isinstance(pointer.get("pipeline_cid"), str)
      or not pointer["pipeline_cid"] or not plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
    return False  # Only this coordinator's publication for the exact operation, job and plan can be adopted.
  expected = plugin.deepcopy(plugin.extract_invariable_data_from_pipeline(config))
  expected.pop("DEEPLOY_OPERATION", None)  # Match the canonical form already authenticated by custody.
  published = r1fs_documents.read_r1fs_document(
    plugin.r1fs, pointer["pipeline_cid"], timeout=10, pin=False,
    protected_only=pointer.get(r1fs_documents.R1FS_ENCRYPTION) in r1fs_documents.PROTECTED_R1FS_MODES,
  )
  if published is None:
    raise RuntimeError("The previous publication attempt is unavailable.")
  return published == plugin._recursively_sort_pipeline_data(expected)


def fallback_prior_publication(plugin, replacement, plan):
  """Authenticate the immediate older fallback publication preserved in a signed plan.

  Parameters
  ----------
  plugin, replacement, plan
    Oracle verifier, authenticated successor and its immutable plan.

  Returns
  -------
  dict or None
    An exact signed prior fallback publication from another generation.

  Examples
  --------
  >>> fallback_prior_publication(plugin, replacement, plan)  # doctest: +SKIP
  """
  prior, pointer = plan.get("stateless_prior_snapshot"), plan.get("stateless_prior_pointer")
  if not _matches_history_publication(prior, pointer):
    return None  # Both signatures must identify the exact departed writer and the same operation.
  if (prior.get("stateless_fallback") is not True or prior.get("mutation") != STATELESS_REPLACEMENT
      or prior.get("kind") != "update" or prior.get("outcome") != "succeeded" or prior.get("phase") != "completed"
      or type(prior.get("sequence")) is not int or prior["sequence"] < 1
      or not isinstance(pointer.get("pipeline_cid"), str) or not pointer["pipeline_cid"]
      or pointer.get("pipeline_cid") != replacement.get("previous_pipeline_cid")
      or pointer.get("EE_SIGN") != replacement.get("predecessor_pointer_signature")
      or type(replacement.get("previous_revision")) is not int or type(replacement.get("target_revision")) is not int
      or not replacement["previous_revision"] <= prior["target_revision"] < replacement["target_revision"]
      or any(prior.get(field) != replacement.get(field) for field in ("job_id", "app_id", "owner", "network"))
      or not plugin.bc.verify(prior, return_full_info=True, log_hash_sign_fails=False).valid
      or not plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
    return None
  return prior


def foreign_stateless_child(parent, records, *, terminal=False):
  """Match a verified replacement snapshot to its original retirement.

  Parameters
  ----------
  parent : dict
    Latest authenticated original relink record.
  records : iterable
    Authenticated operation snapshots for the same job.
  terminal : bool
    Require a completed replacement that actually published or sent a start.

  Returns
  -------
  dict or None
    An exact authorized successor, if visible in the replicated history.

  Examples
  --------
  >>> foreign_stateless_child({}, [])
  """
  if parent.get("mutation") != "node_relink" or parent.get("phase") not in ("retiring_previous", "completed"):
    return None
  for child in records:
    ref = child.get("repair_parent") or {}
    if (child.get("mutation") != STATELESS_REPLACEMENT or child.get("stateless_fallback") is not True
        or child["coordinator"] == parent["coordinator"] or ref.get("coordinator") != parent["coordinator"]
        or ref.get("operation_id") != parent["operation_id"] or ref.get("plan_cid") != parent.get("plan_cid")
        or (parent["phase"] == "completed" and parent.get("foreign_stateless_child") != child["operation_id"])
        or type(ref.get("sequence")) is not int or ref["sequence"] > parent["sequence"]
        or any(child.get(key) != parent.get(key) for key in ("job_id", "owner", "app_id", "network", "previous_pipeline_cid"))):
      continue
    if child["phase"] == "completed":
      if child.get("outcome") == "succeeded" or child.get("dispatched_nodes"):
        return child  # A failed attempt that may have started still supersedes the old automatic retry.
    elif not terminal:
      return child  # The returning original can see this signed reservation before sending more commands.
  return None


def outstanding_handoffs(records):
  """Find signed terminal handoffs which still require an exact worker disposition.

  Parameters
  ----------
  records : iterable of dict
    Latest verified snapshots scoped to one job and owner.

  Returns
  -------
  dict
    Worker address to its unresolved historical operations.

  Examples
  --------
  >>> outstanding_handoffs([])
  {}
  """
  pending = {}
  history = {row["operation_id"]: row for row in records}
  # A signed successor can carry the exact stop even if the losing coordinator allocated a later generation.
  projections = [row for row in history.values() if row.get("phase") == "completed"
                 and ((row.get("outcome") == "succeeded" and row.get("mutation") == STATELESS_REPLACEMENT
                       and row.get("predecessor_pointer_signature")
                       and row.get("replacement_mode") == FORCE_EDIT_MODE and row.get("stateless_fallback") is True
                       and not row.get("repair_parent") and _matches_history_publication(row, row.get("replacement_publication")))
                      or (row.get("outcome") == "failed" and row.get("recovery") == "completed"
                          and _matches_history_publication(row, row.get("restore_publication"))))]
  for row in sorted(history.values(), key=lambda r: (r.get("target_revision", 0), r["operation_id"])):
    if row["phase"] != "completed":
      continue
    original = history.get((row.get("repair_parent") or {}).get("operation_id")) or {}
    if foreign_stateless_child(original, (row,), terminal=True):
      # Relink aliases can still run even though they never appeared in the canonical publication.
      aliases = set(original["previous_nodes"]) - set(row.get("handoff_previous_nodes", ()))
      for node in sorted(aliases - set(original.get("late_handoff_stops", ()))):
        pending.setdefault(node, []).append(dict(original, blocked_phase="retiring_previous"))
    if row.get("outcome") == "succeeded":
      # A confirmed fresh retirement or completed stateless takeover accounts only for its own targets.
      if row.get("kind") == "delete":
        for node in row.get("handoff_sources", {}):
          pending.pop(node, None)
      if row.get("mutation") == STATELESS_REPLACEMENT:
        for node in row.get("handoff_previous_nodes", ()):
          # A new signed move can publish before an original worker stops. Retain its exact prior binding.
          pending.setdefault(node, []).append(dict(row, blocked_phase="published_previous"))
        for node in set(row["nodes"]).intersection(row.get("unconfirmed_previous_nodes", ())):
          pending.pop(node, None)
    if (not tracks_placement_handoff(row)
        or (row.get("error") or {}).get("code") != BLOCKED_OPERATION_ENDED):
      continue
    if ended_before_placement_start(row) and any(projects_ended_retirement(row, successor) for successor in projections):
      continue  # Retain this signed source in history while the successor accounts for its identical old worker scope.
    for node in set(row.get("unconfirmed_nodes", ())) - set(row.get("late_handoff_stops", ())):
      pending.setdefault(node, []).append(row)
  return pending


def ended_ordinary_retirement(row, *, include_scale_up=False):
  """Recognize a terminal ordinary operation that only entered retirement.

  Parameters
  ----------
  row : dict
    Latest authenticated operation snapshot.
  include_scale_up : bool, optional
    Allow an expired scale-up retirement when assessing a restore.

  Returns
  -------
  bool
    Whether the operation ended before it could issue a START.

  Examples
  --------
  >>> ended_ordinary_retirement({})
  False
  """
  # Older coordinators rely on the terminal phase to prove no START and omit the empty intent lists.
  return (row.get("kind") == "update" and (row.get("mutation") is None or (
          include_scale_up and row.get("mutation") == "scale_up")) and row.get("phase") == "completed"
          and row.get("outcome") == "failed" and row.get("recovery") == "blocked"
          and row.get("blocked_phase") == "retiring_previous" and (row.get("error") or {}).get("code") == BLOCKED_OPERATION_ENDED
          and row.get("deploy_dispatched_nodes", []) == [] and row.get("restore_dispatched_nodes", []) == []
          and not any(row.get(field) for field in (
            "dispatched_nodes", "deploy_publication", "restore_publication", "replacement_publication", "replacement_publication_started",
          )))


def ended_before_placement_start(row):
  """Identify completed updates whose target and restore never had START authority.

  Failed deploy cleanup can send scoped STOPs even when its target was never
  dispatched. The terminal record must explicitly account for both START attempts.

  Parameters
  ----------
  row : dict
    Latest authenticated deployment operation.

  Returns
  -------
  bool
    Whether the terminal record shows only predecessor retirement or pre-START cleanup.

  Examples
  --------
  >>> ended_before_placement_start({})
  False
  """
  return ended_ordinary_retirement(row, include_scale_up=True) or (
    uses_placement_publication(row) and row.get("phase") == "completed" and row.get("outcome") == "failed"
    and row.get("recovery") == "blocked" and row.get("blocked_phase") == "stopping_failed_rollout"
    and (row.get("error") or {}).get("code") == BLOCKED_OPERATION_ENDED
    and row.get("deploy_dispatched_nodes") == [] and row.get("restore_dispatched_nodes") == []
    and not (row.get("deploy_publication") or row.get("restore_publication")))


def same_retired_placement(row, successor, previous_nodes, *, allow_unpinned=False):
  """Match an earlier retirement to the identical saved deployment scope.

  Parameters
  ----------
  row, successor : dict
    The historical retirement and later authenticated operation.
  previous_nodes : sequence
    The successor's roster for the saved deployment, including frozen Force history.
  allow_unpinned : bool, optional
    Permit a same-oracle restore that bound the saved configuration without a pointer signature.

  Returns
  -------
  bool
    Whether the retirement binds the exact same prior deployment and roster.

  Examples
  --------
  >>> same_retired_placement({}, {}, [])
  False
  """
  return (bool(successor.get("previous_pipeline_cid"))
          and all(row.get(field) == successor.get(field) for field in (
            "job_id", "app_id", "network", "owner", "previous_pipeline_cid", "previous_revision",
            "previous_secret_revision",
          ))
          and ((allow_unpinned and not successor.get("predecessor_pointer_signature"))
               or row.get("predecessor_pointer_signature") in (None, successor.get("predecessor_pointer_signature")))
          and set(row.get("previous_nodes", ())) == set(previous_nodes))  # Frozen Force nodes may use a different order.


def matches_force_predecessor_retirement(source, force):
  """Match a terminal ordinary retirement to a Force edit's original workers.

  Parameters
  ----------
  source, force : dict
    Authenticated ordinary retirement and reviewed Force operation snapshots.

  Returns
  -------
  bool
    Whether both operations describe the same predecessor deployment.

  Examples
  --------
  >>> matches_force_predecessor_retirement({}, {})
  False
  """
  if not ended_ordinary_retirement(source):
    return False
  _, binding = handoff_retirement(dict(force, blocked_phase="published_previous"))
  expected = binding["expected_operation_id"]  # Match the revision identity carried by the worker command.
  return (source.get("previous_operation_id") == expected
          and force.get("previous_operation_id") in (None, expected)
          and same_retired_placement(source, force, force.get("handoff_previous_nodes", ())))


def projects_ended_retirement(source, successor):
  """Check whether a published successor accounts for an ended ordinary retirement.

  Parameters
  ----------
  source, successor : dict
    Authenticated completed retirement and published Force edit or restore.

  Returns
  -------
  bool
    Whether both operations describe the same worker obligations.

  Examples
  --------
  >>> projects_ended_retirement({}, {})
  False
  """
  if successor.get("outcome") == "succeeded":
    return matches_force_predecessor_retirement(source, successor)
  instances = successor.get("previous_instances")
  previous = successor.get("previous_nodes", ())
  return (source.get("previous_operation_id") == successor.get("previous_operation_id")
          and same_retired_placement(source, successor, previous, allow_unpinned=True)
          and isinstance(instances, dict) and set(instances) == set(previous)
          and json.dumps(source.get("previous_instances"), sort_keys=True) == json.dumps(instances, sort_keys=True))


def conflicts_with_ordinary_placement(operation, row, pointer, *, include_preparation=True):
  """Check whether an authenticated operation competes for the same placement.

  Parameters
  ----------
  operation, row, pointer : dict
    Current edit, verified latest operation snapshot and locally visible publication.
  include_preparation : bool, optional
    Include rows which can still seek custody but have not entered execution.

  Returns
  -------
  bool
    Whether the other operation is still active or has already consumed this predecessor.

  Examples
  --------
  >>> conflicts_with_ordinary_placement({"operation_id": "move"}, {"operation_id": "move"}, {})
  False
  """
  if (row.get("operation_id") == operation["operation_id"] or row.get("kind") not in ("update", "delete")
      or row.get("app_id") != operation["app_id"]):
    return False  # Other jobs and this operation cannot compete for its placement.
  phase = deployment_operation_phase(row) if isinstance(row.get("phase"), str) else None
  if not include_preparation and phase in ("preparing", "cleaning_up_preparation"):
    # A preparation has never dispatched; cleanup with recorded side effects remains a conflict.
    return bool(row.get("dispatched_nodes") or row.get("retirement_dispatched_nodes") or row.get("retire_challenges")
                or row.get("unconfirmed_nodes") or row.get(R1DB_TUNNEL_WRITE_INTENT) is True)
  return (phase != "completed" or (
    row.get("outcome") in ("succeeded", "waiting_for_source")
    and row.get("previous_pipeline_cid") == operation["previous_pipeline_cid"]
    and type(row.get("target_revision")) is int and type(pointer.get("revision")) is int
    and row["target_revision"] > pointer["revision"]))  # A newer restoration can legitimately reuse the CID.


def placement_restore_can_pass(plugin, operation, row):
  """Check whether an overlapping independent edit can be bypassed during restoration.

  Parameters
  ----------
  plugin : object
    Oracle reading the current clock and signed worker observations.
  operation, row : dict
    Restoring edit and latest authenticated competing snapshot for the same job.

  Returns
  -------
  bool
    Whether the contender has no active target and cannot displace this restore.

  Examples
  --------
  >>> placement_restore_can_pass(None, {}, {})
  False
  """
  if (not uses_placement_publication(operation) or not uses_placement_publication(row)
      or row.get("previous_operation_id") != operation.get("previous_operation_id")
      or row.get("previous_nodes") != operation["previous_nodes"]
      or not same_retired_placement(row, operation, operation["previous_nodes"], allow_unpinned=True)):
    return False  # Require the same saved predecessor and complete worker binding.
  instances, competing_instances = operation.get("previous_instances"), row.get("previous_instances")
  if (not isinstance(instances, dict) or not isinstance(competing_instances, dict)
      or set(instances) != set(operation["previous_nodes"])
      or json.dumps(instances, sort_keys=True) != json.dumps(competing_instances, sort_keys=True)):
    return False  # CStore can retain tuples while the signed HTTP request represents the same identities as lists.
  phase = deployment_operation_phase(row)
  now = plugin.time()
  attempts = ("restore",)
  if ended_before_placement_start(row):
    attempts = ("deploy", "restore")  # The prior worker still needs to start, but the contender's STOP targeted its predecessor.
  elif phase in ("accepted", "waiting_for_readiness"):
    # Deadline stops fresh dispatch only for upgraded attempts that durably recorded every START intent.
    if (row.get("deploy_dispatched_nodes") != [] or type(row.get("deadline")) not in (int, float)
        or now < row["deadline"] or row.get("deploy_publication")):
      return False
    attempts = ("retire", "deploy", "restore") if phase == "accepted" else ("deploy", "restore")
  elif phase != "restoring_previous" or row.get("restore_dispatched_nodes") != [] or row.get("restore_publication"):
    return False  # The contender may still have targets or have dispatched a restoration.
  for report in (plugin.chainstore_hgetall(NODE_OPERATIONS_HKEY) or {}).values():
    if (not isinstance(report, dict) or report.get("operation_id") != row["operation_id"]
        or report.get("app_id") != row["app_id"] or report.get("coordinator") != row["coordinator"]
        or report.get("job_id", row["job_id"]) != row["job_id"] or report.get("attempt") not in attempts):
      continue
    deploy = report["attempt"] == "deploy"
    node = report.get("node_addr")
    roster = row["nodes" if deploy else "previous_nodes"]
    address = node.removeprefix(BCct.ADDR_PREFIX) if isinstance(node, str) else None
    worker = next((name for name in roster if name.removeprefix(BCct.ADDR_PREFIX) == address), None)
    if (worker is not None and report.get("EE_SENDER") == node
        and report.get("revision") == row["target_revision" if deploy else "previous_revision"]
        and plugin.bc.verify(report, return_full_info=True, log_hash_sign_fails=False).valid):
      if deploy and report.get("stop_disposition") == "never_started" and failed_deploy_stopped(row, worker, report):
        continue  # An exact unseen-attempt STOP proves the target did not start.
      return False  # Positive worker evidence overrides a lagging coordinator's empty dispatch list.
  if phase != "restoring_previous":
    return True
  # A signed restoration transition confirms the deploy STOP barrier. Prefer the already-started restore.
  if operation.get("restore_dispatched_nodes"):
    return True
  own_deadline, other_deadline = operation.get("restore_deadline"), row.get("restore_deadline")
  grace_deadline = row.get("restore_grace_deadline")
  return (type(grace_deadline) in (int, float) and now >= grace_deadline) or (
    type(own_deadline) in (int, float) and type(other_deadline) in (int, float)
    and (own_deadline, operation["operation_id"]) < (other_deadline, row["operation_id"]))


def restored_placement_settlements(plugin, pointer, records, *, exclude=None):
  """Find stalled contenders superseded by a restore in signed publication history.

  Parameters
  ----------
  plugin, pointer, records
    Reading oracle, visible publication and authenticated snapshots for the same job.
  exclude : str or None, optional
    Current operation when only competing records can require settlement.

  Returns
  -------
  set
    Operation IDs with no live placement that could conflict with the restored publication.

  Examples
  --------
  >>> restored_placement_settlements(None, {}, {})
  set()
  """
  candidates = {source: row for source, row in records.items() if source != exclude and row.get("phase") != "completed"
                and uses_placement_publication(row)}
  if (not candidates or not _historical_operation_identity(pointer)
      or not plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
    return set()
  source = pointer["operation_id"]
  bound = pointer
  settled = set()
  child = None
  while candidates and isinstance(source, str):
    row = records.get(source)
    if row is None:
      # An authenticated link can name an exact departed writer outside the current oracle projection.
      slots = [plugin.chainstore_hget(OPERATIONS_HKEY, key)
               for key in [source, *(f"{source}|{slot}" for slot in range(8))]]
      signed = [item for item in slots if _historical_operation_identity(item) and item["operation_id"] == source
                and type(item.get("sequence")) is int
                and plugin.bc.verify(item, return_full_info=True, log_hash_sign_fails=False).valid]
      row = max(signed, key=lambda item: item["sequence"], default={})
      if row and any(other != row and other["sequence"] == row["sequence"] for other in signed):
        break  # An ambiguous history cannot settle another operation.
    if (not _historical_operation_identity(row) or str(row.get("job_id")) != pointer.get("job_id")
        or type(row.get("target_revision")) is not int
        or not plugin.bc.verify(row, return_full_info=True, log_hash_sign_fails=False).valid):
      break
    restoring = (row.get("phase") == "completed" and row.get("outcome") == "failed" and row.get("recovery") == "completed")
    if child is None:
      if pointer.get("deleted") is True:
        if (row.get("kind") != "delete" or row["coordinator"] != pointer["coordinator"]
            or row["target_revision"] != pointer.get("revision")):
          break
      elif not _matches_history_publication(row, pointer):
        break
    else:
      content_revision = row.get("previous_revision") if restoring else row["target_revision"]
      if (content_revision != child.get("previous_revision") or row["target_revision"] >= child["target_revision"]
          or any(row.get(field) != child.get(field) for field in ("app_id", "network", "owner"))):
        break  # An exact backwards revision link carries the settlement across more edits.
      bound = row.get("restore_publication") if restoring else row.get("deploy_publication")
      if bound is not None and (bound.get("pipeline_cid") != child.get("previous_pipeline_cid")
                                or not matches_placement_publication(plugin, row, bound, "restore" if restoring else "deploy")):
        break
    if restoring and matches_placement_publication(plugin, row, bound, "restore"):
      matched = {key for key, candidate in candidates.items() if placement_restore_can_pass(plugin, row, candidate)}
      settled.update(matched)
      for key in matched:
        candidates.pop(key)
    previous, reference = row.get("previous_operation_id"), row.get("previous_secret_revision")
    if (not isinstance(previous, str) or not isinstance(reference, str) or reference.split(":", 1)[0] != previous):
      break  # Legacy configurations without an authenticated link cannot carry the settlement backwards.
    child, source = row, previous
  return settled


def only_published_replacement_stops(pending):
  """Recognize previous placements knowingly left by completed replacements.

  Parameters
  ----------
  pending : dict
    Output from ``outstanding_handoffs`` for the authenticated job.

  Returns
  -------
  bool
    Whether every unresolved worker came from a successful reviewed replacement.

  Examples
  --------
  >>> only_published_replacement_stops({})
  True
  """
  return only_previous_placement_stops(pending)  # Ordinary edits can carry only published replacement history.


def only_previous_placement_stops(pending, *, operation=None, pointer=None):
  """Check whether unresolved workers belong only to previous deployments.

  Parameters
  ----------
  pending : dict
    Output from ``outstanding_handoffs`` for the authenticated job.
  operation, pointer : dict, optional
    Fresh Force edit's prepared placement scope and authenticated prior publication.
    Both are required to inherit an ordinary update's terminal retirement.

  Returns
  -------
  bool
    Whether each stop is from a published replacement or an eligible ended retirement.

  Examples
  --------
  >>> only_previous_placement_stops({})
  True
  """
  for node, rows in pending.items():
    for row in rows:
      if (row.get("blocked_phase") == "published_previous" and row.get("mutation") == STATELESS_REPLACEMENT
          and row.get("kind") == "update" and row.get("phase") == "completed" and row.get("outcome") == "succeeded"):
        continue  # An earlier signed replacement may have left this worker running.
      if operation is None or pointer is None or not ended_ordinary_retirement(row):
        return False
      # Match the saved deployment and its workers, including legacy edits with no predecessor signature field.
      if (not pointer.get("EE_SIGN") or pointer["EE_SIGN"] != operation.get("predecessor_pointer_signature")
          or pointer.get("pipeline_cid") != operation.get("previous_pipeline_cid")
          or row.get("predecessor_pointer_signature") not in (None, pointer.get("EE_SIGN"))
          or type(pointer.get("revision")) is not int or type(row.get("target_revision")) is not int
          or pointer["revision"] >= row["target_revision"]
          or any(row.get(field) != operation.get(field) for field in (
            "previous_pipeline_cid", "previous_revision", "previous_secret_revision",
          ))
          or node not in operation.get("handoff_previous_nodes", ())
          or set(row.get("previous_nodes", ())) != set(operation.get("handoff_previous_nodes", ()))):
        return False
  return True


def permits_current_placement_edit(plugin, operation, plan, pointer, pending, records):
  """Verify same-placement retirement and the lineage of historical stops.

  Parameters
  ----------
  plugin, operation, plan, pointer, pending, records
    Oracle, scoped operation and plan, signed prior publication, unresolved workers and candidate history.

  Returns
  -------
  bool
    Whether the edit can retire only the exact current revision and preserve earlier obligations.

  Examples
  --------
  >>> permits_current_placement_edit(None, {}, {}, {}, {}, [])
  False
  """
  nodes = operation.get("nodes")
  reference = operation.get("previous_secret_revision")
  if (operation.get("kind") != "update" or operation.get("mutation") is not None
      or not nodes or nodes != operation.get("previous_nodes")
      or {node.removeprefix(BCct.ADDR_PREFIX) for node in nodes} & {node.removeprefix(BCct.ADDR_PREFIX) for node in pending}
      or not only_published_replacement_stops(pending)
      or not isinstance(pointer, dict) or pointer.get("pipeline_cid") != operation.get("previous_pipeline_cid")
      or pointer.get("operation_id") != operation.get("previous_operation_id")
      or not isinstance(reference, str) or reference.split(":", 1)[0] != pointer.get("operation_id")
      or any(config.get("DEEPLOY_SPECS", {}).get("current_target_nodes") != nodes
             for key in ("configs", "previous_configs") for config in plan[key].values())
      or not plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
    return False
  expected = {row["operation_id"] for rows in pending.values() for row in rows}
  scope = ("app_id", "network")
  by_id = {}
  for row in records:
    if (isinstance(row, dict) and isinstance(row.get("operation_id"), str)
        and str(row.get("job_id")) == str(operation["job_id"])
        and str(row.get("owner", "")).lower() == operation["owner"].lower()
        and all(row.get(key) == operation.get(key) for key in scope)):
      by_id.setdefault(row["operation_id"], []).append(row)

  source, revision = pointer["operation_id"], operation.get("previous_revision")
  later_generation = None
  while isinstance(source, str) and type(revision) is int and revision > 0:
    signed = [row for row in by_id.get(source, ()) if _historical_operation_identity(row)
              and type(row.get("sequence")) is int
              and plugin.bc.verify(row, return_full_info=True, log_hash_sign_fails=False).valid]
    row = max(signed, key=lambda value: value["sequence"], default={})
    generation = row.get("target_revision")
    restored = reference.endswith(":restore")
    restored_ok = row.get("outcome") == "failed" and row.get("recovery") == "completed" and row.get("kind") == "update"
    if (type(generation) is not int or (later_generation is not None and generation >= later_generation)
        or row.get("previous_revision" if restored else "target_revision") != revision
        or row.get("phase") != "completed" or not (restored_ok if restored else row.get("outcome") == "succeeded")
        or any(other != row and other["sequence"] == row["sequence"] for other in signed)):
      return False
    if source == pointer["operation_id"]:
      instance_map = row.get("previous_instances" if restored else "instances", {})
      if (not _matches_history_publication(row, pointer) or row.get("previous_nodes" if restored else "nodes") != nodes
          or set(plan["previous_configs"]) != set(nodes)
          or any({tuple(item) for item in instance_map.get(node, ())} != set(required_instances(config))
                 for node, config in plan["previous_configs"].items())):
        return False  # Every current worker must stop the exact instances from the published operation.
    expected.discard(source)
    if not expected:
      return True  # All outstanding bindings are authenticated ancestors of the current publication.
    reference, previous = row.get("previous_secret_revision"), row.get("previous_revision")
    if not isinstance(reference, str) or type(previous) is not int or previous >= generation:
      return False
    later_generation = generation
    source, revision = reference.split(":", 1)[0], previous
  return False


def handoff_retirement(row):
  """Identify the exact worker revision a later whole-job stop must retire.

  Parameters
  ----------
  row : dict
    Latest authenticated snapshot of the ended handoff.

  Returns
  -------
  tuple
    Plan section and expected worker operation/revision for a fresh stop.

  Examples
  --------
  >>> handoff_retirement(dict(blocked_phase="stopping_failed_rollout", operation_id="b", target_revision=2))
  ('configs', {'source_operation_id': 'b', 'expected_operation_id': 'b', 'revision': 2})
  """
  if row["blocked_phase"] == "published_previous":
    reference = row.get("previous_secret_revision")
    return "handoff_previous", dict(source_operation_id=row["operation_id"], published_previous=True,
                                    expected_operation_id=reference.split(":", 1)[0] if reference else None,
                                    revision=row["previous_revision"])
  failed = row["blocked_phase"] == "stopping_failed_rollout"
  restored = row["blocked_phase"] == "restoring_previous"
  source = row["operation_id"]
  return ("configs" if failed else "previous_configs",
          dict(source_operation_id=source, expected_operation_id=source if failed or restored else row.get("previous_operation_id"),
               revision=row["target_revision" if failed else "previous_revision"]))


def failed_force_delete_writer(plugin, pending, pointer, *, inherited=()):
  """Find the writer who can stop a failed Force edit and the canonical job.

  A foreign expired retirement can share the canonical retirement only when
  it refers to the same job, publication and entire predecessor roster. The
  failed Force writer still owns the scoped STOP for its attempted targets.

  Parameters
  ----------
  plugin, pending, pointer
    Reading oracle, authenticated worker obligations and canonical pointer.
  inherited : collection, optional
    Source IDs already authenticated as part of the published replacement lineage.

  Returns
  -------
  str or None
    Writer of the failed Force edit when all obligations fit this case.

  Examples
  --------
  >>> failed_force_delete_writer(None, {}, None) is None
  True
  """
  if (not _historical_operation_identity(pointer) or pointer.get("deleted") is not False
      or type(pointer.get("revision")) is not int
      or not plugin.bc.verify(pointer, return_full_info=True, log_hash_sign_fails=False).valid):
    return None  # The failed Force and retired predecessor must share an authenticated publication.
  rows = {row["operation_id"]: row for obligations in pending.values() for row in obligations}
  failed = [row for row in rows.values() if row.get("mutation") == STATELESS_REPLACEMENT
            and row.get("replacement_mode") == FORCE_EDIT_MODE and row.get("stateless_fallback") is True
            and row.get("phase") == "completed" and row.get("blocked_phase") == "stopping_failed_rollout"
            and row.get("outcome") == "failed" and row.get("recovery") == "blocked"
            and (row.get("error") or {}).get("code") == BLOCKED_OPERATION_ENDED
            and not (row.get("replacement_publication") or row.get("replacement_publication_started"))
            and row.get("predecessor_pointer_signature") == pointer["EE_SIGN"]
            and row.get("previous_pipeline_cid") == pointer.get("pipeline_cid")
            and str(row.get("job_id")) == pointer["job_id"]]
  if len(failed) != 1:
    return None  # Other cross-writer combinations still require reconciliation.
  source = failed[0]
  previous = source.get("handoff_previous_nodes", ())
  if not previous or not (inherited or any(row["coordinator"] != source["coordinator"] for row in rows.values())):
    return None
  if all(
      (row["operation_id"] == source["operation_id"] and node in row.get("dispatched_nodes", ()))
      or (row["operation_id"] in inherited and row.get("blocked_phase") in ("published_previous", "retiring_previous"))
      or (node in previous and matches_force_predecessor_retirement(row, source))
      for node, obligations in pending.items() for row in obligations):
    return source["coordinator"]
  return None


def canonical_delete_covers_retirement(operation, plan, node, source, binding):
  """Match a foreign pre-START retirement to the deletion's canonical STOP.

  Each worker's signed predecessor identity must match the saved plan. A
  standalone target cleanup cannot borrow the deletion's canonical STOP.

  Parameters
  ----------
  operation, plan, node, source, binding
    Verified delete, its immutable plan, worker, signed source and stop scope.

  Returns
  -------
  bool
    Whether the same new retirement accounts for both worker obligations.

  Examples
  --------
  >>> canonical_delete_covers_retirement({}, {}, "worker", {}, {})
  False
  """
  config = plan.get("previous_configs", {}).get(node)
  prior = plan.get("canonical_record") or {}
  specs = (config or {}).get("DEEPLOY_SPECS", {})
  instances = (source.get("previous_instances") or {}).get(node)
  return (ended_ordinary_retirement(source) and config is not None and bool(instances)
          and binding == handoff_retirement(source)[1]
          and node not in operation.get("handoff_retirements", {})
          and node in specs.get("current_target_nodes", ())
          and same_retired_placement(source, dict(operation, predecessor_pointer_signature=prior.get("EE_SIGN")),
                                     specs["current_target_nodes"])
          and binding["revision"] == operation.get("previous_revision") == specs.get("revision", 0)
          and binding["expected_operation_id"] == operation.get("previous_operation_id")
          and required_instances(config) == [tuple(pair) for pair in instances])


def check_unconfirmed_stateless_worker(row, node, plan, *, force_edit=False):
  """Check the actual abandoned worker configuration before a reviewed move.

  Parameters
  ----------
  row, node, plan
    Signed ordinary placement change, missing worker and the operation’s immutable plan.
  force_edit : bool, optional
    Permit local storage under the authenticated Force edit mode.

  Returns
  -------
  None
    Raises if the attempted or restoring worker can hold local application state.

  Examples
  --------
  >>> check_unconfirmed_stateless_worker(operation, "worker", plan)  # doctest: +SKIP
  """
  from naeural_core.business.deployment_lifecycle import stateless_worker_identities
  section, _ = handoff_retirement(row)
  config = ((plan or {}).get(section) or {}).get(node)
  if not config:
    raise RuntimeError("The missing worker's historical placement is unavailable.")
  if not force_edit and config.get("DEEPLOY_SPECS", {}).get("service_kind"):
    raise ValueError("An unconfirmed managed worker cannot use stateless replacement.")
  if force_edit:
    stateless_worker_identities(config, force_edit=True)  # Still check commands in the historical worker config.
  else:
    stateless_worker_identities(config)  # Preserve the released worker helper contract for stateless updates.


def force_edit_replica_layout(config):
  """Describe the saved component slots that a retained worker may keep.

  Parameters
  ----------
  config : dict
    Published or authenticated per-worker configuration with validated IDs.

  Returns
  -------
  tuple
    Stable runner names by slot and complete identities for other components.

  Examples
  --------
  >>> force_edit_replica_layout({})
  ()
  """
  return tuple((group["SIGNATURE"], tuple(
    (instance.get("plugin_name") or instance["INSTANCE_ID"]
     if group["SIGNATURE"] in CONTAINERIZED_APPS_SIGNATURES else instance["INSTANCE_ID"])
    for instance in group["INSTANCES"]
  )) for group in config.get("PLUGINS", []))


class DeploymentConflictError(ValueError):
  """A request conflicts with observed operation identity or revision."""


class StaleReplacementReviewError(DeploymentConflictError):
  """The coordinator refused a replacement whose signed proposal has changed."""


class ReplacementPlacementError(ValueError):
  """The replacement's paid job or license binding is no longer valid."""


class ReplacementPlacementMismatch(ReplacementPlacementError):
  """A successful chain read showed that the reviewed placement cannot proceed."""


@dataclass
class _ReviewedStartTiming:
  """Keep only the scheduling measurements for one reviewed rollout.

  Parameters
  ----------
  None

  Returns
  -------
  _ReviewedStartTiming
    Empty in-process timing state for the coordinator's serial dispatcher.

  Examples
  --------
  >>> _ReviewedStartTiming().placement_seconds
  0
  """

  placement_seconds: float = 0  # Length of the last complete check, with no authorization retained.
  retry_after: float = float("-inf")  # Monotonic pause after a provider failure.
  checks_at_due: int = 0  # Temporarily suppress lookahead after an early check would have to wait.


class ReplacementPublicationRefused(ValueError):
  """dAuth definitively refused the coordinator's first publication before any write."""


def replacement_paid_slots(plugin, job_id, owner, require_started=False):
  """Read the paid capacity of a currently funded replacement job.

  Parameters
  ----------
  plugin : object
    Coordinator or custodian with chain and epoch access.
  job_id : int or str
    Paid job identifier.
  owner : str
    Expected escrow owner.
  require_started : bool, optional
    Enforce the on-chain guard an ordinary create checks even on an empty replica.

  Returns
  -------
  int
    Active paid slot count.

  Examples
  --------
  >>> replacement_paid_slots(plugin, 31, owner)  # doctest: +SKIP
  2
  """
  job = plugin.bc.get_job_details(job_id=int(job_id))
  slots = job.get("numberOfNodesRequested") if isinstance(job, dict) else None
  if type(slots) is not int or slots < 1 or str(job.get("escrowOwner", "")).lower() != owner.lower():
    raise ReplacementPlacementError("The published job does not have an active paid placement under this CSP.")
  if require_started and (type(job.get("startTimestamp")) is not int or job["startTimestamp"] <= 0):
    raise ReplacementPlacementMismatch("The chain has not confirmed this job started. Wait for a recorded start or confirmed cleanup.")
  if require_started and not job.get("activeNodes"):
    raise ReplacementPlacementMismatch("The chain records no active nodes for this started job.")
  # The last execution epoch is the first epoch outside the paid interval.
  expires = job.get("lastExecutionEpoch")
  if type(expires) is not int:
    raise ReplacementPlacementError("The job's paid execution term could not be verified.")
  if expires <= plugin.netmon.epoch_manager.get_current_epoch():
    raise ReplacementPlacementMismatch("The job has no paid execution epochs remaining.")
  return slots


def replacement_license_binding(bc, node):
  """Read the active registration for one replacement target.

  Parameters
  ----------
  bc : object
    Blockchain wrapper.
  node : str
    Exact internal worker address.

  Returns
  -------
  list
    License ID and normalized license owner.

  Examples
  --------
  >>> replacement_license_binding(bc, worker)  # doctest: +SKIP
  [42, '0xowner']
  """
  eth = bc.node_address_to_eth_address(node)
  # Read invalid registrations as data. A transport failure remains retryable.
  info = bc.get_node_license_info(node_address_eth=eth, raise_if_error=False)
  if (not isinstance(info, dict) or info.get("isValid") is not True or type(info.get("licenseId")) is not int
      or str(info.get("nodeAddress", "")).lower() != eth.lower()
      or not isinstance(info.get("owner"), str) or not info["owner"]):
    raise ReplacementPlacementError("Each replacement target needs an active node license.")
  return [info["licenseId"], info["owner"].lower()]


def check_replacement_placement(plugin, operation):
  """Revalidate the paid job and exact licensed targets before an external effect.

  Parameters
  ----------
  plugin : object
    Coordinator or custodian with chain and epoch access.
  operation : dict
    Signed replacement snapshot.

  Returns
  -------
  None
    Raises if the placement is unavailable or no longer authorized.

  Examples
  --------
  >>> check_replacement_placement(plugin, operation)  # doctest: +SKIP
  """
  bindings = operation.get("replacement_licenses", {})
  if set(bindings) != set(operation["nodes"]):
    raise ReplacementPlacementError("The replacement placement could not be verified.")
  if replacement_paid_slots(plugin, operation["job_id"], operation["owner"],
                            require_started=operation.get("mutation") == FAILED_CREATE_REPLACEMENT) != len(bindings):
    raise ReplacementPlacementMismatch("The replacement's paid worker count changed. Review the job again.")
  if any(replacement_license_binding(plugin.bc, node) != binding for node, binding in bindings.items()):
    raise ReplacementPlacementMismatch("A replacement worker's license changed. Review the job again.")


class DeploymentCustodyError(RuntimeError):
  """dAuth could not do a custody call now; past preparation the operations worker waits before it tries again.

  Raised by `_deployment_secret_request` in place of the RuntimeError of the SDK call (request not signed, a
  call that failed or timed out, an HTTP error, a refusal, or a preparation not finished yet). It stays a
  RuntimeError, so the admission endpoints still answer 503 for it, as before.
  """


SIGNATURE_KEYS = {"EE_SIGN", "EE_SENDER", "EE_HASH", BCct.SIGN_CANON_V}


def request_digest(request):
  """Hash semantic intent without transport authentication or nonce fields."""
  excluded = SIGNATURE_KEYS | {"EE_ETH_SIGN", "nonce", "address", "signature"}
  semantic = {key: value for key, value in request.items() if key not in excluded}
  return hashlib.sha256(json.dumps(
    semantic, sort_keys=True, separators=(",", ":"), allow_nan=False,
  ).encode()).hexdigest()


def required_instances(config):
  """Return the exact signature/instance identities required by a pipeline."""
  return [
    (plugin["SIGNATURE"], instance["INSTANCE_ID"])
    for plugin in config.get("PLUGINS", [])
    for instance in plugin.get("INSTANCES", [])
  ]


def report_confirms_retirement(report, expected):
  """Check the worker's stop evidence against the planned instance identities.

  A worker can acknowledge an absent pipeline with an empty aggregate report.
  A relink needs evidence for each previously deployed instance.

  Parameters
  ----------
  report : dict
    Authenticated node report for the retirement attempt.
  expected : list
    Signature and instance ID pairs from the coordinator's signed operation.

  Returns
  -------
  bool
    True when the complete set of expected instances individually stopped.

  Examples
  --------
  >>> report_confirms_retirement({"status": "stopped", "instances": []}, [("APP", "one")])
  False
  """
  items = report.get("instances")
  if "stop_disposition" in report:
    return False  # A deploy-only absence receipt cannot attest that an instance stopped.
  if report.get("status") != "stopped" or not expected or not isinstance(items, list) or len(items) != len(expected):
    return False  # An empty or partial report cannot account for the prior placement.
  identities = set()
  for item in items:
    if not isinstance(item, dict) or item.get("status") != "stopped":
      return False  # The aggregate cannot override an individual instance.
    if not isinstance(item.get("signature"), str) or not isinstance(item.get("instance_id"), str):
      return False  # Reject malformed signed observations before accessing their identity.
    identities.add((item["signature"], item["instance_id"]))
  return len(identities) == len(items) and identities == {tuple(pair) for pair in expected}


def failed_deploy_stopped(operation, node, report):
  """Account for the latest verified shutdown of a failed deployment worker.

  Parameters
  ----------
  operation : dict
    Signed operation in failed deployment cleanup.
  node : str
    Exact plan key for the worker the coordinator dispatched.
  report : dict
    Latest signed deploy report, already authenticated by the report reader.

  Returns
  -------
  bool
    True for a complete instance stop or a scoped never-started receipt.

  Examples
  --------
  >>> failed_deploy_stopped({}, 'node', {})
  False
  """
  expected = (operation.get("instances") or {}).get(node)
  if (not expected or node not in operation["nodes"] or report.get("status") != "stopped"
      or report.get("attempt") != "deploy" or report.get("operation_id") != operation["operation_id"]
      or report.get("app_id") != operation["app_id"] or report.get("coordinator") != operation["coordinator"]
      or type(report.get("revision")) is not int or report["revision"] != operation["target_revision"]):
    return False  # A receipt is meaningful only for this exact attempt and planned worker.
  address = report.get("node_addr")
  if not isinstance(address, str) or address.removeprefix(BCct.ADDR_PREFIX) != node.removeprefix(BCct.ADDR_PREFIX):
    return False  # A legacy bare plan key still identifies the same authenticated signer.
  if operation.get("mutation") in STATELESS_MUTATIONS and node not in operation.get("dispatched_nodes", ()):
    return False  # A stateless attempt records intent before it can touch a worker.
  job = report.get("job_id")
  exact_job = type(job) is int and job == operation["job_id"]
  if "stop_disposition" in report:
    # The worker signs the disposition after durably establishing the local admission fence.
    return exact_job and report["stop_disposition"] == "never_started" and report.get("instances") == []
  # Older workers could omit the job from an individually stopped, otherwise exact, signed attempt.
  return ("job_id" not in report or exact_job) and report_confirms_retirement(report, expected)


def report_is_ready(report, config, pins=None, restore_bindings=None):
  """Require an explicit ready report for every planned plugin instance.

  Nodes publish on changes in status or version. Callers pair the latest
  report with NetMon liveness because a healthy workload can stay unchanged.
  """
  return node_rollout_state(config, report, online=True, deadline=False, pins=pins,
                            restore_bindings=restore_bindings) == "ready"


def pinned_sources(config):
  """Project required content identities for local readiness checks.

  Parameters
  ----------
  config : dict
    The coordinator's stored pipeline for one node.

  Returns
  -------
  dict
    SHA-256 of the required commit or repository@digest for each pinned instance. Hashing
    keeps source names out of the signed public operation. Invalid legacy values never match.

  Examples
  --------
  >>> pinned_sources({"PLUGINS": []})
  {}
  """
  pins = {}
  for group in config.get("PLUGINS", []):
    signature = group["SIGNATURE"]
    for instance in group.get("INSTANCES", []):
      if deployment_source_mode(signature, config, instance) != "pinned":
        continue
      expected = None
      if signature.upper() == WORKER_APP_RUNNER_SIGNATURE:
        commit = (instance.get("VCS_DATA") or {}).get("COMMIT")
        if isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit):
          expected = commit
      else:
        image, digest = instance.get("IMAGE"), instance.get("IMAGE_DIGEST")
        if isinstance(image, str) and image and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
          server = (instance.get("CR_DATA") or {}).get("SERVER")
          expected = image_repository(configured_image_ref(image, server)) + "@" + digest
      pins[signature + "|" + instance["INSTANCE_ID"]] = hashlib.sha256(expected.encode()).hexdigest() if expected else ""
  return pins


def validate_saved_overlays(config):
  """Recheck stored per-node overlays before dispatching to a mixed-version placement.

  Parameters
  ----------
  config : dict
    Pipeline from a previously admitted revision or a resumed operation.

  Returns
  -------
  None
    Raises ValueError if a stored override would replace a system-managed field.

  Examples
  --------
  >>> validate_saved_overlays({"PLUGINS": []})
  """
  for plugin in config.get("PLUGINS", []):
    for instance in plugin.get("INSTANCES", []):
      for key in PER_NODE_CONFIG_KEYS:
        if key in instance:
          normalize_config(instance[key])  # Check all selectors, including ones for another node.


def validate_source_pins(configs):
  """Validate source pins before staging the revision.

  Parameters
  ----------
  configs : dict
    Final per-node pipelines, including their runtime overlays.

  Returns
  -------
  None
    Raises ValueError for conflicting, misplaced or malformed pins.

  Examples
  --------
  >>> validate_source_pins({})
  """
  pins = {}
  for config in configs.values():
    for plugin in config.get("PLUGINS", []):
      signature = plugin["SIGNATURE"].upper()
      for instance in plugin.get("INSTANCES", []):
        mode = deployment_source_mode(signature, config, instance)
        if mode is None and (config.get("DEEPLOY_SPECS") or {}).get("job_app_type") != "service":
          continue  # Other plugins own their own configuration schema.
        vcs = instance.get("VCS_DATA") or {}
        has_commit = isinstance(vcs, dict) and "COMMIT" in vcs
        pinned = instance.get("PINNED_VERSION", False)
        has_digest = "IMAGE_DIGEST" in instance
        for key in PER_NODE_CONFIG_KEYS:
          for overlay in iter_overlays(instance.get(key)):
            overlay_vcs = overlay.get("VCS_DATA", {})
            if ("PINNED_VERSION" in overlay or "IMAGE_DIGEST" in overlay
                or (isinstance(overlay_vcs, dict) and "COMMIT" in overlay_vcs)
                or (has_commit and not isinstance(overlay_vcs, dict))):
              raise ValueError("A per-node override cannot change a source pin.")
        if mode in (None, "service") and ("PINNED_VERSION" in instance or has_digest or has_commit):
          raise ValueError("Catalogue services do not accept source pins.")
        if type(pinned) is not bool:
          raise ValueError("PINNED_VERSION must be a boolean.")
        worker = signature == WORKER_APP_RUNNER_SIGNATURE
        if has_commit != (pinned and worker) or has_digest != (pinned and not worker):
          raise ValueError("A source pin requires exactly the hash for its runner.")
        version = vcs["COMMIT"] if has_commit else instance.get("IMAGE_DIGEST")
        if pinned and (not isinstance(version, str) or not re.fullmatch(
            r"[0-9a-f]{40}" if worker else r"sha256:[0-9a-f]{64}", version)):
          raise ValueError("Invalid pinned Git commit or registry digest.")
        identity = (signature, instance["INSTANCE_ID"])
        if pins.setdefault(identity, (mode, version)) != (mode, version):
          raise ValueError("A plugin instance must use the same source pin on every node.")


def node_rollout_state(config, report, online, deadline, pins=None, allow_waiting_for_source=True, restore_bindings=None):
  """Decide whether one node permits a revision to take effect.

  Each planned instance needs its own evidence. A lifecycle error always wins
  over a source failure in another instance on the same node.

  Parameters
  ----------
  config, report : dict
    Stored pipeline and its latest authenticated attempt report.
  online, deadline : bool
    Current node liveness and whether the readiness deadline has passed.
  pins : dict, optional
    Signed projection of the plan when status polling has only the planned instance identities.
  allow_waiting_for_source : bool, optional
    Whether a source-following deployment can take effect before it becomes ready.
  restore_bindings : dict or None, optional
    The exact signed stop artifacts for this worker during a repair restore.

  Returns
  -------
  str
    ready, kept, pending, failed, legacy_failed or legacy_timeout.

  Examples
  --------
  >>> node_rollout_state({}, {}, False, True)
  'pending'
  """
  if not report:
    return "pending"
  if report.get("error"):
    return "failed"  # Pipeline-level errors (such as rejected config) cannot be kept.
  planned = {(p["SIGNATURE"], i["INSTANCE_ID"]): i
             for p in config.get("PLUGINS", []) for i in p.get("INSTANCES", [])}
  if pins is None:
    pins = pinned_sources(config)  # Execution always takes its requirements directly from the durable plan.
  seen = set()
  kept = False
  pending = False
  kept_failure = False
  old_node = False
  instances = report.get("instances", [])
  if not isinstance(instances, list):
    return "failed"  # A malformed signed report cannot establish readiness.
  for item in instances:
    if not isinstance(item, dict):
      return "failed"
    identity = (item.get("signature"), item.get("instance_id"))
    instance = planned.get(identity)
    mode = deployment_source_mode(identity[0], config, instance) if instance is not None else None
    pin_key = "|".join(identity) if instance is not None else None
    if pin_key in pins:
      mode = "pinned"  # The local-only polling projection is signed by the coordinator.
    reported_mode = item.get("source_mode")
    following = allow_waiting_for_source and mode == reported_mode == "following"
    status = item.get("status")
    legacy = mode in ("following", "pinned") and reported_mode is None
    if restore_bindings is not None and instance is not None and status == "ready":
      # A repair restore binds each worker to its own stop, even if the configured branch is shared.
      commit = (restore_bindings.get(pin_key) or {}).get("git_commit")
      artifacts = item.get("runtime_artifacts")
      if (not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit)
          or not isinstance(artifacts, dict) or artifacts.get("git_commit") != commit):
        return "failed"
    if mode == "pinned" and status == "ready":
      if legacy:
        return "legacy_failed"  # Older nodes bind their first start, which may differ from the request.
      artifacts = item.get("runtime_artifacts")
      field = "git_commit" if identity[0].upper() == WORKER_APP_RUNNER_SIGNATURE else "image_ref"
      version = artifacts.get(field) if isinstance(artifacts, dict) else None
      if (reported_mode != "pinned" or not isinstance(version, str)
          or hashlib.sha256(version.encode()).hexdigest() != pins.get(pin_key)):
        return "failed"  # A signed ready state alone cannot establish the requested revision.
    if status == "failed":
      error = item.get("error")
      if not following or not isinstance(error, dict) or error.get("code") not in SOURCE_FAILURES:
        return "legacy_failed" if legacy else "failed"
      kept_failure = True
      # A previously reported source failure cannot stand in for an offline node.
      kept |= online
      pending |= not online
    elif identity in planned and (status != "ready" or not online):
      if following and online and deadline:
        kept = True
      else:
        pending = True
        old_node |= legacy
    seen.add(identity)
  if report.get("status") == "failed" and not kept_failure:
    return "failed"  # No instance evidence explains the pipeline failure.
  if deadline and old_node:
    return "legacy_timeout"
  if pending or not planned or not planned.keys() <= seen:
    return "pending"
  if kept:
    return "kept"
  return "ready" if report.get("status") == "ready" and online else "pending"


def list_order_differs(stored, running):
  """Whether some list holds the same items in both configs, in another order."""
  if isinstance(stored, dict) and isinstance(running, dict):
    return any(list_order_differs(stored[key], running[key]) for key in stored.keys() & running.keys())
  if isinstance(stored, list) and isinstance(running, list):
    items = lambda values: sorted(json.dumps(value, sort_keys=True) for value in values)
    if stored != running and items(stored) == items(running):
      return True
    return any(list_order_differs(a, b) for a, b in zip(stored, running))
  return False


def with_observed_legacy_metadata_order(pipeline, observed):
  """Match permutations of known unordered Deeploy metadata in a comparison copy.

  Parameters
  ----------
  pipeline, observed : dict
    Stored pipeline (or its independently corrected copy) and the worker's report.

  Returns
  -------
  dict
    Pipeline with equivalent metadata aligned to the observed order. The inputs remain intact.

  Examples
  --------
  >>> cfg = {"DEEPLOY_SPECS": {"spare_nodes": ["a", "b"]}}
  >>> report = {"DEEPLOY_SPECS": {"spare_nodes": ["b", "a"]}}
  >>> with_observed_legacy_metadata_order(cfg, report) == report
  True
  """
  stored_specs, live_specs = pipeline.get("DEEPLOY_SPECS"), observed.get("DEEPLOY_SPECS")
  if not isinstance(stored_specs, dict) or not isinstance(live_specs, dict):
    return pipeline  # An incomplete report cannot establish an equivalent order.

  def align(stored, running):
    if (isinstance(stored, list) and isinstance(running, list)
        and all(isinstance(value, str) and value for value in stored + running)
        and sorted(stored) == sorted(running)):
      return list(running)  # Match membership and multiplicity before taking the order.
    return stored

  specs = dict(stored_specs)
  if "spare_nodes" in specs:
    specs["spare_nodes"] = align(specs["spare_nodes"], live_specs.get("spare_nodes"))
  stored_keys, live_keys = specs.get("chainstore_response_keys"), live_specs.get("chainstore_response_keys")
  if isinstance(stored_keys, dict) and isinstance(live_keys, dict):
    # Responses are keyed by ID. Each key must stay with its original node.
    specs["chainstore_response_keys"] = {node: align(keys, live_keys.get(node))
                                         for node, keys in stored_keys.items()}
  return dict(pipeline, DEEPLOY_SPECS=specs)


class _DeploymentOperationsMixin:
  """Persist and reconcile asynchronous deployment operations.

  The hosting plugin runs a coordinator worker and serves owner-scoped status
  from verified snapshots.

  Parameters
  ----------
  None

  Returns
  -------
  _DeploymentOperationsMixin
    Operation helpers for the hosting plugin.

  Notes
  -----
  The worker's in-memory cleanup clock permits an immediate receipt check
  after startup, then paces checks for ended paid creates every 60 seconds.
  The signed operation, rather than the clock, preserves the outcome.

  Examples
  --------
  >>> plugin._reconcile_coordinator_operations()  # doctest: +SKIP
  """

  # The worker owns the cadence. Restarting permits one immediate read of the local receipts.
  _last_ended_create_cleanup_check = None

  def _init_deployment_operations(self):
    """Start the independent execution worker and initialize bounded caches.

    Creates every field the operation mixin needs before the worker thread
    starts: the admission handoff markers, the bounded plan cache (at most 32
    plans) with its lock, the wake-up and stop events, and three in-process
    bookkeeping maps. `_operations_sent_at` holds the command resend times
    that used to be written into the signed operation snapshot, so a command
    retry no longer produces a new CStore write; `_operations_confirmed`
    holds the last confirmed send of each snapshot, so an unchanged snapshot
    is no longer re-sent on every 2 s pass; `_operations_repaired` holds, per
    completed operation, how many ages of its repair schedule (`REPAIR_AGES`)
    were already served. `_verified_operation_records`, a FIFO cache,
    holds the fingerprints of the records whose signature was already checked
    and found valid (see `_verify_operation_record`); its lock and
    `_verified_operation_records_dropped`, the count of fingerprints dropped
    from it since the start, sit next to it. `_custody_retry` holds,
    per operation out of the "preparing" phase with a failed dAuth custody
    call since its last pass without an error, how long the worker waits
    before calling dAuth again (see `_reconcile_coordinator_operations`).
    `_reviewed_start_timing` keeps the placement duration and retry schedule
    for each pending reviewed rollout and is pruned with that phase.
    They are created here, next to
    their sibling fields, so that a plugin missing one fails at once instead
    of creating it on first use. Finally starts the daemon thread that runs
    `_deployment_operation_worker`.

    Returns
    -------
    None
      The fields and the started thread are attached to the plugin instance.

    Notes
    -----
    Called once from the plugin's `on_init`; `on_close` sets the stop event
    and joins the thread. The three bookkeeping maps live only in process
    memory and are not pruned: they hold one small entry per operation and
    per command target. After a restart they start empty, so the current
    snapshot of each own operation that is unfinished or completed less than
    600 s ago is sent once more and pending commands are sent again; nodes
    de-duplicate commands by operation id and attempt. An operation completed
    600 s to 24 h ago is not sent at once: the first pass marks the current
    age of its repair schedule as served, and its next send falls on the next
    age of that schedule (see `_reconcile_coordinator_operations`).
    `_custody_retry` is pruned on every worker pass and also starts empty, so
    after a restart each waiting operation calls dAuth on the first pass.

    Examples
    --------
    >>> plugin._init_deployment_operations()
    >>> plugin._deployment_operations_thread.name
    'deeploy-operations'
    >>> plugin._operations_confirmed, plugin._operations_sent_at, plugin._custody_retry, plugin._operations_repaired
    ({}, {}, {}, {})
    """
    self._deployment_preparations = {}
    # Last confirmed send per operation id, as (sequence, signature, time): it lets _replicate_operation
    # skip an unchanged snapshot for 30 s instead of re-sending it to every oracle on each 2 s pass.
    self._operations_confirmed = {}
    # Per completed operation id, how many ages of REPAIR_AGES were served: 0 from a pass in its first 600 s, then the
    # ages sent or passed, the current one marked by the first pass that sees it later (as after a restart). From 600 s
    # on, _reconcile_coordinator_operations re-sends the final snapshot when its age reaches the next one.
    self._operations_repaired = {}
    # Last command time per "operation id|attempt|action|node": the 10 s resend throttle lives in process
    # memory, so a command retry no longer writes a new signed snapshot that every oracle re-stores.
    self._operations_sent_at = {}
    self._reviewed_start_timing = {}  # Discarded after the rollout leaves the normal readiness phase.
    self._stateless_relink_lookup = StatelessRelinkLookup()  # Keep archive RPCs off the operation worker.
    self._r1db_provider_attempt = None  # The operation worker owns one background provider request sequence.
    # Keep the last 10,000 verified fingerprints in insertion order; hits do not refresh their position.
    self._verified_operation_records = OrderedDict()
    # The worker thread and the plugin thread both look up and insert: one lock for the cache.
    self._verified_operation_records_lock = threading.Lock()
    # Fingerprints dropped from the full cache since the start, changed under the lock above: every 10,000th drop
    # makes one red line, the only sign that more valid records are alive than the cache holds.
    self._verified_operation_records_dropped = 0
    # Operation id -> (failures in a row, time of the last one, seconds to wait) after a failed dAuth custody
    # call: the worker waits that long before it calls the same dAuth server again, instead of every 2 s.
    self._custody_retry = {}
    self._repair_inspections = {}  # Short-lived admission challenges keyed by the original operation.
    self._deployment_plan_cache_lock = threading.Lock()
    self._deployment_operations_event = threading.Event()
    self._deployment_operations_stop = threading.Event()
    self._deployment_plans = {}
    self._deployment_operations_thread = threading.Thread(
      target=self._deployment_operation_worker,
      name="deeploy-operations", daemon=True,
    )
    self._deployment_operations_thread.start()

  def _operation_peers(self):
    """Resolve replication peers without choosing an execution coordinator."""
    peers = list(get_dauth_registry_internal_peers(self))
    oracles, _ = self.bc.get_oracles(wait_interval=0)
    peers.extend(oracles)
    peers.append(self.bc.address)
    return sorted(set(peer for peer in peers if isinstance(peer, str) and peer))

  def _operation_write_kwargs(self):
    """Keep operation state on the oracle peers used for cross-oracle reads."""
    return dict(extra_peers=self._operation_peers(), include_default_peers=False,
                include_configured_peers=False, timeout=5, max_retries=1)

  def _verify_operation_record(self, record, signer_key):
    """
    Accept only signed records whose claimed writer matches their signer, remembering the valid ones.

    Operation snapshots and node reports are read from the local replica and their signatures are
    checked before use. The readers go over every record on every call: the `deeploy-operations`
    worker every 2 s on every oracle, and every `get_deployment_status` request. One signature check
    costs about 1 ms, so with a few hundred records each pass cost a few hundred milliseconds of CPU,
    all the time, and more with every operation ever created (records are never removed).

    A signed record never changes, and the result of the check depends only on the record's bytes and
    on which field names its writer. So a record that was found valid is remembered by a fingerprint of
    exactly those bytes, and the signature of a remembered record is not checked again. A record that
    differs in any byte has another fingerprint and is checked in full. Records that fail are not
    remembered: they are checked again each time.

    Parameters
    ----------
    record : dict
      A signed operation snapshot or node report as read from the chain store.
    signer_key : str
      Name of the field that holds the address of the record's writer ("coordinator" for an operation
      snapshot, "node_addr" for a node report). The record is accepted only if its signer is that address.

    Returns
    -------
    bool
      True when the signature is valid and the signer is the claimed writer; False otherwise, also when
      the record is not a dict, the writer field is missing or the check raises.

    Notes
    -----
    The cache lives in process memory, so after a restart every record is checked once more.
    It holds at most 10,000 fingerprints. Inserting a new one at capacity evicts only the oldest
    insertion; hits do not refresh that order. Evicted records are checked again when next read.
    Sequential scans of more than 10,000 distinct valid records can still miss on every lookup.
    A lock protects lookups and insertion/eviction shared by the worker and plugin threads.
    Signature verification runs outside the lock, so concurrent misses can check the same record
    more than once; membership is checked again before insertion to avoid unnecessary eviction.
    Evictions are counted under the same lock; every 10,000th eviction since the start makes one
    red line, logged after the lock is released, so 10,000 evictions lie between two lines. If the
    line repeats on every pass, more than 10,000 valid records are alive and every record is checked
    again on every pass.

    Examples
    --------
    >>> plugin._verify_operation_record(snapshot, "coordinator")   # first time: the signature is checked
    True
    >>> plugin._verify_operation_record(snapshot, "coordinator")   # same bytes: answered from memory
    True
    >>> plugin._verify_operation_record({**snapshot, "phase": "completed"}, "coordinator")   # changed: checked, fails
    False
    """
    if not isinstance(record, dict) or not record.get(signer_key):
      return False
    try:
      # Fingerprint of everything the result depends on: the writer field's name and the whole record,
      # signature fields included. About 30 times cheaper than the signature check it replaces.
      fingerprint = hashlib.sha256((signer_key + json.dumps(record, sort_keys=True)).encode()).digest()
      # Look the fingerprint up under the cache lock; the signature check below runs outside it.
      with self._verified_operation_records_lock:
        if fingerprint in self._verified_operation_records:
          # These exact bytes were checked before and were valid: no second signature check.
          return True
      verification = self.bc.verify(record, return_full_info=True)
      # The full check, as before: a valid signature made by the address the record names as its writer.
      valid = bool(verification.valid and record.get("EE_SENDER") == record[signer_key])
      if valid:
        # Set under the lock below when this insertion makes the 10,000th drop since the last red line.
        log_replaced = False
        # Insert under the cache lock, so the size check, the drop and the insert are one step.
        with self._verified_operation_records_lock:
          # Another thread may have verified and inserted this fingerprint while the lock was released.
          if fingerprint not in self._verified_operation_records:
            if len(self._verified_operation_records) >= 10000:
              # At capacity drop only the oldest insertion, so the other cached checks are kept.
              self._verified_operation_records.popitem(last=False)
              # Count the drop with the cache, under its lock, so two threads never lose one.
              self._verified_operation_records_dropped += 1
              # One line per 10,000 drops: often enough to see a cache that is too small, never once per drop.
              log_replaced = self._verified_operation_records_dropped % 10000 == 0
            # Remember only records that passed; retain the other cached verifications at capacity.
            self._verified_operation_records[fingerprint] = True
        if log_replaced:
          self.P("Replaced 10,000 remembered Deeploy record fingerprints. If this line repeats on every pass, more "
                 "than 10,000 valid records are alive and every record is checked again.", color='r')
      # The outcome of the full check; a record that failed it was not remembered above.
      return valid
    except Exception:
      return False

  def _operation_records(self, *, job_id=None, operation_id=None, own_only=False):
    """Select the newest verified snapshots matching the local read scope.

    Parameters
    ----------
    job_id, operation_id : int or str, optional
      Limit registry dependencies to the requested job or operation.
    own_only : bool, optional
      Reconcile only operations signed by this coordinator.

    Returns
    -------
    dict
      Operation ID to verified snapshot.

    Examples
    --------
    >>> records = plugin._operation_records(job_id=31)  # doctest: +SKIP
    """
    latest = {}
    trusted = {self.bc.address} if own_only else set(self._operation_peers())
    registered = None
    for record in (self.chainstore_hgetall(OPERATIONS_HKEY) or {}).values():
      # Scope before any registry lookup. An unrelated remote signer must not stall local reconciliation.
      if (not isinstance(record, dict) or (job_id is not None and str(record.get("job_id")) != str(job_id))
          or (operation_id is not None and record.get("operation_id") != operation_id)
          or (own_only and record.get("coordinator") != self.bc.address)):
        continue
      if not self._verify_operation_record(record, "coordinator"):
        continue
      if record.get("network") != self.evm_network:
        continue
      coordinator = record["coordinator"]
      if coordinator not in trusted:
        # A persisted oracle record can remain valid after its signer drops out of the local NetMon view.
        if registered is None:
          try:
            registered = {address.lower() for address in self.bc.get_eth_oracles()}
          except Exception as exc:
            # Authority unavailable is distinct from a signer that is absent from the registry.
            raise RuntimeError("Deployment operation authority is temporarily unavailable.") from exc
        try:
          if self.bc.node_address_to_eth_address(coordinator).lower() not in registered:
            continue
        except (AttributeError, TypeError, ValueError):
          continue
        trusted.add(coordinator)
      record_id = record.get("operation_id")
      sequence = record.get("sequence")
      if not isinstance(record_id, str) or type(sequence) is not int:
        continue
      writer_prefix = hashlib.sha256(record["coordinator"].encode()).hexdigest()[:16] + "-"
      if not record_id.startswith(writer_prefix):
        continue
      previous = latest.get(record_id)
      if previous is None or sequence > previous["sequence"]:
        latest[record_id] = record
    return latest

  def _stateless_replacement_history(self, job_id, cid, app_id, owner):
    """Select current operations and authenticated history for a published job.

    Parameters
    ----------
    job_id, cid, app_id, owner
      Identity of the authenticated published job being reviewed.

    Returns
    -------
    dict
      Current operation records and exact ancestors of the verified publication.

    Examples
    --------
    >>> plugin._stateless_replacement_history(31, 'saved-cid', 'app', owner)  # doctest: +SKIP
    """
    records = self._operation_records(job_id=job_id)
    history, _, _ = self._with_stateless_fallback_sources(records, job_id=job_id, cid=cid, app_id=app_id, owner=owner)
    return history

  def _ordinary_edit_history(self, job_id, owner, app_id=None, *, publication=None):
    """Include signed published ancestors even after their writers leave the oracle registry.

    Parameters
    ----------
    job_id, owner, app_id
      Authenticated paid job, escrow owner and optional application identity.
    publication : dict or None
      Frozen predecessor when an exact publication by this edit is already visible.

    Returns
    -------
    dict
      Current scoped operations and verified published predecessor records.

    Examples
    --------
    >>> plugin._ordinary_edit_history(31, "owner", "app")  # doctest: +SKIP
    """
    records = {source: row for source, row in self._operation_records(job_id=job_id).items()
               if row.get("owner", "").lower() == owner.lower() and str(row.get("job_id")) == str(job_id)}
    history, _, _ = self._with_stateless_fallback_sources(
      records, job_id=job_id, app_id=app_id, owner=owner, publication=publication,
    )
    return history

  def _history_slots(self, source):
    """Read only the retained operation slots named by an authenticated link.

    Parameters
    ----------
    source : str
      Exact operation ID from a verified pointer or successor.

    Returns
    -------
    list
      Candidate snapshots, still requiring signature and scope checks.

    Examples
    --------
    >>> coordinator._history_slots(source)  # doctest: +SKIP
    """
    keys = [source, *(f"{source}|{slot}" for slot in range(8))]  # Older replicas can also hold the unsuffixed record.
    return [self.chainstore_hget(OPERATIONS_HKEY, key) for key in keys]

  def _history_pointer(self, pointer, job_id, cid):
    """Check a signed publication before using its operation and plan as evidence.

    Parameters
    ----------
    pointer, job_id, cid
      Candidate pointer and the expected job and published content.

    Returns
    -------
    bool
      Whether this pointer authenticates the expected live publication.

    Examples
    --------
    >>> coordinator._history_pointer({}, 31, 'saved-cid')  # doctest: +SKIP
    False
    """
    return (_historical_operation_identity(pointer) and pointer.get("job_id") == str(job_id)
            and pointer.get("deleted") is False and isinstance(cid, str) and bool(cid)
            and pointer.get("pipeline_cid") == cid and type(pointer.get("revision")) is int
            and pointer["revision"] > 0 and self._verify_operation_record(pointer, "coordinator"))

  def _with_stateless_fallback_sources(self, records, *, job_id=None, cid=None, app_id=None, owner=None, publication=None):
    """Restore departed history through the current publication and its authenticated predecessors.

    Parameters
    ----------
    records : dict
      Current registered operation snapshots for one job.
    job_id, cid, app_id, owner : optional
      Scope already established by the saved configuration and paid job.
    publication : dict, optional
      Exact prior publication from an admitted delete whose authenticated tombstone is already current.

    Returns
    -------
    tuple
      Current and authenticated older operations, the fallback chain, and whether a settings predecessor is unavailable.

    Examples
    --------
    >>> coordinator._with_stateless_fallback_sources({})
    ({}, [], False)
    """
    lineage = []
    if job_id is None:
      current = next(iter(records.values()), None)  # Update and delete supply records scoped to one owner and job.
      if current is None:
        return records, lineage, False
      job_id, owner = current["job_id"], current["owner"]
    pointer = publication if publication is not None else self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
    if not isinstance(pointer, dict):
      if cid is not None and pointer != cid:
        raise DeploymentConflictError("The published job changed during replacement review.")
      return records, lineage, False  # A raw CID identifies configuration only.
    if not self._history_pointer(pointer, job_id, pointer.get("pipeline_cid") if cid is None else cid):
      if cid is not None:
        raise DeploymentConflictError("The signed job publication could not be verified.")
      return records, lineage, False  # Other callers still run their existing publication checks before any mutation.

    def in_scope(row, source, revision):
      # Scope every candidate before checking its signature or inspecting any of its plan contents.
      return (_historical_operation_identity(row) and row["operation_id"] == source
              and type(row.get("target_revision")) is int and row["target_revision"] == revision
              and str(row.get("job_id")) == str(job_id) and row.get("network") == self.evm_network
              and isinstance(row.get("app_id"), str) and row["app_id"] and (app_id is None or row["app_id"] == app_id)
              and isinstance(row.get("owner"), str) and row["owner"].lower() == owner.lower()
              and isinstance(row.get("plan_cid"), str) and bool(row["plan_cid"])
              and row.get("kind") in ("create", "update") and type(row.get("sequence")) is int
              and row["sequence"] > 0 and self._verify_operation_record(row, "coordinator"))

    def completed_snapshot(candidates, source, revision):
      matches = [row for row in candidates if in_scope(row, source, revision)]
      row = max(matches, key=lambda match: match["sequence"], default=None)
      if row and any(match["sequence"] == row["sequence"] and match != row for match in matches):
        raise DeploymentConflictError("The published operation has conflicting signed snapshots.")
      if row and row.get("phase") == "completed" and row.get("outcome") == "succeeded":
        return row  # An older successful slot cannot conceal a newer inconsistent operation state.
      return None

    def published_snapshot(publication, frozen=None):
      source, revision = publication["operation_id"], publication["revision"]
      plan_cid = publication.get("plan_cid")
      if not isinstance(plan_cid, str) or not plan_cid:
        return None  # Older pointers without an exact plan cannot admit a departed source.
      current = records.get(source)
      candidates = [frozen] if frozen is not None else ([current] if current else self._history_slots(source))
      matches = (row for row in candidates if _matches_history_publication(row, publication))
      row = completed_snapshot(matches, source, revision)
      if row is None:
        # A tracked fallback can publish its pointer before its final signed operation reaches this oracle.
        if frozen is not None or "stateless_prior_pointer" in self._load_operation_plan(publication):
          raise DeploymentConflictError("The published offline replacement evidence is unavailable.")
      return row

    row = published_snapshot(pointer)
    while row is not None:
      source = row["operation_id"]
      if _matches_history_publication(row, pointer):
        records.setdefault(source, row)  # Intermediate settings rows can link the chain without adding obligations.
      if app_id is None:
        app_id = row["app_id"]  # Once the actual publication identifies the app, all ancestors must match it.
      if row.get("stateless_fallback") is not True:
        previous, revision = row.get("previous_operation_id"), row.get("previous_revision")
        if (row["kind"] != "update" or row.get("mutation") is not None or not row.get("nodes")
            or set(row["nodes"]) != set(row.get("previous_nodes", ())) or not isinstance(previous, str)
            or row.get("previous_secret_revision") != previous + ":deploy"
            or type(revision) is not int or not 0 < revision < row["target_revision"]):
          break  # Only a successful same-placement settings publication can carry a prior operation reference.
        previous_cid = row.get("previous_pipeline_cid")
        previous_row = records.get(previous)
        candidates = [previous_row] if previous_row else self._history_slots(previous)
        row = completed_snapshot(candidates, previous, revision)
        if row is None:
          # A legacy ordinary job may have no remaining dependency on this row. dAuth can see any real custody marker.
          return records, lineage, True
        if row.get("stateless_fallback") is True:
          # A fallback must corroborate the signed predecessor link with its own exact publication.
          pointer = row.get("replacement_publication")
          if not self._history_pointer(pointer, job_id, previous_cid) or not _matches_history_publication(row, pointer):
            raise DeploymentConflictError("The published settings edit names a different offline publication.")
        continue

      plan = self._load_operation_plan(row)  # The exact signed plan CID freezes both predecessor links.
      if (row.get("mutation") != STATELESS_REPLACEMENT or row["kind"] != "update"
          or set(row.get("nodes", ())) != set(plan["configs"])
          or set(row.get("handoff_previous_nodes", ())) != set(plan.get("handoff_previous", {}))
          or any(config.get("NAME") != app_id or str(config.get("OWNER", "")).lower() != owner.lower()
                 or str(config.get("DEEPLOY_SPECS", {}).get("job_id")) != str(job_id)
                 or config.get("DEEPLOY_SPECS", {}).get("revision") != row["target_revision"]
                 for config in plan["configs"].values())):
        raise DeploymentConflictError("The published offline replacement has inconsistent placement evidence.")
      ref, parent = row.get("repair_parent"), plan.get("stateless_parent_snapshot")
      if ref is not None or parent is not None:
        fields = {"operation_id", "sequence", "plan_cid", "coordinator"}
        if (not isinstance(ref, dict) or set(ref) != fields or not _historical_operation_identity(parent)
            or not self._verify_operation_record(parent, "coordinator") or type(parent.get("sequence")) is not int
            or parent["sequence"] < 1 or any(parent.get(field) != ref[field] for field in fields)
            or any(parent.get(field) != row.get(field) for field in (
              "job_id", "owner", "app_id", "network", "previous_pipeline_cid", "previous_revision", "previous_secret_revision"
            )) or parent.get("kind") != "update" or parent.get("phase") != "retiring_previous"
            or parent.get("recovery") != "blocked" or (parent.get("error") or {}).get("code") != "PREVIOUS_STOP_UNCONFIRMED"
            or type(parent.get("target_revision")) is not int or parent["target_revision"] >= row["target_revision"]
            or not foreign_stateless_child(parent, (row,), terminal=True)):
          raise DeploymentConflictError("The exact offline retirement is unavailable.")
        records.setdefault(parent["operation_id"], parent)  # Preserve current, later signed acknowledgements if visible.
      lineage.append((row, parent))  # Deletion consumes the same verified ancestry as preview and admission.
      older, frozen = plan.get("stateless_prior_pointer"), plan.get("stateless_prior_snapshot")
      previous_cid = row.get("previous_pipeline_cid")
      pinned_signature = row.get("predecessor_pointer_signature")
      if isinstance(older, str) and older == previous_cid and pinned_signature is None and frozen is None:
        break  # The first tracked publication can be a replacement of a legacy raw CID.
      if (not self._history_pointer(older, job_id, previous_cid) or older["EE_SIGN"] != pinned_signature
          or type(row.get("previous_revision")) is not int
          or not row["previous_revision"] <= older["revision"] < row["target_revision"]):
        raise DeploymentConflictError("The offline predecessor publication could not be verified.")
      pointer = older
      row = published_snapshot(pointer, frozen)  # Verify older rows against this exact frozen pointer before following any plans.
    return records, lineage, False

  def _save_operation(self, operation, phase=None, message=None):
    """Replicate a signed snapshot in a bounded sequence slot before side effects.

    The coordinator saves the operation on every phase change and again
    before each node command, so that the durable record leads the action it
    describes. A new snapshot copies the operation, drops its old signature,
    increments `sequence`, stamps `updated_at`, applies the optional phase,
    appends the optional event (keeping the last 128), signs it, and writes it
    to the slot `operation_id|sequence % 8` on the oracle peers.

    A write happens only when durable state changed. When the phase is
    unchanged, no new event message is given (or it equals the last event's
    message) and the operation equals the snapshot stored in its current slot
    in the local replica, the call returns without signing or writing.
    Before this check, a stuck operation wrote a new signed snapshot for every
    command retry and for every pass past its deadline, so every oracle
    re-stored and re-pickled CStore for retry bookkeeping only.

    Parameters
    ----------
    operation : dict
      The coordinator's current operation snapshot. It is replaced in place
      by the new signed snapshot after a confirmed write, and left untouched
      when nothing changed. Fields the caller set on it (for example `error`
      or `recovery`) count as changed content.
    phase : str or None, optional
      The phase to record, such as "waiting_for_readiness" or "completed".
      None (the default) keeps the current phase.
    message : str or None, optional
      Text of an event to append, stamped with the new sequence, the time and
      the phase. None (the default) or an empty string appends no event.

    Returns
    -------
    dict
      The same `operation` object: the new signed snapshot after a write, or
      the unchanged operation when nothing durable changed.

    Raises
    ------
    ValueError
      If this oracle is not the operation's coordinator.
    RuntimeError
      If the replicated write is not confirmed; `operation` is then left
      unchanged so the caller retries on a later pass.

    Notes
    -----
    Eight slots bound the record count per operation: older sequences are
    overwritten. A confirmed write also records `(sequence, signature, time)`
    in `_operations_confirmed`, so `_replicate_operation` does not send the
    same snapshot again for 30 s.

    Examples
    --------
    >>> operation = plugin._save_operation(operation, "waiting_for_readiness", "Preparing target nodes.")
    >>> operation["sequence"], operation["events"][-1]["message"]
    (1, 'Preparing target nodes.')
    >>> plugin._save_operation(operation)["sequence"]  # nothing changed: no write
    1
    """
    prefix = _OPERATION_PHASE_PREFIXES.get(operation.get("mutation"))
    if operation.get("current_placement_edit") is True:
      prefix = CURRENT_PLACEMENT_EDIT_PHASE  # The exact STOP barrier must also survive a coordinator downgrade.
    if operation.get("mutation") in (None, "scale_up") and operation.get("predecessor_pointer_signature"):
      prefix = INDEPENDENT_PLACEMENT_PHASE  # Require compatible custody through both preparation and finalization.
    if operation.get("stateless_fallback") is True and phase in ("preparing", "cleaning_up_preparation"):
      prefix = STATELESS_FALLBACK_PREPARATION_PREFIX  # Keep the existing worker-visible dispatch and STOP phases.
    if prefix and phase not in (None, "completed"):
      phase = prefix + phase.removeprefix(prefix)  # Older coordinators cannot dispatch this phase.
    if operation.get(R1DB_TUNNEL_ROTATION) is True and phase is not None and deployment_operation_phase(
        dict(operation, phase=phase)) in ("preparing", "accepted", "cleaning_up_preparation"):
      rotation_prefix = R1DB_TUNNEL_GUARDED_PHASE if R1DB_TUNNEL_WRITE_INTENT in operation else R1DB_TUNNEL_ROTATION_PHASE
      phase = rotation_prefix + phase  # A previous coordinator cannot mutate a guarded operation after downgrade.
    if operation["coordinator"] != self.bc.address:
      raise ValueError("Only the accepting oracle can advance this operation.")
    # Same phase, no new event, same content as the stored snapshot: nothing durable changed.
    if phase in (None, operation["phase"]) and (not message or message == (operation.get("events") or [{}])[-1].get("message")):
      # Read the snapshot held in this operation's current sequence slot from the local replica (no network
      # round trip), to compare it with the in-memory operation before deciding to write.
      stored = self.chainstore_hget(OPERATIONS_HKEY, "{}|{}".format(operation["operation_id"], operation.get("sequence", 0) % 8))
      if json.dumps(stored, sort_keys=True) == json.dumps(operation, sort_keys=True):
        # Skip signing and writing: an operation with nothing new used to get a new signed snapshot on every
        # command retry and every pass past a deadline, and every oracle re-stored and re-pickled CStore for it.
        return operation
    snapshot = copy.deepcopy(operation)
    for key in SIGNATURE_KEYS:
      snapshot.pop(key, None)
    snapshot["sequence"] = operation.get("sequence", 0) + 1
    snapshot["updated_at"] = self.time()
    if phase is not None:
      snapshot["phase"] = phase
    if message:
      events = snapshot.setdefault("events", [])
      events.append(dict(sequence=snapshot["sequence"], time=self.time(),
                         phase=snapshot["phase"], message=message))
      snapshot["events"] = events[-128:]
    self.bc.sign(snapshot, add_data=True, use_digest=True)
    key = "{}|{}".format(snapshot["operation_id"], snapshot["sequence"] % 8)
    if not self.chainstore_hset(OPERATIONS_HKEY, key, snapshot, readonly=True,
                               **self._operation_write_kwargs()):
      raise RuntimeError("Deployment state replication is pending.")
    operation.clear()
    operation.update(snapshot)
    # Remember that this exact snapshot (sequence and signature) was confirmed now, so _replicate_operation
    # waits 30 s before sending it again instead of re-sending the unchanged record on every 2 s pass.
    self._operations_confirmed[snapshot["operation_id"]] = (snapshot["sequence"], snapshot.get("EE_SIGN"), self.time())
    return operation

  def _replicate_operation(self, operation, every=30):
    """Retry the exact snapshot until confirmed; once confirmed, re-send it every `every` seconds as repair.

    A confirmation needs only part of the peers, and nothing else brings an oracle that missed the write
    up to date. The re-sent snapshot is the same record: peers that already hold it do not save it again.

    The snapshot is identified by its `sequence` and its signature. Until
    that exact snapshot has been confirmed once, every call writes it again
    and raises while the write stays unconfirmed, so the caller does not act
    on state the peers may lack. Once confirmed, a call within `every` seconds
    (30 by default) of the last send returns without writing; after that the
    same record is sent again as peer repair, and a failed repair send is not
    an error. Before this throttle the unchanged snapshot was re-sent to every
    oracle peer on every 2 s pass of the worker.

    An operation that is not completed keeps the 30 s repair only while its
    snapshot is younger than `OPEN_REPAIR_SECONDS` (600 s, by `updated_at`).
    Once the snapshot has not changed for that long, its repair waits 600 s
    after the last send instead: 6 sends an hour, where a blocked operation
    was sent about 115 times an hour to every oracle. A change of the
    operation makes a new snapshot, which is young again.

    Parameters
    ----------
    operation : dict
      A signed operation snapshot exactly as stored, with `operation_id`,
      `sequence`, `phase`, `updated_at` and `EE_SIGN`. It is written as is
      and never modified.
    every : float, optional
      Seconds a repair waits after the last send of the same snapshot.
      Default 30; `_reconcile_coordinator_operations` passes 0 for an
      operation completed 600 s or more ago, whose sends its repair schedule
      times. For an operation that is not completed and whose snapshot is
      `OPEN_REPAIR_SECONDS` old or older, the wait is `OPEN_REPAIR_SECONDS`
      whatever is passed.

    Returns
    -------
    None
      After a send (confirmed, or a failed repair of an already confirmed
      snapshot) its time is recorded in `_operations_confirmed`; a call inside
      the `every` window returns without sending or recording anything.

    Raises
    ------
    RuntimeError
      If the write is not confirmed and this exact snapshot was never
      confirmed before.

    Notes
    -----
    The timer is measured with `self.time()`; a negative age (a clock step
    backwards) counts as expired, so the record is sent rather than held
    back. A failed repair send also restarts the timer.

    The send times are kept in process memory, so after a restart the first
    call sends the snapshot at once, whatever its age, and the wait counts
    from that send. With the longer wait an oracle that missed an unchanged
    open snapshot gets it within 600 s instead of 30 s; until then it does
    not see that operation, or sees an older snapshot of it.

    Examples
    --------
    >>> plugin._replicate_operation(operation)  # not confirmed yet: writes and records the send
    >>> plugin._replicate_operation(operation)  # within 30 s: returns without writing
    >>> plugin.now += 31
    >>> plugin._replicate_operation(operation)  # repair: the same record is sent once more
    >>> plugin._replicate_operation(operation, every=0)  # no wait: the same record is sent once more
    >>> plugin.now += 600
    >>> plugin._replicate_operation(operation)  # open, unchanged for 600 s: sent, and then once per 600 s
    """
    if operation["phase"] != "completed" and (
      operation.get("recovery") == "blocked" or self.time() - operation["updated_at"] >= OPEN_REPAIR_SECONDS
    ):
      # An open operation whose snapshot has not changed for 600 s is repaired once per 600 s, not per 30 s:
      # a blocked operation was re-sent about 115 times an hour to every oracle with nothing new in it.
      every = OPEN_REPAIR_SECONDS
    # Read the confirmations kept in process memory since init; the signed snapshot carries no send bookkeeping.
    confirmed = self._operations_confirmed
    # Identify the snapshot by sequence and signature, and look up when it was last sent with confirmation.
    marker, last = (operation["sequence"], operation.get("EE_SIGN")), confirmed.get(operation["operation_id"])
    # Hold the repair back while the last send of this snapshot is less than `every` seconds old (30 s unless the
    # caller passes 0, for an operation completed 600 s or more ago, whose repair schedule times its sends).
    if last and last[:2] == marker and 0 <= self.time() - last[2] < every:
      return
    key = "{}|{}".format(operation["operation_id"], operation["sequence"] % 8)
    if not self.chainstore_hset(OPERATIONS_HKEY, key, operation, readonly=True,
                               **self._operation_write_kwargs()):
      if not last or last[:2] != marker:
        # Only a snapshot that was never confirmed blocks the caller; a failed repair of an already
        # confirmed one no longer stops the node commands that follow it.
        raise RuntimeError("Deployment state replication is pending.")
    # Record this send (or failed repair) so the next repair of the same snapshot waits `every` seconds again.
    confirmed[operation["operation_id"]] = marker + (self.time(),)

  def _assert_no_active_deployment(self, job_id=None, app_id=None):
    """Serialize other job mutations against known deployment/recovery work."""
    if any((str(record["job_id"]) == str(job_id) or (app_id and record["app_id"] == app_id))
           and record["phase"] != "completed"
           for record in self._operation_records().values()):
      raise DeploymentConflictError("Deployment or recovery is active; wait before changing this job.")

  def _find_request_operation(self, request, owner, kind, repair_parent=None, *, stateless_handoff=False,
                              check_current_placement=False):
    """Find an identical request or check whether another operation blocks it.

    Check the verified operation records for this owner and job before
    deciding whether a new request can proceed.

    Parameters
    ----------
    request : dict
      Deployment input including the job and stable request ID.
    owner : str
      Authenticated escrow owner.
    kind : str
      Kind of deployment operation being admitted.
    repair_parent : str or None, optional
      Active parent operation that may coexist with its own repair request.
    check_current_placement : bool, optional
      Defer acknowledged replacement history to the ordinary edit's exact placement check.

    Returns
    -------
    dict or None
      The matching operation on an identical replay, or None for new input
      that does not conflict with observed operations.

    Raises
    ------
    ValueError
      The request ID is missing or is outside the allowed length.
    DeploymentConflictError
      The request ID matches different input, unrelated work is still active,
      or a new paid create would overlap an ended create's unconfirmed cleanup.

    Notes
    -----
    An exact replay returns the existing record before checking conflicts
    for new input. A completed phase can still block a new paid create until
    its recovery state confirms cleanup.

    Examples
    --------
    >>> plugin._find_request_operation(request, owner, "create")  # doctest: +SKIP
    """
    request_id = request.get("request_id")
    if not isinstance(request_id, str) or not 1 <= len(request_id) <= 128:
      raise ValueError("A stable request_id of 1 to 128 characters is required.")
    digest = request_digest(request)
    job_id = str(request.get("job_id"))
    records = [record for record in self._operation_records(job_id=job_id).values()
               if record.get("owner", "").lower() == owner.lower()
               and str(record.get("job_id")) == job_id]
    match = next((row for row in records if row["request_id"] == request_id and row["kind"] == kind), None)
    if match is None and kind == "update" and (check_current_placement or any(row.get("stateless_fallback") for row in records)):
      history, _, _ = self._with_stateless_fallback_sources(
        {row["operation_id"]: row for row in records}, job_id=job_id, owner=owner,
      )
      records = list(history.values())
      if check_current_placement:
        # Current signed replica matches take precedence over a historical proof read.
        match = next((row for row in records if row["request_id"] == request_id and row["kind"] == kind), None)
    if match is not None:
      if match["request_hash"] != digest:
        raise DeploymentConflictError("request_id was already used for different deployment input.")
      return match
    # Terminal execution never permits an overlapping paid create while its earlier workers may still run.
    if kind == "create" and any((not repair_parent or record.get("operation_id") != repair_parent) and record["kind"] == "create" and record.get("unconfirmed_nodes")
                                and record["phase"] == "completed" and record.get("recovery") == "blocked"
                                for record in records):
      raise DeploymentConflictError("A previous deployment still has unconfirmed cleanup for this paid job.")
    if kind == "update" and not stateless_handoff:
      pending = outstanding_handoffs(records)
      if pending and not (check_current_placement and only_published_replacement_stops(pending)):
        raise DeploymentConflictError("A previous recovery has unconfirmed workers. Review replacement or delete the entire job.")
    settled = set()
    if kind in ("update", "delete") and any(row["phase"] != "completed" and (
        row.get("predecessor_pointer_signature") or row.get("restore_dispatched_nodes") == []) for row in records):
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", job_id)
      settled = restored_placement_settlements(self, pointer, {row["operation_id"]: row for row in records})
    if any(record["phase"] != "completed" and (not repair_parent or record["operation_id"] != repair_parent)
           and record.get("operation_id") not in settled
           and not foreign_stateless_child(record, records, terminal=True) for record in records):
      raise DeploymentConflictError("A deployment operation or recovery is already active for this job.")
    return None

  def _replacement_refusal_key(self, owner, job_id, request_id, coordinator):
    """Index a terminal outcome by the same owner and job scope as admission."""
    identity = [self.evm_network, owner.lower(), str(job_id), request_id, coordinator]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()

  def _replacement_refusal_path(self, key):
    # The existing data volume contains these small records independently of the CStore flush interval.
    return os.path.join(self.log.get_data_folder(), f"deeploy-refusal-{key}.json")

  @staticmethod
  def _replacement_status_coordinator(request):
    # Limit the outcome lookup to a specific update and reviewed coordinator.
    coordinator, request_id = request.get("replacement_coordinator"), request.get("request_id")
    if (request.get("kind") == "update" and isinstance(request_id, str) and 1 <= len(request_id) <= 128
        and request.get("job_id") is not None and not request.get("operation_id")
        and isinstance(coordinator, str) and 1 <= len(coordinator) <= 128):
      return coordinator
    return None

  def _load_replacement_refusal(self, owner, job_id, request_id, coordinator):
    """Read a terminal refusal from this oracle's local durable replica."""
    key = self._replacement_refusal_key(owner, job_id, request_id, coordinator)
    record = None
    if coordinator == self.bc.address:
      try:
        with open(self._replacement_refusal_path(key), encoding="utf-8") as stream:
          record = json.load(stream)
      except FileNotFoundError:
        pass  # A replica may still have a prior record.
      except (OSError, ValueError) as exc:
        raise RuntimeError("The local replacement refusal could not be read.") from exc
      else:
        if not isinstance(record, dict):
          raise RuntimeError("The local replacement refusal is invalid.")
    if record is None:
      record = self.chainstore_hget(hkey=REPLACEMENT_REFUSALS_HKEY, key=key)
    if record is None:
      return None
    if (not isinstance(record, dict) or record.get("EE_SENDER") != coordinator
        or record.get("owner") != owner.lower()
        or not self.bc.verify(record, return_full_info=True, log_hash_sign_fails=False).valid):
      raise RuntimeError("Replacement refusal could not be verified.")
    proof = record.get("proof")
    if (not isinstance(proof, dict) or proof.get("network") != self.evm_network
        or proof.get("coordinator") != coordinator or proof.get("job_id") != str(job_id)
        or proof.get("request_id") != request_id):
      raise RuntimeError("Replacement refusal identity mismatch.")
    return record

  def _replacement_refusal_response(self, proof):
    """Return the same definitive result for a refused submission or exact retry."""
    return self._get_response({
      "status_code": 409, "status": "error", "non_admission": proof,
      "error": {"code": "REPLACEMENT_REVIEW_STALE", "retryable": False,
                "message": "The reviewed job or its operation changed. Review replacement again."},
    })

  def _refused_replacement_request(self, request, owner):
    """Reject reuse of a refused request ID before reserving a new operation."""
    record = self._load_replacement_refusal(owner, request["job_id"], request["request_id"], self.bc.address)
    if record is None:
      return None
    proof = record["proof"]
    if proof["request_hash"] != request["EE_HASH"]:
      raise DeploymentConflictError("request_id was already used for different replacement input.")
    # A previous local decision may have survived an unconfirmed CStore broadcast.
    self._replicate_replacement_refusal(record)
    return proof

  def _replicate_replacement_refusal(self, record):
    # Retry the same signed immutable value. Re-signing it could disagree with a peer that already has it.
    proof = record["proof"]
    key = self._replacement_refusal_key(record["owner"], proof["job_id"], proof["request_id"], proof["coordinator"])
    if not self.chainstore_hset(hkey=REPLACEMENT_REFUSALS_HKEY, key=key, value=record, readonly=True,
                                **self._operation_write_kwargs()):
      raise RuntimeError("Replacement refusal replication is pending.")

  def _refuse_replacement_request(self, request, owner, parent):
    """Resolve a stale replacement against the coordinator's admission record.

    Parameters
    ----------
    request : dict
      Authenticated wallet request with its stable ID and signed payload hash.
    owner : str
      Authenticated escrow owner, also used to scope status lookups.
    parent : str or None
      The reviewed retirement, which does not count as a competing admission.

    Returns
    -------
    dict
      An existing acceptance or a durable, signed refusal for this request.

    Examples
    --------
    >>> plugin._refuse_replacement_request(request, owner, parent)  # doctest: +SKIP
    """
    from .job_repair import HANDOFF_LOCK

    with HANDOFF_LOCK:
      existing = self._find_request_operation(request, owner, "update", repair_parent=parent, stateless_handoff=True)
      if existing:
        return self._accepted_operation_response(existing)
      proof = self._refused_replacement_request(request, owner)
      if proof is None:
        # This small, domain-separated signature can be verified from the coordinator's node address.
        job_id, request_id = str(request["job_id"]), request["request_id"]
        fields = [self.evm_network, job_id, self.bc.address, request_id, request["EE_HASH"]]
        message = "Ratio1 Deeploy replacement refusal v1\n" + json.dumps(
          fields, ensure_ascii=False, separators=(",", ":"),
        )
        proof = dict(network=self.evm_network, job_id=job_id, coordinator=self.bc.address,
                     request_id=request_id, request_hash=request["EE_HASH"],
                     signature=self.bc.eth_sign_text(message, no_hash=True))
        record = dict(owner=owner.lower(), proof=proof)
        self.bc.sign(record, add_data=True, use_digest=True)
        key = self._replacement_refusal_key(owner, job_id, request_id, self.bc.address)
        # A coordinator crash before the next CStore flush must not bring a refused request back to life.
        self._save_cache_file_strict(self._replacement_refusal_path(key), record, as_json=True)
        self._replicate_replacement_refusal(record)
      return self._replacement_refusal_response(proof)

  def _accepted_operation_response(self, operation):
    """Return durable acceptance without implying workload readiness."""
    # A previous admission may have persisted locally before replication timed
    # out. Reconfirm that exact snapshot before returning acceptance on retry.
    if operation["coordinator"] == self.bc.address:
      self._replicate_operation(operation)
    return self._get_response(dict(
      status_code=202, status="accepted", operation_id=operation["operation_id"],
      request_id=operation["request_id"], job_id=operation["job_id"],
      app_id=operation["app_id"], revision=operation["target_revision"],
    ))

  def _deployment_secret_request(self, action, operation, **payload):
    """Request custody work through the SDK without fetching protected bundles.

    Sends one custody step of an operation to dAuth through the SDK's signed secret reconciliation call
    and returns its checked answer. The SDK raises RuntimeError when the request could not be signed, when
    the call failed or timed out (dAuth may still have received it), when dAuth answered with an HTTP error
    or refused, and when a preparation is not finished; that error is raised again as
    `DeploymentCustodyError`, so the operations worker can wait before it calls the same dAuth server again.
    A ValueError (invalid payload, answer, signature or signer, and the SDK's `DauthSecretRecordTooLarge` for a
    secret record a dAuth server refused for its size) is raised unchanged: admission answers 400 for it, and the
    worker tries its own call again on the next pass, as before. Only a "prepare", which admission sends, can be
    refused for size.

    Parameters
    ----------
    action : str
      The custody step: "prepare", "status", "commit", "revoke" or "delete".
    operation : dict
      The coordinator's operation snapshot. A copy is sent; the snapshot itself is not changed.
    **payload
      The step's other fields, such as `new_secrets`, `active_attempt` or `pointer`.

    Returns
    -------
    dict
      The authenticated dAuth result. For "prepare" and "status" it holds the boolean `prepared`.

    Raises
    ------
    DeploymentCustodyError
      When the SDK call raised RuntimeError. The original error is its `__cause__` and its text is kept.
      It is a RuntimeError, so admission still answers 503 (`ADMISSION_UNAVAILABLE`) for it.
    ValueError
      When the payload or dAuth's answer is invalid, unchanged; admission still answers 400 for it.
    DauthSecretRecordTooLarge
      When dAuth refused a "prepare" because the chain store does not accept a secret record of the job for its
      size (a ValueError too); admission ends the operation at once for it.

    Notes
    -----
    The request thread prepares grants and checks custody during failed-create review, admission and
    replay. Only the worker waits after a `DeploymentCustodyError`, and only for an operation out of the
    "preparing" phase (see `_reconcile_coordinator_operations`).

    Examples
    --------
    >>> plugin._deployment_secret_request("status", operation)["prepared"]
    True
    >>> plugin._deployment_secret_request("revoke", operation, active_attempt=None)  # dAuth down
    Traceback (most recent call last):
    DeploymentCustodyError: dAuth reconciliation transport could not be confirmed.
    """
    try:
      # The signed custody call, unchanged; only its RuntimeError is given a type of its own below.
      result = self.bc.reconcile_dauth_job_secrets(dict(
        job_id=str(operation["job_id"]), operation=copy.deepcopy(operation),
        action=action, **payload,
      ))
      if operation.get("mutation") == "same_host_repair_v1" and (
          type(result.get("repair_protocol")) is not int or result["repair_protocol"] != 1):
        raise DeploymentCustodyError("The custodian did not confirm same-host repair support.")
      if (operation.get("stateless_fallback") and action in ("prepare", "status")
          and deployment_operation_phase(operation) == "preparing" and result.get("stateless_fallback_confirmed") is not True):
        raise DeploymentCustodyError("The custodian did not confirm stateless fallback support.")
      if (operation.get("require_handoff_scope") and action in ("prepare", "status")
          and deployment_operation_phase(operation) == "preparing" and result.get("handoff_scope_confirmed") is not True):
        raise DeploymentCustodyError("The custodian could not confirm the job's handoff scope.")
      if (operation.get("current_placement_edit") is True and action in ("prepare", "status")
          and deployment_operation_phase(operation) == "preparing" and result.get("current_placement_edit_confirmed") is not True):
        raise DeploymentCustodyError("The custodian could not confirm the published placement edit.")
      if (operation.get(R1DB_TUNNEL_ROTATION) is True and action in ("prepare", "status")
          and deployment_operation_phase(operation) in ("preparing", "accepted")
          and result.get(R1DB_TUNNEL_ROTATION) is not True):
        raise DeploymentCustodyError("The custodian did not confirm R1DB tunnel rotation support.")
      return result
    except RuntimeError as exc:
      # The SDK raises RuntimeError when the request could not be signed, when the call failed or timed out
      # (dAuth may still have received it), when dAuth answered with an HTTP error or refused it (for any
      # reason), and when a preparation is not finished; a type of its own lets the worker wait before the
      # next call, and it stays a RuntimeError for admission.
      raise DeploymentCustodyError(str(exc)) from exc

  def _prepare_deployment_secret_configs(
    self, configs, prior_pipeline=None, identity_aliases=None, prior_configs=None, managed_secret_relocations=None,
  ):
    """Extract only fresh input values; reconciliation remains on dAuth."""
    redacted, fragments = {}, None
    for node, config in configs.items():
      config = copy.deepcopy(config)
      inherit_selections(config, (prior_configs or {}).get(node, prior_pipeline), dAuth.DAUTH_SECRET_PLACEHOLDER,
                         identity_aliases=identity_aliases,
                         managed_secret_relocations=(managed_secret_relocations or {}).get(node))
      redacted[node], values = self._extract_and_redact_deeploy_dauth_secrets(config)
      fragments = self._merge_deeploy_dauth_secret_fragments(fragments, values, reject_conflicts=True)
    return redacted, fragments

  @staticmethod
  def _retain_storage_runner_replica_ids(configs, prior_pipeline, prior_configs):
    """Keep retained storage runner rows bound to each worker's exact replica.

    Scale-up allocates new replica IDs by cloning the canonical plugin layout.
    Ordinary edits identify a row by the canonical ID, so only a matching
    persisted replica slot with the same signature and name is eligible.

    Parameters
    ----------
    configs, prior_configs : dict
        Desired and authenticated previous configs by worker address.
    prior_pipeline : dict
        Canonical published config from the same previous revision.

    Returns
    -------
    tuple[dict, dict]
        Desired configs with exact replica IDs, and the signed identities they represent by node.

    Examples
    --------
    >>> _DeploymentOperationsMixin._retain_storage_runner_replica_ids({}, {}, {})
    ({}, {})
    """
    updated = {node: copy.deepcopy(config) for node, config in configs.items()}
    signed_ids = {}
    canonical_groups = prior_pipeline.get("PLUGINS", [])
    slots = {
      (group["SIGNATURE"], instance["INSTANCE_ID"]): (group_index, instance_index, instance)
      for group_index, group in enumerate(canonical_groups)
      for instance_index, instance in enumerate(group["INSTANCES"])
    }
    layout = [(group["SIGNATURE"], len(group["INSTANCES"])) for group in canonical_groups]
    for node, config in updated.items():
      previous_groups = prior_configs.get(node, {}).get("PLUGINS", [])
      previous_ids = set(required_instances(prior_configs.get(node, {})))
      for group in config.get("PLUGINS", []):
        signature = group["SIGNATURE"]
        if signature not in CONTAINERIZED_APPS_SIGNATURES:
          continue
        for instance in group["INSTANCES"]:
          identity = (signature, instance["INSTANCE_ID"])
          if identity in previous_ids or identity not in slots or not previous_groups:
            continue
          group_index, instance_index, canonical = slots[identity]
          # Security and custody belong to the exact saved replica, including old flagless rows.
          if [(item["SIGNATURE"], len(item["INSTANCES"])) for item in previous_groups] != layout:
            raise ValueError("Cannot match a storage runner to its saved replica layout.")
          replica = previous_groups[group_index]["INSTANCES"][instance_index]
          if replica.get("plugin_name") != canonical.get("plugin_name"):
            raise ValueError("Cannot match a storage runner to its saved replica identity.")
          instance["INSTANCE_ID"] = replica["INSTANCE_ID"]
          signed_ids.setdefault(node, {})[(signature, replica["INSTANCE_ID"])] = identity[1]
      identities = required_instances(config)
      if len(set(identities)) != len(identities):
        raise ValueError("The update would assign the same identity to multiple runner replicas.")
    return updated, signed_ids

  def _previous_deployment_configs(self, pipeline, reports=None):
    """Load each target node's exact config of the stored revision from R1FS.

    A revision committed by a deployment operation names its plan in the job's
    stored pointer. The plan holds every node's config, which can differ per
    node (scale-up gives each new node its own instance IDs). A job stored
    before that has only its stored copy, so every node gets that copy; it is
    refused while a node runs the job with other instances or list order.
    Neither the oracle that deployed the job nor what nodes report is used as
    content. Each node owns its response key, so it is dropped.

    Parameters
    ----------
    pipeline : dict
      The job's stored copy in R1FS, with its original node names.
    reports : dict, optional
      Job reports already observed for this admission. An empty observation is valid.

    Returns
    -------
    dict
      Copies of the saved configurations keyed by the exact prior node set,
      with per-instance response keys removed.

    Raises
    ------
    ValueError
      The saved plan is unavailable or does not cover the prior placement,
      or legacy observations disagree with the saved configuration.

    Notes
    -----
    A signed pointer may reference either protected or legacy plan storage.
    For a restored revision, read the plan's previous configurations.

    Examples
    --------
    >>> config_by_node = plugin._previous_deployment_configs(pipeline)  # doctest: +SKIP
    """
    specs = pipeline["DEEPLOY_SPECS"]
    nodes = specs.get("current_target_nodes", [])
    pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(specs["job_id"]))
    certified_plan = False
    if isinstance(pointer, dict) and pointer.get("plan_cid"):
      # Older plans and protected plans are both valid restoration inputs.
      plan = r1fs_documents.read_r1fs_document(self.r1fs, pointer["plan_cid"], timeout=10) or {}
      certified_plan = plan.get(LEGACY_STACK_RAM) is True  # Only the admitting coordinator creates this plan field.
      restored = str(specs.get("secret_revision", "")).endswith(":restore")
      configs = plan.get("previous_configs" if restored else "configs")
      if not isinstance(configs, dict) or set(configs) != set(nodes):
        raise ValueError("The stored deployment plan is unavailable.")
    else:
      if reports is None:  # Standalone mutation planning has no placement observation yet.
        reports = self._job_reports(pipeline)
      if any(required_instances(config) != required_instances(pipeline)
             or list_order_differs(with_observed_legacy_metadata_order(pipeline, config), config)
             for node_configs in reports.values() for config in node_configs):
        raise ValueError("A node runs this job differently from its stored copy; repair the stored job first.")
      configs = {node: pipeline for node in nodes}
    configs = {node: copy.deepcopy(configs[node]) for node in nodes}
    for config in configs.values():
      if not certified_plan:
        config.get("DEEPLOY_SPECS", {}).pop(LEGACY_STACK_RAM, None)  # Legacy documents can establish origin only from their rows.
      for plugin in config.get("PLUGINS", []):
        for instance in plugin.get("INSTANCES", []):
          instance.pop("CHAINSTORE_RESPONSE_KEY", None)
    return configs

  def _job_reports(self, pipeline):
    """Configs NetMon reports for this job, by node: used to decide, never as content."""
    job_id = str(pipeline["DEEPLOY_SPECS"]["job_id"])
    return {node: [config for config in configs if config.get("NAME") == pipeline["NAME"]
                   and str(config.get("DEEPLOY_SPECS", {}).get("job_id")) == job_id]
            for node, configs in self.netmon.network_known_pipelines().items()}

  def _next_deployment_revision(self, job_id, previous_revision=0):
    """Advance past canonical content and every verified observed job attempt.

    Failed preparation and failed creates leave canonical metadata unchanged,
    but their durable operation generations still order subsequent admissions.
    Read the authenticated operation projection already repaired by admission;
    this does not provide cross-oracle serialization of simultaneous requests.
    """
    pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
    generation = pointer.get("revision", 0) if isinstance(pointer, dict) else 0
    observed = [previous_revision, generation]
    for record in self._operation_records(job_id=job_id).values():
      if str(record["job_id"]) != str(job_id):
        continue  # Match the requested job even when reading an older replica projection.
      observed.append(record["target_revision"])
      restore = record.get("restore_publication")
      if (matches_placement_publication(self, record, restore, "restore")
          and matches_placement_publication(self, record, record.get("deploy_publication"), "deploy")):
        observed.append(restore["revision"])  # Custody may hold this generation while the public pointer still lags.
    return max(observed) + 1

  def _admit_prepared_deployment(self, request, auth_result, app_id, configs,
                                 prior_pipeline, is_create, mutation=None,
                                 restore_owner=None, identity_aliases=None, node_aliases=None, repair=None, replacement=None,
                                 resource_tier=None, deferred_capacity=False, recovery_runner_configs=None):
    """Save exact redacted plans and secret revisions before accepting work.

    Builds the operation's redacted plan (the target configs and, for an update,
    the previous configs to restore), stores it in R1FS, saves the operation in
    its "preparing" phase and asks dAuth to prepare the secret revisions. The
    operation is accepted when dAuth prepared them before the preparation
    deadline (created + 120 s).

    Parameters
    ----------
    request : dict
      Validated signed request including stable request identity.
    auth_result : dict
      Existing escrow authorization result.
    app_id : str
      Stable pipeline identity.
    configs : dict
      Prepared node-specific configurations; fresh values are extracted before
      persisting the redacted plan and sent only to dAuth for reconciliation.
    prior_pipeline : dict or None
      The job's stored copy in R1FS, for restoration planning.
    is_create : bool
      Whether this operation creates a previously absent deployment.
    mutation : str, optional
      The kind of update for the record ("scale_up", "owner_transfer",
      "node_relink"); None for a create or a plain update.
    restore_owner : str, optional
      The owner the previous configs get for a restore (an owner transfer).
    identity_aliases : dict, optional
      Current plugin identity -> source identity for the instances a
      scale-up generates, so they inherit the source's secret values.
    node_aliases : dict, optional
      Old node -> new node for a relink. ``prior_pipeline`` still names the old
      node; its previous configs and placement are renamed here.

    resource_tier : dict, optional
      Chain-confirmed ceiling for ordinary Native and Stack edits.
    deferred_capacity : bool
      Require a balanced resource edit before deferring a failed pre-retirement capacity check.
    recovery_runner_configs : dict, optional
      Reviewed failed-create placement used to inherit the owner's runner preferences without erased credentials.

    Returns
    -------
    dict
      Signed HTTP acceptance response.

    Raises
    ------
    DauthSecretRecordTooLarge
      When dAuth refused a secret record of the job for its size, also when
      the save that ends the operation is not confirmed. The operation is then
      already failed with the error's text and in cleanup, or, with that save
      unconfirmed, left to the worker as it is stored.
    DeploymentConflictError
      When the request's expected revision is not the stored one.
    ValueError
      When the configs or an update's previous revision are invalid (such as
      conflicting secret values at one path, or no exact placement to
      restore), or dAuth's answer is invalid.
    RuntimeError
      When the plan cannot be stored, a write is not confirmed, or a dAuth
      custody call fails (``DeploymentCustodyError``); the operation, if
      saved, is left to the worker.

    Notes
    -----
    A size refusal is final: no retry can store the record. The operation is
    then marked failed at once (``ADMISSION_PREPARATION_FAILED`` with the SDK
    error's text) and its preparation deadline is set to now, so that dAuth
    accepts the cleanup of anything staged at the worker's next pass and the
    job takes a corrected request right after it. Before, the operation stayed
    "preparing" until created + 120 s: the worker asked dAuth for its status
    on every 2 s pass, the same request was answered 202 for it and a
    corrected one 409. When the save that ends the operation is not confirmed,
    the size error is still the one raised (the API answers 400), not the
    save's RuntimeError (503 "retry with the same request_id"): the worker
    finishes from what is stored, the cleanup, or the 120 s path when nothing
    was stored.

    Examples
    --------
    >>> plugin._admit_prepared_deployment(request, auth_result, "app", {"A": config},
    ...                                   prior_pipeline=None, is_create=True)["status_code"]
    202
    """
    validate_source_pins(configs)  # Refuse invalid revisions before staging any secrets or plans.
    owner = auth_result[DEEPLOY_KEYS.ESCROW_OWNER]
    job_id = request["job_id"]
    previous_revision = 0 if is_create else (prior_pipeline or {}).get(
      "DEEPLOY_SPECS", {}).get("revision", 0)
    if not is_create:
      if not isinstance(prior_pipeline, dict):
        raise ValueError("An update requires a recoverable previous configuration.")
      if type(request.get("expected_revision")) is not int or request["expected_revision"] != previous_revision:
        raise DeploymentConflictError("The deployment revision changed; refresh before updating.")
    if repair is not None:
      from .job_repair import worker
      approved_id = repair["proposal"]["instance_id"]
      if (set(configs) != set(repair["aliases"].values()) or any(
          worker(config)["INSTANCE_ID"] != approved_id or config.get("NAME") != app_id
          or config.get("DEEPLOY_SPECS", {}).get("current_target_nodes") != list(repair["aliases"].values())
          for config in configs.values())):
        raise ValueError("The prepared update changed the approved worker identity or placement.")
      prior_pipeline = repair["prior"]  # Canonical content plus only the reviewed permutations.
      node_aliases = repair["aliases"]
    stored_pipeline = prior_pipeline
    rotations = (replacement or {}).get(R1DB_TUNNEL_ROTATIONS) or {}
    if stored_pipeline and self._plugins_have_cockroachdb_instance(stored_pipeline.get("PLUGINS")):
      slots = saved_r1db_tunnel_slots(self._saved_r1db_allocation(stored_pipeline))
      if slots:
        scope = dict(job_id=job_id, app_id=app_id, owner=owner, network=self.evm_network,
                     previous_pipeline_cid=self._get_pipeline_from_cstore(job_id), previous_revision=previous_revision,
                     previous_secret_revision=stored_pipeline["DEEPLOY_SPECS"].get("secret_revision"))
        rows = self._operation_records(job_id=job_id).values()  # Registry and signatures already checked for this source.
        fences = failed_r1db_tunnel_fences(rows, scope, slots, self._load_operation_plan, lambda row: True)
        require_r1db_fence_coverage(fences, rotations, slots)
    rotation_account = r1db_tunnel_access(self, owner)[0] if rotations else None  # Check the owner's settings before reserving work.
    prior_pipeline = relink_pipeline(prior_pipeline, node_aliases or {})
    fallback = bool(replacement and replacement.get("stateless_fallback"))
    historical_parent = None
    operation_id = hashlib.sha256(self.bc.address.encode()).hexdigest()[:16] + "-" + uuid.uuid4().hex
    revision = self._next_deployment_revision(job_id, previous_revision)
    if fallback:
      cid = replacement["proposal"]["pipeline_cid"]
      history = self._stateless_replacement_history(job_id, cid, app_id, owner)
    if fallback and (ref := replacement["proposal"].get("parent")):
      historical_parent = history.get(ref["operation_id"])
      if not historical_parent or any(historical_parent.get(key) != value for key, value in ref.items()):
        raise StaleReplacementReviewError("The historical retirement changed while preparing the replacement.")
      revision = max(revision, historical_parent["target_revision"] + 1)
    revision_prefix = operation_id + (":repair_v1" if repair else "")
    secret_revision = revision_prefix + ":deploy"
    previous_configs = {}
    storage_prior_configs = {}
    previous_operation_id = None
    previous_secret_revision_to_release = None
    if replacement and not is_create:
      # Use the previous pointer for version and custody checks, with no plan to restart the previous placement.
      previous_secret_revision_to_release = prior_pipeline.get("DEEPLOY_SPECS", {}).get("secret_revision")
      if replacement["proposal"].get("mode") == FORCE_EDIT_MODE:
        storage_prior_configs = {node: self._materialize_saved_runner_security(config) for node, config in
                                 self._previous_deployment_configs(prior_pipeline, reports={}).items() if node in configs}
    if not is_create and not replacement:
      previous_nodes = prior_pipeline.get("DEEPLOY_SPECS", {}).get("current_target_nodes", [])
      if not previous_nodes:
        raise ValueError("The previous revision has no recoverable node placement.")
      previous_secret_revision = revision_prefix + ":restore"
      prior_secret_revision = prior_pipeline.get("DEEPLOY_SPECS", {}).get("secret_revision")
      previous_secret_revision_to_release = prior_secret_revision
      previous_operation_id = prior_secret_revision.split(":", 1)[0] if prior_secret_revision else None
      if repair:
        # One common legacy configuration; per-node overlays and multiple instances were excluded by assessment.
        previous_configs = {node: copy.deepcopy(prior_pipeline) for node in previous_nodes}
      else:
        reports = self._job_reports(stored_pipeline)  # Placement and legacy order validation share one observation.
        previous_configs = relink_configs(self._previous_deployment_configs(stored_pipeline, reports), node_aliases or {})
        # A relink also retires the workers it retains. One missing peer can strand the whole job after a partial stop.
        must_report = previous_nodes if mutation == "node_relink" else set(previous_nodes) - set(configs)
        if any(not reports.get(node) for node in must_report):
          if mutation == "node_relink":
            raise ValueError("A previous target does not report its workload at the current address. "
                             "Automatic relink requires an observed workload on every previous target.")
          raise ValueError("A previous target no longer reports this job. Restore connectivity or resolve its relink before updating.")
      # Materialize only the authenticated prior rows. An old runtime credential can still be inline here.
      storage_prior_configs = {
        node: self._materialize_saved_runner_security(config) for node, config in previous_configs.items()
      }
      previous_configs, previous_new_secrets = self._prepare_deployment_secret_configs(
        storage_prior_configs, prior_pipeline,
      )
      if set(previous_configs) != set(previous_nodes) or any(
        config.get("NAME") != app_id or
        str(config.get("DEEPLOY_SPECS", {}).get("job_id")) != str(job_id) or
        config.get("DEEPLOY_SPECS", {}).get("revision", 0) != previous_revision or
        not required_instances(config)
        for config in previous_configs.values()
      ):
        raise ValueError("The previous revision does not contain the exact complete placement.")
      for old_config in previous_configs.values():
        validate_saved_overlays(old_config)  # Refuse an unsafe recovery plan before retiring the live placement.
        old_config.pop("DEEPLOY_OPERATION", None)
        if restore_owner is not None:
          old_config["OWNER"] = restore_owner
        old_config.setdefault("DEEPLOY_SPECS", {}).update(
          revision=previous_revision, secret_revision=previous_secret_revision,
        )
    # Bring forward exact authorized auth bindings before dAuth classifies the desired revision.
    # The saved rollback configs above keep their original flags and credential paths.
    signed_replica_ids = {}
    if not is_create and mutation is None:
      configs, signed_replica_ids = self._retain_storage_runner_replica_ids(
        configs, prior_pipeline, storage_prior_configs,
      )
    runner_prior = next(iter((recovery_runner_configs or {}).values()), prior_pipeline)
    owner_settings = is_create or mutation in (None, STATELESS_REPLACEMENT) or repair is not None
    managed_secret_relocations = {}  # Keep authorized source paths off the persisted config and signed request.
    configs = self._prepare_runner_storage_configs(
      configs, runner_prior, recovery_runner_configs or storage_prior_configs, identity_aliases,
      not is_create and (mutation in (None, STATELESS_REPLACEMENT) or repair is not None),
      not recovery_runner_configs,
      issue_cstore_auth=owner_settings, trusted_inputs=not owner_settings,
      managed_secret_relocations=managed_secret_relocations,
    )
    configs, new_secrets = self._prepare_deployment_secret_configs(
      configs, prior_pipeline, identity_aliases, storage_prior_configs, managed_secret_relocations,
    )
    for config in configs.values():
      config.get("DEEPLOY_SPECS", {}).pop(LEGACY_STACK_RAM, None)  # Never persist an incoming or worker-reported claim.
      config.setdefault("DEEPLOY_SPECS", {}).update(
        revision=revision, secret_revision=secret_revision,
      )
      # Node-owned publication replaces plugin-owned deployment responses.
      for plugin in config.get("PLUGINS", []):
        for instance in plugin.get("INSTANCES", []):
          instance.pop("CHAINSTORE_RESPONSE_KEY", None)
          instance.pop("DEEPLOY_RUNTIME_ARTIFACTS", None)
    # Compare authenticated materialized configs for the exact signed revision on every worker.
    budgets = (redistribution_requirements(previous_configs, configs, resource_tier)
               if resource_tier is not None and mutation is None and not is_create else {})
    certified_stack = (resource_tier is not None and mutation is None and not is_create and
                       preserve_legacy_stack_ram(previous_configs, configs, resource_tier, owner, job_id, app_id))
    if deferred_capacity and not budgets:
      raise ValueError("Insufficient free resources for an ordinary update without a balanced redistribution.")
    if budgets:
      # Legacy name inference remains available for unrelated edits. A paid redistribution must name every survivor.
      rows = request.get("plugins") or [request]
      explicit = {row.get("instance_id") or row.get("INSTANCE_ID") for row in rows}
      for node, config in configs.items():
        previous_ids = set(required_instances(previous_configs[node]))
        logical_ids = signed_replica_ids.get(node, {})  # A signed logical row represents every exact replica.
        survivors = {logical_ids.get((sig, iid), iid) for sig, iid in required_instances(config)
                     if sig in CONTAINERIZED_APPS_SIGNATURES and (sig, iid) in previous_ids}
        if not survivors <= explicit:
          raise ValueError("A container redistribution must explicitly identify every surviving instance_id.")
      mutation = RESOURCE_REDISTRIBUTION
    for placement in (configs, previous_configs):
      for node, config in placement.items():
        self._worker_memory_overrides(config, node)  # Check both starts before an existing workload can be retired.
    plan = dict(configs=configs, previous_configs=previous_configs)
    if rotations:
      plan[R1DB_TUNNEL_ROTATIONS] = rotations  # Persist public credential selectors, never the secret material.
    if fallback:
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
      unchanged = self._history_pointer(pointer, job_id, cid) if isinstance(pointer, dict) else pointer == cid
      if not unchanged:
        raise StaleReplacementReviewError("The signed publication changed during the fallback review.")
      plan["stateless_prior_pointer"] = pointer  # Keep the exact pointer for custody retries after publication.
      if (isinstance(pointer, dict) and (published := history.get(pointer["operation_id"]))
          and _matches_history_publication(published, pointer) and published.get("phase") == "completed"
          and published.get("outcome") == "succeeded"):
        plan["stateless_prior_snapshot"] = published  # Carry only the exact authenticated publication.
      if historical_parent:
        plan["stateless_parent_snapshot"] = historical_parent  # Preserve A's own signature and alias source plan.
    if certified_stack:
      plan[LEGACY_STACK_RAM] = True  # Each certified replica retains the original tenths across later conserved edits.
    placement_predecessor = None
    if not is_create:
      current_pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
      if isinstance(current_pointer, dict) and (current_pointer.get("plan_cid") or mutation in (None, "scale_up")):
        if mutation not in REVIEWED_HANDOFF_MUTATIONS:
          writer = self._published_placement_writer(job_id, current_pointer)
          if writer and writer != self.bc.address:
            if set(configs) != set(stored_pipeline["DEEPLOY_SPECS"]["current_target_nodes"]):
              if mutation not in (None, "scale_up"):
                raise DeploymentCustodyError("The job's placement coordinator must confirm this move.")
              placement_predecessor = current_pointer  # Custody must confirm the exact prior publication before stopping workers.
            elif current_pointer.get("plan_cid") and set(configs) == set(previous_configs):
              # Only a plan-backed publication carried an inherited placement writer before this upgrade.
              plan["placement_coordinator"] = writer  # A settings-only publication retains the existing placement authority.
    if replacement and not is_create:
      # Any signed replacement may publish while its original workers have yet to stop.
      original = self._previous_deployment_configs(stored_pipeline, reports={})
      # Freeze the previous binding before publication can release its CID.
      plan["handoff_previous"] = {node: self._extract_and_redact_deeploy_dauth_secrets(config)[0]
                                  for node, config in original.items()}
    if budgets:
      plan["resource_requirements"] = budgets  # Immutable desired CPU, RAM and persistent disk allocations.
      for node, required in budgets.items():
        if Decimal(required[2]) > 0:
          volume_capacity_rows(configs[node], node)  # Validate the storage probe projection before retiring the prior job.
    if repair:
      # Keep signed historic and fresh receipts in the immutable plan under their actual signer.
      plan["repair_evidence"] = dict(stopped=repair["stopped"], inspections=repair["inspections"], seals=repair["seals"])
    if mutation == FAILED_CREATE_REPLACEMENT:
      from .failed_create_recovery import require_source_erasure
      source_ref = replacement["proposal"]["parent"]
      source = self._operation_records(job_id=job_id).get(source_ref["operation_id"])
      if not source or source["sequence"] != source_ref["sequence"] or source["plan_cid"] != source_ref["plan_cid"]:
        # Another identical admission can complete while the wallet request is being validated.
        existing = self._find_request_operation(request, owner, "create", repair_parent=source_ref["operation_id"])
        if existing:
          return self._accepted_operation_response(existing)
        raise StaleReplacementReviewError("The failed deployment changed during admission.")
      # A missing read must leave even R1FS unchanged. Keep remote I/O outside the shared handoff lock.
      confirmed_source_signature = require_source_erasure(self, source)
    placement_pointer = None
    if not is_create and not replacement and not repair:
      history = self._ordinary_edit_history(job_id, owner, app_id).values()
      pending = outstanding_handoffs(history)
      if pending:
        pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id))
        scope = dict(kind="update", mutation=mutation, job_id=job_id, owner=owner, app_id=app_id, network=self.evm_network,
                     nodes=list(configs), previous_nodes=list(previous_configs), previous_revision=previous_revision,
                     previous_operation_id=previous_operation_id, previous_secret_revision=previous_secret_revision_to_release,
                     previous_pipeline_cid=self._get_pipeline_from_cstore(job_id))
        if (list(configs) != stored_pipeline["DEEPLOY_SPECS"]["current_target_nodes"]
            or not permits_current_placement_edit(self, scope, plan, pointer, pending, history)):
          raise DeploymentConflictError("Unconfirmed previous workers require an edit that keeps the exact current placement. "
                                        "Review replacement or delete the entire job to change that placement.")
        placement_pointer = pointer  # Custody can recheck the same signed publication even after a lost commit reply.
        plan["current_placement_pointer"] = pointer
    # Execution plans use the same gated writer as the canonical job copy.
    plan_cid = r1fs_documents.write_r1fs_document(self.r1fs, plan, "deployment-plan.json")
    if not plan_cid:
      raise RuntimeError("Could not persist deployment execution plan.")
    now = self.time()
    operation = dict(
      operation_id=operation_id, request_id=request["request_id"],
      request_hash=request_digest(request), kind="create" if is_create else "update",
      mutation=mutation,
      job_id=job_id, app_id=app_id, owner=owner, network=self.evm_network,
      coordinator=self.bc.address, target_revision=revision,
      previous_revision=None if is_create else previous_revision,
      previous_operation_id=previous_operation_id,
      previous_secret_revision=previous_secret_revision_to_release,
      previous_pipeline_cid=self._get_pipeline_from_cstore(job_id),
      plan_cid=plan_cid, nodes=list(configs), previous_nodes=list(previous_configs),
      instances={node: required_instances(config) for node, config in configs.items()},
      previous_instances={node: required_instances(config) for node, config in previous_configs.items()},
      phase="preparing", outcome=None, recovery=None, created_at=now, updated_at=now,
      preparation_deadline=now + 120,
      deadline=now + self.cfg_deployment_readiness_timeout,
      sequence=0, events=[], sent_at={},
      error=None,
    )
    # Polling reads only signed local replicas and needs the same pin checks as execution, including restores.
    for attempt, placement in (("deploy", configs), ("restore", previous_configs)):
      requirements = {node: pins for node, config in placement.items() if (pins := pinned_sources(config))}
      if requirements:
        operation.setdefault("pinned_sources", {})[attempt] = requirements
    # The recovery owner must exist before any plaintext revision is staged.
    # If admission stops here, the worker either confirms complete preparation
    # or revokes its staged references without touching the running revision.
    if budgets:
      operation["phase"] = "resources_v1_preparing"  # Older coordinators cannot bypass the capacity barrier.
    if repair:
      operation.update(phase="repair_v1_preparing", repair_parent=repair["proposal"]["parent"],
                       previous_pipeline_cid=repair["proposal"]["pipeline_cid"],
                       repair_aliases=list(map(list, repair["aliases"].items())), repair_licenses=repair["licenses"],
                       rotate_main_tunnel=repair["rotate_main_tunnel"])
    if replacement and mutation == FAILED_CREATE_REPLACEMENT:
      proposal = replacement["proposal"]
      operation.update(phase="failed_create_v1_preparing", previous_pipeline_cid=None,
                       failed_create_review=proposal, unconfirmed_previous_nodes=proposal["unconfirmed_nodes"],
                       replacement_licenses=proposal["replacement_licenses"], dispatched_nodes=[])
    elif replacement:
      proposal = replacement["proposal"]
      operation.update(phase="stateless_v1_preparing", previous_pipeline_cid=proposal["pipeline_cid"],
                       reviewed_previous_nodes=proposal["previous_nodes"],
                       unconfirmed_previous_nodes=replacement["unconfirmed_previous_nodes"],
                       replacement_licenses=replacement["licenses"], dispatched_nodes=[])
      if proposal.get("mode") == FORCE_EDIT_MODE:
        operation["replacement_mode"] = FORCE_EDIT_MODE  # Authenticate the consent mode with the existing operation identity.
      if proposal["parent"]:
        operation["repair_parent"] = dict(proposal["parent"])
      if fallback:
        operation.update(stateless_fallback=True, phase=STATELESS_FALLBACK_PREPARATION_PREFIX + "preparing")
        if historical_parent:
          operation["repair_parent"]["coordinator"] = historical_parent["coordinator"]  # Preserve the released wallet format.
        if isinstance(pointer, dict):
          operation["predecessor_pointer_signature"] = pointer["EE_SIGN"]  # Include restored content under a higher publication generation.
      predecessor = canonical_predecessor(self, operation, plan.get("handoff_previous", {}))
      if predecessor:
        # Pin the authority observed at admission. A review's repair parent can name another attempt.
        operation["predecessor_pointer_signature"] = predecessor["pointer"]["EE_SIGN"]
      if rotations:
        operation[R1DB_TUNNEL_ROTATION] = True
        operation[R1DB_TUNNEL_WRITE_INTENT] = False  # Older accepted snapshots have no proof of being pre-write.
        operation["phase"] = R1DB_TUNNEL_GUARDED_PHASE + operation["phase"]
    if plan.get("handoff_previous"):
      operation["handoff_previous_nodes"] = sorted(plan["handoff_previous"])  # Covers only immutable published paths.
    if placement_pointer is not None:
      operation["current_placement_edit"] = True  # Require exact retirement evidence and independent custody confirmation.
      operation["phase"] = CURRENT_PLACEMENT_EDIT_PHASE + operation["phase"]
    if placement_predecessor is not None:
      operation["predecessor_pointer_signature"] = placement_predecessor["EE_SIGN"]  # Bind custody to the same publication.
      operation["phase"] = INDEPENDENT_PLACEMENT_PHASE + operation["phase"]
      operation.update(deploy_dispatched_nodes=[], restore_dispatched_nodes=[])  # Preserve positive evidence of no START intent.
    if node_aliases and stored_pipeline:
      # Preserve the physical source before relinking the restore/retire plan to its confirmed address.
      operation["published_previous_nodes"] = list(stored_pipeline["DEEPLOY_SPECS"]["current_target_nodes"])
    if tracks_placement_handoff(operation):
      operation["require_handoff_scope"] = True  # Preserve mixed-version safety before any worker dispatch.
    finished = threading.Event()
    self._deployment_preparations[operation_id] = finished
    try:
      if repair:
        existing = self._hold_repair_parent(operation, repair)
        if existing:
          return self._accepted_operation_response(existing)
      elif mutation == FAILED_CREATE_REPLACEMENT:
        from .failed_create_recovery import failed_create_proposal
        from .job_repair import HANDOFF_LOCK
        with HANDOFF_LOCK:
          # Recheck plan, liveness, terms and signed cleanup while late-stop reconciliation is excluded.
          source_id = proposal["parent"]["operation_id"]
          existing = self._find_request_operation(request, owner, "create", repair_parent=source_id)
          if existing:
            return self._accepted_operation_response(existing)  # Identical requests can finish validation concurrently.
          current = failed_create_proposal(self, owner, job_id, source_id, proposal["target_nodes"], confirmed_source_signature)
          if current != proposal:
            raise StaleReplacementReviewError("The failed deployment or selected licenses changed.")
          # Saving the child first leaves an ordinary visible job reservation after interruption.
          self._save_operation(operation, message="Reserving stateless recovery of the original paid deployment.")
          self._hold_failed_create_source(operation, confirmed_source_signature)
      elif replacement:
        from .job_repair import HANDOFF_LOCK
        review_lock = _fallback_job_lock(self.evm_network, job_id) if fallback else HANDOFF_LOCK
        with review_lock:  # A fallback has no local original and cannot block another job's reconciliation.
          parent = (operation.get("repair_parent") or {}).get("operation_id")
          existing = self._find_request_operation(request, owner, "update", repair_parent=parent, stateless_handoff=True)
          if existing:
            return self._accepted_operation_response(existing)
          refusal = self._refused_replacement_request(request, owner)
          if refusal:
            return self._replacement_refusal_response(refusal)
          current, _ = self._stateless_replacement_proposal(
            request["job_id"], owner, **({"force_edit": True} if proposal.get("mode") == FORCE_EDIT_MODE else {}),
          )
          # A presence check for a different source cannot authorize this replacement, even if the public fields match.
          if (current["coordinator"] != replacement["preferred_coordinator"]
              or not self._matches_stateless_replacement_review(current, proposal)):
            raise StaleReplacementReviewError("The previous placement changed during replacement review.")
          if fallback:
            mode = "Force edit" if operation.get("replacement_mode") == FORCE_EDIT_MODE else "stateless replacement"
            self._save_operation(operation, message=f"Preparing {mode} with independent custody checks.")
          elif parent:
            existing = self._hold_repair_parent(operation, replacement)
            if existing:
              return self._accepted_operation_response(existing)
          else:
            if self._get_pipeline_from_cstore(job_id) != operation["previous_pipeline_cid"]:
              raise StaleReplacementReviewError("The published job changed during replacement review.")
            mode = "Force edit" if operation.get("replacement_mode") == FORCE_EDIT_MODE else "stateless replacement"
            self._save_operation(operation, message=f"Preparing {mode}.")
      elif placement_pointer is not None or placement_predecessor is not None:
        from .job_repair import HANDOFF_LOCK
        with HANDOFF_LOCK:
          existing = self._find_request_operation(request, owner, "update", check_current_placement=True)
          if existing:
            return self._accepted_operation_response(existing)
          if self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(job_id)) != (placement_pointer or placement_predecessor):
            raise DeploymentConflictError("The published job changed; refresh before updating.")
          self._save_operation(operation, message="Preparing an edit of the approved deployment revision.")
      else:
        self._save_operation(operation, message="Preparing durable deployment data.")
      self._deployment_secret_request(
        "prepare", operation, new_secrets=new_secrets,
        previous_new_secrets=previous_new_secrets if previous_configs else None,
        identity_aliases=[[list(current), list(source)] for current, source in (identity_aliases or {}).items()],
        node_aliases=[[old, new] for old, new in (node_aliases or {}).items()],
        # This is the one admitted preparation request. Exact retries read its protected stage.
        **({"r1db_tunnel_account": rotation_account,
            "r1db_tunnel_secrets": {provider_id: base64.b64encode(secrets.token_bytes(32)).decode("ascii")
                                   for provider_id in rotations}} if rotations else {}),
      )
      if self.time() >= operation["preparation_deadline"]:
        self._expire_deployment_preparation(operation)
      else:
        if rotations:
          operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout  # Start the preflight window at acceptance.
        self._save_operation(operation, "accepted", "Deployment accepted.")
    except DauthSecretRecordTooLarge as exc:
      # The preparation ends now: dAuth accepts the cleanup of an operation only past its preparation deadline
      # (no "prepare" of it can still be in flight), and this one's only "prepare" was answered. Before, the
      # deadline stayed at created + 120 s, and with it the status calls and the 409 for a corrected request.
      operation["preparation_deadline"] = self.time()
      # An unconfirmed save ("replication is pending") must not replace the size error: it made the API answer 503
      # "retry with the same request_id" for a request that can never succeed. The worker then ends the operation
      # from what is stored: the cleanup, or the 120 s path when nothing was stored.
      with contextlib.suppress(RuntimeError):
        # Failed at once with the SDK's text, which the job's owner reads in the operation's status too.
        self._expire_deployment_preparation(operation, str(exc))
      # Raised on, as before: the API answers 400 with the same text.
      raise
    finally:
      # Keep the marker until the worker discards its old snapshots and reloads
      # durable state. This also hands interrupted admission to recovery.
      finished.set()
    self._deployment_operations_event.set()
    return self._accepted_operation_response(operation)

  def _published_placement_writer(self, job_id, pointer):
    """Resolve the coordinator that retains the signed placement history for this job.

    Parameters
    ----------
    job_id, pointer
      Expected job ID and its published chain-store record.

    Returns
    -------
    str or None
      Authenticated historical writer, or None for a CID-only or unavailable pointer.

    Examples
    --------
    >>> plugin._published_placement_writer(7, "legacy-cid") is None  # doctest: +SKIP
    True
    """
    if not isinstance(pointer, dict) or pointer.get("deleted") or str(pointer.get("job_id")) != str(job_id):
      return None
    if not self._verify_operation_record(pointer, "coordinator"):
      raise RuntimeError("The published placement coordinator could not be verified.")
    plan = self._load_operation_plan(pointer) if pointer.get("plan_cid") else {}
    return plan.get("placement_coordinator") or pointer["coordinator"]

  def _load_operation_plan(self, operation):
    """Load the immutable, redacted plan for executing an operation.

    Reuse a cached plan or download it once before returning a private copy.

    Parameters
    ----------
    operation : dict
      Signed operation containing the plan's CID.

    Returns
    -------
    dict
      Independent copy of the validated plan, including its config mapping.

    Raises
    ------
    RuntimeError
      The plan is unavailable or its configs field is invalid.

    Notes
    -----
    A cache miss supports legacy and protected documents through one download.
    The cache lock covers bookkeeping only. Status polling does not load plans.

    Examples
    --------
    >>> configs = plugin._load_operation_plan(operation)["configs"]  # doctest: +SKIP
    """
    cid = operation["plan_cid"]
    with self._deployment_plan_cache_lock:
      plan = self._deployment_plans.get(cid)
    if plan is None:
      # Recovery can use either passphrase while fetching the plan only once.
      plan = r1fs_documents.read_r1fs_document(self.r1fs, cid, timeout=10)
      if not isinstance(plan, dict) or not isinstance(plan.get("configs"), dict):
        raise RuntimeError("Deployment plan is temporarily unavailable.")
      # Only cache bookkeeping is locked; storage reads never hold this lock.
      with self._deployment_plan_cache_lock:
        if cid not in self._deployment_plans and len(self._deployment_plans) >= 32:
          self._deployment_plans.pop(next(iter(self._deployment_plans)))
        self._deployment_plans[cid] = plan
    return copy.deepcopy(plan)

  def _hold_failed_create_source(self, operation, confirmed_source_signature=None):
    """Persist or reconstruct the source's binding to its signed successor.

    Parameters
    ----------
    operation : dict
      Already-durable redacted child operation on the original coordinator.
    confirmed_source_signature : str, optional
      Source signature already confirmed by dAuth for this admission.

    Returns
    -------
    None
      Raises until the exact source reservation is durable.

    Examples
    --------
    >>> plugin._hold_failed_create_source(child)  # doctest: +SKIP
    """
    from .job_repair import HANDOFF_LOCK
    ref = operation["failed_create_review"]["parent"]
    hold = dict(operation_id=operation["operation_id"], request_hash=operation["request_hash"],
                plan_cid=operation["plan_cid"], base_sequence=ref["sequence"])
    if confirmed_source_signature is None:
      source = self._operation_records(job_id=operation["job_id"]).get(ref["operation_id"])
      if source and source.get("paid_create_successor") == hold:
        return  # The identical durable reservation can continue its existing custody protocol.
      if not source or source.get("sequence") != ref["sequence"] or source["plan_cid"] != ref["plan_cid"]:
        raise DeploymentConflictError("The source can no longer reserve this successor.")
      # Restart must verify the exact original custody state before reconstructing a missing hold.
      from .failed_create_recovery import require_source_erasure
      confirmed_source_signature = require_source_erasure(self, source)
    with HANDOFF_LOCK:
      source = self._operation_records(job_id=operation["job_id"]).get(ref["operation_id"])
      if source and source.get("paid_create_successor") == hold:
        return
      if (not source or source["EE_SIGN"] != confirmed_source_signature or source.get("sequence") != ref["sequence"]
          or source["plan_cid"] != ref["plan_cid"] or source.get("recovery") != "blocked" or source.get("paid_create_successor")):
        raise DeploymentConflictError("The source can no longer reserve this successor.")
      source = dict(source, paid_create_successor=hold, blocked_phase=RESERVED_FAILED_ROLLOUT)  # Preserve terminal state and stop dispatch.
      self._save_operation(source, message="Reserved a signed stateless successor on the same payment.")

  def _resume_failed_create_preparation(self, operation, configs):
    """Resupply fresh protected inputs on an exact signed retry after a crash.

    Parameters
    ----------
    operation, configs : dict
      Matching verified request operation and newly prepared copies of that same signed request.

    Returns
    -------
    dict
      Original operation identity. Reconciliation advances the persisted phase.

    Examples
    --------
    >>> response = coordinator._resume_failed_create_preparation(child, configs)  # doctest: +SKIP
    """
    child = self._operation_records(operation_id=operation["operation_id"], own_only=True)[operation["operation_id"]]
    if deployment_operation_phase(child) == "preparing" and self.time() < child["preparation_deadline"]:
      self._hold_failed_create_source(child)  # Repair the second durable write before touching credentials.
      if not self._deployment_secret_request("status", child).get("prepared"):
        planned = self._load_operation_plan(child)["configs"]
        # A retry starts from the same authorized preferences as its already-saved redacted plan.
        configs = self._prepare_runner_storage_configs(
          configs, next(iter(planned.values())), planned, inherit_cstore_auth=False,
        )
        _, fragments = self._prepare_deployment_secret_configs(configs)
        self._deployment_secret_request("prepare", child, new_secrets=fragments)
      self._deployment_operations_event.set()  # The worker is the single writer for a resumed phase.
    return self._accepted_operation_response(child)

  def _node_is_ready(self, node, report, config, pins=None, restore_bindings=None):
    """Pair the attempt's one-time ready report with current NetMon liveness."""
    return (report_is_ready(report, config, pins=pins, restore_bindings=restore_bindings)
            and self._netmon_node_is_online_for_control(node))

  def _node_operation_reports(self, operation, attempt):
    """Read newest signed reports from the planned nodes for this attempt."""
    reports = {}
    forks = set()  # A conflicting report at the newest sequence cannot prove a stop.
    admitted = set()  # Retained instance evidence rules out an absence receipt for the same attempt.
    nodes = set(operation["nodes"] if attempt == "deploy" else operation["previous_nodes"])
    revision = operation["target_revision"] if attempt == "deploy" else operation["previous_revision"]
    retirements = operation.get("handoff_retirements", {}) if attempt == "retire" else {}
    for report in (self.chainstore_hgetall(NODE_OPERATIONS_HKEY) or {}).values():
      if not isinstance(report, dict) or report.get("operation_id") != operation["operation_id"]:
        continue
      if report.get("app_id") != operation["app_id"]:
        continue
      if report.get("attempt") != attempt or type(report.get("revision")) is not int:
        continue
      node = report.get("node_addr")
      if not isinstance(node, str) or report.get("coordinator") != operation["coordinator"]:
        continue
      if node not in nodes:
        # A legacy plan can key the same worker by its bare, case-sensitive address.
        prefix = BCct.ADDR_PREFIX
        node = node.removeprefix(prefix) if node.startswith(prefix) else prefix + node
        if node not in nodes:
          continue
      if report["revision"] != retirements.get(node, {}).get("revision", revision):
        continue
      # Verify the untouched report against its signer. Index it by the original plan key.
      if not self._verify_operation_record(report, "node_addr"):
        continue
      sequence = report.get("sequence")
      if type(sequence) is not int or sequence < 1:
        continue
      if (attempt == "deploy" and isinstance(report.get("instances"), list) and report["instances"]
          and ("job_id" not in report or (type(report["job_id"]) is int and report["job_id"] == operation["job_id"]))):
        admitted.add(node)
      if node not in reports or reports[node]["sequence"] < sequence:
        reports[node] = report
        forks.discard(node)  # Only the newest sequence decides current worker state.
      elif reports[node]["sequence"] == sequence and reports[node] != report:
        forks.add(node)
    # Filter after sequence selection so no ineligible or contradicted stop can expose an older stop.
    reports = {node: report for node, report in reports.items() if node not in forks
               and ("stop_disposition" not in report or (attempt == "deploy" and node not in admitted
                                                         and failed_deploy_stopped(operation, node, report)))}
    if attempt == "retire" and (operation.get("current_placement_edit") is True
                               or operation.get("mutation") in ("node_relink", "same_host_repair_v1", RESOURCE_REDISTRIBUTION)):
      # Filter after selecting the newest signature so an older stop cannot hide later contradictory evidence.
      reports = {node: report for node, report in reports.items() if report.get("status") != "stopped"
                 or report_confirms_retirement(report, operation["previous_instances"].get(node))}
    return reports

  def _operation_metadata(self, operation, attempt, action):
    """Bind a node command to its coordinator, attempt, and content revision."""
    metadata = dict(
      operation_id=operation["operation_id"], attempt=attempt, action=action,
      revision=operation["target_revision"] if attempt == "deploy" else operation["previous_revision"],
      coordinator=operation["coordinator"], peers=self._operation_peers(),
      job_id=operation["job_id"],
      expected_previous_operation_id=operation.get("previous_operation_id") if attempt == "retire" else None,
    )
    if action == "start" and operation.get("mutation") == "same_host_repair_v1":
      # Both workers must fence legacy writes, including one stopped by the original coordinator operation.
      metadata.update(action="start_repaired_worker_v1", parent_operation_id=operation["repair_parent"]["operation_id"],
                      previous_revision=operation["previous_revision"])
    if action == "start" and operation.get("mutation") in STATELESS_MUTATIONS:
      if "replacement_mode" in operation and operation["replacement_mode"] != FORCE_EDIT_MODE:
        raise ValueError("Unsupported reviewed replacement mode.")
      # Released workers cannot interpret a Force edit command as a stateless or ordinary start.
      metadata["action"] = ("start_force_edit_v1" if operation.get("replacement_mode") == FORCE_EDIT_MODE
                            else "start_stateless_replacement_v1")
    return metadata

  def _query_stateless_abort(self, operation, nodes):
    """Ask original targets for an existing terminal abort receipt.

    Parameters
    ----------
    operation : dict
      Persisted terminal snapshot from this coordinator.
    nodes : iterable
      Workers still missing signed stop evidence for the failed deploy.

    Returns
    -------
    None
      Sends a status-only request at the late-evidence cadence.

    Examples
    --------
    >>> plugin._query_stateless_abort(terminal, ['worker'])  # doctest: +SKIP
    """
    if (operation.get("mutation") not in STATELESS_MUTATIONS or operation.get("phase") != "completed"
        or operation.get("outcome") != "failed" or operation.get("blocked_phase") != "stopping_failed_rollout"
        or (operation.get("error") or {}).get("code") != BLOCKED_OPERATION_ENDED
        or operation.get("coordinator") != self.bc.address or operation.get("network") != self.evm_network
        or type(operation.get("job_id")) is not int or operation["job_id"] <= 0
        or not relayable_snapshot(operation) or not self._verify_operation_record(operation, "coordinator")):
      return  # The worker requires the unchanged, authenticated terminal operation.
    attempted = operation.get("dispatched_nodes")
    targets = operation.get("nodes")
    if (not all(isinstance(roster, list) and all(isinstance(node, str) and node for node in roster)
                and len(set(roster)) == len(roster) for roster in (attempted, targets))
        or not set(attempted) <= set(targets)):
      return  # An ambiguous signed dispatch cannot authorize a query.
    # Later bookkeeping retains the signed STOP and original completion events even after the slot wraps.
    stop_phase = _OPERATION_PHASE_PREFIXES[operation["mutation"]] + "stopping_failed_rollout"
    history = terminal_abort_history(operation, stop_phase)
    if history is None:
      return
    terminal_sequence = history[1][0]
    terminal = operation
    if terminal_sequence != operation["sequence"]:
      key = "{}|{}".format(operation["operation_id"], terminal_sequence % 8)
      previous = self.chainstore_hget(OPERATIONS_HKEY, key)
      scope = ("operation_id", "network", "coordinator", "job_id", "app_id", "target_revision", "mutation",
               "kind", "phase", "outcome", "blocked_phase", "nodes", "instances", "dispatched_nodes", "error",
               "unconfirmed_nodes")
      if previous is not None:
        previous_sequence = previous.get("sequence") if isinstance(previous, dict) else None
        if (not relayable_snapshot(previous) or type(previous_sequence) is not int
            or not terminal_sequence <= previous_sequence <= operation["sequence"]
            or (previous_sequence - terminal_sequence) % 8
            or any(previous.get(field) != operation.get(field) for field in scope)
            or terminal_abort_history(previous, stop_phase) != history
            or not self._verify_operation_record(previous, "coordinator")):
          return  # An inconsistent or unverified retained slot cannot establish the historical origin.
        if previous_sequence == terminal_sequence:
          terminal = previous  # Prefer the exact original completion record while it remains available.
    for node in sorted(set(nodes) & set(attempted) & set(operation.get("unconfirmed_nodes", ()))):
      if not operation["instances"].get(node) or not self._netmon_node_is_online_for_control(node):
        continue  # Wait for the worker and keep the original deadline and diagnosis intact.
      key = "{}|deploy|{}|{}".format(operation["operation_id"], QUERY_STATELESS_ABORT, node)
      now = self.time()
      if 0 <= now - self._operations_sent_at.get(key, float("-inf")) < ENDED_CREATE_CLEANUP_CHECK_SECONDS:
        continue  # Both the periodic check and an explicit delete share this throttle.
      if self._deployment_operations_stop.is_set():
        return
      metadata = self._operation_metadata(operation, "deploy", QUERY_STATELESS_ABORT)
      metadata.update(node_addr=node, terminal_operation=terminal)
      self._operations_sent_at[key] = now
      # On older Core the unknown action is rejected before config mutation or lifecycle admission.
      with contextlib.suppress(Exception):  # A status transport failure cannot block other recipients or custody repair.
        self.cmdapi_start_pipeline(config={"NAME": operation["app_id"], "TYPE": "Void", "DEEPLOY_OPERATION": metadata},
                                   node_address=node)

  def _worker_memory_overrides(self, config, node=None):
    """Find exact terabyte memory spellings understood by older container runners.

    Keep the original plan untouched. Callers apply the returned substitutions only
    to a copy of the pipeline at dispatch, including restores from saved plans.

    Parameters
    ----------
    config : dict
      Materialized pipeline for one worker.
    node : str, optional
      Target whose exact parser must be confirmed before admission.

    Returns
    -------
    list
      Resource dictionaries paired with their equivalent Docker memory limits.

    Examples
    --------
    >>> plugin._worker_memory_overrides({"PLUGINS": []})  # doctest: +SKIP
    []
    """
    overrides = []
    for group in config.get("PLUGINS", []):
      if group["SIGNATURE"].upper() not in CONTAINERIZED_APPS_SIGNATURES:
        continue  # Other plugin types own their resource settings.
      for instance in group.get("INSTANCES", []):
        resources = instance.get("CONTAINER_RESOURCES")
        value = resources.get("memory") if isinstance(resources, dict) else None
        if isinstance(value, str) and value.strip().lower().endswith(("t", "tb")):
          hard, _ = docker_memory_limits(value)  # Apply the same range and minimum as the runner.
          if int(float(hard)) != hard:
            # No legacy spelling can preserve this hard limit and its soft reservation. Keep the raw value on the wire.
            if node is not None:  # Both desired and previous targets must confirm compatibility before retirement.
              supports = getattr(self.netmon, "network_node_supports_exact_container_memory", None)
              if not callable(supports) or supports(node) is not True:  # Older Core and summary-only nodes cannot testify.
                raise ValueError("This worker cannot confirm an exact container memory limit for the requested value.")
            continue  # An accepted start retries the same signed value, including after a heartbeat disappears.
          # Binary MiB has at most twenty decimal places for a whole byte. Its spelling preserves the legacy 90% reservation.
          mib = f"{hard / (1 << 20):.20f}".rstrip("0").rstrip(".")
          overrides.append((resources, mib + "m"))
    return overrides

  _reviewed_start_clock = staticmethod(monotonic)  # Relative send spacing survives wall-clock corrections.

  def _revalidate_reviewed_starts(self, operation, pending):
    """Run a fresh placement check in time for the next eligible start.

    The measured duration schedules the read. An early result can only be used
    in this pass if at least one recipient has reached its send time.

    Parameters
    ----------
    operation : dict
      Current reviewed rollout snapshot on the serialized coordinator path.
    pending : list
      Receivers still missing signed readiness on this pass.

    Returns
    -------
    _ReviewedStartTiming or None
      Send timing after a complete check for this batch, or None to defer.

    Examples
    --------
    >>> plugin._revalidate_reviewed_starts(operation, ["worker"])  # doctest: +SKIP
    """
    if not pending or self._deployment_operations_stop.is_set() or self.time() >= operation["deadline"]:
      return None  # Ready, canceled and expired rollouts make no placement reads here.
    timing = self._reviewed_start_timing.setdefault(operation["operation_id"], _ReviewedStartTiming())
    prefix = f'{operation["operation_id"]}|deploy|start|'
    due = min(self._operations_sent_at.get(prefix + node, float("-inf")) + COMMAND_RESEND_SECONDS for node in pending)
    started = self._reviewed_start_clock()
    lead = 0 if timing.checks_at_due else min(
      REVIEWED_START_MAX_LOOKAHEAD, max(0, timing.placement_seconds - REVIEWED_START_LOOKAHEAD_MARGIN),
    )
    if started < max(due - lead, timing.retry_after):
      return None  # Only the next planned batch can read the entire placement.
    try:
      check_replacement_placement(self, operation)
    except ReplacementPlacementError:
      raise  # A confirmed placement failure still goes through the rollout's ordinary cleanup.
    except Exception:
      timing.retry_after = self._reviewed_start_clock() + COMMAND_RESEND_SECONDS
      raise  # Keep the scheduler's normal error reporting and let unrelated operations proceed.
    checked = self._reviewed_start_clock()
    timing.placement_seconds = checked - started  # Update the estimate even when an early result cannot be used.
    if checked < due:
      # Use two due-time batches to break a repeating fast-early, slow-due pattern.
      timing.checks_at_due = 2
      return None
    return timing

  def _send_operation_commands(self, operation, configs, attempt, action, reports, *, stop_request=None):
    """Retry scoped commands while recording intent before transport dispatch.

    For every planned node that has not yet reported the wanted outcome
    (stopped for "stop" and "retire", ready for "start"), sends a pipeline
    command at most once per 10 s. Before each command the operation is saved
    so the durable record leads the side effect; a restore or owner-transfer
    start also binds each pinned or catalogue instance to the runtime artifacts
    the retired revision reported. Each command carries the operation metadata
    (`DEEPLOY_OPERATION`) that nodes use to de-duplicate it.

    The 10 s resend throttle is kept in process memory
    (`_operations_sent_at`), not in the signed snapshot. Before, every
    command retry changed the snapshot's `sent_at` field, so the save before
    it wrote a new signed snapshot that every oracle re-stored and
    re-pickled; now that save writes only when the caller changed durable
    state.

    Parameters
    ----------
    operation : dict
      The coordinator's operation snapshot. It may be saved, and when an
      instance's needed runtime binding (Git commit for a worker app, image
      id for a container app) is missing it is marked `recovery="blocked"`
      and saved with an event naming what is missing.
    configs : dict
      Node address -> pipeline config planned for that node. For "start" the
      config is sent as the payload; for "stop" and "retire" only its `TYPE`
      is used, with the job's `app_id` as the pipeline name.
    attempt : str
      The attempt the command belongs to: "deploy", "retire" or "restore".
    action : str
      The command: "start", "stop" or "retire".
    reports : dict
      Node address -> the newest signed node report for this attempt, as
      returned by `_node_operation_reports`. Nodes without a report get the
      command.

    Returns
    -------
    None
      Also returns early, without sending the remaining commands, when the
      worker is stopping.

    Raises
    ------
    RuntimeError
      If a restore or owner-transfer start lacks the previous runtime binding
      an instance needs (the Git commit for a worker app, the image id for a
      container app), or if a save is not confirmed.
    ValueError
      If this oracle is not the operation's coordinator (from
      `_save_operation`).

    Notes
    -----
    The throttle key is "operation id|attempt|action|node", so it is unique
    across operations in the shared map. A negative age (a clock step
    backwards) counts as expired when using the wall clock. Entries are lost
    on restart, so pending commands are sent once more and nodes de-duplicate
    by operation id and attempt.
    Reviewed deploy starts time full placement reads inside the resend window.
    They measure the per-target interval with a monotonic clock and use each
    successful check only in the pass that performed it.

    Examples
    --------
    >>> plugin._send_operation_commands(operation, configs, "deploy", "start", reports={})
    >>> len(plugin._operations_sent_at)  # one command per planned node
    3
    >>> plugin._send_operation_commands(operation, configs, "deploy", "start", reports={})  # within 10 s
    >>> len(plugin.commands)  # nothing was sent again
    3
    """
    check_placement = action == "start" and operation.get("mutation") == "same_host_repair_v1"
    check_replacement = action == "start" and operation.get("mutation") in STATELESS_MUTATIONS
    reviewed_start = check_replacement and attempt == "deploy" and operation.get("mutation") == STATELESS_REPLACEMENT
    check_predecessor = reviewed_start
    ordinary_start = action == "start" and uses_placement_publication(operation) and (
      attempt == "restore" or operation.get("predecessor_pointer_signature") or operation.get("current_placement_edit") is True)
    predecessor = None  # Resolve the original publication once for this dispatch batch.
    repair_restore = check_placement and attempt == "restore"
    # Normal delivery remains responsive. Repeated commands for a blocked phase use the replica repair cadence.
    interval = OPEN_REPAIR_SECONDS if operation.get("recovery") == "blocked" else COMMAND_RESEND_SECONDS
    send_clock = self._reviewed_start_clock if reviewed_start else self.time
    reviewed_scheduled = reviewed_start and interval == COMMAND_RESEND_SECONDS
    reviewed_timing = None
    if reviewed_scheduled:
      # Read the full paid placement even when the current snapshot has only one pending receiver.
      pending = [node for node, config in configs.items() if not report_is_ready(reports.get(node, {}), config)]
      reviewed_timing = self._revalidate_reviewed_starts(operation, pending)
      if reviewed_timing is None:
        return
      check_replacement = False  # The synchronous check above authorizes only this call.
    for node, config in configs.items():
      report = reports.get(node, {})
      if action == "stop" and attempt == "deploy" and failed_deploy_stopped(operation, node, report):
        continue  # An exact failed-deploy receipt suppresses redundant stops.
      if action in ("stop", "retire") and attempt != "deploy" and report.get("status") == "stopped":
        continue  # Restore and retire readers exclude deploy-only stop dispositions.
      restore_bindings = operation.get("retired_runtime", {}).get(node, {}) if repair_restore else None
      if action == "start" and report_is_ready(report, config, restore_bindings=restore_bindings):
        continue
      # Resend throttle in process memory, not in the signed snapshot; nodes de-duplicate by operation_id|attempt.
      sent_at = self._operations_sent_at
      # The map is shared by all operations, so the key starts with the operation id; the old in-snapshot
      # key needed only attempt|action|node.
      key = "{}|{}|{}|{}".format(operation["operation_id"], attempt, action, node)
      # Missing send history permits the first attempt even immediately after a coordinator starts.
      if stop_request is not None:
        key = stop_request + "|" + key  # A new owner-authorized delete can send an immediate exact STOP.
      if key in sent_at:
        now = send_clock()
        too_soon = now < sent_at[key] + interval if reviewed_start else 0 <= now - sent_at[key] < interval
        if too_soon:
          continue  # A later recipient can still be within its own interval after another target becomes due.
      if check_placement:
        # One fresh read covers this batch, including starts retried after a coordinator restart.
        self._recheck_repair_placement(operation)
        check_placement = False
      if check_replacement:
        # Check once for this batch of actual sends, including retries after a restart.
        check_replacement_placement(self, operation)
        check_replacement = False
      if ordinary_start:
        # A restore can replace this attempt's exact deploy publication if its acknowledgement was lost.
        pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"]))
        plan = self._load_operation_plan(operation) if operation.get("current_placement_edit") is True else None
        prior = plan.get("current_placement_pointer") if plan is not None else None
        signed_predecessor = operation.get("predecessor_pointer_signature")
        previous_cid = operation["previous_pipeline_cid"]
        predecessor_matches = ((self._history_pointer(pointer, operation["job_id"], previous_cid)
                                or (isinstance(pointer, str) and pointer == previous_cid and not signed_predecessor))
                               and (prior is None or pointer == prior) and (
                                 not signed_predecessor or pointer["EE_SIGN"] == signed_predecessor))
        recovering_publication = (attempt == "restore" and deployment_operation_phase(operation) == "restoring_previous"
                                  and matches_placement_publication(self, operation, pointer, "deploy"))
        if not (predecessor_matches or recovering_publication):
          return  # The existing readiness or recovery deadlines bound the wait for publication evidence.
        if plan is not None:
          # Use the same signed publication history as the STOP, including departed settlement writers.
          history = self._ordinary_edit_history(operation["job_id"], operation["owner"], operation["app_id"], publication=prior)
        else:
          history = self._operation_records(job_id=operation["job_id"])
        settled = restored_placement_settlements(self, pointer, history, exclude=operation["operation_id"])
        earlier = [row for source, row in history.items()
                   if source not in settled and source != operation["operation_id"]
                   and row.get("owner", "").lower() == operation["owner"].lower()
                   and not (attempt == "restore" and ended_before_placement_start(row)
                            and placement_restore_can_pass(self, operation, row))]
        unresolved = outstanding_handoffs(earlier)
        if plan is None and unresolved:
          return  # A terminal competing rollout can still have unconfirmed targets after its deadline.
        if plan is not None and not permits_current_placement_edit(self, operation, plan, prior, unresolved, earlier):
          return  # Historical settlement can disappear or change between STOP and START.
        if any(conflicts_with_ordinary_placement(operation, row, pointer if isinstance(pointer, dict) else {}, include_preparation=False)
               and not foreign_stateless_child(row, earlier, terminal=True)
               and not (attempt == "restore" and placement_restore_can_pass(self, operation, row)) for row in earlier):
          return  # Executable competitors can arrive after the retirement phase has already advanced.
        ordinary_start = False  # One placement and history check covers this dispatch batch.
      if check_predecessor:
        check_predecessor = False
        if operation.get("handoff_previous_nodes"):
          frozen = self._load_operation_plan(operation).get("handoff_previous", {})
          predecessor = canonical_predecessor(self, operation, frozen)
      if predecessor and not hasattr(self, "_stateless_relink_lookup"):
        self._stateless_relink_lookup = StatelessRelinkLookup()  # Embedded/offline coordinators can omit initialization.
      if action == "start":
        validate_saved_overlays(config)  # Resumed plans may predate the reserved restoration field.
      # Record the send time in memory only: the save below then finds nothing changed and writes no new
      # snapshot for a mere retry.
      payload = copy.deepcopy(config) if action == "start" else {
        "NAME": operation["app_id"], "TYPE": config["TYPE"],
      }
      if action == "start":
        for resources, limit in self._worker_memory_overrides(payload):
          resources["memory"] = limit  # Also translates plans already saved by an earlier coordinator.
      if action == "start" and (attempt == "restore" or operation.get("mutation") == "owner_transfer"):
        bindings = operation.get("retired_runtime", {}).get(node, {})
        for plugin in payload.get("PLUGINS", []):
          if plugin["SIGNATURE"].upper() not in CONTAINERIZED_APPS_SIGNATURES:
            continue
          for instance in plugin.get("INSTANCES", []):
            if deployment_source_mode(plugin["SIGNATURE"], payload, instance) == "following":
              instance.pop("DEEPLOY_RUNTIME_ARTIFACTS", None)  # Older restored configs can carry a stale binding.
              continue
            identity = plugin["SIGNATURE"] + "|" + instance["INSTANCE_ID"]
            artifacts = bindings.get(identity)
            # What the instance cannot be restored without: a worker is rebuilt from its Git commit on a
            # base image the node pulls again, a container app is its image. Asking a worker for an image
            # id blocked its restoration over a value it does not need.
            needed = "git_commit" if plugin["SIGNATURE"].upper() == WORKER_APP_RUNNER_SIGNATURE else "image_id"
            if not artifacts or not artifacts.get(needed):
              operation["recovery"] = "blocked"
              # Name what is really missing: for a worker that is its Git commit, not an image.
              missing = "Git commit" if needed == "git_commit" else "image binding"
              # The blocked state and its reason are saved before the error stops the command.
              self._save_operation(operation, message="Previous runtime {} is unavailable; restoration is blocked.".format(missing))
              raise RuntimeError("Previous runtime artifacts are unavailable.")
            instance["DEEPLOY_RUNTIME_ARTIFACTS"] = copy.deepcopy(artifacts)
      payload["DEEPLOY_OPERATION"] = self._operation_metadata(operation, attempt, action)
      if predecessor:
        binding = self._stateless_relink_lookup.binding(self, operation, predecessor, node, config)
        pointer = predecessor["pointer"]
        if self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"])) == pointer:
          operation["predecessor_pointer_signature"] = pointer["EE_SIGN"]  # Pin on first dispatch for a resumed admission.
          if binding:
            payload["DEEPLOY_OPERATION"]["predecessor"] = binding  # Relay only unchanged signed metadata for this worker.
            if "relink" in binding and ct.PAYLOAD_DATA.TIME not in payload:
              # Older workers include the inner command time in the asynchronous locator digest.
              admitted_at = datetime.fromtimestamp(operation["created_at"], timezone.utc)
              payload[ct.PAYLOAD_DATA.TIME] = admitted_at.strftime("%Y-%m-%d %H:%M:%S.%f")
      if attempt == "retire" and node in operation.get("handoff_retirements", {}):
        binding = operation["handoff_retirements"][node]
        payload["DEEPLOY_OPERATION"].update(revision=binding["revision"], expected_previous_operation_id=binding["expected_operation_id"])
      if action == "check_volume_capacity_v1":
        # The retire revision identifies the durable stopped attempt. Send only the proposed storage layout.
        payload["DEEPLOY_OPERATION"].update(node_addr=node, volume_rows=config["volume_rows"])
      if self._deployment_operations_stop.is_set():
        return
      dispatch_key = attempt + "_dispatched_nodes"
      independent_start = action == "start" and dispatch_key in operation
      if independent_start:
        if attempt == "deploy" and self.time() >= operation["deadline"]:
          return  # A verified recovery can rely on the end of this exact dispatch window.
        operation[dispatch_key] = sorted(set(operation[dispatch_key]) | {node})  # Record START before transport.
      if action == "start" and operation.get("mutation") in STATELESS_MUTATIONS:
        if self.time() >= operation["deadline"]:
          return  # Chain checks can take the rollout past its deadline before any dispatch intent is recorded.
        # Once persisted, cleanup must assume this worker may have received the command.
        operation["dispatched_nodes"] = sorted(set(operation["dispatched_nodes"]) | {node})
      if action == "retire" and "retirement_dispatched_nodes" in operation:
        # A queued mutation can safely release its staged restore grant only before its first STOP intent.
        operation["retirement_dispatched_nodes"] = sorted(set(operation["retirement_dispatched_nodes"]) | {node})
      self._save_operation(operation)
      if reviewed_scheduled and (self._deployment_operations_stop.is_set() or self.time() >= operation["deadline"]):
        return  # Replicating intent can take time. Cleanup may fence the intent, but transport has not seen it.
      if independent_start and attempt == "deploy" and self.time() >= operation["deadline"]:
        return  # Keep the same cutoff if persisting intent took longer than expected.
      sent_at[key] = send_clock()  # Reviewed starts use a monotonic timestamp at the actual transport boundary.
      self.cmdapi_start_pipeline(config=payload, node_address=node)
      if reviewed_timing is not None and reviewed_timing.checks_at_due:
        reviewed_timing.checks_at_due -= 1  # Consume one due-only batch after actual dispatch, even with multiple targets.
        reviewed_timing = None

  def _advance_serialized_operation(self, operation):
    """Advance a signed snapshot, fencing superseded retirement at the owning coordinator."""
    if operation["coordinator"] != self.bc.address or operation["phase"] == "completed":
      return
    if operation.get("mutation") == "node_relink" and hasattr(self, "_reconcile_repair_parent"):
      from .job_repair import HANDOFF_LOCK
      with HANDOFF_LOCK:
        current = self._operation_records(operation_id=operation["operation_id"], own_only=True).get(operation["operation_id"])
        if not current or current["sequence"] != operation["sequence"] or self._reconcile_repair_parent(current):
          return  # An HTTP reservation may have completed after this worker took its snapshot.
        return self._advance_deployment_operation(operation)
    return self._advance_deployment_operation(operation)

  def _post_retirement_capacity(self, node, stopped_at, required, volume_key=None):
    """Check one direct heartbeat sampled after the signed stop receipt.

    Parameters
    ----------
    node : str
      Retained worker identity.
    stopped_at : float
      Sender-clock timestamp of its signed complete stop.
    required : list
      Desired CPU cores and memory/disk bytes as exact decimal strings.
    volume_key : str, optional
      Opaque digest of the target worker, immutable operation and positive storage layout.

    Returns
    -------
    tuple
      Fresh sender timestamp and whether the sample covers the desired allocation.

    Examples
    --------
    >>> plugin._post_retirement_capacity("worker", 100.0, ["1", "100", "0"])  # doctest: +SKIP
    (102.0, True)
    """
    try:
      request_sample = getattr(self.netmon, "request_capacity_observation", None)
      if not callable(request_sample):
        return None, False  # A previous coordinator runtime cannot establish a trusted receipt.
      request_sample(node)  # Scope verification in diagnostic-only mode to this worker.
      hb = self.netmon.network_node_last_heartbeat(node)  # Read one direct frame, never display-summary fields.
      # NetMon stamps a verified direct observation at local queue ingress, before any processing delay.
      sampled, received = hb["DEPLOYMENT_CAPACITY_OBSERVATION"]
      age = self.time() - received
      if not (0 <= age <= 60 and sampled > stopped_at):
        return None, False  # Freshness belongs to the receiver; collection and retirement share the worker clock.
      cores, load, ram = (Decimal(str(hb[key])) for key in
                          (ct.HB.CPU_NR_CORES, ct.HB.CPU_USED, ct.HB.AVAILABLE_MEMORY))
      if not all(value.is_finite() and value >= 0 for value in (cores, load, ram)) or load > 100:
        return None, False
      cpu_needed, ram_needed, storage_needed = map(Decimal, required)
      if storage_needed > 0:
        # Legacy workers and general/display disk measurements cannot certify a particular volume layout.
        samples = hb.get("DEPLOYMENT_VOLUME_CAPACITY_V1")
        proof = samples.get(volume_key) if isinstance(samples, dict) else None
        if (not isinstance(proof, dict) or proof.get("layout") != volume_key or proof.get("EE_SENDER") != node
            or proof.get("fits") is not True or type(proof.get("checked_at")) not in (int, float)):
          return sampled, False
        observed = proof["checked_at"]
        if not (stopped_at < observed <= sampled + .001 and age + max(0, sampled - observed) <= 60):
          return sampled, False  # CURRENT_TIME is rendered to milliseconds on the worker.
        if not self.bc.verify(proof, return_full_info=True, log_hash_sign_fails=False).valid:
          return sampled, False  # Direct heartbeat ingest may be configured to accept unsigned diagnostics.
      return sampled, cores * (100 - load) / 100 >= cpu_needed and ram * 1024 ** 3 >= ram_needed
    except (KeyError, ValueError, TypeError, OverflowError, InvalidOperation, OSError, RuntimeError):
      return None, False  # Unknown telemetry leaves the bounded recovery deadline running.

  def _start_r1db_provider_attempt(self, operation, plan, access, staged, *, preflight_only=False, preflight=None):
    """Run the single admitted provider cutover off the operations worker.

    Parameters
    ----------
    operation, plan, access, staged
      Accepted operation, public move plan, management settings and verified protected stage.
    preflight_only : bool, optional
      Read provider state for all moved slots without writing.
    preflight : tuple, optional
      Checked provider state consumed immediately after saving the first write intent.

    Returns
    -------
    None
      Registers a future for the operation worker to consume after provider I/O.

    Examples
    --------
    >>> coordinator._start_r1db_provider_attempt(operation, plan, settings, stage)  # doctest: +SKIP
    """
    future = Future()
    disconnected = operation.get(R1DB_TUNNELS_DISCONNECTED) is True

    def cutover():
      try:
        result = rotate_r1db_tunnels(
          self.requests, self.cfg_base_cloudflare_url, access, plan[R1DB_TUNNEL_ROTATIONS], staged.get("secrets"), staged.get("previous"),
          disconnected=disconnected, stopping=self._deployment_operations_stop.is_set,
          preflight_only=preflight_only, preflight=preflight,
        )
        # Carry the exact preflight inputs to the following cutover without persisting private provider data.
        future.set_result((access[0], (access, staged, result) if preflight_only else result))
      except Exception as exc:
        future.set_exception(exc)
      finally:
        self._deployment_operations_event.set()

    thread = threading.Thread(target=cutover, name="deeploy-r1db-provider", daemon=True)
    thread.start()
    self._r1db_provider_attempt = (operation["operation_id"], future, thread, preflight_only)

  def _finish_r1db_tunnel_rotation(self, operation, plan=None):
    """Advance the admitted R1DB move through provider cutover and custody.

    Parameters
    ----------
    operation : dict
      The accepted coordinator-owned operation.
    plan : dict or None, optional
      The immutable slot plan if already loaded.

    Returns
    -------
    dict or None
      The immutable plan once the grant is confirmed, otherwise a pending or failed attempt.

    Examples
    --------
    >>> coordinator._finish_r1db_tunnel_rotation(operation, plan)  # doctest: +SKIP
    """
    attempt = getattr(self, "_r1db_provider_attempt", None)
    queued = attempt is not None and attempt[0] != operation["operation_id"]
    own_attempt = attempt is not None and not queued
    in_flight = own_attempt and not attempt[1].done()
    if in_flight and not attempt[3]:
      return  # Keep the reservation while this future can still write.
    proof = {key: operation[key] for key in ("operation_id", "plan_cid", "coordinator")}
    file_id = hashlib.sha256(operation["operation_id"].encode()).hexdigest()
    folder = self.log.get_data_folder()
    path = os.path.join(folder, f"deeploy-r1db-disconnected-{file_id}.json")
    intent_path = os.path.join(folder, f"deeploy-r1db-intent-{file_id}.json")
    unwritten = False  # Unknown history, unreadable proof or earlier writes can never expire as a preflight.
    try:
      if operation.get(R1DB_TUNNEL_WRITE_INTENT) is False and operation.get(R1DB_TUNNELS_DISCONNECTED) is not True:
        try:
          with open(intent_path, encoding="utf-8") as stream:
            intent = json.load(stream)
        except FileNotFoundError:
          unwritten = not os.path.exists(path)  # Keep any existing disconnect proof even after replica rollback.
        else:
          if intent != proof:
            raise ValueError("The local R1DB write intent could not be verified.")
          operation[R1DB_TUNNEL_WRITE_INTENT] = True
          self._save_operation(operation, message="R1DB tunnel write intent recovered from local storage.")
      if own_attempt and not in_flight:
        if unwritten and isinstance(attempt[1].exception(), R1DBTunnelStageObserved):
          # Keep the completed observation until it is durable, even if persistence fails on this pass.
          self._save_cache_file_strict(intent_path, proof, as_json=True)
          unwritten = False
          operation[R1DB_TUNNEL_WRITE_INTENT] = True
          self._save_operation(operation, message="A staged R1DB tunnel credential was already active at the provider.")
          attempt = None  # The next provider attempt will recheck the complete allocation.
        self._r1db_provider_attempt = None
      if unwritten and self.time() >= operation["deadline"]:
        self._fail_r1db_tunnel_preflight(operation, "R1DB_TUNNEL_PREFLIGHT_TIMED_OUT",
                                         "The R1DB tunnel checks did not finish in time.")
        return
      if queued or in_flight:
        return  # A running read cannot authorize a provider write after this operation expires.
      if plan is None:
        plan = self._load_operation_plan(operation)
      # This disk proof precedes custody activation and survives a restart before the next CStore flush.
      if operation.get(R1DB_TUNNELS_DISCONNECTED) is not True and os.path.exists(path):
        with open(path, encoding="utf-8") as stream:
          saved = json.load(stream)
        fingerprints = saved.pop(R1DB_TUNNEL_FINGERPRINTS, None) if isinstance(saved, dict) else None
        if (saved != proof or not isinstance(fingerprints, dict) or set(fingerprints) != set(plan[R1DB_TUNNEL_ROTATIONS])
            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) for value in fingerprints.values())):
          raise ValueError("The local R1DB disconnect proof could not be verified.")
        if operation.get(R1DB_TUNNEL_WRITE_INTENT) is False:
          operation[R1DB_TUNNEL_WRITE_INTENT] = True  # A disconnect proof also establishes prior writes.
        operation[R1DB_TUNNELS_DISCONNECTED] = True
        operation[R1DB_TUNNEL_FINGERPRINTS] = fingerprints
        self._save_operation(operation, message="R1DB tunnel disconnection recovered from local storage.")
      check_replacement_placement(self, operation)  # Reconfirm current payment and exact recipient licenses.
      if self._get_pipeline_from_cstore(operation["job_id"]) != operation["previous_pipeline_cid"]:
        raise R1DBTunnelPreflightError("The current R1DB deployment changed before tunnel cutover.")
      if attempt is None:
        status = self._deployment_secret_request("status", operation)
        if status.get("r1db_rotation_active") is not True:
          encrypted = status.get("encrypted_r1db_rotation")
          staged = json.loads(self.bc.decrypt_str(str_b64data=encrypted, str_sender=status["EE_SENDER"]))
          if not isinstance(staged, dict) or staged.get("plan_cid") != operation["plan_cid"]:
            raise ValueError("The staged R1DB provider credentials do not match the admitted plan.")
          access = r1db_tunnel_access(self, operation["owner"])  # Reread settings so the operator can repair access.
          if access[0] != staged.get("account"):
            raise R1DBTunnelPreflightError("The current Cloudflare account differs from the admitted R1DB account. Check the job owner's account in Tunnels.")
          self._start_r1db_provider_attempt(operation, plan, access, staged, preflight_only=unwritten)
          return
      else:
        account, result = attempt[1].result()
        if unwritten:
          access, staged, preflight = result
          current_access = r1db_tunnel_access(self, operation["owner"])
          if current_access[0] != account:
            raise R1DBTunnelPreflightError("The current Cloudflare account differs from the admitted R1DB account. Check the job owner's account in Tunnels.")
          if current_access != access:
            raise RuntimeError("Cloudflare credentials changed during R1DB tunnel checks.")
          if self.time() >= operation["deadline"]:
            self._fail_r1db_tunnel_preflight(operation, "R1DB_TUNNEL_PREFLIGHT_TIMED_OUT",
                                             "The R1DB tunnel checks did not finish in time.")
            return
          # A single durable intent covers all approved slots, including partial or ambiguous provider writes.
          self._save_cache_file_strict(intent_path, proof, as_json=True)
          unwritten = False
          operation[R1DB_TUNNEL_WRITE_INTENT] = True
          self._save_operation(operation, message="R1DB tunnel cutover authorized after provider checks.")
          self._start_r1db_provider_attempt(operation, plan, access, staged, preflight=preflight)
          return
        tokens = result
        if operation.get(R1DB_TUNNELS_DISCONNECTED) is not True:
          fingerprints = {provider_id: hashlib.sha256(tunnel_token_secret(token, account, provider_id)).hexdigest()
                          for provider_id, token in tokens.items()}
          # A later reviewed retry can prove a failed rollout's live provider credential without reclaiming its grant.
          self._save_cache_file_strict(path, dict(proof, **{R1DB_TUNNEL_FINGERPRINTS: fingerprints}), as_json=True)
          operation[R1DB_TUNNELS_DISCONNECTED] = True
          operation[R1DB_TUNNEL_FINGERPRINTS] = fingerprints
          self._save_operation(operation, message="Moved R1DB tunnel credentials rotated and old connectors disconnected.")
        status = self._deployment_secret_request("status", operation, r1db_tunnel_tokens=tokens)
      if status.get("r1db_rotation_active") is not True or operation.get(R1DB_TUNNELS_DISCONNECTED) is not True:
        raise ValueError("The custodian could not confirm the fenced R1DB grant.")
    except Exception as exc:
      if unwritten and isinstance(exc, R1DBTunnelPreflightError):
        self._fail_r1db_tunnel_preflight(operation, "R1DB_TUNNEL_PREFLIGHT_FAILED", str(exc))
        return
      message = ("Waiting for Cloudflare to confirm the saved R1DB tunnel checks. Check the job owner's credentials in Tunnels."
                 if unwritten else "Waiting for R1DB tunnel rotation and disconnection. Moved slots can be temporarily unavailable. "
                 "Check the job owner's Cloudflare credentials and restore access to the saved tunnels in Tunnels. "
                 "The same Force edit will resume when the provider can confirm the cutover.")
      operation["error"] = dict(code="R1DB_TUNNEL_ROTATION_PENDING", message=message, retryable=True)
      self._save_operation(operation, message=message)  # Preserve public progress across retries without provider data.
      raise DeploymentCustodyError(message) from None  # Use the existing paced retry for unavailable custody.
    operation["error"] = None  # Readiness gets a fresh deadline once the provider and custody gates are both clear.
    operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout
    return plan

  def _advance_deployment_operation(self, operation):
    """Advance the eligible operation by one coordinator pass.

    Process preparation, worker confirmation and publication or recovery
    for the saved phase. Dispatch commands after the applicable guards pass.

    Parameters
    ----------
    operation : dict
      Coordinator snapshot with the current phase, deadlines and plan.

    Returns
    -------
    None
      Persists progress or waits for the next eligible pass.

    Raises
    ------
    RuntimeError
      Required plan, custody or operation replication is unavailable.

    Notes
    -----
    Foreign and completed operations are ignored. Delete uses its own
    retirement path. Missing STOPs allow one additional hour beyond the
    phase deadline. Restoration readiness allows 24 additional readiness
    timeouts. Signed handoffs retain their reservation and publication checks.

    Examples
    --------
    >>> plugin._advance_deployment_operation(operation)  # doctest: +SKIP
    """
    if operation["coordinator"] != self.bc.address or operation["phase"] == "completed":
      return
    if operation.get("mutation") == FAILED_CREATE_REPLACEMENT and deployment_operation_phase(operation) == "preparing":
      self._hold_failed_create_source(operation)  # Restore an interrupted two-record reservation before custody.
    if operation["kind"] == "delete":
      return self._advance_delete_operation(operation)
    repair = operation.get("mutation") == "same_host_repair_v1"
    replacing = operation.get("mutation") in STATELESS_MUTATIONS
    redistributing = operation.get("mutation") == RESOURCE_REDISTRIBUTION
    # Signed repair and replacement retain their own durable handoff and publication barriers.
    recovery_grace = self.cfg_deployment_readiness_timeout * BLOCKED_RECOVERY_GRACE_PERIODS
    if (repair or (replacing and operation.get("repair_parent") and not operation.get("stateless_fallback"))) and not self._repair_parent_is_held(operation):
      return  # A crash between reservation writes is repaired from the parent pass.
    phase = deployment_operation_phase(operation)
    if phase == "preparing" and self.time() >= operation["preparation_deadline"]:
      self._expire_deployment_preparation(operation)
    elif (repair and phase == "retiring_previous" and not operation.get("retire_challenges")
          and self.time() >= operation["deadline"] + STOP_GRACE_SECONDS):
      # A repair can safely release its parent only before any STOP challenge was durably recorded.
      self._expire_deployment_preparation(operation)
    self._replicate_operation(operation)
    if deployment_operation_phase(operation) == "cleaning_up_preparation":
      if operation.get(R1DB_TUNNEL_WRITE_INTENT) is False and self.time() < operation["preparation_deadline"]:
        return  # Honor the original prepare cutoff before revoking the unused R1DB stage.
      self._deployment_secret_request("revoke", operation, active_attempt=None)
      operation["recovery"] = "completed"
      self._save_operation(operation, "completed", "Incomplete deployment preparation cleaned up.")
      return
    if deployment_operation_phase(operation) == "preparing":
      return self._finish_deployment_preparation(operation)
    phase = deployment_operation_phase(operation)
    if phase == "accepted" and operation.get(R1DB_TUNNEL_ROTATION) is True:
      plan = self._finish_r1db_tunnel_rotation(operation)
      if plan is None:
        return  # No worker command can bypass the provider fence.
    else:
      plan = self._load_operation_plan(operation)
    configs = plan["configs"]
    reports = self._node_operation_reports(operation, "deploy")
    resume_replacement = False
    predecessor = operation.get("predecessor_pointer_signature")
    if uses_placement_publication(operation) and phase in (
        "accepted", "waiting_for_readiness", "restoring_previous"):
      pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"]))
      if (isinstance(pointer, dict) and pointer.get("operation_id") != operation["operation_id"]
          and (pointer.get("EE_SIGN") != predecessor if predecessor
               else pointer.get("pipeline_cid") != operation["previous_pipeline_cid"]
               or (type(pointer.get("revision")) is int and pointer["revision"] > operation["previous_revision"]))):
        # A restore can supersede an unpinned settings edit even when it republishes the same CID.
        history = self._operation_records(job_id=operation["job_id"])
        history[operation["operation_id"]] = operation
        if operation["operation_id"] in restored_placement_settlements(self, pointer, history):
          return self._end_blocked_operation(operation, [], message="Another operation restored the same previous placement.")
    if phase == "accepted":
      if operation.get("deploy_dispatched_nodes") == [] and self.time() >= operation["deadline"]:
        # A restarted coordinator cannot reopen an expired independent reservation.
        operation.update(blocked_before_rollout=True, retirement_dispatched_nodes=[])
        return self._end_blocked_operation(operation, [], message="The accepted edit expired before retirement.")
      next_phase = "retiring_previous" if operation["kind"] == "update" and not replacing else "waiting_for_readiness"
      message = "Starting replacement targets without previous stop confirmation." if replacing else "Preparing target nodes."
      if next_phase == "retiring_previous":
        # Start the worker deadline after preparation and the accepted operation's time in the queue.
        started = self.time()
        operation.update(retirement_started_at=started, deadline=started + self.cfg_deployment_readiness_timeout)
        if not repair:
          operation["retirement_dispatched_nodes"] = []  # Persist the first retire intent before dispatch.
      self._save_operation(operation, next_phase, message)
      phase = deployment_operation_phase(operation)
    if phase == "retiring_previous" and repair:
      return self._retire_repair_workers(operation, plan)
    if phase == "retiring_previous":
      retired = self._node_operation_reports(operation, "retire")
      # Only the workers in the previous placement can satisfy its retirement barrier.
      missing = [node for node in plan["previous_configs"] if retired.get(node, {}).get("status") != "stopped"]
      expired = self.time() >= operation["deadline"] + STOP_GRACE_SECONDS
      if operation.get("mutation") not in REVIEWED_HANDOFF_MUTATIONS:
        # A pre-upgrade coordinator may already have queued another ordinary edit while B's stop was unknown.
        current_placement_edit = operation.get("current_placement_edit") is True
        history = (self._ordinary_edit_history(operation["job_id"], operation["owner"], operation["app_id"])
                   if current_placement_edit else self._operation_records(job_id=operation["job_id"]))
        earlier = [row for row in history.values()
                   if row.get("owner", "").lower() == operation["owner"].lower()
                   and row["operation_id"] != operation["operation_id"]]
        unresolved = outstanding_handoffs(earlier)
        predecessor = operation.get("predecessor_pointer_signature")
        competing = False
        if current_placement_edit or predecessor:
          pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"]))
          settled = restored_placement_settlements(self, pointer, history, exclude=operation["operation_id"])
          attempted = set(operation.get("retirement_dispatched_nodes", plan["previous_configs"])) | set(retired)
          if expired:
            # Only exact per-instance retirement can resume after the STOP retry window has ended.
            missing = [node for node in plan["previous_configs"]
                       if not report_confirms_retirement(retired.get(node, {}), operation["previous_instances"].get(node))]
          if expired and (missing or pointer is None):
            operation["blocked_before_rollout"] = True  # No target revision has ever received a START.
            message = "The previous signed placement is unavailable after retirement." if not missing else None
            return self._end_blocked_operation(operation, attempted.intersection(missing), message=message)
          # A refused preparation can surface after our dispatched STOP without acquiring the placement.
          competing = any(conflicts_with_ordinary_placement(operation, row, pointer if isinstance(pointer, dict) else {},
                                                            include_preparation=not attempted)
                          and row["operation_id"] not in settled
                          and not foreign_stateless_child(row, earlier, terminal=True) for row in earlier)
          if pointer is None and not competing:
            return  # An absent replica is not a changed publication. Retry the persisted retirement phase.
        if current_placement_edit:
          safe_scope = (pointer == plan.get("current_placement_pointer")
                        and permits_current_placement_edit(self, operation, plan, pointer, unresolved, earlier))
        else:
          # A new foreign-placement update may retire only the saved revision that custody authorized.
          safe_scope = (not unresolved and (not predecessor or (
            self._history_pointer(pointer, operation["job_id"], operation["previous_pipeline_cid"])
            and pointer["EE_SIGN"] == predecessor)))
        if competing or not safe_scope:
          # A legacy in-flight operation may already have sent any planned STOP.
          attempted = set(operation.get("retirement_dispatched_nodes", plan["previous_configs"])) | set(retired)
          if competing and safe_scope and attempted and not expired:
            return  # Keep the existing STOP window open for the competitor to settle without further side effects.
          if "retirement_dispatched_nodes" in operation:
            operation["retirement_dispatched_nodes"] = sorted(attempted)
          operation["blocked_before_rollout"] = True  # No target revision has been started in the retirement phase.
          message = ("The authenticated current placement changed before retirement." if current_placement_edit or not unresolved
                     else "A previous placement still has unconfirmed workers: " + ", ".join(sorted(unresolved)))
          if competing:
            message = "An incompatible deployment already used or is using this placement."
          self._end_blocked_operation(operation, attempted.intersection(missing), message=message)
          return  # Neither a fresh start nor automatic restoration is authorized by the queued ordinary request.
      if not missing:
        operation["retired_runtime"] = {
          node: {item["signature"] + "|" + item["instance_id"]: copy.deepcopy(item["runtime_artifacts"])
                 for item in report.get("instances", []) if item.get("runtime_artifacts")}
          for node, report in retired.items()
        }
        if operation.get("error"):
          # The restoration phase has its own readiness deadline and responsive initial sends.
          self._start_deployment_restoration(operation, "Restoring the previous revision.")
        elif redistributing:
          # Each stop receipt and the matching heartbeat are timestamped by the same worker.
          operation["capacity_after"] = {node: retired[node].get("updated_at") for node in plan["previous_configs"]}
          operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout
          self._save_operation(operation, "waiting_for_capacity", "Previous instances stopped; awaiting fresh worker capacity.")
        else:
          operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout
          self._save_operation(operation, "waiting_for_readiness", "Previous instances stopped; starting target nodes.")
      else:
        if expired:
          return self._end_blocked_operation(operation, missing)
        if operation.get("recovery") != "blocked" and (
          self.time() >= operation["deadline"] or any(r.get("status") == "failed" for r in retired.values())
        ):
          operation["error"] = dict(code="PREVIOUS_STOP_UNCONFIRMED",
                                    message="Waiting for confirmed stop of the previous revision.", retryable=True)
          operation["recovery"] = "blocked"
          # Publish the blocked state even when the next command is still throttled.
          self._save_operation(operation)
        self._send_operation_commands(operation, plan["previous_configs"], "retire", "retire", retired)
      return
    if phase == "waiting_for_capacity":
      # Admit the desired start only once every retained worker reports sufficient capacity.
      first_samples = dict(operation.get("first_capacity_sample", {}))
      missing = []
      for node, required in plan["resource_requirements"].items():
        key = None
        if Decimal(required[2]) > 0:
          try:
            rows = volume_capacity_rows(configs[node], node)
          except (TypeError, ValueError, KeyError, AttributeError):
            rows = []  # An unverifiable older saved plan waits for its existing restoration deadline.
          if rows:
            key = layout_key(node, operation["operation_id"], rows)
            if self.time() < operation["deadline"]:
              # Reuse the ten-second command cadence. Legacy workers refuse the read-only, unknown action.
              request = {"TYPE": configs[node]["TYPE"], "volume_rows": rows}
              self._send_operation_commands(operation, {node: request}, "retire", "check_volume_capacity_v1", {})
        sampled, sufficient = self._post_retirement_capacity(node, operation["capacity_after"].get(node), required, key)
        if sampled is None or not sufficient or sampled <= first_samples.get(node, float("inf")):
          missing.append(node)
        if sampled is not None:
          # CURRENT_TIME is written after resource collection. The next heartbeat starts a new collection.
          first_samples.setdefault(node, sampled)
      if first_samples != operation.get("first_capacity_sample", {}):
        operation["first_capacity_sample"] = first_samples
        self._save_operation(operation)  # Preserve the first observation across coordinator restart.
      if self.time() >= operation["deadline"]:
        operation["error"] = dict(code="POST_RETIRE_CAPACITY_UNCONFIRMED",
                                  message="Worker capacity was insufficient or unconfirmed after retirement.",
                                  nodes=missing, retryable=True)
        self._start_deployment_restoration(operation, "Restoring the saved allocation and membership.")
      elif not missing:
        operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout
        self._save_operation(operation, "waiting_for_readiness", "All retained workers confirmed sufficient free capacity.")
      return
    if phase in ("finalizing", "finalizing_recovery"):
      restoring = phase == "finalizing_recovery"
      active_reports = self._node_operation_reports(operation, "restore") if restoring else reports
      active_configs = plan["previous_configs"] if restoring else configs
      expired = self.time() >= operation.get("restore_deadline" if restoring else "deadline", operation["deadline"])
      for node, config in active_configs.items():
        pins = pinned_sources(config)
        # A node may go offline between the readiness barrier and publication of the revision.
        recheck = repair or replacing or redistributing or bool(pins) or any(
          deployment_source_mode(plugin["SIGNATURE"], config, instance) == "following"
          for plugin in config.get("PLUGINS", []) for instance in plugin.get("INSTANCES", [])
        )
        online = self._netmon_node_is_online_for_control(node) if recheck else True
        restore_bindings = operation.get("retired_runtime", {}).get(node, {}) if repair and restoring else None
        state = node_rollout_state(config, active_reports.get(node), online, expired, pins=pins,
                                   allow_waiting_for_source=not (repair or replacing or redistributing), restore_bindings=restore_bindings)
        if state in ("failed", "legacy_failed") or (recheck and state not in ("ready", "kept")):
          # Once the revision is published, its remaining secret/metadata writes must still finish.
          pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"]))
          guarded = uses_placement_publication(operation)
          attempt = "restore" if restoring else "deploy"
          published = (matches_placement_publication(self, operation, pointer, attempt)
                       if guarded and operation.get("mutation") in (None, "scale_up")
                       else isinstance(pointer, dict) and pointer.get("operation_id") == operation["operation_id"])
          if guarded and not published and not (operation.get("deploy_publication") or operation.get("restore_publication")):
            # A coordinator upgraded after the custody write can still finish the already-published attempt.
            published = recovers_placement_publication(self, operation, pointer, next(iter(active_configs.values())))
          if not published:
            if replacing and operation.get("replacement_publication_started"):
              resume_replacement = True  # Only dAuth may finish a publication once readiness is lost.
              break
            phase = "restoring_previous" if restoring else "waiting_for_readiness"
            self._save_operation(operation, phase, "Rechecking node evidence before revision publication.")
          break
    if phase == "waiting_for_readiness":
      expired = self.time() >= operation["deadline"]
      # Repair keeps the existing all-workers-ready barrier, including for source-following apps.
      states = {node: node_rollout_state(config, reports.get(node), self._netmon_node_is_online_for_control(node), expired,
                                         allow_waiting_for_source=not (repair or replacing or redistributing))
                for node, config in configs.items()}
      failed = any(state in ("failed", "legacy_failed") for state in states.values())
      if failed or (expired and any(state in ("pending", "legacy_timeout") for state in states.values())):
        message = "A required instance failed." if failed else "Not all target nodes confirmed readiness in time."
        if any(state in ("legacy_failed", "legacy_timeout") for state in states.values()):
          # Stop snapshots replace failure snapshots; keep upgrade guidance on the operation.
          message += " Update the node to support the requested source mode."
        self._fail_deployment_rollout(operation, "INSTANCE_FAILED" if failed else "READINESS_DEADLINE_EXCEEDED", message)
      elif "pending" not in states.values():
        operation["waiting_for_source"] = "kept" in states.values()  # Persist the barrier decision across restarts.
        self._save_operation(operation, "finalizing", "Revision applied; waiting for source." if operation["waiting_for_source"]
                             else "All required instances are ready.")
      else:
        pending = {node: configs[node] for node, state in states.items() if state == "pending"}
        try:
          self._send_operation_commands(operation, pending, "deploy", "start", reports)
        except ReplacementPlacementError as exc:
          # A confirmed license or payment change never starts additional targets.
          self._fail_deployment_rollout(operation, "REPLACEMENT_PLACEMENT_CHANGED", str(exc))
      return
    if phase == "stopping_failed_rollout":
      # Requiring all stop acknowledgments provides the stateful restoration barrier.
      if replacing:
        # Dispatch intent survives a crash. Targets that never got an intent must not receive a STOP.
        configs = {node: configs[node] for node in operation["dispatched_nodes"]}
      # Stop evidence remains mandatory for restoration, including after the grace period expires.
      missing = [node for node in configs if not failed_deploy_stopped(operation, node, reports.get(node, {}))]
      if not missing:
        if operation["kind"] == "update" and operation["previous_nodes"]:
          # Confirmed stops clear the prior blockage while restoration begins.
          self._start_deployment_restoration(operation, "Restoring the previous revision.")
        else:
          self._release_unused_secret_revisions(operation, plan, active_attempt=None)
          operation.update(outcome="failed", recovery="completed")
          self._save_operation(operation, "completed", "Failed deployment stopped on all target nodes.")
      else:
        # Older snapshots provide only the start time. New ones retain their original phase deadline.
        deadline = operation.get("recovery_deadline", operation["recovery_started_at"] + self.cfg_deployment_readiness_timeout)
        if self.time() >= deadline + STOP_GRACE_SECONDS:
          return self._end_blocked_operation(operation, missing)
        if operation.get("recovery") != "blocked" and self.time() >= deadline:
          operation["recovery"] = "blocked"
          # The failure remains visible while waiting for the next permitted send.
          self._save_operation(operation)
        self._send_operation_commands(operation, configs, "deploy", "stop", reports)
      return
    if phase == "restoring_previous":
      previous_configs = plan["previous_configs"]
      previous_reports = self._node_operation_reports(operation, "restore")
      expired = self.time() >= operation["restore_deadline"]
      states = {node: node_rollout_state(config, previous_reports.get(node), self._netmon_node_is_online_for_control(node), expired,
                                         allow_waiting_for_source=not (repair or redistributing),
                                         restore_bindings=operation.get("retired_runtime", {}).get(node, {}) if repair else None)
                for node, config in previous_configs.items()}
      if all(state in ("ready", "kept") for state in states.values()):
        message = "Previous revision restored and waiting for source." if "kept" in states.values() else "Previous revision is ready on all required nodes."
        self._save_operation(operation, "finalizing_recovery", message)
      else:
        # Keep the already running restoration candidates and name the ones without positive readiness.
        unresolved = {node: previous_configs[node] for node, state in states.items() if state not in ("ready", "kept")}
        # A readiness timeout changed during restart applies to new phases.
        restore_end = operation.get("restore_grace_deadline", operation["restore_deadline"] + recovery_grace)
        if self.time() >= restore_end:
          return self._end_blocked_operation(operation, unresolved)
        if operation.get("recovery") != "blocked" and (
          expired or any(state in ("failed", "legacy_failed") for state in states.values())
        ):
          operation["recovery"] = "blocked"
          # A pending throttle must not hide newly blocked restoration from the caller.
          self._save_operation(operation)
        self._send_operation_commands(operation, unresolved, "restore", "start", previous_reports)
      return
    if phase in ("finalizing", "finalizing_recovery"):
      restored = phase == "finalizing_recovery"
      active_configs = plan["previous_configs"] if restored else configs
      if repair:
        self._recheck_repair_placement(operation, finalizing=True)  # A placement can change after readiness.
      if replacing:
        pointer = self.chainstore_hget("DEEPLOY_DEPLOYED_JOBS", str(operation["job_id"]))
        if not resume_replacement and (not isinstance(pointer, dict) or pointer.get("operation_id") != operation["operation_id"]):
          try:
            check_replacement_placement(self, operation)
          except ReplacementPlacementError as exc:
            if not operation.get("replacement_publication_started"):
              self._fail_deployment_rollout(operation, "REPLACEMENT_PLACEMENT_CHANGED", str(exc))
              return
            # Once custody might have published, a missing replica is insufficient evidence for rollback.
            operation.update(error=dict(code="REPLACEMENT_PLACEMENT_CHANGED", message=str(exc), retryable=True),
                             recovery="blocked")
            self._save_operation(operation)
            resume_replacement = True
        if resume_replacement:
          result = self.commit_deployment_revision(operation, next(iter(active_configs.values())), resume_only=True)
          if (result.get("publication_committed") is not True
              or result.get("pipeline_cid") != operation["replacement_publication"]["pipeline_cid"]):
            message = "Waiting to verify replacement publication or worker readiness."
            if not operation.get("error"):
              operation.update(error=dict(code="REPLACEMENT_PUBLICATION_UNCONFIRMED", message=message, retryable=True),
                               recovery="blocked")
              self._save_operation(operation)
            raise DeploymentCustodyError(message)
          # A confirmed response can recover the notice from the already-published pointer.
          publication = result
        else:
          try:
            # Keep evidence of any legacy rewrite until the last signed custody request succeeds.
            publication = self._commit_operation_revision(operation, active_configs)
          except ReplacementPublicationRefused as exc:
            self._fail_deployment_rollout(operation, "REPLACEMENT_PLACEMENT_CHANGED", str(exc))
            return
        if (operation.get("error") or {}).get("code") in (
          "REPLACEMENT_PLACEMENT_CHANGED", "REPLACEMENT_PUBLICATION_UNCONFIRMED",
        ):
          operation.update(error=None, recovery=None)  # The custodian confirmed the exact publication.
          self._save_operation(operation)
      else:
        # Standard updates and restores also return their verified publication evidence.
        publication = self._commit_operation_revision(operation, active_configs)
      self._release_unused_secret_revisions(operation, plan, active_attempt="restore" if restored else "deploy")
      if publication and publication.get("credential_rotation_required") is True:
        # The final signed operation records the notice after all custody steps used the prior signature.
        operation["credential_rotation_required"] = True
      applied_outcome = "waiting_for_source" if operation.get("waiting_for_source") else "succeeded"
      operation.update(outcome="failed" if restored else applied_outcome,
                       recovery="completed" if restored else None)
      self._save_operation(operation, "completed",
                           "Previous revision restored." if restored else "Deployment completed.")

  def _end_blocked_operation(self, operation, missing, message=None):
    """End a phase whose workers did not supply the required evidence.

    Save the terminal result before contacting custody so a transient custody
    outage cannot keep sending workload commands or delay the failure result.

    Parameters
    ----------
    operation : dict
      Coordinator-owned operation still waiting for worker reports.
    missing : iterable of str
      Addresses without the expected signed stop or readiness report.
    message : str, optional
      Job-specific reason when the barrier is an earlier unconfirmed placement.

    Returns
    -------
    None

    Raises
    ------
    ValueError
      This oracle is not the operation coordinator.
    RuntimeError
      Replication of the terminal snapshot is unconfirmed.

    Notes
    -----
    The signed terminal snapshot keeps the phase and workers outstanding at
    expiry even if a replica sees newer worker reports later. Deletion leaves
    the published configuration and credentials available to the existing job.
    For other operations, the pending flag lets reconciliation retry revocation
    of the abandoned deployment revision after the terminal save. Workload
    command dispatch ends with the saved terminal transition.

    Examples
    --------
    >>> plugin._end_blocked_operation(operation, ["worker-b"])  # doctest: +SKIP
    """
    # Preserve the last work phase so readers can distinguish restore readiness from stop evidence.
    phase = deployment_operation_phase(operation)
    if phase == "restoring_previous" and "restore_dispatched_nodes" in operation:
      # Only workers that could have received this operation's restore remain unresolved.
      missing = set(missing).intersection(operation["restore_dispatched_nodes"])
    # Keep every affected worker in the signed snapshot so lagging replicas can report the same result.
    missing = sorted(missing)
    # This terminal event describes the unconfirmed evidence, without claiming a workload stopped.
    evidence = "readiness" if phase == "restoring_previous" else "shutdown"
    # Explain which confirmation the coordinator was missing in the event and the public error.
    message = message or "The operation ended before confirming {} on every required worker.".format(evidence)
    if operation.get(R1DB_TUNNELS_DISCONNECTED) is True:
      message += " The previous revision remains published and its moved R1DB tunnel is already fenced."
    # Record failure while distinguishing the unfinished cleanup from the ended execution.
    operation.update(outcome="failed", recovery="blocked", blocked_phase=phase, unconfirmed_nodes=missing,
                     error=dict(code=BLOCKED_OPERATION_ENDED, message=message, retryable=False))
    if operation["kind"] != "delete":
      # Only an abandoned deploy revision needs revocation after the terminal save.
      operation["abandoned_deploy_revocation_pending"] = True
    # Persist the terminal transition and event before the reconciler can contact custody.
    self._save_operation(operation, "completed", message)

  def _reconcile_ended_operation_stops(self, operation):
    """Record late stops or request missing historical stateless receipts.

    Parameters
    ----------
    operation : dict
      Completed operation from the local signed replica.

    Returns
    -------
    bool
      Whether a new durable cleanup observation was saved.

    Examples
    --------
    >>> plugin._reconcile_ended_operation_stops(terminal)  # doctest: +SKIP
    False
    """
    if self._confirm_ended_create_cleanup(operation) or self._record_late_handoff_stops(operation):
      return True  # Poll the updated snapshot on the next pass.
    if operation.get("recovery") == "blocked" and operation.get("mutation") in STATELESS_MUTATIONS:
      unresolved = set(operation.get("unconfirmed_nodes", ())) - set(operation.get("late_handoff_stops", ()))
      if unresolved and operation.get("blocked_phase") == "stopping_failed_rollout":
        # A partial paid-create stop may already have arrived without satisfying the entire cleanup barrier.
        reports = self._node_operation_reports(operation, "deploy")
        self._query_stateless_abort(operation, [node for node in unresolved
                                               if not failed_deploy_stopped(operation, node, reports.get(node, {}))])
    return False  # Status-only requests preserve regular terminal snapshot replication.

  def _record_late_handoff_stops(self, operation):
    """Record late signed stops without re-opening the original operation.

    Parameters
    ----------
    operation : dict
      Terminal signed handoff which lost workers during retirement or deploy cleanup.

    Returns
    -------
    bool
      Whether new evidence was persisted.

    Examples
    --------
    >>> plugin._record_late_handoff_stops(operation)  # doctest: +SKIP
    False
    """
    if (not tracks_placement_handoff(operation)
        or operation.get("blocked_phase") not in ("retiring_previous", "stopping_failed_rollout")):
      return False
    attempt = "deploy" if operation["blocked_phase"] == "stopping_failed_rollout" else "retire"
    expected = operation["instances"] if attempt == "deploy" else operation["previous_instances"]
    confirmed = set(operation.get("late_handoff_stops", ()))
    inspections = {}
    if operation.get("mutation") == "same_host_repair_v1" and attempt == "retire":
      inspections = self._load_operation_plan(operation)["repair_evidence"]["inspections"]
    for node, report in self._node_operation_reports(operation, attempt).items():
      if node in inspections:
        source = inspections[node]
        if (report.get("challenge") not in operation.get("retire_challenges", {}).get(node, [])
            or report.get("parent_operation_id") != operation["repair_parent"]["operation_id"]
            or any(report.get(k) != source.get(k) for k in ("order_digest", "config_seal_hash"))
            or not report.get("instances") or report["instances"][0].get("runtime_artifacts", {}).get("git_commit")
              != source["instances"][0]["runtime_artifacts"]["git_commit"]):
          continue  # Retain exactly the conditional retirement evidence required while this repair was open.
      stopped = (failed_deploy_stopped(operation, node, report) if attempt == "deploy"
                 else report_confirms_retirement(report, expected[node]))
      if node in operation["unconfirmed_nodes"] and stopped:
        confirmed.add(node)
    if confirmed == set(operation.get("late_handoff_stops", ())):
      return False
    operation["late_handoff_stops"] = sorted(confirmed)
    self._save_operation(operation, message="Additional workers confirmed the ended operation's shutdown.")
    return True


  def _confirm_ended_create_cleanup(self, operation):
    """Confirm late cleanup for an ended paid create using signed receipts.

    A positive result leaves the failure and its recorded shutdown gaps in
    history, while allowing the user to submit a new paid-job request.

    Parameters
    ----------
    operation : dict
      Coordinator-owned terminal snapshot with revocation already confirmed.

    Returns
    -------
    bool
      True after saving confirmed cleanup, or False if the operation is
      ineligible or still lacks an exact signed stop.

    Raises
    ------
    RuntimeError
      Replication of the updated snapshot is unconfirmed.
    ValueError
      The caller is not the operation's coordinator.

    Notes
    -----
    Every planned worker must have a verified stop for the exact attempt.
    A signed never-started disposition can fence an absent attempt. Other
    reports must confirm retirement of the full planned instance set.

    Examples
    --------
    >>> plugin._confirm_ended_create_cleanup(operation)  # doctest: +SKIP
    True
    """
    # Other terminal operation types keep their original recovery state.
    if (operation["kind"] != "create" or operation.get("blocked_phase") not in ("stopping_failed_rollout", RESERVED_FAILED_ROLLOUT)
        or operation.get("recovery") != "blocked"):
      return False
    # A replica can receive old or foreign receipts. Only the newest verified report for each planned worker counts.
    reports = self._node_operation_reports(operation, "deploy")
    attempted = operation["dispatched_nodes"] if operation.get("mutation") == FAILED_CREATE_REPLACEMENT else operation["nodes"]
    if any(not failed_deploy_stopped(operation, node, reports.get(node, {})) for node in attempted):
      return False  # Any still unconfirmed worker retains custody and the existing retry barrier.
    # Only the recovery state changes. The terminal reason, phase, and original unresolved addresses remain recorded.
    from .job_repair import HANDOFF_LOCK
    with HANDOFF_LOCK:
      # An admitted successor still owns the job even when the last original stop arrives.
      records = self._operation_records(job_id=operation["job_id"])
      latest = records.get(operation["operation_id"])
      if latest and latest["sequence"] != operation["sequence"]:
        return False  # The worker must reread the source after an admission wrote its hold.
      successors = [child for child in records.values()
                    if (child.get("failed_create_review") or {}).get("parent", {}).get("operation_id") == operation["operation_id"]]
      if any(child["phase"] != "completed" for child in successors):
        return False  # Even a child awaiting its second reservation write already owns the admission.
      if latest and latest.get("paid_create_successor") and not successors:
        return False  # Wait for full recovery of the original coordinator's durable child snapshot.
      operation["recovery"] = "completed"
      self._save_operation(operation, message="All attempted workers later confirmed shutdown; cleanup is complete.")
    return True

  def _fail_deployment_rollout(self, operation, code, message):
    """Schedule cleanup of a deployment that cannot finish.

    Parameters
    ----------
    operation : dict
      Coordinator-owned rollout snapshot.
    code, message : str
      Sanitized public failure.

    Returns
    -------
    None
      Saves the failure and the next phase.

    Examples
    --------
    >>> plugin._fail_deployment_rollout(operation, "INSTANCE_FAILED", "A required instance failed.")  # doctest: +SKIP
    """
    started = self.time()  # Bind cleanup to the phase deadline in force when the rollout failed.
    if operation.get(R1DB_TUNNELS_DISCONNECTED) is True:
      message += " The previous revision remains published and its moved R1DB tunnel is already fenced."
    operation.update(error=dict(code=code, message=message, retryable=False), recovery="in_progress",
                     recovery_started_at=started, recovery_deadline=started + self.cfg_deployment_readiness_timeout)
    self._save_operation(operation, "stopping_failed_rollout", "Cleaning up the failed rollout.")

  def _start_deployment_restoration(self, operation, message):
    """Persist the original readiness and grace deadlines for a restoration.

    Parameters
    ----------
    operation : dict
      Coordinator-owned snapshot with the stop barrier satisfied.
    message : str
      Event describing the restoration.

    Returns
    -------
    None
      Persists the restoration transition and its deadlines.

    Examples
    --------
    >>> plugin._start_deployment_restoration(operation, "Restoring the previous revision.")  # doctest: +SKIP
    """
    readiness_timeout = self.cfg_deployment_readiness_timeout  # Keep both deadlines on the same readiness interval.
    deadline = self.time() + readiness_timeout  # The existing readiness phase precedes its extra grace.
    if uses_placement_publication(operation) and set(operation["nodes"]) == set(operation["previous_nodes"]):
      # At this transition the failed attempt is stopped, and no restore START has been sent yet.
      operation.setdefault("restore_dispatched_nodes", [])
    operation.update(restore_deadline=deadline, recovery="in_progress",
                     restore_grace_deadline=deadline + readiness_timeout * BLOCKED_RECOVERY_GRACE_PERIODS)
    self._save_operation(operation, "restoring_previous", message)

  def _expire_deployment_preparation(self, operation,
                                     message="Deployment preparation did not complete; the running revision is unchanged.",
                                     *, code="ADMISSION_PREPARATION_FAILED"):
    """Record deadline failure before waiting for plan or secret cleanup.

    Saves the operation in the "cleaning_up_preparation" phase, in which the worker asks dAuth to revoke
    whatever was staged.

    Parameters
    ----------
    operation : dict
      The coordinator's operation snapshot, in its "preparing" phase; replaced in place by the saved snapshot.
    message : str, optional
      The error's text. The default says that the preparation did not complete; admission passes the SDK's text
      of a secret record refused for its size.
    code : str, optional
      The non-retryable operation error code.

    Returns
    -------
    None

    Raises
    ------
    RuntimeError
      When the replicated write of the snapshot is not confirmed (see ``_save_operation``).

    Examples
    --------
    >>> plugin._expire_deployment_preparation(operation)
    >>> operation["phase"], operation["error"]["code"]
    ('cleaning_up_preparation', 'ADMISSION_PREPARATION_FAILED')
    """
    operation.update(outcome="failed", recovery="in_progress", error=dict(
      code=code,
      # The caller's text: a size refusal gets the SDK's text in place of "did not complete".
      message=message,
      retryable=False,
    ))
    self._save_operation(operation, "cleaning_up_preparation",
                         "Deployment preparation expired; secret cleanup is pending.")

  def _fail_r1db_tunnel_preflight(self, operation, code, message):
    """Clean up the unused stage of a failed R1DB provider preflight.

    Parameters
    ----------
    operation : dict
      Accepted operation with proof that no provider mutation was authorized.
    code, message : str
      Public classification and sanitized failure text.

    Returns
    -------
    None
      Persists a failed outcome and schedules custody cleanup.

    Examples
    --------
    >>> coordinator._fail_r1db_tunnel_preflight(operation, code, message)  # doctest: +SKIP
    """
    self._expire_deployment_preparation(operation, f"{message} This Force edit stopped before changing Cloudflare. "
                                        "After cleanup, review and sign a fresh Force edit to try again.", code=code)

  def _finish_deployment_preparation(self, operation):
    """Recover complete preparation only while its deadline still permits it."""
    try:
      result = self._deployment_secret_request("status", operation)
    except Exception:
      if self.time() < operation["preparation_deadline"]:
        raise
      self._expire_deployment_preparation(operation)
      return
    if self.time() >= operation["preparation_deadline"]:
      self._expire_deployment_preparation(operation)
      return
    if not result["prepared"]:
      return
    operation["deadline"] = self.time() + self.cfg_deployment_readiness_timeout
    self._save_operation(operation, "accepted", "Deployment preparation recovered.")

  def _commit_operation_revision(self, operation, configs):
    """Commit canonical metadata after readiness or restoration evidence.

    Use one representative configuration for the canonical copy while
    retaining the operation's exact per-worker plan.

    Parameters
    ----------
    operation : dict
      Signed operation entering finalization.
    configs : dict
      Ready or restored configuration per node.

    Returns
    -------
    dict
      Authenticated custody result and any confirmed legacy rewrite notice.

    Notes
    -----
    Finalization records an affirmative rewrite notice on the completed
    operation after releasing unused secret revisions. This call leaves
    the notice in the returned custody result until that save is due.

    Examples
    --------
    >>> plugin._commit_operation_revision(operation, configs)  # doctest: +SKIP
    """
    # All active configurations share the canonical pipeline identity.
    representative = next(iter(configs.values()))
    # Forward the confirmed publication data while preserving the signed operation.
    return self.commit_deployment_revision(operation, representative)

  def _release_unused_secret_revisions(self, operation, plan, active_attempt):
    """Remove plaintext from unused revisions only after positive stop evidence.

    Keep a revoked record rather than deleting the field: CStore repair is
    additive, and a tombstone must survive to reject a delayed secret request.
    """
    self._deployment_secret_request("revoke", operation, active_attempt=active_attempt)

  def _reconcile_coordinator_operations(self):
    """Advance runtime execution and recovery for this receiving oracle.

    One pass of the operations worker. It clears admission handoffs that
    have finished, reads the newest verified snapshot of every operation this
    oracle coordinates from the local replica, and handles each one that no
    admission still holds: an unfinished operation is advanced, and
    a completed one whose last update is less than 24 h old is handed to
    `_replicate_operation`, which re-sends the final snapshot as peer repair:
    at most every 30 s while the completion is less than 600 s old, as
    before, then each time its age reaches the next age of `REPAIR_AGES`:
    600, 1,200, 2,400 and 4,800 s after completion and every 3,600 s after
    that.

    The repair of completed operations exists because a write needs only one
    confirmation, so an oracle can miss the final snapshot and nothing else
    sent it again. That oracle kept showing the operation as running and
    refused new changes to the job. Peers that already hold the record do not
    save it again. Before, the repair stopped 600 s after completion, so an
    oracle away longer never got the final snapshot; now it gets it at the
    first send after it is back, within 1 h while the coordinator runs (an
    age that passes while the coordinator is down is skipped), up to the last
    send 84,000 s (about 23.3 h) after completion.

    After a failed dAuth custody call (`DeploymentCustodyError`) the operation
    is skipped for 10 s, then 20, 40 and so on, up to 300 s, counted from the
    failure. Before, it called the same dAuth server again on every 2 s pass,
    for ever, and kept that server's request thread busy. An operation still
    in the "preparing" phase is not paced: it asks dAuth on every pass until
    its preparation deadline (created + 120 s), as before, so a dAuth that
    recovers in the last seconds before the deadline still gets the
    deployment accepted. At the deadline it moves to cleanup, whose failed
    custody calls are paced. Any other failure, for example a chain-store
    write that was not confirmed, is tried again on the next pass, as before,
    except the final snapshot of an operation completed 600 s or more ago,
    tried again at the next age of its repair schedule. A pass of the
    operation without an error drops its wait.

    Parameters
    ----------
    None

    Returns
    -------
    None
      A failure on one operation is logged in red and the pass continues with
      the next one. The line names the operation, its job and phase, the type
      of the error and the functions it passed through (outermost first, cut
      to 300 characters); the error text is not logged because it can carry
      request values. After a failed custody call outside the "preparing"
      phase the line ends with "(custody failure N, next try in D s)".

    Notes
    -----
    Runs on the `deeploy-operations` thread every 2 s, or sooner when the
    wake-up event is set. Each operation is deep-copied before it is
    advanced, so the replica's records are not mutated in place.

    Ended paid creates can finish cleanup without resuming workload command
    dispatch. The worker checks verified stop receipts every 60 seconds
    and checks immediately after a pending custody revocation succeeds.

    The waits live in `_custody_retry`, which only this thread reads and
    writes. A waiting operation is skipped without any call, so the others are
    handled in the same pass. An entry is dropped when its operation has a
    pass without an error (it advanced, or it completed with either outcome)
    and, at the start of every pass, when its operation is no longer read
    from the replica.

    With the 2 s pass, a completed operation is re-sent 19 times in its first
    600 s, as before, then 26 more times, at the first pass at or after each
    age of `REPAIR_AGES` (once when a pass reaches several): 600, 1,200,
    2,400 and 4,800 s after completion, then every 3,600 s up to 84,000 s.
    Which ages were served is kept in process memory only
    (`_operations_repaired`). A pass in the first 600 s marks none served, so
    the 600 s age is sent also after a restart in that time. The first pass that
    sees the operation later, as after a restart, marks its current age as
    served without a send. So a restart 600 s or more after completion sends
    nothing at once, the next send falls on the operation's own next age (the
    sends stay spread as the completion times are), and restarts do not move
    that age; an age that passes while the process is down is skipped. A
    send that is not confirmed raises, one red line, while this process has
    not seen that snapshot confirmed: a final snapshot never confirmed is
    logged on every pass in its first 600 s, as before, then at each of its
    ages, before a restart and after it alike, and after a restart so is a
    confirmed one until a send of it is confirmed again.

    Examples
    --------
    >>> operation = plugin._save_operation(operation, "completed", "Deployment completed.")
    >>> plugin._reconcile_coordinator_operations()  # just confirmed: nothing is sent
    >>> plugin.now += 31
    >>> plugin._reconcile_coordinator_operations()  # 31 s: the last send is over 30 s old, the same record is sent
    >>> plugin.now += 1000
    >>> plugin._reconcile_coordinator_operations()  # 1,031 s: past the age 600 s, sent once
    >>> plugin.now += 100
    >>> plugin._reconcile_coordinator_operations()  # 1,131 s: the next age is 1,200 s, nothing is sent
    >>> plugin.now += 86400
    >>> plugin._reconcile_coordinator_operations()  # past 24 h: left alone

    With dAuth down, a cleanup operation calls it again only after the wait:

    >>> plugin._reconcile_coordinator_operations()  # custody failure 1, next try in 10 s
    >>> plugin.now += 2
    >>> plugin._reconcile_coordinator_operations()  # waiting: no dAuth call
    >>> plugin.now += 8
    >>> plugin._reconcile_coordinator_operations()  # custody failure 2, next try in 20 s

    A preparing operation asks dAuth again on the next pass:

    >>> plugin._reconcile_coordinator_operations()  # status failed, no wait
    >>> plugin.now += 2
    >>> plugin._reconcile_coordinator_operations()  # status answered "prepared": accepted
    """
    # Clear completed handoffs BEFORE reading snapshots. Admissions that finish
    # during that read keep their marker until the next pass, avoiding a stale
    # `preparing` snapshot racing the request's final `accepted` write.
    for operation_id, finished in self._deployment_preparations.copy().items():
      if finished.is_set():
        self._deployment_preparations.pop(operation_id)
    own = [copy.deepcopy(operation) for operation in self._operation_records(own_only=True).values()]
    attempt = getattr(self, "_r1db_provider_attempt", None)
    if attempt and attempt[1].done() and not any(op["operation_id"] == attempt[0]
                                                and deployment_operation_phase(op) == "accepted" for op in own):
      self._r1db_provider_attempt = None  # A removed or superseded operation no longer holds the provider queue.
    self._reviewed_start_timing = {
      operation["operation_id"]: self._reviewed_start_timing[operation["operation_id"]]
      for operation in own
      if (operation["operation_id"] in self._reviewed_start_timing
          and deployment_operation_phase(operation) == "waiting_for_readiness"
          and operation.get("recovery") != "blocked")
    }  # A vanished or advanced rollout retains no scheduling state.
    # A single clock drives passive receipt checks, independent of command and custody retries.
    last = self._last_ended_create_cleanup_check
    now = self.time()
    check_ended_create_cleanup = last is None or not 0 <= now - last < ENDED_CREATE_CLEANUP_CHECK_SECONDS
    if check_ended_create_cleanup:
      self._last_ended_create_cleanup_check = now
    # Keep a custody wait only for an operation still read here, so one whose records are gone leaves no
    # entry behind and the map never holds more than this oracle's own operations.
    self._custody_retry = {operation["operation_id"]: self._custody_retry[operation["operation_id"]]
                           for operation in own if operation["operation_id"] in self._custody_retry}
    for operation in own:
      if operation["operation_id"] in self._deployment_preparations:
        continue
      # (failures in a row, time of the last one, seconds to wait) after a failed dAuth custody call, else None.
      pause = self._custody_retry.get(operation["operation_id"])
      preflight_due = (operation.get(R1DB_TUNNEL_WRITE_INTENT) is False
                       and deployment_operation_phase(operation) == "accepted" and self.time() >= operation["deadline"])
      if pause and not preflight_due and 0 <= self.time() - pause[1] < pause[2]:
        # Do not call the same dAuth server again yet; only this operation waits, the pass goes on with the
        # next one. A clock step backwards ends the wait, as for the other throttles in this file.
        continue
      try:
        # Seconds since the operation's last snapshot; for a completed operation, since its completion.
        age = self.time() - operation["updated_at"]
        if operation["phase"] != "completed":
          # Unfinished operations are advanced as before; completed ones are no longer skipped outright but
          # get the repair re-send below.
          if operation.get("mutation") == "node_relink" and hasattr(self, "_reconcile_repair_parent"):
            self._advance_serialized_operation(operation)
          else:
            self._advance_deployment_operation(operation)
        elif operation.get("abandoned_deploy_revocation_pending"):
          # Retry only custody after a terminal failure. Workload commands never resume for the ended operation.
          self._deployment_secret_request("revoke", operation, active_attempt=None)
          operation.pop("abandoned_deploy_revocation_pending")
          # Authenticated stop receipts can arrive before custody responds. Check them immediately after release.
          if not self._confirm_ended_create_cleanup(operation):
            self._save_operation(operation)
        elif check_ended_create_cleanup and self._reconcile_ended_operation_stops(operation):
          # The new snapshot was replicated by the save; no further repair is due on this pass.
          continue
        # For 600 s after completion, oracles that missed the final snapshot get it too, as before.
        elif age < 600:
          # No age of REPAIR_AGES is served yet, also when this is the first pass after a restart: 600 s is sent.
          self._operations_repaired[operation["operation_id"]] = 0
          # Re-send the final snapshot as repair, throttled to once per 30 s, and on every pass while it is not
          # confirmed, as before; peers that already hold it do not save it again.
          self._replicate_operation(operation)
        # Up to 24 h after completion too; before, only for 600 s, so an oracle away longer never got the final
        # snapshot and kept showing the operation as running and refusing job changes.
        elif age < 86400:
          # How many ages of the repair schedule this age has reached: the point of the schedule it is at.
          point = bisect.bisect_right(REPAIR_AGES, age)
          # The point served last, in process memory only. The first pass that sees the operation 600 s or more after
          # completion (as after a restart) marks the current point as served without a send: a restart sends nothing at
          # once, and the next point stays fixed after completion whatever the restarts.
          if point > self._operations_repaired.setdefault(operation["operation_id"], point):
            # Served before the send, so a send that raises is not tried again before the next point either.
            self._operations_repaired[operation["operation_id"]] = point
            # Re-send the final snapshot as repair. With every=0 the schedule times the send, not the time since the
            # last one: at ages that double from 600 s up to 1 h apart, 26 more sends per completed operation.
            self._replicate_operation(operation, every=0)
        # A pass without an error ends the custody wait, so a later failed custody call waits 10 s again.
        self._custody_retry.pop(operation["operation_id"], None)
      except Exception as exc:
        # The functions the error passed through, outermost first, cut to 300 characters to bound the log line: on a
        # very deep path the innermost names (where the error was raised) are the ones cut. Before, one fixed line
        # ("waiting for storage or transport recovery") was logged for every error, so the log could not tell an
        # unconfirmed chain-store write from a dAuth custody call that failed, a plan that could not be read or a
        # command that could not be sent. Only names are logged, never the error text: it can carry request values.
        path = " > ".join(frame.name for frame in traceback.extract_tb(exc.__traceback__))[:300]
        # Any other error (a chain-store write, a plan read, a command) is tried again on the next pass, as before; the
        # final snapshot of an operation completed 600 s or more ago at the next age of its repair schedule.
        retry = ""
        # A preparing operation is not paced: it asks dAuth on every pass until its preparation deadline (created
        # + 120 s), as before, so a dAuth that recovers in the last seconds still gets the deployment accepted.
        # At the deadline it moves to cleanup, which has no deadline; the phase is read after the failed step.
        repair_conflict = operation.get("mutation") == "same_host_repair_v1" and isinstance(exc, DeploymentConflictError)
        if (isinstance(exc, DeploymentCustodyError) or repair_conflict) and deployment_operation_phase(operation) != "preparing":
          # Custody calls that failed in a row; a pass without an error resets the count (see above).
          failures = pause[0] + 1 if pause else 1
          # Wait 10 s after the first failure and double the wait after each further one, up to 300 s. Before,
          # the same dAuth server was called again on every 2 s pass and its request thread was kept busy.
          delay = min(10 * 2 ** min(failures - 1, 5), 300)
          # Kept in process memory only: after a restart the operation calls dAuth on the first pass.
          self._custody_retry[operation["operation_id"]] = (failures, self.time(), delay)
          # The red line says how many custody calls failed in a row and when the next one is made.
          retry = " ({} failure {}, next try in {} s)".format("repair placement" if repair_conflict else "custody", failures, delay)
        self.P("Deployment operation {} (job {}, phase {}) was not advanced and is tried again: {} in {}{}".format(
          operation["operation_id"], operation["job_id"], operation["phase"], type(exc).__name__, path, retry), color="r")

  def _deployment_operation_worker(self):
    """
    Advance this coordinator's operations in the background, independently of HTTP requests and UI polling.

    Runs on the `deeploy-operations` thread until the stop event is set: one pass of
    `_reconcile_coordinator_operations`, then a wait of 2 s or until the wake-up event is set.

    Returns
    -------
    None

    Notes
    -----
    An error that escapes a whole pass (the per-operation errors are caught inside the pass) is logged in
    red with its type and call path (cut to 300 characters), and the next pass runs as usual.

    Examples
    --------
    >>> threading.Thread(target=plugin._deployment_operation_worker, name="deeploy-operations").start()
    """
    while not self._deployment_operations_stop.is_set():
      try:
        self._reconcile_coordinator_operations()
      except Exception as exc:
        # As in the pass itself: the type of the error and the functions it passed through, not its text.
        # Before, one fixed line hid what failed. The path, outermost first, is cut to 300 characters to
        # bound the log line, so on a very deep path the innermost names are the ones cut.
        path = " > ".join(frame.name for frame in traceback.extract_tb(exc.__traceback__))[:300]
        self.P("Deployment operation pass failed and runs again in 2 s: {} in {}".format(
          type(exc).__name__, path), color="r")
      self._deployment_operations_event.wait(2)
      self._deployment_operations_event.clear()

  def _deployment_status(self, request):
    """Authorize a lookup and return a bounded, redacted progress projection.

    Verifies the wallet's nonce-signed read envelope, then selects the
    newest operation of the authenticated escrow owner that matches the
    request's selectors, using only this oracle's local replica. The result
    holds the operation's public fields, a per-node view (observed revision,
    workload state, instances, staleness), readiness counts, a page of
    events, and the revision that is in effect. Any oracle can answer; only
    the coordinator advances the operation.

    Parameters
    ----------
    request : dict
      The endpoint's request body:
      - "nonce", "EE_ETH_SIGN", "EE_ETH_SENDER": the reusable read
        authorization; nothing else in the request is part of it.
      - "operation_id" or "request_id" (str): selects one operation; at most
        one of the two may be given.
      - "job_id" (int or str, optional): limits the lookup to one job; it is
        required when neither selector above is given.
      - "kind" (str, optional): limits the lookup to "create", "update" or
        "delete" operations.
      - "replacement_coordinator" (str, optional): adds a verified refusal
        to a request lookup scoped by job ID and update kind.
      - "events_limit" (int, optional): page size for events, 1 to 128,
        default 64.
      - "after_event_cursor" (int, optional): return only events with a
        higher sequence, default 0.

    Returns
    -------
    dict
      The progress projection: the operation fields ("operation_id",
      "request_id", "job_id", "app_id", "kind", "mutation", "sequence",
      "target_revision", "previous_revision", "phase", "outcome",
      "recovery", "coordinator", "created_at", "updated_at", "error") plus
      "status", "nodes", "target_nodes", "ready_nodes",
      "observation_stale", "poll_after_ms", "events", "next_event_cursor"
      and "revision". If the saved operation records an expired blocked
      phase, "blocked_phase" identifies that phase and "unconfirmed_nodes"
      lists the worker addresses missing the required evidence at expiry.
      Both fields preserve the terminal diagnosis even if later reports
      confirm a worker stopped or finish cleanup for a failed paid create.
      "credential_rotation_required" is present only on a completed
      operation whose saved record explicitly sets the flag to True after
      a confirmed protected rewrite.

      When nothing matches, a short answer has "status"
      set to "synchronizing" (replicas may not have the record yet), or to
      "not_found" for a job lookup of the owner's job that has no tracked
      operation yet.

    Raises
    ------
    DeploymentAuthenticationError
      If the read authorization is invalid or expired.
    ValueError
      If both selectors are given, no selector or job_id is given, or
      events_limit or after_event_cursor is out of range.

    Notes
    -----
    An unfinished operation reports "observation_stale" only when the
    snapshot is older than 30 seconds and its coordinator is offline for
    control. Snapshots change with durable state, so a healthy coordinator
    may serve the same snapshot throughout a long wait.

    Examples
    --------
    >>> result = plugin._deployment_status({"operation_id": operation_id, "nonce": nonce,
    ...                                     "EE_ETH_SIGN": signature, "EE_ETH_SENDER": wallet})
    >>> result["status"], result["ready_nodes"], result["observation_stale"]
    ('waiting_for_readiness', 2, False)
    """
    # Reuse the existing nonce-only wallet read envelope. Selectors cannot
    # widen access: every result is filtered by the authenticated escrow owner.
    envelope = {key: request.get(key) for key in ("nonce", "EE_ETH_SIGN", "EE_ETH_SENDER")}
    try:
      _, inputs = self.deeploy_verify_and_get_inputs(envelope, request_type="get deployment status")
      auth = self.deeploy_get_auth_result(inputs)
    except (ValueError, AssertionError) as exc:
      raise DeploymentAuthenticationError("Read authorization is invalid or expired; sign in again.") from exc
    if request.get("job_id") is not None:
      inputs[DEEPLOY_KEYS.JOB_ID] = request["job_id"]
    owner = auth[DEEPLOY_KEYS.ESCROW_OWNER]
    selector = request.get("operation_id") or request.get("request_id")
    if request.get("operation_id") and request.get("request_id"):
      raise ValueError("Choose only one operation selector.")
    if not selector and request.get("job_id") is None:
      raise ValueError("operation_id, request_id, or job_id is required.")
    matches = []
    records = self._operation_records(job_id=request.get("job_id"), operation_id=request.get("operation_id"))
    for record in records.values():
      if record.get("owner", "").lower() != owner.lower():
        continue
      if request.get("operation_id") and record["operation_id"] != request["operation_id"]:
        continue
      if request.get("request_id") and record["request_id"] != request["request_id"]:
        continue
      if request.get("kind") and record["kind"] != request["kind"]:
        continue
      if request.get("job_id") is not None and str(record["job_id"]) != str(request["job_id"]):
        continue
      matches.append(record)
    if not matches:
      # Only the owner's request lookup can return a stored refusal; missing replica state stays uncertain.
      coordinator = self._replacement_status_coordinator(request)
      if coordinator:
        refusal = self._load_replacement_refusal(owner, request["job_id"], request["request_id"], coordinator)
        if refusal:
          return {"status": "synchronizing", "job_id": request["job_id"], "non_admission": refusal["proof"]}
      if not selector and request.get("job_id") is not None:
        pipeline = self.get_job_pipeline_from_cstore(
          request["job_id"], timeout=5, pin=False, raise_on_error=False, show_logs=False,
        )
        if isinstance(pipeline, dict):
          specs = pipeline.get("DEEPLOY_SPECS", {})
          # A canonical job without operation metadata predates this job's
          # first tracked update. Do not turn absent replicas into absence.
          if not specs.get("secret_revision"):
            job = self.bc.get_job_details(job_id=request["job_id"])
            if job and str(job.get("escrowOwner", "")).lower() == owner.lower():
              return {"status": "not_found", "job_id": request["job_id"], "revision": 0,
                      "observation_stale": False, "poll_after_ms": 2000}
      return {"status": "synchronizing", "job_id": request.get("job_id"),
              "revision": 0, "observation_stale": True, "poll_after_ms": 2000}
    operation = max(matches, key=lambda record: (record["target_revision"], record["created_at"], record["sequence"]))
    phase = deployment_operation_phase(operation)
    # An ended phase keeps the report attempt that was relevant at the timeout, even on another oracle.
    observed_phase = operation.get("blocked_phase", phase)
    restoring = observed_phase in ("restoring_previous", "finalizing_recovery") or (
      "blocked_phase" not in operation and operation["outcome"] == "failed" and operation["kind"] == "update"
      and operation.get("mutation") not in STATELESS_MUTATIONS
      and (operation.get("error") or {}).get("code") != "ADMISSION_PREPARATION_FAILED"
    )
    attempt = "retire" if operation["kind"] == "delete" or observed_phase in ("retiring_previous", "waiting_for_capacity") else "restore" if restoring else "deploy"
    reports = self._node_operation_reports(operation, attempt)
    if attempt == "retire" and operation.get("mutation") == "same_host_repair_v1":
      # An already stopped worker owes no second STOP. Display the original signed receipt at its actual signer.
      parent_id = operation["repair_parent"]["operation_id"]
      parent = records.get(parent_id)
      if parent is None and request.get("operation_id"):
        parent = self._operation_records(job_id=operation["job_id"], operation_id=parent_id).get(parent_id)
      parent = parent or {}
      if (parent.get("repair_child") or {}).get("operation_id") == operation["operation_id"]:
        for node, receipt in self._node_operation_reports(parent, "retire").items():
          if report_confirms_retirement(receipt, operation["previous_instances"].get(node)):
            reports.setdefault(node, receipt)
    deployed_reports = self._node_operation_reports(operation, "deploy") if restoring else reports
    identities = operation["previous_instances"] if attempt != "deploy" else operation["instances"]
    configs = {node: {"PLUGINS": [{"SIGNATURE": signature, "INSTANCES": [{"INSTANCE_ID": instance}]} for signature, instance in values]}
               for node, values in identities.items()}
    pins = operation.get("pinned_sources", {}).get(attempt, {})  # Polling never downloads the private plan.
    repair_restore = attempt == "restore" and operation.get("mutation") == "same_host_repair_v1"
    now = self.time()
    nodes = []
    for node in dict.fromkeys(operation["nodes"] + operation["previous_nodes"]):
      report = reports.get(node, {}) if node in identities else deployed_reports.get(node, {})
      updated_at = report.get("updated_at")
      planned = identities.get(node, []) if node in identities else operation["instances"].get(node, [])
      instances = copy.deepcopy(report.get("instances", []))
      if not instances:
        instances = [{"signature": signature, "instance_id": instance_id, "status": "pending"}
                     for signature, instance_id in planned]
      action = phase
      if operation["kind"] == "update" and action == "retiring_previous":
        # Only previous workers owe a retire report. A new target is waiting for that barrier.
        if node not in identities:
          action = "waiting_to_start"
        elif report.get("status") == "stopped":
          action = "stop_reported"  # Verified for this worker, revision and retirement attempt above.
        elif operation["coordinator"] == self.bc.address:
          action = "awaiting_stop_report"
        else:
          action = "stop_report_unavailable"  # A replica can lack a report its coordinator already has.
      nodes.append(dict(
        node_id=node, observed_revision=report.get("revision"),
        ready=node in configs and self._node_is_ready(
          node, report, configs[node], pins.get(node),
          restore_bindings=operation.get("retired_runtime", {}).get(node, {}) if repair_restore else None,
        ),
        # Replicas can learn later node snapshots after the operation itself has completed.
        report_attempt=report.get("attempt"), report_sequence=report.get("sequence"),
        workload_state=report.get("status", "unknown"),
        updated_at=updated_at, stale=report.get("status") != "stopped" and (
          updated_at is None or not self._netmon_node_is_online_for_control(node)),
        instances=instances, error=copy.deepcopy(report.get("error")),
        action=action,
      ))
    fields = ("operation_id", "request_id", "job_id", "app_id", "kind", "mutation", "sequence",
              "target_revision", "previous_revision", "phase", "outcome", "recovery",
              "coordinator", "created_at", "updated_at", "error")
    result = {key: copy.deepcopy(operation.get(key)) for key in fields}
    if operation.get("replacement_mode") == FORCE_EDIT_MODE:
      result["replacement_mode"] = FORCE_EDIT_MODE  # Clients can describe the approval without changing historical mutation tags.
    if operation.get(R1DB_TUNNEL_ROTATION) is True:
      fenced = operation.get(R1DB_TUNNELS_DISCONNECTED) is True
      result[R1DB_TUNNELS_DISCONNECTED] = fenced
      result["r1db_tunnel_recovery_available"] = (fenced and phase == "completed" and operation.get("outcome") == "failed"
                                                   and not operation.get("abandoned_deploy_revocation_pending"))
    if phase == "completed" and operation.get("credential_rotation_required") is True:
      # Report the first legacy-copy migration only after its custody publication completed.
      result["credential_rotation_required"] = True
    if "unconfirmed_nodes" in operation:
      # The coordinator's terminal snapshot names the exact missing workers independently of replica report lag.
      result.update(unconfirmed_nodes=list(operation["unconfirmed_nodes"]), blocked_phase=operation["blocked_phase"])
    if operation.get("mutation") == "same_host_repair_v1":
      # The prior address remains available for audit; its successor alone occupies the paid slot.
      result["relinked_nodes"] = [{"previous": old, "current": current} for old, current in operation["repair_aliases"]]
      if phase != "completed" and operation.get("repair_block"):
        # Expose the current hold without overwriting the original rollout failure in the operation.
        result.update(recovery="blocked", error=copy.deepcopy(operation["repair_block"]))
    if operation.get("mutation") in STATELESS_MUTATIONS:
      # Reusing an address resolves it only when the new workload has passed readiness and publication.
      taken_over = set(operation["nodes"]) if operation.get("outcome") == "succeeded" else set()
      result["unconfirmed_previous_nodes"] = [
        node for node in operation["unconfirmed_previous_nodes"] if node not in taken_over
      ]
    if operation.get("blocked_phase") == RESERVED_FAILED_ROLLOUT:
      result["blocked_phase"] = "stopping_failed_rollout"  # Expose the historical failure phase to existing clients.
    if operation.get("failed_create_review"):
      result["source_operation_id"] = operation["failed_create_review"]["parent"]["operation_id"]
    if operation.get("paid_create_successor"):
      result["successor_operation_id"] = operation["paid_create_successor"]["operation_id"]
    if operation.get("repair_child"):
      result["repair_child_operation_id"] = operation["repair_child"]["operation_id"]
    limit = request.get("events_limit", 64)
    if type(limit) is not int or not 1 <= limit <= 128:
      raise ValueError("events_limit must be between 1 and 128.")
    after = request.get("after_event_cursor", 0)
    if type(after) is not int or after < 0:
      raise ValueError("after_event_cursor must be a non-negative integer.")
    events = [event for event in operation["events"] if event["sequence"] > after]
    result.update(
      phase=phase, status=phase, nodes=nodes, target_nodes=len(configs),
      ready_nodes=sum(node["ready"] for node in nodes),
      # Snapshots now change only with state: an old one is stale only while its coordinator is away.
      observation_stale=operation["phase"] != "completed" and now - operation["updated_at"] > 30
        # With the coordinator online, an old snapshot only means nothing durable changed during a long
        # wait (snapshots are no longer rewritten per retry), so it is not reported as an outdated view.
        and not self._netmon_node_is_online_for_control(operation["coordinator"]),
      poll_after_ms=2000, events=events[:limit],
      next_event_cursor=events[limit - 1]["sequence"] if len(events) > limit else None,
      revision=operation["target_revision"] if operation["outcome"] in ("succeeded", "waiting_for_source") else operation["previous_revision"] or 0,
    )
    return result
