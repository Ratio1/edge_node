"""Exercise offline stateless custody with distinct signed oracle identities."""

import copy
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ratio1.const.base import dAuth

from extensions.business.dauth.deployment_secrets import CURRENT, POINTERS, REVISIONS
from extensions.business.deeploy.deployment_mutations import DeleteScopeUnavailable
from extensions.business.deeploy.deployment_operations import (
  BLOCKED_OPERATION_ENDED, DeploymentConflictError, DeploymentCustodyError, NODE_OPERATIONS_HKEY, OPERATIONS_HKEY,
  STOP_GRACE_SECONDS, outstanding_handoffs, required_instances,
)
from extensions.business.deeploy.job_repair import _JobRepairMixin
from extensions.business.deeploy.tests.lifecycle_custody_support import Coordinator, Custodian, Engine, State, connect, pipeline, report


SAVED = "saved-worker"
ALIAS = "relinked-worker"
TARGET = "new-worker"
NEXT = "later-worker"


class StatelessFallbackCustodyTests(unittest.TestCase):

  def setUp(self):
    self.state = State()
    self.old = Coordinator(self.state)
    self.old.configure(self.state, "original")
    self.new = Coordinator(self.state)
    self.new.configure(self.state, "replacement")
    self.dauth = Custodian(self.state)
    self.registered = ["0xreplacement"]  # The dAuth sees only the replacement in the current oracle registry.
    for oracle in (self.old, self.new, self.dauth):
      oracle.engine.web3_get_oracles = lambda: self.registered
      oracle.engine.web3_get_job_details = lambda job_id: dict(escrowOwner="owner", numberOfNodesRequested=1, lastExecutionEpoch=20)
    self.dauth.netmon.epoch_manager = SimpleNamespace(get_current_epoch=lambda: 10)
    self.dauth.bc.get_node_license_info = lambda node_address_eth, **kwargs: dict(
      isValid=True, licenseId=71, nodeAddress=node_address_eth, owner="license-owner",
    )
    connect(self, self.state, self.dauth)

  def _save_row(self, coordinator, row):
    """Store a signed public snapshot under its regular replica slot.

    Parameters
    ----------
    coordinator, row
      Oracle signer and operation snapshot.

    Returns
    -------
    dict
      Signed operation replicated in the fixture store.

    Examples
    --------
    >>> case._save_row(case.old, parent)  # doctest: +SKIP
    """
    coordinator.bc.sign(row, add_data=True, use_digest=True)
    slot = f"{row['operation_id']}|{row['sequence'] % 8}"
    self.state.public[OPERATIONS_HKEY, slot] = copy.deepcopy(row)
    return row

  def _scenario(self, *, linked=True, legacy=False, stateful_parent=False):
    """Create a published job and an optional blocked predecessor without its live oracle.

    Parameters
    ----------
    linked, legacy, stateful_parent : bool
      Include a parent, use a raw CID pointer, or give the relinked worker a mount.

    Returns
    -------
    tuple
      Current pointer, parent snapshot, signed replacement and its immutable execution plan.

    Examples
    --------
    >>> pointer, parent, child, plan = case._scenario()  # doctest: +SKIP
    """
    original_id = hashlib.sha256(self.old.bc.address.encode()).hexdigest()[:16] + "-original"
    parent_id = original_id.split("-")[0] + "-blocked"
    child_id = hashlib.sha256(self.new.bc.address.encode()).hexdigest()[:16] + "-fallback"
    revision = 0 if legacy else 1
    original = pipeline("fixture-original-secret", revision=revision)
    original["DEEPLOY_SPECS"]["current_target_nodes"] = [SAVED]
    redacted, _ = self.dauth._extract_and_redact_deeploy_dauth_secrets(original)
    cid = self.state.blobs.add_json(original)
    pointer = cid
    if not legacy:
      pointer = dict(job_id="7", operation_id=original_id, coordinator=self.old.bc.address, revision=revision, deleted=False,
                     pipeline_cid=cid, plan_cid=self.state.blobs.add_json(dict(configs={SAVED: redacted}, previous_configs={})))
      self.old.bc.sign(pointer, add_data=True, use_digest=True)
    self.state.public[POINTERS, "7"] = copy.deepcopy(pointer)
    prior = dict(job_id=7, app_id="app", owner="owner", network="test", previous_pipeline_cid=cid,
                 previous_revision=revision, previous_operation_id=None, previous_secret_revision=None, kind="update")
    parent = None
    if linked:
      alias = copy.deepcopy(redacted)
      alias["DEEPLOY_SPECS"].update(current_target_nodes=[ALIAS], secret_revision=parent_id + ":restore")
      if stateful_parent:
        alias["PLUGINS"][0]["INSTANCES"][0]["VOLUMES"] = {"fixture": "/var/lib/fixture"}
      successor = copy.deepcopy(alias)
      successor["DEEPLOY_SPECS"].update(revision=2, secret_revision=parent_id + ":deploy")
      parent_plan = dict(configs={ALIAS: successor}, previous_configs={ALIAS: alias})
      parent = self._save_row(self.old, dict(
        prior, coordinator=self.old.bc.address, operation_id=parent_id, request_id="relink", request_hash="original-change", mutation="node_relink",
        nodes=[ALIAS], previous_nodes=[ALIAS], published_previous_nodes=[SAVED], target_revision=2,
        instances={ALIAS: required_instances(successor)}, previous_instances={ALIAS: required_instances(alias)},
        plan_cid=self.state.blobs.add_json(parent_plan), phase="retiring_previous", recovery="blocked", outcome=None,
        error={"code": "PREVIOUS_STOP_UNCONFIRMED"}, sequence=8,
      ))
      self.state.secrets[REVISIONS, "7|handoff_scope"] = {parent_id: self.old.bc.address}
    target = pipeline(dAuth.DAUTH_SECRET_PLACEHOLDER, revision=3)
    target["DEEPLOY_SPECS"].update(current_target_nodes=[TARGET], secret_revision=child_id + ":deploy")
    plan = dict(configs={TARGET: target}, previous_configs={}, handoff_previous={SAVED: redacted},
                stateless_prior_pointer=pointer, stateless_parent_snapshot=parent)
    child = dict(
      prior, request_id="move", request_hash="approved-move", coordinator=self.new.bc.address, operation_id=child_id, sequence=1,
      mutation="stateless_replacement_v1", target_revision=3, plan_cid=self.state.blobs.add_json(plan), nodes=[TARGET],
      previous_nodes=[], previous_instances={}, instances={TARGET: required_instances(target)},
      phase="stateless_fallback_v1_preparing", stateless_fallback=True, require_handoff_scope=True,
      replacement_licenses={TARGET: [71, "license-owner"]}, reviewed_previous_nodes=[SAVED, ALIAS] if linked else [SAVED],
      handoff_previous_nodes=[SAVED], dispatched_nodes=[], preparation_deadline=self.state.now + 1,
      unconfirmed_previous_nodes=[SAVED, ALIAS] if linked else [SAVED],
    )
    if linked:
      child["repair_parent"] = {key: parent[key] for key in ("operation_id", "sequence", "plan_cid", "coordinator")}
    if not legacy:
      child["predecessor_pointer_signature"] = pointer["EE_SIGN"]
    self.new.bc.sign(child, add_data=True, use_digest=True)
    return pointer, parent, child, plan

  def _custody(self, action, operation, signer=None, **extra):
    """Send the actual dAuth reconciliation entry point a signed fixture request.

    Parameters
    ----------
    action, operation, signer, extra
      Custody action, operation snapshot, issuer and additional body fields.

    Returns
    -------
    dict
      The custodian's response for this action.

    Examples
    --------
    >>> case._custody('prepare', child)  # doctest: +SKIP
    """
    body = dict(action=action, job_id="7", operation=operation, nonce=format(int(self.state.now * 1000), "x"), **extra)
    (signer or self.new).bc.sign(body, add_data=True, use_digest=True)
    return self.dauth.process_dauth_reconcile_secrets_request(body)

  def _publication(self, child, plan, signer=None):
    """Create the exact signed pointer and operation expected by a custody commit.

    Parameters
    ----------
    child, plan, signer
      Prepared replacement, immutable redacted plan and optional signing coordinator.

    Returns
    -------
    dict
      Signed publication pointer for the finalizing operation.

    Examples
    --------
    >>> pointer = case._publication(child, plan)  # doctest: +SKIP
    """
    signer = signer or self.new
    target, config = next(iter(plan["configs"].items()))
    published = signer._recursively_sort_pipeline_data(signer.extract_invariable_data_from_pipeline(config))
    pointer = dict(job_id="7", operation_id=child["operation_id"], coordinator=child["coordinator"],
                   revision=child["target_revision"], deleted=False,
                   pipeline_cid=self.state.blobs.add_json(published), plan_cid=child["plan_cid"])
    signer.bc.sign(pointer, add_data=True, use_digest=True)
    child.update(phase="stateless_v1_finalizing", sequence=2, dispatched_nodes=[target], replacement_publication=pointer)
    self._save_row(signer, child)
    return pointer

  def test_published_replacements_with_and_without_parent(self):
    for linked, legacy in ((True, False), (False, False), (False, True)):
      with self.subTest(linked=linked, legacy=legacy):
        self.setUp()  # Isolate all three placements and grant histories.
        _, parent, child, plan = self._scenario(linked=linked, legacy=legacy)
        if parent:
          del self.state.public[OPERATIONS_HKEY, f"{parent['operation_id']}|0"]  # Use only the original signed snapshot from the plan.
        self.assertIs(self._custody("prepare", child)["stateless_fallback_confirmed"], True)
        pointer = self._publication(child, plan)
        self.assertEqual(self._custody("commit", child, pointer=pointer)["pipeline_cid"], pointer["pipeline_cid"])
        self.assertEqual(pointer, self.state.public[POINTERS, "7"])
        self.assertIs(self._custody("status", child, pointer=pointer)["publication_committed"], True)
        self.assertNotIn("stateless_fallback_grant", self.state.secrets[CURRENT, "7"])

  def test_departed_blocked_parent_without_exact_provenance_still_blocks_custody(self):
    """Preserve the custodian's real reservation when a retired relink cannot be verified for review.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The incomplete history creates neither a deploy grant nor a worker command.

    Examples
    --------
    >>> case.test_departed_blocked_parent_without_exact_provenance_still_blocks_custody()  # doctest: +SKIP
    """
    pointer, parent, child, plan = self._scenario()  # This is an actual admitted relink with a private custody marker.
    history = self.new._stateless_replacement_history(7, pointer["pipeline_cid"], "app", "owner")
    self.assertNotIn(parent["operation_id"], history)  # The current publication authenticates a different operation.
    plan.pop("stateless_parent_snapshot")
    child.pop("repair_parent")
    child.update(reviewed_previous_nodes=[SAVED], unconfirmed_previous_nodes=[SAVED],
                 plan_cid=self.state.blobs.add_json(plan))
    self.new.bc.sign(child)
    with self.assertRaisesRegex(ValueError, "unrelated deployment is still active"):
      self._custody("prepare", child)
    self.state.public.pop((OPERATIONS_HKEY, f"{parent['operation_id']}|{parent['sequence'] % 8}"))
    with self.assertRaisesRegex(RuntimeError, "previous signed handoff history is pending"):
      self._custody("prepare", child)
    self.assertNotIn((REVISIONS, "7|" + child["operation_id"] + ":deploy"), self.state.secrets)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    self.assertEqual(self.new.commands, [])

  def test_rejects_stale_or_forged_lineage_before_staging(self):
    _, parent, child, plan = self._scenario()
    bad = dict(child, predecessor_pointer_signature="incorrect")
    self.new.bc.sign(bad, add_data=True, use_digest=True)
    with self.assertRaisesRegex(ValueError, "previous publication changed"):
      self._custody("prepare", bad)
    forged = dict(parent, EE_SIGN="forged")
    bad_plan = dict(plan, stateless_parent_snapshot=forged)
    bad = dict(child, plan_cid=self.state.blobs.add_json(bad_plan))
    self.new.bc.sign(bad, add_data=True, use_digest=True)
    with self.assertRaisesRegex(ValueError, "exact signed blocked retirement"):
      self._custody("prepare", bad)
    self._save_row(self.old, dict(parent, phase="restoring_previous", sequence=parent["sequence"] + 1))
    with self.assertRaisesRegex(ValueError, "retirement changed"):
      self._custody("prepare", child)
    self.assertNotIn((REVISIONS, "7|" + child["operation_id"] + ":deploy"), self.state.secrets)

  def test_rejects_unregistered_executor_and_stateful_alias(self):
    _, _, child, _ = self._scenario(stateful_parent=True)
    self.registered[:] = ["0xoriginal"]
    with self.assertRaisesRegex(ValueError, "requires a protocol oracle"):
      self._custody("prepare", child)
    self.registered.append("0xreplacement")
    with self.assertRaisesRegex(ValueError, "local mounts"):
      self._custody("prepare", child)
    self.assertNotIn((REVISIONS, "7|" + child["operation_id"] + ":deploy"), self.state.secrets)

  def test_partial_prepare_erases_only_the_unpublished_fallback(self):
    prior, parent, child, _ = self._scenario()
    self.state.fail_write = lambda namespace, key: "after" if key.endswith(child["operation_id"] + ":deploy") else None
    with self.assertRaisesRegex(RuntimeError, "preparation is pending"):
      self._custody("prepare", child)
    self.state.fail_write = None
    self._save_row(self.old, dict(parent, phase="restoring_previous", sequence=parent["sequence"] + 1))
    self.state.now = child["preparation_deadline"] + 1
    self.assertEqual(self._custody("revoke", child)["status"], "success")
    key = "7|" + child["operation_id"] + ":deploy"
    self.assertEqual(self.state.secrets[REVISIONS, key], {"job_id": "7", "revision": key[2:], "revoked": True})
    self.assertNotIn((REVISIONS, "7|" + parent["operation_id"] + ":deploy|revoked"), self.state.secrets)
    self.assertEqual(self.state.public[POINTERS, "7"], prior)

  def test_commit_binds_the_prepared_request_and_recovers_partial_publication(self):
    prior, _, child, plan = self._scenario(linked=False)
    self.assertIs(self._custody("prepare", child)["prepared"], True)
    pointer = self._publication(child, plan)
    changed = dict(child, request_hash="different-signed-request")
    self.new.bc.sign(changed, add_data=True, use_digest=True)
    with self.assertRaisesRegex(ValueError, "reviewed credential grant"):
      self._custody("commit", changed, pointer=pointer)
    self.state.fail_write = lambda namespace, key: "before" if namespace == POINTERS else None
    with self.assertRaisesRegex(RuntimeError, "metadata publication is pending"):
      self._custody("commit", child, pointer=pointer)
    self.assertEqual(self.state.public[POINTERS, "7"], prior)
    self.state.fail_write = None
    self.assertIs(self._custody("status", child, pointer=pointer)["publication_committed"], True)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)

  def test_later_delete_waits_for_exact_historical_stop_and_erases_grants(self):
    _, parent, child, plan = self._scenario()
    self.assertIs(self._custody("prepare", child)["prepared"], True)
    pointer = self._publication(child, plan)
    self._custody("commit", child, pointer=pointer)
    child.update(phase="completed", outcome="succeeded", recovery="completed", sequence=3)
    self._save_row(self.new, child)
    del self.state.public[OPERATIONS_HKEY, f"{parent['operation_id']}|{parent['sequence'] % 8}"]
    grant = "7|" + parent["operation_id"] + ":restore"
    self.state.secrets[REVISIONS, grant] = {"job_id": "7", "fixture": "historical-grant"}
    accepted = self.new._admit_delete_operation({"job_id": 7, "request_id": "delete", "expected_revision": 3},
                                                {"escrow_owner": "owner"})
    operation = self.new._operation_records(operation_id=accepted["operation_id"], own_only=True)[accepted["operation_id"]]
    self.assertEqual(set(operation["previous_nodes"]), {TARGET, SAVED, ALIAS})
    self.assertEqual(operation["handoff_retirements"][ALIAS]["source_operation_id"], parent["operation_id"])
    self.new._advance_delete_operation(operation)
    metadata = {node: config["DEEPLOY_OPERATION"] for node, config in self.new.commands}
    self.assertEqual(metadata[ALIAS]["coordinator"], self.new.bc.address)
    self.assertEqual(metadata[ALIAS]["revision"], parent["previous_revision"])
    report(self.state, operation, "retire", "stopped")
    for node in (ALIAS, SAVED):
      receipt = self.state.public[NODE_OPERATIONS_HKEY, node + "|retire"]
      receipt["revision"] = metadata[node]["revision"]
      if node == ALIAS:
        receipt["instances"][0]["instance_id"] = "different-instance"
      Engine(node).sign(receipt)
    self.new._advance_delete_operation(operation)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    self.assertEqual(self.state.secrets[REVISIONS, grant]["fixture"], "historical-grant")
    receipt = self.state.public[NODE_OPERATIONS_HKEY, ALIAS + "|retire"]
    receipt["instances"][0]["instance_id"] = "worker"
    receipt["sequence"] += 1
    Engine(ALIAS).sign(receipt)
    self.new._advance_delete_operation(operation)
    self.assertIs(self.state.public[POINTERS, "7"]["deleted"], True)
    self.assertTrue(self.state.secrets[REVISIONS, grant]["revoked"])

  def test_settings_after_departed_force_edit_preserve_the_old_worker_obligation(self):
    self._settings_after_departed_force_edit(linked=False)

  def test_settings_start_after_departed_force_edit_settles_visible_relink(self):
    self._settings_after_departed_force_edit(linked=True)

  def _settings_after_departed_force_edit(self, *, linked):
    """Verify settings dispatch after the current placement writer departs.

    Parameters
    ----------
    linked : bool
      Whether a registered older oracle has an exact relink settled by this Force edit.

    Returns
    -------
    None
      Both paths dispatch the settings start and preserve the original worker obligation.

    Examples
    --------
    >>> case._settings_after_departed_force_edit(linked=True)  # doctest: +SKIP
    """
    _, parent, first, plan = self._scenario(linked=linked)
    target = ALIAS if linked else TARGET
    if linked:
      config = plan["configs"].pop(TARGET)
      config["DEEPLOY_SPECS"]["current_target_nodes"] = [target]
      plan["configs"][target] = config  # The Force edit settles the relink, leaving SAVED outside the active placement.
      first.update(nodes=[target], instances={target: required_instances(config)}, replacement_licenses={target: [71, "license-owner"]},
                   plan_cid=self.state.blobs.add_json(plan))
    first["replacement_mode"] = "force_edit_v1"
    self._save_row(self.new, first)
    self._custody("prepare", first)
    pointer = self._publication(first, plan)
    self._custody("commit", first, pointer=pointer)
    first.update(phase="completed", outcome="succeeded", sequence=3)
    self._save_row(self.new, first)
    writer = Coordinator(self.state)
    writer.configure(self.state, "settings-writer")
    self.registered[:] = ["0xsettings-writer"]
    if linked:
      self.registered.append("0xoriginal")  # The blocked relink remains visible without its departed settlement writer.
    writer.engine.web3_get_oracles = lambda: self.registered
    self.assertNotIn(first["operation_id"], writer._operation_records(job_id=7))
    if linked:
      self.assertIn(parent["operation_id"], writer._operation_records(job_id=7))
    published = self.state.blobs.get_json(pointer["pipeline_cid"])
    desired = copy.deepcopy(published)
    desired["PLUGINS"][0]["INSTANCES"][0]["RESTART_POLICY"] = "always"
    auth = {"escrow_owner": "owner"}
    request = dict(job_id=7, expected_revision=pointer["revision"], request_id="settings-after-rotation")
    self.assertIsNone(writer._find_request_operation(request, "owner", "update", check_current_placement=True))
    accepted = writer._admit_prepared_deployment(request, auth, "app", {target: desired}, published, False)
    operation = writer._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
    self.assertIs(operation["current_placement_edit"], True)
    writer._advance_deployment_operation(operation)
    report(self.state, operation, "retire", "stopped")
    self.state.now = operation["deadline"] + STOP_GRACE_SECONDS  # The exact current worker already stopped before this pass.
    writer._advance_deployment_operation(operation)
    writer._advance_deployment_operation(operation)
    self.assertEqual(writer.commands[-1][1]["DEEPLOY_OPERATION"]["action"], "start")
    self.assertEqual(writer.commands[-1][0], target)
    report(self.state, operation, "deploy", "ready")
    writer._advance_deployment_operation(operation)
    writer._advance_deployment_operation(operation)
    self.assertEqual(operation["outcome"], "succeeded")
    history = writer._ordinary_edit_history(7, "owner", "app")
    self.assertIn(first["operation_id"], history)
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs(history.values())[SAVED]],
                     [first["operation_id"]])

  def test_force_edit_remains_deletable_after_an_ordinary_move(self):
    for mode in ("blocked", "damaged_marker", "published"):
      with self.subTest(mode=mode):
        self.setUp()
        _, _, first, plan = self._scenario(linked=False)
        config = plan["configs"].pop(TARGET)
        config["DEEPLOY_SPECS"]["current_target_nodes"] = [SAVED]
        plan["configs"][SAVED] = config
        first.update(nodes=[SAVED], instances={SAVED: first["instances"][TARGET]}, replacement_licenses={SAVED: [71, "license-owner"]},
                     replacement_mode="force_edit_v1", plan_cid=self.state.blobs.add_json(plan))
        self._save_row(self.new, first)  # Force edit retains the worker, so there is no separate unconfirmed source.
        self._custody("prepare", first)
        pointer = self._publication(first, plan)
        self._custody("commit", first, pointer=pointer)
        first.update(phase="completed", outcome="succeeded", sequence=3)
        self._save_row(self.new, first)

        writer = Coordinator(self.state)
        writer.configure(self.state, "third")
        self.registered.append("0xthird")
        writer.engine.web3_get_oracles = self.dauth.engine.web3_get_oracles
        writer.engine.web3_get_job_details = self.dauth.engine.web3_get_job_details
        published = self.state.blobs.get_json(pointer["pipeline_cid"])
        writer.known = {SAVED: [published]}  # The worker is present before the admitted move starts retiring it.
        target = pipeline("fixture-next-secret")
        target["DEEPLOY_SPECS"]["current_target_nodes"] = [TARGET]
        auth = {"escrow_owner": "owner"}
        accepted = writer._admit_prepared_deployment(
          dict(job_id=7, expected_revision=3, request_id="move-after-force"), auth, "app", {TARGET: target}, published, False,
        )
        moved = writer._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
        marker_key = REVISIONS, "7|handoff_scope"
        self.assertEqual(self.state.secrets[marker_key][first["operation_id"]], self.new.bc.address)
        if mode == "damaged_marker":
          self.state.secrets[marker_key].pop(first["operation_id"])  # Recreate an already overwritten marker.
        writer._advance_deployment_operation(moved)
        if mode == "published":
          report(self.state, moved, "retire", "stopped")
          writer._advance_deployment_operation(moved)
          report(self.state, moved, "deploy", "ready")
          writer._advance_deployment_operation(moved)
          writer._advance_deployment_operation(moved)
          self.assertEqual(moved["outcome"], "succeeded")
          delete = dict(job_id=7, request_id="delete-after-success", expected_revision=moved["target_revision"])
          historical_plan = first["plan_cid"]
          with patch.dict(self.state.blobs.data):
            del self.state.blobs.data[historical_plan]
            with self.assertRaises(DeleteScopeUnavailable):
              writer._admit_delete_operation(delete, auth)  # No historical plan is not proof of no restore.
          with patch.dict(self.state.blobs.data, {historical_plan: dict(plan, previous_configs={SAVED: config})}):
            with self.assertRaises(DeleteScopeUnavailable):
              writer._admit_delete_operation(delete, auth)  # A nonempty restore plan needs confirmed revocation.
          grant = REVISIONS, "7|" + first["operation_id"] + ":restore"
          with patch.dict(self.state.secrets, {grant: {"job_id": "7", "revision": grant[1].split("|", 1)[1]}}):
            with self.assertRaises(DeleteScopeUnavailable):
              writer._admit_delete_operation(delete, auth)  # A present restore grant still needs confirmed revocation.
          with patch.dict(self.state.secrets):
            del self.state.secrets[REVISIONS, "7|" + first["operation_id"] + ":deploy|revoked"]
            with self.assertRaises(DeleteScopeUnavailable):
              writer._admit_delete_operation(delete, auth)  # The Force edit's deploy grant always requires a tombstone.
          accepted = writer._admit_delete_operation(delete, auth)
          deletion = writer._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
          writer._advance_delete_operation(deletion)
          report(self.state, deletion, "retire", "stopped")
          writer._advance_delete_operation(deletion)
          self.assertTrue(self.state.public[POINTERS, "7"]["deleted"])
          continue
        self.state.now = moved["deadline"] + STOP_GRACE_SECONDS
        writer._advance_deployment_operation(moved)
        delete = dict(job_id=7, request_id="delete-after-late-stop", expected_revision=3)
        with self.assertRaises(DeploymentConflictError):
          self.new._admit_delete_operation(delete, auth)  # B cannot take over C's unresolved worker unconditionally.
        report(self.state, moved, "retire", "stopped")
        self.assertTrue(writer._record_late_handoff_stops(moved))

        if mode == "damaged_marker":
          grant_key = REVISIONS, "7|" + first["operation_id"] + ":deploy"
          with patch.dict(self.state.secrets, {grant_key: dict(self.state.secrets[grant_key], stateless_fallback_grant={})}):
            with self.assertRaises(DeleteScopeUnavailable):
              self.new._admit_delete_operation(delete, auth)  # An invalid custody grant cannot substitute for the marker.
        accepted = self.new._admit_delete_operation(delete, auth)
        deletion = self.new._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
        self.assertEqual((deletion["coordinator"], deletion["previous_nodes"]), (self.new.bc.address, [SAVED]))
        self.new._advance_delete_operation(deletion)
        self.assertEqual(self.state.public[POINTERS, "7"], pointer)
        report(self.state, deletion, "retire", "stopped")
        self.new._advance_delete_operation(deletion)
        self.assertTrue(self.state.public[POINTERS, "7"]["deleted"])

  def test_force_edit_inherits_a_published_rollback(self):
    """Keep earlier stops recorded when a fresh Force edit follows a rollback.

    Parameters
    ----------
    None

    Returns
    -------
    None
      An eligible oracle can use the current publication after a modern or legacy restore.

    Examples
    --------
    >>> case.test_force_edit_inherits_a_published_rollback()  # doctest: +SKIP
    """
    class ReviewingCoordinator(Coordinator, _JobRepairMixin):
      pass

    _, _, initial, plan = self._scenario(linked=False)
    initial["replacement_mode"] = "force_edit_v1"
    self._save_row(self.new, initial)
    self._custody("prepare", initial)
    previous_pointer = self._publication(initial, plan)
    self._custody("commit", initial, pointer=previous_pointer)
    initial.update(phase="completed", outcome="succeeded", sequence=3)
    self._save_row(self.new, initial)

    reviewer = ReviewingCoordinator(self.state)
    reviewer.configure(self.state, "settings-writer")
    self.registered.append("0xsettings-writer")
    reviewer.engine.web3_get_oracles = lambda: self.registered
    reviewer.engine.web3_get_job_details = self.dauth.engine.web3_get_job_details
    published = self.state.blobs.get_json(previous_pointer["pipeline_cid"])
    reviewer.known = {TARGET: [published]}
    settings = copy.deepcopy(published)
    settings["PLUGINS"][0]["INSTANCES"][0]["RESTART_POLICY"] = "always"
    request = dict(job_id=7, expected_revision=3, request_id="failed-settings")
    accepted = reviewer._admit_prepared_deployment(request, {"escrow_owner": "owner"}, "app", {TARGET: settings}, published, False)
    edit = reviewer._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
    reviewer._advance_deployment_operation(edit)
    # Finish a real stop, failed deployment and successful restore through signed reports.
    report(self.state, edit, "retire", "stopped")
    reviewer._advance_deployment_operation(edit)
    reviewer._advance_deployment_operation(edit)
    report(self.state, edit, "deploy", "failed")
    reviewer._advance_deployment_operation(edit)
    report(self.state, edit, "deploy", "stopped")
    reviewer._advance_deployment_operation(edit)
    report(self.state, edit, "restore", "ready")
    reviewer._advance_deployment_operation(edit)
    reviewer._advance_deployment_operation(edit)
    pointer = self.state.public[POINTERS, "7"]
    restored = self.state.blobs.get_json(pointer["pipeline_cid"])
    self.assertEqual((edit["phase"], edit["outcome"], edit["recovery"]), ("completed", "failed", "completed"))
    self.assertEqual((pointer["revision"], restored["DEEPLOY_SPECS"]["revision"]), (4, 3))

    proposal = dict(job_id=7, app_id="app", pipeline_cid=pointer["pipeline_cid"], parent=None, expected_revision=3)
    fresh = dict(edit, operation_id="fresh-force", coordinator=reviewer.bc.address, target_revision=5,
                 phase="preparing", mutation=initial["mutation"], replacement_mode="force_edit_v1", stateless_fallback=True,
                 previous_pipeline_cid=pointer["pipeline_cid"], predecessor_pointer_signature=pointer["EE_SIGN"],
                 previous_secret_revision=restored["DEEPLOY_SPECS"]["secret_revision"],
                 handoff_previous_nodes=[TARGET], reviewed_previous_nodes=[TARGET])
    fresh.pop("current_placement_edit", None)
    for variant in ("modern", "legacy"):
      with self.subTest(variant=variant), patch.dict(self.state.public):
        terminal = dict(edit, sequence=edit["sequence"] + 1)
        if variant == "legacy":
          terminal.pop("restore_publication")
          terminal.pop("previous_operation_id")
          terminal.pop("previous_secret_revision")
        self._save_row(reviewer, terminal)
        stored = reviewer._operation_records(job_id=7)
        self.assertIn(SAVED, outstanding_handoffs(stored.values()))  # Authentication preserves the earlier worker obligation.
        self.assertFalse(reviewer._force_edit_requires_origin(proposal, "owner", restored))
        d_records = self.dauth.chainstore_hgetall(OPERATIONS_HKEY).values()
        fallback_plan = {"stateless_prior_pointer": pointer, "previous_configs": {}}
        # A purely historical worker remains recorded even when the current request never names it.
        self.dauth._check_handoff_scope("7", fresh, fallback_plan, d_records, "status")
        selected_pending = dict(fresh, nodes=[SAVED])
        with self.assertRaisesRegex(ValueError, "omits an unresolved worker"):
          self.dauth._check_handoff_scope("7", selected_pending, fallback_plan, d_records, "status")
        ordinary = dict(fresh, replacement_mode=None)
        with self.assertRaisesRegex(ValueError, "original coordinator"):
          self.dauth._check_handoff_scope("7", ordinary, fallback_plan, d_records, "status")
        stale = dict(fresh, predecessor_pointer_signature=previous_pointer["EE_SIGN"])
        with self.assertRaisesRegex(ValueError, "previous publication changed"):
          self.dauth._require_stateless_fallback("7", stale, fallback_plan, d_records, "status", {})
        with patch.dict(self.state.secrets):
          # A current restore grant is essential even when earlier historical links were reclaimed.
          del self.state.secrets[REVISIONS, f"7|{fresh['previous_secret_revision']}"]
          with self.assertRaisesRegex(RuntimeError, "previous secret revision is unavailable"):
            self.dauth._prepare_deployment_secret_revisions("7", fresh, fallback_plan, {})

  def test_force_edit_custody_after_ordinary_retirements_end(self):
    """Prepare and publish a fresh Force edit after two signed ordinary timeouts.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Custody preserves missing stops and abandoned grants while the new revision publishes.

    Examples
    --------
    >>> case.test_force_edit_custody_after_ordinary_retirements_end()  # doctest: +SKIP
    """
    pointer, _, force, plan = self._scenario(linked=False)  # This is the live signed placement both edits targeted.
    earlier = Coordinator(self.state)
    earlier.configure(self.state, "earlier-update")
    self.registered.extend(("0xoriginal", "0xearlier-update"))  # Keep both earlier writers and the reviewer eligible.
    terminal = dict(job_id=7, app_id="app", owner="owner", network="test", kind="update", mutation=None,
                    previous_pipeline_cid=pointer["pipeline_cid"], previous_revision=1, previous_nodes=[SAVED],
                    nodes=[ALIAS], phase="completed", outcome="failed", recovery="blocked", blocked_phase="retiring_previous",
                    error={"code": BLOCKED_OPERATION_ENDED}, unconfirmed_nodes=[SAVED], sequence=7,
                    plan_cid=self.state.blobs.add_json({"previous_configs": plan["handoff_previous"]}))
    rows = []
    historical_grants = {}
    for writer, revision in ((self.old, 2), (earlier, 3)):
      prefix = hashlib.sha256(writer.address.encode()).hexdigest()[:16]
      row = dict(terminal, coordinator=writer.address, operation_id=f"{prefix}-ordinary", target_revision=revision)
      if writer is earlier:
        # A foreign coordinator records dispatch intents. The older writer's signed phase is sufficient without them.
        row.update(deploy_dispatched_nodes=[], restore_dispatched_nodes=[], predecessor_pointer_signature=pointer["EE_SIGN"])
      rows.append(self._save_row(writer, row))
      reference = row["operation_id"] + ":deploy"
      marker = dict(job_id="7", revision=reference)
      historical_grants[REVISIONS, f"7|{reference}|revoked"] = marker
      historical_grants[REVISIONS, f"7|{reference}"] = dict(marker, revoked=True)
    self.state.secrets.update(historical_grants)  # Both abandoned deploy revisions have been erased by their own writers.

    force.update(replacement_mode="force_edit_v1", target_revision=4)
    plan["configs"][TARGET]["DEEPLOY_SPECS"]["revision"] = 4
    force["plan_cid"] = self.state.blobs.add_json(plan)
    self._save_row(self.new, force)
    for blocker, message in (
      ({"phase": "retiring_previous"}, "unrelated deployment is still active"),
      ({"blocked_phase": "stopping_failed_rollout"}, "original coordinator"),
      ({"deploy_dispatched_nodes": [ALIAS]}, "original coordinator"),
      ({"restore_dispatched_nodes": [SAVED]}, "original coordinator"),
      ({"deploy_publication": pointer}, "original coordinator"),
      ({"previous_pipeline_cid": "different-predecessor"}, "original coordinator"),
      ({"mutation": "scale_up"}, "original coordinator"),
    ):
      with self.subTest(blocker=blocker), patch.dict(self.state.public):
        # The custodian reads the latest signed snapshot regardless of what the reviewer observed.
        self._save_row(earlier, {**rows[1], **blocker, "sequence": 8})
        with self.assertRaisesRegex(ValueError, message):
          self._custody("prepare", force)
        self.assertNotIn((REVISIONS, f"7|{force['operation_id']}:deploy"), self.state.secrets)
        self.assertEqual(self.state.public[POINTERS, "7"], pointer)

    # Both authentic retire-only attempts stay in the handoff scope through custody and publication.
    self.assertIs(self._custody("prepare", force)["stateless_fallback_confirmed"], True)
    review = dict(job_id=7, app_id="app", parent=None, pipeline_cid=pointer["pipeline_cid"], expected_revision=1)
    self.assertFalse(_JobRepairMixin._force_edit_requires_origin(
      self.new, review, "owner", self.state.blobs.get_json(pointer["pipeline_cid"]),
    ))
    new_pointer = self._publication(force, plan)
    self.assertEqual(self._custody("commit", force, pointer=new_pointer)["pipeline_cid"], new_pointer["pipeline_cid"])
    self.assertEqual(self.state.public[POINTERS, "7"], new_pointer)
    known = self.state.secrets[REVISIONS, "7|handoff_scope"]
    self.assertEqual({row["operation_id"]: known[row["operation_id"]] for row in rows},
                     {row["operation_id"]: row["coordinator"] for row in rows})
    self.assertEqual({key: self.state.secrets[key] for key in historical_grants}, historical_grants)
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs(rows)[SAVED]],
                     [row["operation_id"] for row in rows])
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([*rows, force])[SAVED]],
                     [row["operation_id"] for row in rows])  # A signed publication alone leaves execution unresolved.
    force.update(phase="completed", outcome="succeeded", sequence=force["sequence"] + 1)
    self._save_row(self.new, force)
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([*rows, force])[SAVED]],
                     [force["operation_id"]])  # Only the replacement's exact predecessor remains pending.
    unrelated = dict(rows[0], previous_pipeline_cid="another-deployment")
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([unrelated, rows[1], force])[SAVED]],
                     [unrelated["operation_id"], force["operation_id"]])  # Preserve an unrelated stop on the same worker.
    reference = pointer["operation_id"] + ":deploy"
    tracked_source = dict(rows[0], target_revision=force["target_revision"] + 1,
                          previous_secret_revision=reference, previous_operation_id=pointer["operation_id"])
    tracked_force = dict(force, previous_secret_revision=reference)  # Real Force admission retains the ref and leaves previous_operation_id empty.
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([tracked_force, tracked_source])[SAVED]],
                     [force["operation_id"]])  # The attempts may allocate their generations in either order.
    late = dict(tracked_source, late_handoff_stops=[SAVED])
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([tracked_force, late])[SAVED]],
                     [force["operation_id"]])  # A late historical receipt still leaves the Force-owned delete scope.
    mismatched_source = dict(tracked_source, previous_operation_id="different-expected-worker-operation")
    self.assertEqual([row["operation_id"] for row in outstanding_handoffs([tracked_force, mismatched_source])[SAVED]],
                     [force["operation_id"], mismatched_source["operation_id"]])

  def test_delete_waits_for_both_attempts_on_a_retained_force_worker(self):
    """Keep both signed STOP obligations when Force selected the existing worker.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Both receipt orderings preserve the active grant until the other exact STOP arrives.

    Examples
    --------
    >>> case.test_delete_waits_for_both_attempts_on_a_retained_force_worker()  # doctest: +SKIP
    """
    for target_stops_first in (True, False):
      with self.subTest(target_stops_first=target_stops_first):
        self.setUp()  # Use a fresh signed job and independent custody state for each ordering.
        self.test_delete_waits_for_expired_retirement_and_failed_force_target(
          retained_worker=True, target_stops_first=target_stops_first,
        )

  def test_delete_uses_the_retained_workers_exact_late_retirement(self):
    """Use worker proof for the displaced canonical attempt after Delete admission.

    Parameters
    ----------
    None

    Returns
    -------
    None
      The signed previous-attempt retirement and the failed deploy stop together release the job.

    Examples
    --------
    >>> case.test_delete_uses_the_retained_workers_exact_late_retirement()  # doctest: +SKIP
    """
    self.test_delete_waits_for_expired_retirement_and_failed_force_target(
      retained_worker=True, target_stops_first=True, historical_retirement=True,
    )

  def test_delete_binds_only_the_retained_workers_exact_earlier_retirement(self):
    """Keep the exact earlier receipt usable when its writer recorded it before Delete.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Confirms that another predecessor is excluded and the bound source still needs worker evidence.

    Examples
    --------
    >>> case.test_delete_binds_only_the_retained_workers_exact_earlier_retirement()  # doctest: +SKIP
    """
    self.test_delete_waits_for_expired_retirement_and_failed_force_target(
      retained_worker=True, target_stops_first=True, historical_retirement=True, retirement_before_admission=True,
    )

  def test_delete_waits_for_expired_retirement_and_failed_force_target(
      self, *, retained_worker=False, target_stops_first=False, historical_retirement=False, retirement_before_admission=False):
    """Require both canonical retirement and scoped failed Force shutdown.

    Parameters
    ----------
    retained_worker, target_stops_first, historical_retirement : bool, optional
      Reuse the canonical worker, select the confirmation order and use the exact earlier retirement receipt.
    retirement_before_admission : bool, optional
      Let the original coordinator record the exact worker receipt before Delete admits.

    Returns
    -------
    None
      The published job survives until both exact stops are confirmed.

    Examples
    --------
    >>> case.test_delete_waits_for_expired_retirement_and_failed_force_target()  # doctest: +SKIP
    """
    pointer, _, force, plan = self._scenario(linked=False)
    self.registered.append("0xoriginal")
    target = SAVED if retained_worker else TARGET
    if retained_worker:
      proposed = plan["configs"].pop(TARGET)
      proposed["DEEPLOY_SPECS"]["current_target_nodes"] = [target]
      plan["configs"][target] = proposed
      force.update(nodes=[target], instances={target: required_instances(proposed)},
                   replacement_licenses={target: force["replacement_licenses"][TARGET]})
    # Bind the ordinary and Force attempts to a published, credential-backed deployment.
    config = plan["handoff_previous"][SAVED]
    reference = pointer["operation_id"] + ":deploy"
    config["DEEPLOY_SPECS"]["secret_revision"] = reference
    pointer.update(pipeline_cid=self.state.blobs.add_json(config),
                   plan_cid=self.state.blobs.add_json(dict(configs={SAVED: config}, previous_configs={})))
    self.old.bc.sign(pointer)
    self.state.public[POINTERS, "7"] = copy.deepcopy(pointer)
    secrets = {"PLUGINS": [{"INSTANCES": [{"ENV": {"CF_TUNNEL_TOKEN": "fixture-original-secret"}}]}]}
    grant = dict(job_id="7", revision=reference, pipelines={SAVED: config}, job_secrets=secrets)
    self.state.secrets[REVISIONS, f"7|{reference}"] = grant
    bundle = dict(job_id="7", revision=reference, job_secrets=secrets, deployment_revision=pointer["revision"],
                  pipeline_cid=pointer["pipeline_cid"], operation_id=pointer["operation_id"],
                  coordinator=self.old.address, deleted=False)
    self.dauth.bc.sign(bundle)
    self.state.secrets[CURRENT, "7"] = bundle
    plan["stateless_prior_pointer"] = pointer
    force.update(previous_pipeline_cid=pointer["pipeline_cid"], previous_secret_revision=reference,
                 predecessor_pointer_signature=pointer["EE_SIGN"], plan_cid=self.state.blobs.add_json(plan))
    retired = dict(
      job_id=7, app_id="app", owner="owner", network="test", coordinator=self.old.address,
      operation_id=pointer["operation_id"].split("-")[0] + "-ordinary", target_revision=2,
      request_id="expired-ordinary", request_hash="fixture-retirement",
      kind="update", nodes=[ALIAS], previous_nodes=[SAVED], previous_revision=1,
      previous_secret_revision=reference, previous_operation_id=pointer["operation_id"],
      previous_pipeline_cid=pointer["pipeline_cid"], predecessor_pointer_signature=pointer["EE_SIGN"],
      previous_instances={SAVED: required_instances(plan["handoff_previous"][SAVED])},
      blocked_phase="retiring_previous", sequence=7, phase="completed", outcome="failed", recovery="blocked",
      unconfirmed_nodes=[SAVED], error={"code": BLOCKED_OPERATION_ENDED},
      plan_cid=self.state.blobs.add_json({"configs": {}, "previous_configs": plan["handoff_previous"]}),
    )
    self._save_row(self.old, retired)
    reference = retired["operation_id"] + ":deploy"
    self.state.secrets[REVISIONS, f"7|{reference}|revoked"] = dict(job_id="7", revision=reference)
    self.state.secrets[REVISIONS, f"7|{reference}"] = dict(job_id="7", revision=reference, revoked=True)
    force["replacement_mode"] = "force_edit_v1"
    self._save_row(self.new, force)
    self._custody("prepare", force)  # Keep the actual prepared grant for the target that may still run.
    force.update(phase="completed", outcome="failed", recovery="blocked", blocked_phase="stopping_failed_rollout",
                 error={"code": BLOCKED_OPERATION_ENDED}, unconfirmed_nodes=[target], dispatched_nodes=[target],
                 sequence=force["sequence"] + 1)
    self._save_row(self.new, force)
    if retirement_before_admission:
      report(self.state, retired, "retire", "stopped")
      receipt = self.state.public[NODE_OPERATIONS_HKEY, f"{SAVED}|retire"]
      receipt.update(job_id=7)
      Engine(SAVED).sign(receipt)
      self.assertTrue(self.old._record_late_handoff_stops(retired))
      unrelated = dict(retired, operation_id=retired["operation_id"] + "-other", previous_operation_id=force["operation_id"])
      self._save_row(self.old, unrelated)  # Its signed late confirmation was for a different predecessor.

    request = dict(job_id=7, request_id="delete-after-dead-force", expected_revision=1)
    with self.assertRaises(DeploymentConflictError):
      self.new._find_request_operation(request, "owner", "update")
    if not retirement_before_admission:
      self.new.netmon.epoch_manager = self.dauth.netmon.epoch_manager
      with self.assertRaises(DeploymentConflictError) as refused:
        _JobRepairMixin._stateless_replacement_proposal(self.new, 7, "owner", force_edit=True)
      self.assertIn("unconfirmed workers", str(refused.exception))
    self.assertTrue(all(row["phase"] == "completed" for row in self.new._operation_records(job_id=7).values()))
    accepted = self.new._admit_delete_operation(request, {"escrow_owner": "owner"})
    deletion = self.new._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
    self.new._advance_delete_operation(deletion)
    commands = {(node, metadata["operation_id"], metadata["action"]) for node, cmd in self.new.commands
                if (metadata := cmd.get("DEEPLOY_OPERATION"))}
    self.assertIn((target, force["operation_id"], "stop"), commands)
    if retirement_before_admission:
      self.assertEqual({binding["source_operation_id"] for binding in deletion["handoff_sources"][SAVED]},
                       {retired["operation_id"], force["operation_id"]})
      self.assertNotIn((SAVED, deletion["operation_id"], "retire"), commands)
      del self.state.public[NODE_OPERATIONS_HKEY, f"{SAVED}|retire"]  # The source snapshot cannot replace the worker receipt.
    else:
      self.assertIn((SAVED, deletion["operation_id"], "retire"), commands)
    first, first_attempt = (force, "deploy") if target_stops_first else (deletion, "retire")
    second, second_attempt = (deletion, "retire") if target_stops_first else (force, "deploy")
    report(self.state, first, first_attempt, "stopped")
    self.new._advance_delete_operation(deletion)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    active_key = REVISIONS, f"7|{pointer['operation_id']}:deploy"
    self.assertFalse(self.state.secrets[active_key].get("revoked", False))
    grant_key = REVISIONS, f"7|{force['operation_id']}:deploy"
    self.assertFalse(self.state.secrets[grant_key].get("revoked", False))
    revision = "target_revision" if second_attempt == "deploy" else "previous_revision"
    if historical_retirement:
      second = retired
      report(self.state, second, second_attempt, "stopped")
      receipt = self.state.public[NODE_OPERATIONS_HKEY, f"{SAVED}|retire"]
      receipt.update(job_id=7, operation_id=force["operation_id"])
      Engine(SAVED).sign(receipt)  # A signed receipt for a different operation cannot confirm retirement.
    else:
      report(self.state, dict(second, **{revision: second[revision] - 1}), second_attempt, "stopped")
    self.new._advance_delete_operation(deletion)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)  # Reject proof for a different revision or attempt.
    commands_before_confirmation = len(self.new.commands)
    report(self.state, second, second_attempt, "stopped")
    if historical_retirement:
      current_key = NODE_OPERATIONS_HKEY, f"{SAVED}|retire"
      receipt = self.state.public[current_key]
      receipt.update(job_id=7)
      Engine(SAVED).sign(receipt)  # The worker proves its signed retirement, using only fields on the wire.
      for change in (dict(revision=receipt["revision"] - 1), dict(job_id=8), dict(instances=[])):
        invalid = dict(receipt, **change)
        Engine(SAVED).sign(invalid)
        self.state.public[current_key] = invalid
        self.new._advance_delete_operation(deletion)
        self.assertEqual(self.state.public[POINTERS, "7"], pointer)
      self.state.public[current_key] = receipt
      with patch.dict(self.state.public):
        invalid = dict(retired, previous_operation_id=force["operation_id"], sequence=retired["sequence"] + 1)
        self._save_row(self.old, invalid)  # The source snapshot must still bind the expected canonical operation.
        self.new._advance_delete_operation(deletion)
        self.assertEqual(self.state.public[POINTERS, "7"], pointer)
      self.state.public[NODE_OPERATIONS_HKEY, f"{SAVED}|retire|earlier"] = receipt
      newer = dict(receipt, status="stopping", sequence=receipt["sequence"] + 1)
      Engine(SAVED).sign(newer)
      self.state.public[current_key] = newer  # The new signed observation supersedes the older stopped report.
      self.new._advance_delete_operation(deletion)
      self.assertEqual(self.state.public[POINTERS, "7"], pointer)
      verified = dict(receipt, sequence=newer["sequence"] + 1)
      Engine(SAVED).sign(verified)
      self.state.public[current_key] = verified
    self.new._advance_delete_operation(deletion)
    self.assertEqual(len(self.new.commands), commands_before_confirmation)  # The exact STOP already confirms the abandoned target.
    self.assertTrue(self.state.public[POINTERS, "7"]["deleted"])
    self.assertTrue(self.state.secrets[active_key]["revoked"])
    self.assertTrue(self.state.secrets[grant_key]["revoked"])
    self.assertEqual(self.state.public[OPERATIONS_HKEY, f"{retired['operation_id']}|{retired['sequence'] % 8}"], retired)
    self.assertEqual(self.state.public[OPERATIONS_HKEY, f"{force['operation_id']}|2"], force)

  def test_settings_after_fallback_still_allow_whole_job_delete(self):
    """Keep normal edit and delete available after a fallback settles every worker.

    Parameters
    ----------
    None

    Returns
    -------
    None
      A successful ordinary settings publication retains the accepted fallback history.

    Examples
    --------
    >>> case.test_settings_after_fallback_still_allow_whole_job_delete()  # doctest: +SKIP
    """
    _, _, first, plan = self._scenario(linked=False)
    config = plan["configs"].pop(TARGET)
    config["DEEPLOY_SPECS"]["current_target_nodes"] = [SAVED]
    plan["configs"][SAVED] = config
    first.update(nodes=[SAVED], instances={SAVED: first["instances"][TARGET]}, replacement_licenses={SAVED: [71, "license-owner"]},
                 plan_cid=self.state.blobs.add_json(plan))  # Reuse the exact historical worker and settle the previous placement.
    self._save_row(self.new, first)
    self._custody("prepare", first)
    pointer = self._publication(first, plan)
    self._custody("commit", first, pointer=pointer)
    first.update(phase="completed", outcome="succeeded", sequence=3)
    self._save_row(self.new, first)

    settings_writer = Coordinator(self.state)
    settings_writer.configure(self.state, "settings-writer")
    settings_writer.engine.web3_get_oracles = lambda: self.registered
    settings_writer.engine.web3_get_job_details = self.dauth.engine.web3_get_job_details
    self.registered.append("0xsettings-writer")
    authorization = {"escrow_owner": "owner"}
    departed_id = None
    for writer, policy in ((settings_writer, "always"), (self.new, "unless-stopped")):
      published = self.state.blobs.get_json(pointer["pipeline_cid"])
      config = copy.deepcopy(published)
      config["PLUGINS"][0]["INSTANCES"][0]["RESTART_POLICY"] = policy
      request = dict(job_id=7, expected_revision=pointer["revision"], request_id="ordinary-" + policy)
      self.assertIsNone(writer._find_request_operation(request, "owner", "update"))
      accepted = writer._admit_prepared_deployment(request, authorization, "app", {SAVED: config}, published, False)
      update = writer._operation_records(operation_id=accepted["operation_id"], own_only=True)[accepted["operation_id"]]
      report(self.state, update, "retire", "stopped")
      writer._advance_deployment_operation(update)
      report(self.state, update, "deploy", "ready")
      writer._advance_deployment_operation(update)
      writer._advance_deployment_operation(update)
      pointer = self.state.public[POINTERS, "7"]
      self.assertEqual((update["outcome"], pointer["operation_id"]), ("succeeded", update["operation_id"]))
      if writer is settings_writer:
        departed_id = update["operation_id"]
        # A corroborated newer settings row cannot disown the fallback or skip its earlier cleanup by getting the CID wrong.
        with patch.dict(self.state.public):
          changed = dict(update, previous_pipeline_cid="different-prior-cid", sequence=update["sequence"] + 1)
          self._save_row(writer, changed)
          delete = dict(job_id=7, request_id="wrong-cid-delete", expected_revision=pointer["revision"])
          with self.assertRaisesRegex(DeleteScopeUnavailable, "waiting for verified prior placement history"):
            self.new._admit_delete_operation(delete, authorization)
          self.assertEqual(self.state.public[POINTERS, "7"], pointer)
          self.assertEqual(self.new.commands, [])

    self.registered.remove("0xsettings-writer")  # The accepted exact intermediate settings row survives its signer.
    request = dict(job_id=7, request_id="authorized-delete", expected_revision=pointer["revision"])
    with patch.dict(self.state.public):
      for key in tuple(self.state.public):
        if key[0] == OPERATIONS_HKEY and key[1].split("|")[0] == departed_id:
          del self.state.public[key]  # Removing only the authenticated link leaves the required older scope unresolved.
      before = list(self.new.commands)
      with self.assertRaises(DeleteScopeUnavailable):
        self.new._admit_delete_operation(request, authorization)
      self.assertEqual(self.new.commands, before)
      self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    accepted = self.new._admit_delete_operation(request, authorization)
    deletion = self.new._operation_records(operation_id=accepted["operation_id"], own_only=True)[accepted["operation_id"]]
    self.assertEqual(deletion["previous_nodes"], [SAVED])
    self.new._advance_delete_operation(deletion)
    report(self.state, deletion, "retire", "stopped")
    self.new._advance_delete_operation(deletion)
    self.assertIs(self.state.public[POINTERS, "7"]["deleted"], True)

  def test_failed_force_delete_also_covers_a_successful_foreign_force(self):
    """Retire the live publication and every distinct attempt across Force writers.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Checks both a moved publication with an older unresolved worker and a retained publication after expired settings.

    Examples
    --------
    >>> case.test_failed_force_delete_also_covers_a_successful_foreign_force()  # doctest: +SKIP
    """
    for retained in (False, True):
      with self.subTest(retained=retained):
        self.setUp()  # Each publication has a separate signed history and grants.
        baseline, _, first, first_plan = self._scenario(linked=False)
        current = SAVED if retained else TARGET
        if retained:
          first_config = first_plan["configs"].pop(TARGET)
          first_config["DEEPLOY_SPECS"]["current_target_nodes"] = [current]
          first_plan["configs"][current] = first_config
          first.update(nodes=[current], instances={current: required_instances(first_config)},
                       replacement_licenses={current: first["replacement_licenses"][TARGET]})
        first.update(replacement_mode="force_edit_v1", plan_cid=self.state.blobs.add_json(first_plan))
        self._save_row(self.new, first)
        self._custody("prepare", first)
        pointer = self._publication(first, first_plan)
        self._custody("commit", first, pointer=pointer)
        first.update(phase="completed", outcome="succeeded", recovery="completed", sequence=3)
        self._save_row(self.new, first)

        later = Coordinator(self.state)
        later.configure(self.state, "later")
        later.engine.web3_get_oracles = lambda: self.registered
        later.engine.web3_get_job_details = self.dauth.engine.web3_get_job_details
        self.registered.append("0xlater")
        auth = {"escrow_owner": "owner"}
        saved = self.state.blobs.get_json(pointer["pipeline_cid"])
        revision = pointer["revision"]
        if retained:
          later.known = {current: [saved]}
          accepted = later._admit_prepared_deployment(
            dict(job_id=7, expected_revision=revision, request_id="expired-settings"), auth,
            "app", {current: saved}, saved, False,
          )
          settings = later._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
          later._advance_deployment_operation(settings)
          self.state.now = settings["deadline"] + STOP_GRACE_SECONDS
          later._advance_deployment_operation(settings)  # Its original shutdown remains unconfirmed.
          later._reconcile_coordinator_operations()
          self.assertEqual((settings["phase"], settings["outcome"]), ("completed", "failed"))
          self.assertEqual(self.state.public[POINTERS, "7"], pointer)
          revision = settings["target_revision"]

        failed_id = hashlib.sha256(later.bc.address.encode()).hexdigest()[:16] + "-failed-force"
        config = copy.deepcopy(saved)
        config["DEEPLOY_SPECS"].update(revision=revision + 1, secret_revision=failed_id + ":deploy", current_target_nodes=[NEXT])
        plan = dict(configs={NEXT: config}, previous_configs={}, handoff_previous={current: saved},
                    stateless_prior_pointer=pointer, stateless_prior_snapshot=first)
        reviewed = sorted({current, SAVED})
        failed = dict(first, operation_id=failed_id, coordinator=later.bc.address, sequence=1,
                      request_id="failed-force", target_revision=revision + 1, previous_revision=pointer["revision"],
                      previous_operation_id=first["operation_id"], previous_secret_revision=first["operation_id"] + ":deploy",
                      previous_pipeline_cid=pointer["pipeline_cid"], predecessor_pointer_signature=pointer["EE_SIGN"],
                      nodes=[NEXT], instances={NEXT: required_instances(config)}, replacement_licenses={NEXT: [71, "license-owner"]},
                      reviewed_previous_nodes=reviewed, unconfirmed_previous_nodes=reviewed, handoff_previous_nodes=[current],
                      plan_cid=self.state.blobs.add_json(plan), phase="stateless_fallback_v1_preparing", recovery=None,
                      outcome=None, dispatched_nodes=[], preparation_deadline=self.state.now + 1)
        failed.pop("replacement_publication")
        self._save_row(later, failed)
        self._custody("prepare", failed, signer=later)
        failed.update(phase="completed", outcome="failed", recovery="blocked", blocked_phase="stopping_failed_rollout",
                      error={"code": BLOCKED_OPERATION_ENDED}, unconfirmed_nodes=[NEXT], dispatched_nodes=[NEXT], sequence=2)
        self._save_row(later, failed)

        request = dict(job_id=7, request_id="delete-after-foreign-force", expected_revision=pointer["revision"])
        with patch.dict(self.state.blobs.data):
          later._deployment_plans.pop(first["plan_cid"], None)
          del self.state.blobs.data[first["plan_cid"]]  # An unverifiable inherited scope cannot authorize any dispatch.
          with self.assertRaises((DeleteScopeUnavailable, RuntimeError)):
            later._admit_delete_operation(request, auth)
        accepted = later._admit_delete_operation(request, auth)
        deletion = later._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
        later._advance_delete_operation(deletion)
        commands = {(node, metadata["action"]) for node, cmd in later.commands if (metadata := cmd.get("DEEPLOY_OPERATION"))}
        self.assertIn((NEXT, "stop"), commands)
        self.assertIn((current, "retire"), commands)  # Delete must reach the current app before the failed target replies.
        if not retained:
          self.assertIn((SAVED, "retire"), commands)  # A separate retirement for the earlier worker remains necessary.

        report(self.state, deletion, "retire", "stopped")
        later._advance_delete_operation(deletion)
        self.assertEqual(self.state.public[POINTERS, "7"], pointer)
        report(self.state, failed, "deploy", "stopped")
        if not retained:
          later._advance_delete_operation(deletion)  # The old worker's revision still needs its own exact receipt.
          self.assertEqual(self.state.public[POINTERS, "7"], pointer)
          prior = dict(deletion, previous_nodes=[SAVED], previous_revision=baseline["revision"])
          report(self.state, prior, "retire", "stopped")
        later._advance_delete_operation(deletion)
        self.assertIs(self.state.public[POINTERS, "7"]["deleted"], True)
        for operation in (first, failed):
          self.assertTrue(self.state.secrets[REVISIONS, f"7|{operation['operation_id']}:deploy"]["revoked"])

  def test_stateless_fallback_then_move_releases_whole_job(self):
    _, _, first, plan = self._scenario(linked=False)
    config = plan["configs"].pop(TARGET)
    config["DEEPLOY_SPECS"]["current_target_nodes"] = [SAVED]
    plan["configs"][SAVED] = config
    first.update(nodes=[SAVED], instances={SAVED: required_instances(config)},
                 replacement_licenses={SAVED: [71, "license-owner"]}, plan_cid=self.state.blobs.add_json(plan))
    self._save_row(self.new, first)
    self._custody("prepare", first)
    pointer = self._publication(first, plan)
    self._custody("commit", first, pointer=pointer)
    first.update(phase="completed", outcome="succeeded", sequence=3)
    self._save_row(self.new, first)
    marker = self.state.secrets[REVISIONS, "7|handoff_scope"]
    del marker[first["operation_id"]]  # A failed Force prepare on an earlier version could erase this exact entry.
    grant_key = REVISIONS, "7|" + first["operation_id"] + ":deploy"
    grant = self.state.secrets[grant_key]
    records = self.dauth.chainstore_hgetall(OPERATIONS_HKEY).values()
    successor = dict(first, previous_pipeline_cid=pointer["pipeline_cid"], stateless_fallback=False)
    for bad_marker, bad_grant, revoked in (({}, None, False),
                                          ({first["operation_id"]: self.old.bc.address}, grant, False),
                                          ({}, dict(grant, replacement_owner="another-owner"), False),
                                          ({}, grant, True)):
      with self.subTest(bad_marker=bad_marker, revoked=revoked), patch.dict(self.state.secrets):
        self.state.secrets[grant_key] = bad_grant
        if revoked:
          self.state.secrets[REVISIONS, grant_key[1] + "|revoked"] = {"job_id": "7", "revision": grant["revision"]}
        with self.assertRaises((RuntimeError, ValueError)):
          self.dauth._accepted_fallback_lineage("7", successor, {"canonical_record": pointer}, records, {}, bad_marker)
    saved = self.state.blobs.get_json(pointer["pipeline_cid"])
    self.new.known = {SAVED: [saved]}
    auth = {"escrow_owner": "owner"}
    desired = pipeline("fixture-moved-secret")
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = [TARGET]
    accepted = self.new._admit_prepared_deployment(
      dict(job_id=7, expected_revision=3, request_id="move-after-stateless"), auth, "app", {TARGET: desired}, saved, False,
    )
    moved = self.new._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
    self.new._advance_deployment_operation(moved)
    report(self.state, moved, "retire", "stopped")
    self.new._advance_deployment_operation(moved)
    report(self.state, moved, "deploy", "ready")
    self.new._advance_deployment_operation(moved)
    self.new._advance_deployment_operation(moved)
    self.assertEqual(moved["outcome"], "succeeded")
    request = dict(job_id=7, request_id="delete-after-stateless-move", expected_revision=moved["target_revision"])
    deploy_marker = REVISIONS, "7|" + first["operation_id"] + ":deploy|revoked"
    restore_grant = REVISIONS, "7|" + first["operation_id"] + ":restore"
    self.assertIn(deploy_marker, self.state.secrets)
    self.assertNotIn(restore_grant, self.state.secrets)
    with patch.dict(self.state.secrets):
      del self.state.secrets[deploy_marker]  # A staged deploy always needs explicit revocation evidence.
      with self.assertRaises(DeleteScopeUnavailable):
        self.new._admit_delete_operation(request, auth)
    with patch.dict(self.state.secrets, {restore_grant: {"revision": restore_grant[1].split("|", 1)[1]}}):
      with self.assertRaises(DeleteScopeUnavailable):
        self.new._admit_delete_operation(request, auth)
    deleted = self.new._admit_delete_operation(request, auth)
    deletion = self.new._operation_records(operation_id=deleted["operation_id"])[deleted["operation_id"]]
    self.assertEqual(deletion["previous_nodes"], [TARGET])
    self.new._advance_delete_operation(deletion)
    report(self.state, deletion, "retire", "stopped")
    self.new._advance_delete_operation(deletion)
    self.assertTrue(self.state.public[POINTERS, "7"]["deleted"])

  def test_failed_second_force_keeps_settings_predecessor_custody(self):
    _, _, first, plan = self._scenario(linked=False)
    config = plan["configs"].pop(TARGET)
    config["DEEPLOY_SPECS"]["current_target_nodes"] = [SAVED]
    plan["configs"][SAVED] = config
    first.update(nodes=[SAVED], instances={SAVED: required_instances(config)},
                 replacement_mode="force_edit_v1", replacement_licenses={SAVED: [71, "license-owner"]},
                 plan_cid=self.state.blobs.add_json(plan))
    self._save_row(self.new, first)
    self._custody("prepare", first)
    pointer = self._publication(first, plan)
    self._custody("commit", first, pointer=pointer)
    first.update(phase="completed", outcome="succeeded", sequence=3)
    self._save_row(self.new, first)
    previous = self.state.blobs.get_json(pointer["pipeline_cid"])
    self.new.known = {SAVED: [previous]}
    auth = {"escrow_owner": "owner"}
    settings = copy.deepcopy(previous)
    settings["PLUGINS"][0]["INSTANCES"][0]["RESTART_POLICY"] = "always"
    accepted = self.new._admit_prepared_deployment(
      dict(job_id=7, expected_revision=3, request_id="settings-after-force"), auth, "app", {SAVED: settings}, previous, False,
    )
    edit = self.new._operation_records(operation_id=accepted["operation_id"])[accepted["operation_id"]]
    self.new._advance_deployment_operation(edit)
    report(self.state, edit, "retire", "stopped")
    self.new._advance_deployment_operation(edit)
    report(self.state, edit, "deploy", "ready")
    self.new._advance_deployment_operation(edit)
    self.new._advance_deployment_operation(edit)
    self.assertEqual(edit["outcome"], "succeeded")
    pointer = self.state.public[POINTERS, "7"]
    previous = self.state.blobs.get_json(pointer["pipeline_cid"])
    self.new.known = {SAVED: [previous]}

    # The placement writer prepares a local Force edit which will never start.
    second_id = hashlib.sha256(self.new.bc.address.encode()).hexdigest()[:16] + "-second"
    next_config = copy.deepcopy(previous)
    next_config["DEEPLOY_SPECS"].update(revision=5, secret_revision=second_id + ":deploy", current_target_nodes=[NEXT])
    second_plan = dict(configs={NEXT: next_config}, previous_configs={}, handoff_previous={SAVED: previous})
    second = dict(first, operation_id=second_id, sequence=1, phase="stateless_v1_preparing",
                  request_id="force-again", target_revision=5, previous_pipeline_cid=pointer["pipeline_cid"],
                  previous_revision=4, previous_operation_id=edit["operation_id"],
                  previous_secret_revision=edit["operation_id"] + ":deploy", nodes=[NEXT],
                  instances={NEXT: required_instances(next_config)}, replacement_licenses={NEXT: [71, "license-owner"]},
                  plan_cid=self.state.blobs.add_json(second_plan), dispatched_nodes=[], preparation_deadline=self.state.now + 1)
    for field in ("replacement_publication", "outcome", "stateless_fallback", "predecessor_pointer_signature"):
      second.pop(field)
    self._save_row(self.new, second)
    self._custody("prepare", second)
    marker = self.state.secrets[REVISIONS, "7|handoff_scope"]
    self.assertEqual(marker.get(first["operation_id"]), self.new.bc.address)
    self.state.now = second["preparation_deadline"]
    second.update(phase="stateless_v1_cleaning_up_preparation", sequence=2)
    self._save_row(self.new, second)
    self._custody("revoke", second, active_attempt=None)
    second.update(phase="completed", outcome="failed", sequence=3)
    self._save_row(self.new, second)

    # Older prepares could already have erased this entry even though settings have revoked its original grant.
    marker.pop(first["operation_id"])
    revoked_key = REVISIONS, "7|" + first["operation_id"] + ":deploy|revoked"
    with patch.dict(self.state.secrets, {revoked_key: {"revision": "another-attempt"}}):
      # The altered revocation cannot restore the first Force marker through the valid settings row.
      prepare = dict(edit, previous_pipeline_cid=pointer["pipeline_cid"])
      records = self.dauth.chainstore_hgetall(OPERATIONS_HKEY).values()
      with self.assertRaises((ValueError, RuntimeError)):
        self.dauth._accepted_fallback_lineage("7", prepare, {"canonical_record": pointer}, records, {}, marker)
    desired = pipeline("fixture-moved-secret")
    desired["DEEPLOY_SPECS"]["current_target_nodes"] = [TARGET]
    accepted = self.new._admit_prepared_deployment(
      dict(job_id=7, expected_revision=4, request_id="move-after-failed-force"), auth, "app", {TARGET: desired}, previous, False,
    )
    self.assertIn(accepted["operation_id"], self.new._operation_records())
    self.assertEqual(self.state.secrets[REVISIONS, "7|handoff_scope"][first["operation_id"]], self.new.bc.address)

  def test_ordinary_delete_with_missing_settings_predecessor_uses_custody(self):
    """Keep a safe ordinary edit and delete usable after a replica loses an earlier settings row.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Custody confirms the ordinary job has no inherited fallback and completes its later delete.

    Examples
    --------
    >>> case.test_ordinary_delete_with_missing_settings_predecessor_uses_custody()  # doctest: +SKIP
    """
    pointer, _, _, _ = self._scenario(linked=False)  # Keep the ordinary publication and omit the prepared fallback attempt.
    self.registered.append("0xoriginal")
    writer, authorization = self.old, {"escrow_owner": "owner"}
    for edit in range(2):
      saved = self.state.blobs.get_json(pointer["pipeline_cid"])
      request = dict(job_id=7, expected_revision=saved["DEEPLOY_SPECS"]["revision"], request_id=f"ordinary-{edit}")
      continued = writer._admit_prepared_deployment(request, authorization, "app", {SAVED: saved}, saved, False)
      update = writer._operation_records(operation_id=continued["operation_id"], own_only=True)[continued["operation_id"]]
      report(self.state, update, "retire", "stopped")
      writer._advance_deployment_operation(update)
      report(self.state, update, "deploy", "ready")
      writer._advance_deployment_operation(update)
      writer._advance_deployment_operation(update)
      pointer = self.state.public[POINTERS, "7"]
      self.assertEqual(update["outcome"], "succeeded")
    preceding = update["previous_operation_id"]
    for key in tuple(self.state.public):
      if key[0] == OPERATIONS_HKEY and key[1].split("|")[0] == preceding:
        del self.state.public[key]  # The current settings publication and saved runtime are intact.
    self.assertIsNone(writer._find_request_operation(dict(job_id=7, request_id="later-edit"), "owner", "update"))
    request = dict(job_id=7, request_id="ordinary-delete", expected_revision=pointer["revision"])
    process = self.dauth.process_dauth_deployment_secrets_request

    def older_custody(body, requester, nonce):
      result = process(body, requester, nonce)
      result.pop("delete_history_confirmed", None)  # Released custody sends its ordinary preflight acknowledgement only.
      return result

    before = list(writer.commands)
    with patch.object(self.dauth, "process_dauth_deployment_secrets_request", side_effect=older_custody):
      with self.assertRaises(DeleteScopeUnavailable):
        writer._admit_delete_operation(request, authorization)
    self.assertEqual(writer.commands, before)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    self.state.secrets[REVISIONS, "7|unrelated:deploy"] = {"job_id": "7", "fixture": "unrelated grant"}
    accepted = writer._admit_delete_operation(request, authorization)
    deletion = writer._operation_records(operation_id=accepted["operation_id"], own_only=True)[accepted["operation_id"]]
    writer._advance_delete_operation(deletion)
    report(self.state, deletion, "retire", "stopped")
    writer._advance_delete_operation(deletion)
    self.assertIs(self.state.public[POINTERS, "7"]["deleted"], True)
    self.assertIn("fixture", self.state.secrets[REVISIONS, "7|unrelated:deploy"])

  def test_successive_fallback_then_delete_recovers_both_departed_writers(self):
    _, parent, first, first_plan = self._scenario()
    self._custody("prepare", first)
    first_pointer = self._publication(first, first_plan)
    self._custody("commit", first, pointer=first_pointer)
    first.update(phase="completed", outcome="succeeded", recovery="completed", sequence=3)
    self._save_row(self.new, first)

    third = Coordinator(self.state)
    third.configure(self.state, "third")
    third.engine.web3_get_oracles = lambda: self.registered
    third.engine.web3_get_job_details = self.dauth.engine.web3_get_job_details
    self.registered[:] = ["0xthird"]  # Both previous writers have departed.
    op_id = hashlib.sha256(third.bc.address.encode()).hexdigest()[:16] + "-second-fallback"
    revision = first_pointer["revision"] + 1
    target = pipeline(dAuth.DAUTH_SECRET_PLACEHOLDER, revision=revision)
    target["DEEPLOY_SPECS"].update(current_target_nodes=[NEXT], secret_revision=op_id + ":deploy")
    prior = first_plan["configs"][TARGET]
    plan = dict(configs={NEXT: target}, previous_configs={}, handoff_previous={TARGET: prior},
                stateless_prior_pointer=first_pointer, stateless_prior_snapshot=first)
    child = dict(
      operation_id=op_id, request_id="second-move", request_hash="second-approved-move",
      coordinator=third.bc.address, job_id=7, app_id=first["app_id"], owner=first["owner"], network=first["network"],
      phase="stateless_fallback_v1_preparing", kind="update", stateless_fallback=True, require_handoff_scope=True,
      mutation="stateless_replacement_v1", target_revision=revision, previous_revision=first_pointer["revision"],
      previous_pipeline_cid=first_pointer["pipeline_cid"], previous_secret_revision=first["operation_id"] + ":deploy",
      predecessor_pointer_signature=first_pointer["EE_SIGN"], plan_cid=self.state.blobs.add_json(plan),
      nodes=[NEXT], previous_nodes=[], previous_instances={}, instances={NEXT: required_instances(target)},
      replacement_licenses={NEXT: [71, "license-owner"]}, reviewed_previous_nodes=[TARGET, SAVED, ALIAS],
      handoff_previous_nodes=[TARGET], unconfirmed_previous_nodes=[TARGET, SAVED, ALIAS], dispatched_nodes=[],
      preparation_deadline=self.state.now + 30, sequence=1,
    )
    for (namespace, key) in tuple(self.state.public):
      if namespace == OPERATIONS_HKEY and key.split("|")[0] in (first["operation_id"], parent["operation_id"]):
        del self.state.public[namespace, key]  # The current signed plan is the only readable trail to A and B.
    omitted = dict(child, reviewed_previous_nodes=[TARGET, SAVED])
    third.bc.sign(omitted, add_data=True, use_digest=True)
    with self.assertRaisesRegex(ValueError, "omits an unresolved worker"):
      self._custody("prepare", omitted, signer=third)
    missing = dict(child, plan_cid=self.state.blobs.add_json(dict(plan, stateless_prior_snapshot=None)))
    third.bc.sign(missing, add_data=True, use_digest=True)
    with self.assertRaisesRegex(RuntimeError, "handoff history is pending"):
      self._custody("prepare", missing, signer=third)
    self._save_row(third, child)
    self.assertIs(self._custody("prepare", child, signer=third)["stateless_fallback_confirmed"], True)
    pointer = self._publication(child, plan, signer=third)
    self._custody("commit", child, signer=third, pointer=pointer)
    child.update(phase="completed", outcome="succeeded", recovery="completed", sequence=3)
    self._save_row(third, child)

    # Neither departed writer is enrolled or has a replica here. The exact published C plan recovers both.
    history = third._stateless_replacement_history(7, pointer["pipeline_cid"], "app", "owner")
    self.assertEqual({source: history[source] for source in (parent["operation_id"], first["operation_id"])},
                     {parent["operation_id"]: parent, first["operation_id"]: first})

    grants = ["7|" + row["operation_id"] + ":restore" for row in (parent, first)]
    for grant in grants:
      self.state.secrets[REVISIONS, grant] = {"job_id": "7", "fixture": "historical-grant"}
    accepted = third._admit_delete_operation({"job_id": 7, "request_id": "late-delete", "expected_revision": revision},
                                             {"escrow_owner": "owner"})
    deletion = third._operation_records(operation_id=accepted["operation_id"], own_only=True)[accepted["operation_id"]]
    self.assertEqual(set(deletion["previous_nodes"]), {SAVED, ALIAS, TARGET, NEXT})
    third._advance_delete_operation(deletion)
    metadata = {node: config["DEEPLOY_OPERATION"] for node, config in third.commands}
    self.assertEqual(set(metadata), {SAVED, ALIAS, TARGET, NEXT})
    report(self.state, deletion, "retire", "stopped")
    for node in metadata:
      receipt = self.state.public[NODE_OPERATIONS_HKEY, node + "|retire"]
      receipt["revision"] = metadata[node]["revision"]
      if node == SAVED:
        receipt["instances"][0]["instance_id"] = "different-instance"
      Engine(node).sign(receipt)
    third._advance_delete_operation(deletion)
    self.assertEqual(self.state.public[POINTERS, "7"], pointer)
    self.assertTrue(all("fixture" in self.state.secrets[REVISIONS, grant] for grant in grants))
    receipt = self.state.public[NODE_OPERATIONS_HKEY, SAVED + "|retire"]
    receipt["instances"][0]["instance_id"] = "worker"
    receipt["sequence"] += 1
    Engine(SAVED).sign(receipt)

    def lose_delete_reply(action, operation, **extra):
      # The real fixture custodian performs the delete, then the coordinator loses the response.
      reconcile(action, operation, **extra)
      raise DeploymentCustodyError("fixture lost custody reply")

    reconcile = third._deployment_secret_request
    with patch.object(third, "_deployment_secret_request", side_effect=lose_delete_reply):
      with self.assertRaisesRegex(DeploymentCustodyError, "lost custody reply"):
        third._advance_delete_operation(deletion)
    tombstone = self.state.public[POINTERS, "7"]
    self.assertIs(tombstone["deleted"], True)
    saved_delete = third._operation_records(operation_id=deletion["operation_id"], own_only=True)[deletion["operation_id"]]
    self.assertEqual(saved_delete["phase"], "retiring_previous")
    other_tombstone = dict(tombstone, operation_id=deletion["operation_id"] + "-different")
    third.bc.sign(other_tombstone)  # A signed tombstone for a different operation supplies no authority here.
    with patch.dict(self.state.public, {(POINTERS, "7"): other_tombstone}):
      with patch.object(third, "_deployment_secret_request") as custody:
        third._advance_delete_operation(copy.deepcopy(saved_delete))
        custody.assert_not_called()
    with patch.dict(self.state.public):
      self.state.public.pop((NODE_OPERATIONS_HKEY, SAVED + "|retire"))
      with patch.object(third, "_deployment_secret_request") as custody:
        third._advance_delete_operation(copy.deepcopy(saved_delete))
        custody.assert_not_called()  # Even the matching tombstone cannot replace an exact STOP.
    commands = list(third.commands)
    third._advance_delete_operation(saved_delete)  # Restart reconciliation uses the retained exact STOP evidence.
    self.assertEqual((saved_delete["phase"], saved_delete["outcome"]), ("completed", "succeeded"))
    self.assertEqual(third.commands, commands)
    self.assertEqual(self.state.public[POINTERS, "7"], tombstone)
    self.assertTrue(all(self.state.secrets[REVISIONS, grant]["revoked"] for grant in grants))
