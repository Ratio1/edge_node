"""Exercise the saved R1DB placement and protected paths used by Force edit."""

import copy
import unittest

from extensions.business.deeploy.deeploy_mixin import (
  COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS,
  COCKROACHDB_CERT_ENV_KEYS,
  DEEPLOY_DAUTH_SECRET_PLACEHOLDER as HIDDEN,
)
from extensions.business.deeploy.tests.support import make_deeploy_plugin


class ForceEditCockroachDBTests(unittest.TestCase):
  def setUp(self):
    self.api = make_deeploy_plugin()
    self.old = ["worker-a", "worker-b", "worker-c"]
    self.targets = ["worker-a", "worker-new", "worker-c"]
    self.env = {"CRDB_DATABASE": "appdb", "CRDB_USER": "fixture", "CRDB_PASSWORD": "fixture-only"}
    self.volume = {"store": {"SIZE": "1G", "MOUNTING_POINT": "/cockroach/cockroach-data"}}
    self.allocation = {"service": "cockroachdb", "nodeOrder": self.old, "clientTunnel": {"url": "ct.invalid:26257"},
                       "internalTunnels": [dict(index=index, nodeAddress=node, originHostname=f"db-{index}.invalid")
                                           for index, node in enumerate(self.old, 1)]}
    slot_keys = ("CF_TUNNEL_TOKEN", *COCKROACHDB_CERT_ENV_KEYS)
    overlays = {node: {"ENV": {key: f"synthetic-{index}-{key}" for key in slot_keys}}
                for index, node in enumerate(self.old, 1)}
    overlays[self.old[0]]["ENV"].update({key: f"synthetic-bootstrap-{key}" for key in COCKROACHDB_BOOTSTRAP_CERT_ENV_KEYS})
    source = dict(IMAGE="ghcr.io/ratio1/r1db:main", INSTANCE_ID="db", ENV=self.env, FIXED_SIZE_VOLUMES=self.volume,
                  PER_NODE_CONFIG={"byNode": overlays, "byIndex": {"1": {"ENV": {"CUSTOM": "donor-local"}}}},
                  SECRET_PATHS=[["PER_NODE_CONFIG", "byIndex", "1", "ENV", "CUSTOM"]])
    pipeline = {"PLUGINS": [{"SIGNATURE": "CONTAINER_APP_RUNNER", "INSTANCES": [source]}], "DEEPLOY_SPECS": {
      "current_target_nodes": self.old, "job_config": {"pipeline_params": {"deeploy_cockroachdb": self.allocation}},
    }}
    self.prior, self.fragments = self.api._extract_and_redact_deeploy_dauth_secrets(pipeline)

  def inputs(self):
    """Return a fresh signed-request-shaped managed service config.

    Parameters
    ----------
    None

    Returns
    -------
    dict
      A synthetic editor request with an inherited SQL password.

    Examples
    --------
    >>> self.inputs()  # doctest: +SKIP
    """
    return {"pipeline_params": {"deeploy_cockroachdb": copy.deepcopy(self.allocation)}, "plugins": [{
      "plugin_signature": "CONTAINER_APP_RUNNER", "instance_id": "db", "IMAGE": "ghcr.io/ratio1/r1db:main",
      "ENV": {"CRDB_PASSWORD": HIDDEN},
    }]}

  def test_managed_slots_inherit_only_their_saved_credentials(self):
    """Verify replacement routes and masks against the original custody record.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Asserts protected fields use their exact cluster slot, including the bootstrap scope.

    Examples
    --------
    >>> self.test_managed_slots_inherit_only_their_saved_credentials()  # doctest: +SKIP
    """
    inputs = self.inputs()
    self.api._prepare_force_edit_service(inputs, self.prior, self.targets)
    allocation = inputs["pipeline_params"]["deeploy_cockroachdb"]
    self.assertEqual(allocation["nodeOrder"], self.targets)
    self.assertEqual(allocation["clientTunnel"], self.allocation["clientTunnel"])
    self.assertEqual([row["nodeAddress"] for row in allocation["internalTunnels"]], self.targets)
    instance = inputs["plugins"][0]
    self.assertEqual(instance["FIXED_SIZE_VOLUMES"], self.volume)
    self.assertEqual(instance["PER_NODE_CONFIG"]["byNode"][self.targets[1]]["ENV"]["CRDB_NODE_KEY"], HIDDEN)
    runtime = copy.deepcopy(self.prior)
    runtime["DEEPLOY_SPECS"]["current_target_nodes"] = self.targets
    runtime["PLUGINS"][0]["INSTANCES"][0] = dict(instance, INSTANCE_ID="db")
    slots = {node: (self.old[index], index) for index, node in enumerate(self.targets)}
    args = dict(prior_bundle={"job_secrets": self.fragments}, prior_pipeline=self.prior,
                force_edit=True, cockroach_slots=slots)
    bundle = self.api._build_complete_dauth_job_secret_bundle(1, runtime, {}, **args)
    managed = bundle["job_secrets"]["PLUGINS"][0]["INSTANCES"][0]
    by_node = managed["PER_NODE_CONFIG"]["byNode"]
    self.assertEqual(by_node[self.targets[1]]["ENV"]["CRDB_NODE_KEY"], "synthetic-2-CRDB_NODE_KEY")
    self.assertEqual(by_node[self.targets[1]]["ENV"]["CF_TUNNEL_TOKEN"], "synthetic-2-CF_TUNNEL_TOKEN")
    self.assertNotIn("CRDB_CLIENT_ROOT_KEY", by_node[self.targets[1]]["ENV"])
    self.assertIn("CRDB_CLIENT_ROOT_KEY", by_node[self.targets[0]]["ENV"])
    self.assertNotIn(self.old[1], by_node)
    self.assertEqual(managed["ENV"]["CRDB_PASSWORD"], self.env["CRDB_PASSWORD"])
    overlays = runtime["PLUGINS"][0]["INSTANCES"][0]["PER_NODE_CONFIG"]
    overlays["byIndex"] = {"1": {"ENV": {"CUSTOM": HIDDEN}}}  # This is not a cluster-managed path.
    with self.assertRaisesRegex(ValueError, "byIndex/1/ENV/CUSTOM"):
      self.api._build_complete_dauth_job_secret_bundle(1, runtime, {}, **args)

  def test_force_edit_refuses_reordering_or_substituting_a_tunnel(self):
    """Check retained slot order and tunnel identity before staging custody.

    Parameters
    ----------
    None

    Returns
    -------
    None
      Asserts normal edits and Force edit validate the intended placement changes.

    Examples
    --------
    >>> self.test_force_edit_refuses_reordering_or_substituting_a_tunnel()  # doctest: +SKIP
    """
    with self.assertRaisesRegex(ValueError, "Retained R1DB workers"):
      self.api._prepare_force_edit_service(self.inputs(), self.prior, [self.old[2], "worker-new", self.old[0]])
    tampered = self.inputs()
    tampered["pipeline_params"]["deeploy_cockroachdb"]["internalTunnels"][1]["originHostname"] = "other-cluster.invalid"
    with self.assertRaisesRegex(ValueError, "keep the saved R1DB tunnel"):
      self.api._prepare_force_edit_service(tampered, self.prior, self.targets)
    self.assertTrue(self.api._validate_cockroachdb_target_change(self.old, self.old, self.inputs()))
    with self.assertRaisesRegex(ValueError, "node replacement or reordering"):
      self.api._validate_cockroachdb_target_change(self.old, self.targets, self.inputs())
