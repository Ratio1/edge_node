"""Exercise R1DB fencing and verified recovery without a live provider."""

import base64
import copy
import hashlib
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from extensions.business.deeploy.r1db_tunnel_rotation import (
  R1DB_TUNNEL_FINGERPRINTS, R1DB_TUNNEL_ROTATION, R1DB_TUNNEL_ROTATIONS, R1DB_TUNNELS_DISCONNECTED,
  require_r1db_fence_coverage, rotate_r1db_tunnels,
)
from extensions.business.deeploy.tests.lifecycle_custody_support import Coordinator, Custodian, State
from extensions.business.deeploy.tests.test_same_host_repair_custody import connector


ACCOUNT = "a" * 32
SLOT = "00000000-0000-0000-0000-000000000001"
PEER = "00000000-0000-0000-0000-000000000002"


class ProviderFixture:
  def __init__(self):
    self.secrets = {SLOT: "a", PEER: "x"}
    self.connections = {SLOT: True, PEER: True}
    self.writes = []
    self.lose_patch = True

  @staticmethod
  def response(result=None):
    return SimpleNamespace(status_code=200, json=lambda: dict(success=True, result=result))

  def get(self, url, **kwargs):
    bare, _, endpoint = url.removesuffix("/token").rpartition("/")
    if bare != f"https://provider.invalid/client/v4/accounts/{ACCOUNT}/cfd_tunnel":
      raise ValueError("unexpected provider scope")
    if url.endswith("/token"):
      return self.response(connector(self.secrets[endpoint], ACCOUNT, endpoint))
    suffix = endpoint[-1]
    return self.response(dict(id=endpoint, name=f"cockroachdb-internal-{suffix}", config_src="local", metadata={
      "creator": "ratio1", "type": "tcp", "alias": f"draft-42-n{suffix}", "dns_name": f"slot-{suffix}.invalid",
    }))

  def patch(self, url, json, **kwargs):
    provider_id = url.rsplit("/", 1)[-1]
    if "tunnel_secret" in json:
      self.secrets[provider_id] = base64.b64decode(json["tunnel_secret"]).decode()[0]
      self.writes.append((provider_id, "secret", json["tunnel_secret"]))
      if self.lose_patch:
        self.lose_patch = False
        raise TimeoutError("synthetic response lost after write")
    else:
      self.writes.append((provider_id, "metadata"))
    return self.response()

  def delete(self, url, **kwargs):
    provider_id = url.removesuffix("/connections").rsplit("/", 1)[-1]
    self.connections[provider_id] = False
    self.writes.append((provider_id, "connections"))
    return self.response()


class R1DBTunnelRotationTests(unittest.TestCase):
  def setUp(self):
    self.provider = ProviderFixture()
    self.moves = {SLOT: dict(index=1, node="B", alias="draft-42-n1", hostname="slot-1.invalid")}
    self.secrets = {SLOT: base64.b64encode(b"b" * 32).decode()}
    self.previous = {SLOT: [hashlib.sha256(b"a" * 32).hexdigest()]}

  def rotate(self, disconnected=False):
    """Run the current cutover against a synthetic provider state.

    Parameters
    ----------
    disconnected : bool
      Enable read-only recovery following a confirmed disconnection.

    Returns
    -------
    dict
      The provider tokens for the moved allocation.

    Examples
    --------
    >>> self.rotate(disconnected=True)  # doctest: +SKIP
    """
    return rotate_r1db_tunnels(self.provider, "https://provider.invalid", (ACCOUNT, "fixture-only"),
                              self.moves, self.secrets, self.previous, disconnected=disconnected)

  def test_lost_rotation_reply_reuses_the_seed_and_fences_only_moved_slot(self):
    with self.assertRaises(RuntimeError):
      self.rotate()
    self.assertTrue(self.provider.connections[SLOT])  # Rotating the secret does not evict an active connector.
    self.assertEqual(self.provider.secrets[SLOT], "b")
    self.assertEqual(self.rotate(), {SLOT: connector("b", ACCOUNT, SLOT)})
    self.assertFalse(self.provider.connections[SLOT])
    self.assertTrue(self.provider.connections[PEER])
    self.assertEqual(self.provider.secrets[PEER], "x")
    self.assertEqual(self.provider.writes, [(SLOT, "secret", self.secrets[SLOT]), (SLOT, "secret", self.secrets[SLOT]),
                                            (SLOT, "metadata"), (SLOT, "connections")])
    writes = list(self.provider.writes)
    self.provider.connections[SLOT] = True  # A newly started connector must survive read-only recovery.
    self.assertEqual(self.rotate(disconnected=True), {SLOT: connector("b", ACCOUNT, SLOT)})
    self.assertEqual(self.provider.writes, writes)
    self.assertTrue(self.provider.connections[SLOT])

  def test_wrong_credential_for_second_slot_prevents_all_provider_writes(self):
    self.moves[PEER] = dict(index=2, node="C", alias="draft-42-n2", hostname="slot-2.invalid")
    self.secrets[PEER] = base64.b64encode(b"y" * 32).decode()
    self.previous[PEER] = [hashlib.sha256(b"q" * 32).hexdigest()]
    with self.assertRaisesRegex(ValueError, "differs from the saved R1DB slot"):
      self.rotate()
    self.assertFalse(self.provider.writes)

  def test_fresh_recovery_requires_an_authenticated_failed_cutover_and_erased_grant(self):
    state = State()
    coordinator, custodian = Coordinator(state), Custodian(state)
    prefix = hashlib.sha256(b"oracle").hexdigest()[:16]
    revision = f"{prefix}-first:deploy"
    previous_scope = dict(job_id=7, app_id="db", network="test", owner="owner", previous_pipeline_cid="prior",
                          previous_revision=3, previous_secret_revision="prior-deploy", coordinator="oracle")
    earlier = dict(previous_scope, operation_id=f"{prefix}-first", target_revision=4, sequence=2,
                   phase="completed", outcome="failed", replacement_mode="force_edit_v1")
    digest = hashlib.sha256(b"b" * 32).hexdigest()
    earlier.update({R1DB_TUNNEL_ROTATION: True, R1DB_TUNNELS_DISCONNECTED: True, R1DB_TUNNEL_FINGERPRINTS: {SLOT: digest}})
    earlier["plan_cid"] = state.blobs.add_json({R1DB_TUNNEL_ROTATIONS: self.moves})
    coordinator.bc.sign(earlier)
    state.public["DEEPLOY_OPERATIONS", earlier["operation_id"]] = earlier
    new = dict(previous_scope, target_revision=5)
    moves = copy.deepcopy(self.moves)
    moves[SLOT]["node"] = "C"
    with self.assertRaisesRegex(RuntimeError, "not been verifiably revoked and erased"):
      custodian._failed_r1db_tunnel_fences(new, moves)
    with self.assertRaisesRegex(ValueError, r"fenced R1DB cluster slot\(s\) 1"):
      custodian._failed_r1db_tunnel_fences(new, moves, {})  # Ordinary and same-slot edits cannot cover this fence.
    with self.assertRaisesRegex(ValueError, r"fenced R1DB cluster slot\(s\) 1"):
      require_r1db_fence_coverage({SLOT: (earlier, digest)}, {PEER: {}}, moves)
    marker = dict(job_id="7", revision=revision)
    state.secrets["DAUTH_JOB_SECRET_REVISIONS", "7|" + revision + "|revoked"] = marker
    state.secrets["DAUTH_JOB_SECRET_REVISIONS", "7|" + revision] = dict(marker, revoked=True)
    self.assertEqual(custodian._failed_r1db_tunnel_fences(new, moves), {SLOT: digest})
    self.assertEqual(custodian._failed_r1db_tunnel_fences(new, moves, moves), {SLOT: digest})
    self.assertEqual(custodian._failed_r1db_tunnel_fences(dict(new, previous_pipeline_cid="other"), moves), {})
    earlier[R1DB_TUNNEL_FINGERPRINTS] = {SLOT: "0" * 64}  # An edited receipt no longer verifies.
    self.assertEqual(custodian._failed_r1db_tunnel_fences(new, moves), {})

  def test_inflight_provider_yields_to_another_deployment(self):
    state = State()
    coordinator = Coordinator(state)
    coordinator.requests = self.provider
    coordinator.cfg_base_cloudflare_url = "https://provider.invalid"
    rotating = dict(operation_id="move", phase="accepted", updated_at=state.now)
    ordinary = dict(operation_id="ordinary", phase="accepted", updated_at=state.now)
    coordinator._operation_records = lambda **kwargs: {"move": rotating, "ordinary": ordinary}
    started, release = threading.Event(), threading.Event()
    advanced = []

    def held_provider(*args, **kwargs):
      started.set()
      if not release.wait(5):
        raise TimeoutError("synthetic provider release did not arrive")
      return {SLOT: connector("b", ACCOUNT, SLOT)}

    def advance(operation):
      if operation["operation_id"] == "move":
        self.assertFalse(coordinator._finish_r1db_tunnel_rotation(operation, {}))
      else:
        advanced.append(operation["operation_id"])

    coordinator._advance_deployment_operation = advance
    with patch("extensions.business.deeploy.deployment_operations.rotate_r1db_tunnels", side_effect=held_provider) as handler:
      coordinator._start_r1db_provider_attempt(rotating, {R1DB_TUNNEL_ROTATIONS: self.moves}, (ACCOUNT, "fixture"), {})
      _, future, thread = coordinator._r1db_provider_attempt
      try:
        self.assertTrue(started.wait(2))
        coordinator._reconcile_coordinator_operations()
        self.assertEqual(advanced, ["ordinary"])
        self.assertFalse(future.done())
        self.assertEqual(handler.call_count, 1)  # No second provider attempt runs while the first is held.
      finally:
        release.set()
        thread.join(2)
      self.assertEqual(future.result(timeout=2), (ACCOUNT, {SLOT: connector("b", ACCOUNT, SLOT)}))
