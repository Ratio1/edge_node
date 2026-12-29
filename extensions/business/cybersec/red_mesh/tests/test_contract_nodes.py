"""RM-127: the nodes are part of the tenant contract. They are planned before it is generated, the
generated pack is bound to them, a signed contract locks them, activation assigns them all or
refuses, and after activation they stay fixed. Real plugin endpoints, service and adapters."""
import json
from datetime import datetime, timezone
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied

from .contract_fixture import install_contract
from .test_tenant_contracts import _ContractSetCase
from .test_tenant_draft_setup import _SetupCase
from .test_tenant_drafts import SCHEDULE_PDF, ok, refused, snapshot_of

SHARED_A = {"node_address": "Node-A", "mode": "shared"}
PRIVATE_B = {"node_address": "Node-B", "mode": "private"}
PLAN = [SHARED_A, PRIVATE_B]


class _ContractNodesCase(_SetupCase):
  def missing(self, draft_id):
    return ok(self, self.plugin.get_tenant_draft(self.actor, draft_id))["completeness"]["missing"]

  def generate_for(self, draft_id, plan=None, **kwargs):
    plan = self.stored(draft_id)["nodes"] if plan is None else plan
    return self.generate(draft_id, snapshot=snapshot_of(plan), **kwargs)

  def node_rows(self, tenant_id):
    return sorted((row["node_address"], row["mode"], row["active"])
                  for row in self.repo.list_node_assignments(tenant_id))

  def prepared(self, plan=PLAN, domain_id="acme"):
    """A ready draft for `plan`, prepared: (draft_id, request_id, tenant_id), the tenant inactive."""
    draft_id = self.ready_without_admin(display_name=domain_id, domain_id=domain_id, nodes=plan)
    request_id = str(uuid4())
    tenant_id = ok(self, self.activate(draft_id, request_id))["tenantId"]
    return draft_id, request_id, tenant_id


class TestNodesBeforeTheContract(_ContractNodesCase):
  def test_a_draft_without_nodes_lists_the_gap_and_cannot_generate(self):
    draft_id = self.create()["draft_id"]
    self.assertIn("field:nodes", self.missing(draft_id))
    writes, puts = len(self.store.writes), len(self.documents.puts)
    result = self.generate_for(draft_id, plan=[])
    refused(self, result, 409, "draft_incomplete")
    self.assertEqual(result["missing"], ["field:nodes"])
    self.assertEqual((len(self.store.writes), len(self.documents.puts)), (writes, puts))
    ok(self, self.plan(draft_id, PLAN))
    self.assertNotIn("field:nodes", self.missing(draft_id))

  def test_the_generated_block_records_the_plan_the_snapshot_printed(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, [PRIVATE_B, SHARED_A]))
    generated = ok(self, self.generate_for(draft_id))["items"]["contract"]["generated"]
    # The draft's shape and order (sorted by address); names and IPs stay in the snapshot.
    self.assertEqual(generated["nodes"], PLAN)
    self.assertEqual(self.stored(draft_id)["items"]["contract"]["generated"]["nodes"], PLAN)
    self.assertNotIn("item:contract_stale", self.missing(draft_id))

  def test_a_snapshot_of_other_nodes_is_refused_before_anything_is_stored(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    puts = len(self.documents.puts)
    for label, plan in {"missing": [], "fewer": [SHARED_A], "other mode": [SHARED_A, {**PRIVATE_B, "mode": "shared"}],
                        "other order": [PRIVATE_B, SHARED_A]}.items():
      with self.subTest(label):
        refused(self, self.generate_for(draft_id, plan=plan), 409, "draft_changed")
    for label, nodes in {"null": None, "not a list": "Node-A", "no address": [{"mode": "shared"}],
                         "bad mode": [{"nodeAddress": "Node-A", "mode": "exclusive"}], "not an object": ["Node-A"]}.items():
      with self.subTest(label):
        refused(self, self.generate(draft_id, snapshot=json.dumps({"nodes": nodes})), 400, "invalid_request")
    self.assertEqual(len(self.documents.puts), puts)
    self.assertIsNone(self.stored(draft_id)["items"]["contract"]["generated"])

  def test_a_plan_changed_between_authorize_and_attach_is_refused_and_the_file_discarded(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    call = self.plugin._call_tenant_administration

    def replan_before_attach(operation, actor, **kwargs):
      if operation == "attach_generated_document":
        ok(self, self.plan(draft_id, [SHARED_A]))
      return call(operation, actor, **kwargs)
    self.plugin._call_tenant_administration = replan_before_attach
    refused(self, self.generate_for(draft_id), 409, "draft_changed")
    self.assertEqual((len(self.documents.puts), self.documents.deleted), (1, ["doc-1"]))
    self.assertIsNone(self.stored(draft_id)["items"]["contract"]["generated"])

  def test_an_engagement_pack_is_generated_without_nodes(self):
    draft_id = self.create()["draft_id"]
    child = self.child(draft_id)["engagement_draft_id"]
    generated = self.generate_pack(child)
    self.assertNotIn("nodes", generated)


class TestStaleAndLocked(_ContractNodesCase):
  def test_a_plan_changed_after_generation_makes_the_contract_stale_until_regenerated(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    ok(self, self.generate_for(draft_id))
    ok(self, self.plan(draft_id, [SHARED_A]))
    self.assertIn("item:contract_stale", self.missing(draft_id))
    # In any state: awaiting signature too.
    ok(self, self.update(draft_id, {"items": {"contract": {"state": "awaiting_signature"}}}))
    self.assertIn("item:contract_stale", self.missing(draft_id))
    ok(self, self.generate_for(draft_id, raw=SCHEDULE_PDF))
    self.assertNotIn("item:contract_stale", self.missing(draft_id))

  def test_a_signed_copy_without_a_generated_pack_or_from_before_rm127_is_stale(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    ok(self, self.upload(draft_id))
    self.assertIn("item:contract_stale", self.missing(draft_id))
    # A block written before RM-127 has no `nodes`: it printed none.
    ok(self, self.update(draft_id, {"items": {"contract": {"state": "missing"}}}))
    generated = ok(self, self.generate_for(draft_id))["items"]["contract"]["generated"]
    row = self.stored(draft_id)
    row["items"]["contract"]["generated"] = {key: value for key, value in generated.items() if key != "nodes"}
    self.repo.put("tenant_draft", draft_id, record=row)
    self.assertIn("item:contract_stale", self.missing(draft_id))

  def test_a_signed_contract_locks_the_plan(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    ok(self, self.generate_for(draft_id))
    ok(self, self.upload(draft_id))
    writes = len(self.store.writes)
    refused(self, self.plan(draft_id, [SHARED_A]), 409, "nodes_locked")
    # Dropping the copy in the same update does not unlock it.
    refused(self, self.update(draft_id, {"nodes": [SHARED_A], "items": {"contract": {"state": "missing"}}}),
            409, "nodes_locked")
    self.assertEqual(len(self.store.writes), writes)
    # The same plan, and other fields, still save.
    ok(self, self.plan(draft_id, list(PLAN)))
    ok(self, self.update(draft_id, {"display_name": "Renamed"}))
    # Dropped first, the plan changes and the contract is stale.
    ok(self, self.update(draft_id, {"items": {"contract": {"state": "missing"}}}))
    ok(self, self.plan(draft_id, [SHARED_A]))
    self.assertIn("item:contract_stale", self.missing(draft_id))

  def test_a_term_changed_after_generation_makes_the_contract_stale_until_regenerated(self):
    draft_id = self.create()["draft_id"]
    term = lambda **dates: self.update(draft_id, {"items": {"contract": dates}})
    ok(self, self.plan(draft_id, PLAN))
    ok(self, term(effective_from="2026-10-01", effective_until="2027-12-31"))
    generated = ok(self, self.generate_for(draft_id))["items"]["contract"]["generated"]
    self.assertEqual(generated["term"], {"effective_from": "2026-10-01", "effective_until": "2027-12-31"})
    for dates in ({"effective_from": "2026-10-02"}, {"effective_until": None}):
      with self.subTest(dates):
        ok(self, term(**dates))
        self.assertIn("item:contract_stale", self.missing(draft_id))
        ok(self, term(effective_from="2026-10-01", effective_until="2027-12-31"))
        self.assertNotIn("item:contract_stale", self.missing(draft_id))
    # The signed old pack is accepted as a file, and activation still asks for a new pack.
    ok(self, term(effective_until="2028-12-31"))
    ok(self, self.upload(draft_id))
    result = self.activate(draft_id, str(uuid4()))
    refused(self, result, 409, "draft_incomplete")
    self.assertIn("item:contract_stale", result["missing"])
    # Another item's dates are not printed in the pack.
    ok(self, term(state="missing"))
    ok(self, self.generate_for(draft_id, raw=SCHEDULE_PDF))
    ok(self, self.update(draft_id, {"items": {"data_handling": {"effective_from": "2026-11-01"}}}))
    self.assertNotIn("item:contract_stale", self.missing(draft_id))

  def test_a_signed_contract_locks_its_term(self):
    draft_id = self.ready_without_admin()
    writes = len(self.store.writes)
    refused(self, self.update(draft_id, {"items": {"contract": {"effective_until": "2028-12-31"}}}), 409, "term_locked")
    # Dropping the copy in the same update does not unlock it.
    refused(self, self.update(draft_id, {"items": {"contract": {"state": "missing", "effective_from": "2026-10-02"}}}),
            409, "term_locked")
    self.assertEqual(len(self.store.writes), writes)
    # The same dates, and another item's, still save.
    ok(self, self.update(draft_id, {"items": {"contract": {"effective_from": "2026-10-01"},
                                              "data_handling": {"effective_from": "2026-11-01"}}}))

  def test_a_pack_from_before_its_term_was_recorded_is_not_stale(self):
    draft_id = self.ready_without_admin()
    row = self.stored(draft_id)
    del row["items"]["contract"]["generated"]["term"]
    self.repo.put("tenant_draft", draft_id, record=row)
    self.assertNotIn("item:contract_stale", self.missing(draft_id))
    ok(self, self.activate(draft_id, str(uuid4())))

  def test_a_changed_term_makes_a_pack_without_a_recorded_term_stale_until_it_is_set_back(self):
    draft_id = self.create()["draft_id"]
    term = lambda **dates: self.update(draft_id, {"items": {"contract": dates}})
    ok(self, self.plan(draft_id, PLAN))
    ok(self, term(effective_from="2026-10-01", effective_until="2027-12-31"))
    ok(self, self.generate_for(draft_id))
    row = self.stored(draft_id)
    del row["items"]["contract"]["generated"]["term"]
    self.repo.put("tenant_draft", draft_id, record=row)
    # An update that leaves the dates alone leaves the pack as it was.
    ok(self, term(effective_until="2027-12-31"))
    self.assertNotIn("term", self.stored(draft_id)["items"]["contract"]["generated"])
    # The dates before the first change stay the printed ones through a second change.
    for until in ("2028-12-31", "2029-12-31"):
      ok(self, term(effective_until=until))
      self.assertIn("item:contract_stale", self.missing(draft_id))
    ok(self, term(effective_until="2027-12-31"))
    self.assertNotIn("item:contract_stale", self.missing(draft_id))

  def test_a_snapshot_of_another_term_is_refused_before_anything_is_stored(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.plan(draft_id, PLAN))
    ok(self, self.update(draft_id, {"items": {"contract": {"effective_from": "2026-10-01"}}}))
    snapshot = lambda **term: snapshot_of(PLAN, term=term)
    refused(self, self.generate(draft_id, snapshot=snapshot(effectiveFrom="2026-10-01", effectiveUntil="2027-12-31")),
            409, "draft_changed")
    self.assertEqual(self.documents.puts, [])
    ok(self, self.generate(draft_id, snapshot=snapshot(effectiveFrom="2026-10-01", effectiveUntil=None)))

  def test_a_term_saved_while_the_file_is_stored_does_not_count_as_printed(self):
    call = self.plugin._call_tenant_administration
    for sent, snapshot in (("term sent", snapshot_of([SHARED_A], term={"effectiveFrom": "2026-10-01", "effectiveUntil": None})),
                           ("no term sent", snapshot_of([SHARED_A]))):
      with self.subTest(sent):
        draft_id = self.create()["draft_id"]
        ok(self, self.plan(draft_id, [SHARED_A]))
        ok(self, self.update(draft_id, {"items": {"contract": {"effective_from": "2026-10-01"}}}))

        def date_saved_before_attach(operation, actor, **kwargs):
          if operation == "attach_generated_document":
            self.plugin._call_tenant_administration = call
            ok(self, self.update(draft_id, {"items": {"contract": {"effective_from": "2026-11-01"}}}))
          return call(operation, actor, **kwargs)
        self.plugin._call_tenant_administration = date_saved_before_attach
        data = ok(self, self.generate(draft_id, snapshot=snapshot))
        self.assertEqual(self.stored(draft_id)["items"]["contract"]["generated"]["term"],
                         {"effective_from": "2026-10-01", "effective_until": None})
        self.assertIn("item:contract_stale", data["completeness"]["missing"])


class TestActivationAssignsTheContractNodes(_ContractNodesCase):
  def test_activation_assigns_every_node_and_fixes_them(self):
    _, request_id, tenant_id = self.prepared()
    self.assertEqual(self.node_rows(tenant_id), [])
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertEqual(self.node_rows(tenant_id), [("Node-A", "shared", True), ("Node-B", "private", True)])
    view = ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))
    self.assertEqual([(node["nodeAddress"], node["mode"]) for node in view["nodes"]],
                     [("Node-A", "shared"), ("Node-B", "private")])
    self.assertEqual((view["canManageAssignments"], view["nodesFixed"]), (False, True))
    # A replay of the active tenant writes nothing more.
    writes = len(self.store.writes)
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertEqual(len(self.store.writes), writes)

  def test_a_taken_or_ineligible_node_refuses_activation_and_writes_nothing(self):
    _, other = self.tenant("other")
    ok(self, self.assign(other, "Node-A", "private"))
    _, request_id, tenant_id = self.prepared()
    self.plugin.cfg_chainstore_peers = ["Node-A", "Node-C"]
    writes = len(self.store.writes)
    result = self.plugin.activate_tenant(self.actor, request_id)
    refused(self, result, 409, "contract_nodes_unavailable")
    self.assertEqual(result["nodes"], [{"nodeAddress": "Node-A", "error": "node_private_assigned"},
                                       {"nodeAddress": "Node-B", "error": "ineligible_node"}])
    self.assertEqual(len(self.store.writes), writes)
    self.assertEqual(self.node_rows(tenant_id), [])
    self.assertFalse(self.repo.get("tenant", tenant_id)["active"])

  def test_an_unreadable_peer_list_is_unavailable(self):
    _, request_id, tenant_id = self.prepared()
    self.plugin.cfg_chainstore_peers = None
    refused(self, self.plugin.activate_tenant(self.actor, request_id), 503, "unavailable")
    self.assertEqual(self.node_rows(tenant_id), [])

  def test_the_drafts_own_private_plan_does_not_block_its_activation(self):
    # Node-B is held privately by the draft being activated; no other tenant may take it meanwhile.
    _, other = self.tenant("other")
    _, request_id, tenant_id = self.prepared()
    refused(self, self.assign(other, "Node-B"), 409, "node_planned_private")
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertIn(("Node-B", "private", True), self.node_rows(tenant_id))

  def test_a_replay_after_a_crash_between_rows_fills_the_gaps(self):
    _, request_id, tenant_id = self.prepared()
    service = self.plugin._execution_service()
    service._assign_node(service._actor(self.actor), tenant_id, "Node-A", "shared", None)
    self.assertFalse(self.repo.get("tenant", tenant_id)["active"])
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertEqual(self.node_rows(tenant_id), [("Node-A", "shared", True), ("Node-B", "private", True)])

  def test_a_release_drops_the_rows_of_a_stopped_activation(self):
    draft_id, _, tenant_id = self.prepared()
    service = self.plugin._execution_service()
    service._assign_node(service._actor(self.actor), tenant_id, "Node-A", "shared", None)
    released = ok(self, self.plugin._call_tenant_administration("release_tenant_draft_activation", self.actor,
                                                                draft_id=draft_id))
    self.assertEqual(released["rows_deleted"], 4)
    self.assertEqual(self.node_rows(tenant_id), [])
    self.assertIsNone(self.repo.get("tenant", tenant_id))
    # The draft can be prepared again; the signed copy still locks the plan until it is dropped.
    refused(self, self.plan(draft_id, [SHARED_A]), 409, "nodes_locked")


class TestNodesFixedAfterActivation(_ContractNodesCase):
  def test_assign_and_release_are_refused_and_a_held_assignment_is_answered(self):
    _, tenant_id = self.tenant("acme", nodes=PLAN, fixed=True)
    writes = len(self.store.writes)
    refused(self, self.assign(tenant_id, "Node-C"), 409, "nodes_fixed_by_contract")
    refused(self, self.assign(tenant_id, "Node-A", "private"), 409, "nodes_fixed_by_contract")
    refused(self, self.plugin.set_tenant_node_assignment(self.actor, tenant_id, "Node-A", False), 409,
            "nodes_fixed_by_contract")
    # Asking for what the tenant already holds is answered (the console's activation retry did).
    self.assertEqual(ok(self, self.assign(tenant_id, "Node-A"))["state"], "assigned")
    self.assertEqual(ok(self, self.assign(tenant_id, "Node-B", "private"))["mode"], "private")
    self.assertEqual(len(self.store.writes), writes)

  def test_a_one_step_tenant_still_edits_its_nodes(self):
    self.store.account("initial")
    request_id = str(uuid4())
    prepared = ok(self, self.plugin.prepare_tenant(self.actor, request_id, "one", "one", "initial",
                                                   **install_contract(self.plugin, ref="doc-one")))
    self.store.grant("initial", prepared["tenantId"])
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    tenant_id = prepared["tenantId"]
    ok(self, self.assign(tenant_id, "Node-A"))
    ok(self, self.plugin.set_tenant_node_assignment(self.actor, tenant_id, "Node-A", False))
    view = ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))
    self.assertEqual((view["canManageAssignments"], view["nodesFixed"]), (True, False))


class TestEngagementLaunchNodes(_ContractSetCase):
  """RM-211: an engagement launches on the nodes of its own contract that are live peers, and a
  refusal names the nodes. The contract in force lists the tenant's nodes; an archived one launches nothing."""

  def amended(self):
    """`c_1` lists Node-A, `c_2` replaces it and lists Node-B: (tenant_id, e1 on the archived c_1, e2 on c_2)."""
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.store.grant("acme.admin", tenant_id)
    first = ok(self, self.engagement(tenant_id))
    ok(self, self.activate_contract(tenant_id, self.ready_contract(tenant_id, [PRIVATE_B])))
    # A tenant amended before RM-249 still holds the node its archived contract listed (the amendment now releases it).
    self.repo.put("tenant_node", tenant_id, "Node-A", record={
      "tenant_id": tenant_id, "node_address": "Node-A", "active": True, "mode": "shared", "draining": False,
      "changed_by": "creator", "changed_at": "2026-11-01T00:00:00+00:00"})
    self.service = self.admission_service()
    return tenant_id, first, ok(self, self.engagement(tenant_id, contract_id="c_2"))

  def launch_nodes(self, tenant_id, engagement):
    return ok(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, engagement["engagementId"]))["nodes"]

  def refusal(self, tenant_id, engagement, peers):
    with self.assertRaises(AdministrationDenied) as denied:
      self.service.resolve_execution_admission(self.actor, tenant_id, engagement["engagementId"], "ea_1", peers)
    self.assertEqual((denied.exception.status_code, denied.exception.error), (400, "ineligible_node"))
    return denied.exception.details["nodes"]

  def admitted(self, tenant_id, engagement, peers=None):
    return self.service.resolve_execution_admission(
      self.actor, tenant_id, engagement["engagementId"], "ea_1", peers).to_dict()["selected_candidates"]

  def test_the_launch_set_of_the_contract_in_force_is_its_peers_only(self):
    """RM-249: only the contract in force launches; the engagement on the archived `c_1` is refused."""
    tenant_id, first, second = self.amended()
    self.assertEqual([(n["nodeAddress"], n["eligible"], n["reason"]) for n in self.launch_nodes(tenant_id, second)],
                     [("Node-B", True, None)])
    self.assertEqual(set(self.launch_nodes(tenant_id, second)[0]), {"nodeAddress", "alias", "tags", "readiness", "eligible", "reason"})
    self.assertEqual(self.admitted(tenant_id, second), ["Node-B"])
    self.assertEqual(self.admitted(tenant_id, second, ["Node-B"]), ["Node-B"])
    self.assertEqual(self.admitted(tenant_id, second, []), ["Node-B"])
    refused(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, first["engagementId"]), 409, "contract_archived")

  def test_a_live_peer_assigned_under_the_archived_contract_is_refused_not_in_contract(self):
    tenant_id, _, second = self.amended()
    self.assertEqual(self.refusal(tenant_id, second, ["Node-B", "Node-A"]),
                     [{"nodeAddress": "Node-A", "reason": "not_in_contract", "alias": None}])

  def test_a_contract_node_that_is_not_a_peer_is_left_out_and_named(self):
    tenant_id, _, second = self.amended()
    self.service.configured_peers_reader = lambda: ["Node-A", "Node-C"]
    self.assertEqual([(n["nodeAddress"], n["eligible"], n["reason"]) for n in self.launch_nodes(tenant_id, second)],
                     [("Node-B", False, "not_a_peer")])
    self.assertEqual(self.refusal(tenant_id, second, ["Node-B"]), [{"nodeAddress": "Node-B", "reason": "not_a_peer", "alias": None}])
    # The empty set refuses an empty selection, with nothing to name.
    self.assertEqual(self.refusal(tenant_id, second, None), [])

  def test_a_draining_or_released_contract_row_is_not_eligible(self):
    tenant_id, _, second = self.amended()
    for key, reason in ((("draining", True), "draining"), (("active", False), "not_assigned")):
      with self.subTest(reason):
        row = self.repo.get("tenant_node", tenant_id, "Node-B")
        self.repo.put("tenant_node", tenant_id, "Node-B", record={**row, key[0]: key[1]})
        self.assertEqual([(n["eligible"], n["reason"]) for n in self.launch_nodes(tenant_id, second)], [(False, reason)])
        self.assertEqual(self.refusal(tenant_id, second, ["Node-B"])[0]["reason"], reason)
        self.repo.put("tenant_node", tenant_id, "Node-B", record=row)
    self.assertEqual(self.admitted(tenant_id, second), ["Node-B"])

  def test_a_node_less_first_contract_in_force_keeps_its_hand_assigned_nodes(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A])
    self.store.grant("acme.admin", tenant_id)
    self.service = self.admission_service()
    engagement = ok(self, self.engagement(tenant_id))
    self.assertEqual([(n["nodeAddress"], n["eligible"]) for n in self.launch_nodes(tenant_id, engagement)], [("Node-A", True)])
    self.assertEqual(self.admitted(tenant_id, engagement), ["Node-A"])
    self.assertEqual(self.refusal(tenant_id, engagement, ["Node-C"]), [{"nodeAddress": "Node-C", "reason": "not_assigned"}])

  def test_the_launch_nodes_carry_readiness_from_the_peer_set_and_the_monitor(self):
    """RM-212: a listed node that is not a peer reads `not_in_deployment` (the ven4 case) even when online."""
    tenant_id, _, second = self.amended()
    self.service.node_directory_reader = lambda addresses: {
      address: {"alias": None, "tags": [], "ip": None, "online": True, "last_seen": "2026-11-23T01:00:00+00:00"}
      for address in addresses}
    self.assertEqual(self.launch_nodes(tenant_id, second)[0]["readiness"], {
      "online": True, "lastSeen": "2026-11-23T01:00:00+00:00", "inDeployment": True, "state": "ready"})
    self.service.configured_peers_reader = lambda: ["Node-A"]
    self.assertEqual(self.launch_nodes(tenant_id, second)[0]["readiness"], {
      "online": True, "lastSeen": "2026-11-23T01:00:00+00:00", "inDeployment": False, "state": "not_in_deployment"})

  def test_the_refusal_names_an_alias_only_inside_the_contract_and_the_assignments(self):
    tenant_id, _, second = self.amended()
    self.service.node_directory_reader = lambda addresses: {
      address: {"alias": "alias-" + address, "tags": ["t"]} for address in addresses}
    nodes = self.refusal(tenant_id, second, ["Node-A", "Node-C"])
    self.assertEqual(nodes, [{"nodeAddress": "Node-A", "reason": "not_in_contract", "alias": "alias-Node-A"},
                             {"nodeAddress": "Node-C", "reason": "not_in_contract"}])
    self.assertEqual(self.launch_nodes(tenant_id, second)[0]["alias"], "alias-Node-B")
    # A released past node is no longer an assignment of the tenant, so it gets no alias either.
    row = self.repo.get("tenant_node", tenant_id, "Node-A")
    self.repo.put("tenant_node", tenant_id, "Node-A", record={**row, "active": False})
    self.assertEqual(self.refusal(tenant_id, second, ["Node-A"]), [{"nodeAddress": "Node-A", "reason": "not_in_contract"}])

  def test_the_read_refuses_a_revoked_or_expired_engagement(self):
    tenant_id, first, second = self.amended()
    self.assertTrue(self.service.revoke_engagement(self.actor, tenant_id, first["engagementId"], "done")["success"])
    refused(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, first["engagementId"]), 400, "engagement_revoked")
    self.service.clock = lambda: datetime(2030, 1, 1, tzinfo=timezone.utc)
    refused(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, second["engagementId"]), 400, "engagement_expired")
    refused(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, "en_" + str(uuid4())), 404, "engagement_not_found")
