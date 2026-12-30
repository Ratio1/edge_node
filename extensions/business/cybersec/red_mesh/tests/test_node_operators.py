"""RM-407: who operates each node. Real plugin endpoints, administration service and CStore adapter."""
from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
from . import test_tenant_contracts as contracts  # a module import, so its test classes are not collected twice
from .test_tenant_contracts import _ContractSetCase, SHARED_A, SHARED_C
from .test_tenant_draft_setup import OWN_NODE
from .test_tenant_drafts import INTERNAL, LEGAL, PLAN, TENANCY_HKEY, internal_snapshot, ok, refused, snapshot_of

THIRD = {"operator": "third_party", "name": "Host SRL", "address": "Str. Exemplu 2, Iasi",
         "contact": "ops@example.com", "agreement_date": "2026-09-01"}


HOST = {"kind": "third_party", "name": THIRD["name"]}
PROVIDER = {"kind": "provider", "name": None}


def printing(plan, **operators):
  """`snapshot_of(plan)` with the printed operator of the named nodes."""
  snapshot = json.loads(snapshot_of(plan))
  for node in snapshot["nodes"]:
    if node["nodeAddress"] in operators:
      node["operator"] = operators[node["nodeAddress"]]
  return json.dumps(snapshot, sort_keys=True, separators=(",", ":"))


class _OperatorCase(_ContractSetCase):
  def declare(self, node_address, actor=None, **fields):
    return self.plugin.set_node_operator(actor or self.actor, node_address, **(fields or {"operator": "provider"}))

  def forget(self, *addresses):
    """A node with no row, as every node stored before RM-407."""
    for address in addresses:
      self.repo.delete("node_operator", address)

  def assert_operator_changed(self, result, *addresses):
    refused(self, result, 409, "draft_changed")
    self.assertEqual(result["nodes"], [{"nodeAddress": address, "reason": "operator_changed"} for address in addresses])

  def listed(self):
    return {row["nodeAddress"]: row for row in ok(self, self.plugin.list_node_operators(self.actor))["operators"]}

  def assert_nodes_refused(self, result, *nodes):
    refused(self, result, 409, "node_operator_required")
    self.assertEqual(result["nodes"], [{"nodeAddress": address, "reason": reason} for address, reason in nodes])


class TestDeclaration(_OperatorCase):
  def test_a_third_party_declaration_is_stored_and_replaced_whole(self):
    stored = ok(self, self.declare("Node-X", **{**THIRD, "name": "  Host SRL "}))
    self.assertEqual({key: stored[key] for key in ("nodeAddress", "operator", "name", "address", "contact",
                                                   "agreementDate", "declaredBy")},
                     {"nodeAddress": "Node-X", "operator": "third_party", "name": "Host SRL",
                      "address": THIRD["address"], "contact": THIRD["contact"], "agreementDate": "2026-09-01",
                      "declaredBy": "creator"})
    self.assertEqual(self.listed()["Node-X"], stored)
    replaced = ok(self, self.declare("Node-X", operator="provider"))
    self.assertEqual((replaced["operator"], replaced["name"], replaced["agreementDate"]), ("provider", None, None))
    audit = [details for event, details in self.events if event == "node_operator_declared"]
    self.assertEqual(audit[0], {"actor": "creator", "node_address": "Node-X", "operator": "third_party"})

  def test_only_the_provider_writes_and_reads(self):
    _, tenant_id = self.tenant("acme")
    self.store.account("acme.admin", memberships=[{"role": "tenant_admin", "tenant_id": tenant_id}])
    for account in ("acme.admin", "pentester", "scoped-sta", "nobody"):
      with self.subTest(account):
        actor = {"account_id": account}
        for result in (self.declare("Node-X", actor=actor), self.plugin.list_node_operators(actor)):
          self.assertFalse(result.get("success"), result)
          self.assertIn(result["status_code"], (401, 403, 404), result)  # 404: no such account
          self.assertNotIn("data", result)
    self.assertNotIn("Node-X", self.listed())

  def test_a_malformed_declaration_writes_nothing(self):
    cases = {
      "no operator": {"operator": None}, "unknown operator": {"operator": "other"},
      "provider with a name": {"operator": "provider", "name": "Host SRL"},
      "no name": {**THIRD, "name": " "}, "no address": {**THIRD, "address": None},
      "no contact": {**THIRD, "contact": ""}, "bad date": {**THIRD, "agreement_date": "2026-02-30"},
      "control character": {**THIRD, "name": "Host\nSRL"}, "direction mark": {**THIRD, "contact": "a\u202eb"},
    }
    for label, fields in cases.items():
      with self.subTest(label):
        refused(self, self.declare("Node-X", **fields), 400, "invalid_request")
    refused(self, self.declare("Node X"), 400, "invalid_request")
    self.assertNotIn("Node-X", self.listed())

  def test_a_damaged_row_fails_the_read_closed(self):
    with self.assertRaises(TenantStoreError):
      self.repo.put("node_operator", "Node-X", record={"node_address": "Node-X", "operator": "provider"})
    key = json.dumps(["node_operator", "deployment", "Node-A"], separators=(",", ":"))
    self.store.chainstore_hset(hkey=TENANCY_HKEY, key=key, value={"operator": "provider"})
    refused(self, self.plugin.list_node_operators(self.actor), 503, "unavailable")

  def test_an_agreement_date_after_tomorrow_is_refused(self):
    today = datetime.now(timezone.utc).date()
    refused(self, self.declare("Node-X", **{**THIRD, "agreement_date": (today + timedelta(days=2)).isoformat()}),
            400, "invalid_request")
    self.assertNotIn("Node-X", self.listed())
    ok(self, self.declare("Node-X", **{**THIRD, "agreement_date": (today + timedelta(days=1)).isoformat()}))


class TestRefusal(_OperatorCase):
  def draft_with(self, nodes):
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {"display_name": "Acme SRL", "domain_id": "acme", "legal": dict(LEGAL),
                                    "items": {"contract": {"effective_from": "2026-10-01"}}, "nodes": nodes}))
    return draft_id

  def pack(self, draft_id):
    return self.generate(draft_id, snapshot=snapshot_of(self.stored(draft_id)["nodes"]))

  def test_a_contract_pack_names_every_undeclared_and_undated_node_and_stores_nothing(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01",
                                                           "nodes": [SHARED_A, SHARED_C]}))
    self.forget("Node-A")
    ok(self, self.declare("Node-C", **{**THIRD, "agreement_date": None}))
    pack = lambda: self.generate_contract(tenant_id, contract_id,
                                          snapshot=printing([SHARED_A, SHARED_C], **{"Node-C": HOST}))
    puts = len(self.documents.puts)
    self.assert_nodes_refused(pack(), ("Node-A", "undeclared"), ("Node-C", "agreement_date_missing"))
    self.assertEqual(len(self.documents.puts), puts)
    ok(self, self.declare("Node-A"))
    ok(self, self.declare("Node-C", **THIRD))
    ok(self, pack())

  def test_a_declaration_changed_while_the_pack_is_stored_is_refused(self):
    draft_id = self.draft_with([SHARED_A])
    put = self.documents.put

    def forgetting_put(*args, **kwargs):
      self.forget("Node-A")
      return put(*args, **kwargs)
    self.documents.put = forgetting_put
    self.assert_nodes_refused(self.pack(draft_id), ("Node-A", "undeclared"))
    self.assertIsNone(self.stored(draft_id)["items"]["contract"]["generated"])

  def test_activation_of_a_tenant_packed_before_the_declarations_is_refused_and_writes_nothing(self):
    draft_id = self.ready_without_admin()
    self.forget("Node-C")
    request_id = str(uuid4())
    self.assert_nodes_refused(self.activate(draft_id, request_id), ("Node-C", "undeclared"))
    self.assertIsNone(self.stored(draft_id)["activation"])
    ok(self, self.declare("Node-C"))
    ok(self, self.activate(draft_id, request_id))
    self.forget("Node-C")
    self.assert_nodes_refused(self.plugin.activate_tenant(self.actor, request_id), ("Node-C", "undeclared"))

  def test_an_active_tenant_keeps_its_assignment_and_takes_no_new_work_on_an_undeclared_node(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    child = self.engagement_child(tenant_id, "c_1")
    self.generate_pack(child)
    second = self.ready_contract(tenant_id, [SHARED_A])
    self.forget("Node-A")
    ok(self, self.assign(tenant_id, "Node-A"))  # already held: answered, nothing new
    self.assertEqual(self.node_rows(tenant_id), [("Node-A", "shared", True)])
    self.assert_nodes_refused(self.activate_contract(tenant_id, second), ("Node-A", "undeclared"))
    self.assertNotIn("contracts", self.tenant_row(tenant_id))
    self.assert_nodes_refused(self.generate_pack_raw(child, self.pack_snapshot(child)), ("Node-A", "undeclared"))

  def test_a_new_assignment_needs_a_declaration(self):
    _, tenant_id = self.tenant("acme")
    self.forget("Node-A")
    self.assert_nodes_refused(self.assign(tenant_id, "Node-A"), ("Node-A", "undeclared"))
    self.assertNotIn(("Node-A", "shared", True), self.node_rows(tenant_id))
    ok(self, self.declare("Node-A"))
    ok(self, self.assign(tenant_id, "Node-A"))

  def engagement_child(self, tenant_id, contract_id):
    child = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Pack"))
    child = child["engagement_draft_id"]
    ok(self, self.update_child(child, {"contract_id": contract_id}))
    self.fill(child)
    return child

  def test_an_engagement_signed_before_the_declaration_lapsed_is_not_activated(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    child = self.engagement_child(tenant_id, "c_1")
    self.generate_pack(child)
    ok(self, self.upload_pack(child))
    self.forget("Node-A")
    self.assert_nodes_refused(self.plugin.activate_engagement_draft(self.actor, child), ("Node-A", "undeclared"))
    ok(self, self.declare("Node-A"))
    ok(self, self.plugin.activate_engagement_draft(self.actor, child))


class TestPrintedOperator(_OperatorCase):
  """The signed documents name an operator per node; it must be the recorded one."""

  def host(self, address="Node-C", **changes):
    ok(self, self.declare(address, **{**THIRD, **changes}))

  def draft(self, plan=OWN_NODE, request=None):
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {"display_name": "Acme SRL", "domain_id": "acme", "legal": dict(LEGAL),
                                    "items": {"contract": {"effective_from": "2026-10-01"}}, "nodes": plan}))
    return draft_id

  def test_a_generated_contract_must_print_the_recorded_operator(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01", "nodes": [SHARED_A]}))
    pack = lambda operator: self.generate_contract(tenant_id, contract_id,
                                                   snapshot=printing([SHARED_A], **{"Node-A": operator}))
    self.host("Node-A")
    puts = len(self.documents.puts)
    for operator in (None, PROVIDER, {"kind": "third_party", "name": "Other SRL"}):
      with self.subTest(operator=operator):
        self.assert_operator_changed(pack(operator), "Node-A")
    for operator in ({"kind": "other", "name": None}, {"kind": "provider", "name": "RedMesh SRL"},
                     {"kind": "third_party", "name": None}, "provider"):
      with self.subTest(operator=operator):
        refused(self, pack(operator), 400, "invalid_request")
    self.assertEqual(len(self.documents.puts), puts)
    self.host("Node-A", agreement_date="2026-01-01")  # the date is not compared
    ok(self, pack(HOST))

  def test_a_pack_without_an_operator_is_valid_for_a_provider_node(self):
    draft_id = self.draft()
    ok(self, self.generate(draft_id, snapshot=snapshot_of(OWN_NODE)))
    ok(self, self.upload(draft_id))
    ok(self, self.activate(draft_id, str(uuid4())))

  def test_a_first_contract_takes_no_third_party(self):
    draft_id = self.draft()
    self.host()
    puts = len(self.documents.puts)
    for operator in (HOST, PROVIDER):
      self.assert_third_party(self.generate(draft_id, snapshot=printing(OWN_NODE, **{"Node-C": operator})),
                              "Node-C", "first_contract")
    self.assertEqual(len(self.documents.puts), puts)
    ok(self, self.declare("Node-C"))
    ok(self, self.generate(draft_id, snapshot=snapshot_of(OWN_NODE)))
    self.host()
    self.assert_third_party(self.upload(draft_id), "Node-C", "first_contract")
    ok(self, self.declare("Node-C"))
    ok(self, self.upload(draft_id))
    request_id = str(uuid4())
    self.host()
    self.assert_third_party(self.activate(draft_id, request_id), "Node-C", "first_contract")
    self.assertIsNone(self.stored(draft_id)["activation"])
    ok(self, self.declare("Node-C"))
    ok(self, self.activate(draft_id, request_id))
    self.host()
    self.assert_third_party(self.plugin.activate_tenant(self.actor, request_id), "Node-C", "first_contract")
    ok(self, self.declare("Node-C"))
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    self.host()  # an active contract is not re-evaluated
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertEqual(self.node_rows(tenant_id), [("Node-C", "shared", True)])

  def test_an_engagement_of_a_first_contract_draft_takes_no_third_party(self):
    draft_id = self.draft()
    ok(self, self.generate(draft_id, snapshot=snapshot_of(OWN_NODE)))
    child = self.child(draft_id)["engagement_draft_id"]
    self.fill(child)
    self.generate_pack(child)
    self.host()
    self.assert_third_party(self.generate_pack_raw(child, self.pack_snapshot(child)), "Node-C", "first_contract")
    self.assert_third_party(self.upload_pack(child), "Node-C", "first_contract")

  def test_an_internal_record_takes_no_third_party_in_its_first_version(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {**INTERNAL, "contract_terms": contracts.TERMS, "display_name": "Acme SRL",
                                    "domain_id": "acme", "legal": dict(LEGAL),
                                    "items": {"contract": {"effective_from": "2026-11-01"}}, "nodes": PLAN}))
    pack = lambda: self.generate(draft_id, snapshot=internal_snapshot(PLAN))
    self.host("Node-A")
    self.assert_third_party(pack(), "Node-A", "internal_record")
    ok(self, self.declare("Node-A"))
    ok(self, pack())
    self.host("Node-A")
    self.assert_third_party(self.upload(draft_id), "Node-A", "internal_record")
    ok(self, self.declare("Node-A"))
    ok(self, self.upload(draft_id))
    request_id = str(uuid4())
    self.host("Node-A")
    self.assert_third_party(self.activate(draft_id, request_id), "Node-A", "internal_record")
    ok(self, self.declare("Node-A"))
    ok(self, self.activate(draft_id, request_id))
    self.host("Node-A")
    self.assert_third_party(self.plugin.activate_tenant(self.actor, request_id), "Node-A", "internal_record")

  internal_tenant = contracts.TestInternalAuthorityRecords.internal_tenant

  def test_an_internal_record_takes_no_third_party_in_an_amendment_or_engagement(self):
    tenant_id, old = self.internal_tenant()
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    plan = self.stored_contract(tenant_id, contract_id)["nodes"]
    address = plan[0]["node_address"]
    pack = lambda: self.generate_contract(tenant_id, contract_id, snapshot=internal_snapshot(plan))
    child = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Pack",
                                                         supersedes=old))["engagement_draft_id"]
    ok(self, self.update_child(child, {**contracts.COMPLETE}))  # it copied the assets
    engagement_pack = lambda: self.generate_pack_raw(child, self.pack_snapshot(child, **INTERNAL))

    def check(call):
      self.host(address)
      self.assert_third_party(call(), address, "internal_record")
      ok(self, self.declare(address))
      ok(self, call())

    check(pack)
    check(lambda: self.upload_contract(tenant_id, contract_id))
    check(engagement_pack)
    self.generate_pack(child, snapshot=self.pack_snapshot(child, **INTERNAL))
    check(lambda: self.upload_pack(child))
    check(lambda: self.plugin.activate_engagement_draft(self.actor, child))
    check(lambda: self.activate_contract(tenant_id, contract_id))

  def test_a_signed_copy_of_an_undeclared_node_asks_for_the_declaration(self):
    draft_id = self.draft()
    ok(self, self.generate(draft_id, snapshot=snapshot_of(OWN_NODE)))
    self.forget("Node-C")
    self.assert_nodes_refused(self.upload(draft_id), ("Node-C", "undeclared"))
    _, tenant_id = self.tenant("beta", nodes=[SHARED_A], fixed=True)
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01", "nodes": [SHARED_A]}))
    ok(self, self.generate_contract(tenant_id, contract_id))
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    self.forget("Node-A")
    self.assert_nodes_refused(self.upload_contract(tenant_id, contract_id), ("Node-A", "undeclared"))
    self.assert_nodes_refused(self.upload_pack(child), ("Node-A", "undeclared"))

  def test_a_signed_amendment_and_its_activation_follow_the_record(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01", "nodes": [SHARED_A]}))
    ok(self, self.generate_contract(tenant_id, contract_id))  # prints the Provider
    self.host("Node-A")
    self.assert_operator_changed(self.upload_contract(tenant_id, contract_id), "Node-A")
    ok(self, self.declare("Node-A"))
    ok(self, self.upload_contract(tenant_id, contract_id))
    self.host("Node-A")
    self.assert_operator_changed(self.activate_contract(tenant_id, contract_id), "Node-A")
    self.assertNotIn("contracts", self.tenant_row(tenant_id))
    ok(self, self.declare("Node-A"))
    ok(self, self.activate_contract(tenant_id, contract_id))

  def engagement_draft(self, tenant_id):
    child = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Pack"))
    child = child["engagement_draft_id"]
    self.fill(child)
    return child

  def engagement_printing(self, child, operator):
    snapshot = json.loads(self.pack_snapshot(child))
    snapshot["nodes"][0]["operator"] = operator
    return json.dumps(snapshot, sort_keys=True, separators=(",", ":"))

  def assert_third_party(self, result, address, reason):
    refused(self, result, 409, "third_party_not_allowed" if reason == "internal_record" else "contract_amendment_required")
    self.assertEqual(result["nodes"], [{"nodeAddress": address, "reason": reason}])

  def assert_amendment_required(self, result, *addresses):
    refused(self, result, 409, "contract_amendment_required")
    self.assertEqual(result["nodes"], [{"nodeAddress": address, "reason": "operator_not_in_contract"}
                                       for address in addresses])

  def amendment(self, tenant_id, **operators):
    """A signed contract draft for Node-A printing `operators`."""
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01", "nodes": [SHARED_A]}))
    ok(self, self.generate_contract(tenant_id, contract_id, snapshot=printing([SHARED_A], **operators)))
    ok(self, self.upload_contract(tenant_id, contract_id))
    return contract_id

  def test_an_engagement_prints_a_third_party_only_after_an_amendment_names_it(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    child = self.engagement_draft(tenant_id)
    self.host("Node-A")
    self.assert_amendment_required(
      self.generate_pack_raw(child, self.engagement_printing(child, HOST)), "Node-A")
    self.assertIsNone(self.stored_child(child)["document"]["generated"])
    contract_id = self.amendment(tenant_id, **{"Node-A": HOST})
    ok(self, self.activate_contract(tenant_id, contract_id))
    ok(self, self.update_child(child, {"contract_id": contract_id}))  # the draft picked the replaced contract
    self.assert_operator_changed(self.generate_pack_raw(child, self.pack_snapshot(child)), "Node-A")
    self.generate_pack(child, snapshot=self.engagement_printing(child, HOST))
    ok(self, self.upload_pack(child))
    ok(self, self.plugin.activate_engagement_draft(self.actor, child))

  def test_a_signed_engagement_pack_is_refused_once_the_node_leaves_its_contract(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    self.host("Node-A")
    self.assert_amendment_required(self.upload_pack(child), "Node-A")
    ok(self, self.declare("Node-A"))
    ok(self, self.upload_pack(child))
    self.host("Node-A")
    self.assert_amendment_required(self.plugin.activate_engagement_draft(self.actor, child), "Node-A")
    ok(self, self.declare("Node-A"))  # the other way forward: the record as the contract names it
    ok(self, self.plugin.activate_engagement_draft(self.actor, child))

  def test_an_amendment_moves_a_live_engagement_to_the_third_party(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    old = ok(self, self.engagement(tenant_id))["engagementId"]
    self.host("Node-A")
    contract_id = self.amendment(tenant_id, **{"Node-A": HOST})
    child = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Pack",
                                                         supersedes=old))["engagement_draft_id"]
    ok(self, self.update_child(child, {"contract_id": contract_id}))
    self.fill(child)
    self.generate_pack(child, snapshot=self.engagement_printing(child, HOST))
    ok(self, self.upload_pack(child))
    ok(self, self.activate_contract(tenant_id, contract_id))

  def test_a_tenant_without_a_node_list_is_gated_on_its_assignments(self):
    _, tenant_id = self.tenant("acme")  # no node list; Node-C is assigned
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    ok(self, self.upload_pack(child))
    activate = lambda: self.plugin.activate_engagement_draft(self.actor, child)
    self.forget("Node-C")
    self.assert_nodes_refused(activate(), ("Node-C", "undeclared"))
    self.assert_nodes_refused(self.generate_pack_raw(self.engagement_draft(tenant_id), self.pack_snapshot(child)),
                              ("Node-C", "undeclared"))
    self.host()
    self.assert_amendment_required(activate(), "Node-C")
    ok(self, self.plugin.set_tenant_node_assignment(self.actor, tenant_id, "Node-C", False))  # a way forward
    ok(self, activate())

  def test_a_third_party_is_not_newly_assigned_to_a_tenant_without_a_node_list(self):
    _, tenant_id = self.tenant("acme")
    self.host("Node-A")
    self.assert_amendment_required(self.assign(tenant_id, "Node-A"), "Node-A")
    self.assertNotIn(("Node-A", "shared", True), self.node_rows(tenant_id))
    self.host("Node-C")  # held already: still answered
    ok(self, self.assign(tenant_id, "Node-C"))

  def test_an_amendment_adds_a_third_party_to_a_tenant_without_a_node_list(self):
    _, tenant_id = self.tenant("acme")
    self.host("Node-A")
    ok(self, self.activate_contract(tenant_id, self.amendment(tenant_id, **{"Node-A": HOST})))
    self.assertIn(("Node-A", "shared", True), self.node_rows(tenant_id))

  def test_a_signed_upload_names_an_undeclared_fallback_assignment(self):
    _, tenant_id = self.tenant("acme")  # no node list; Node-C is assigned
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    self.forget("Node-C")
    self.assert_nodes_refused(self.upload_pack(child), ("Node-C", "undeclared"))

  def test_an_undated_third_party_outside_the_contract_asks_for_the_amendment_first(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    self.host("Node-A", agreement_date=None)
    self.assert_amendment_required(
      self.generate_pack_raw(child, self.engagement_printing(child, HOST)), "Node-A")
    ok(self, self.declare("Node-A"))
    ok(self, self.upload_pack(child))
    self.host("Node-A", agreement_date=None)
    self.assert_amendment_required(self.plugin.activate_engagement_draft(self.actor, child), "Node-A")
    _, listless = self.tenant("beta")
    self.host("Node-A", agreement_date=None)
    self.assert_amendment_required(self.assign(listless, "Node-A"), "Node-A")

  def test_an_active_engagement_keeps_launching_on_a_node_redeclared_as_a_third_party(self):
    _, tenant_id = self.tenant("acme")
    child = self.engagement_draft(tenant_id)
    self.generate_pack(child)
    ok(self, self.upload_pack(child))
    engagement_id = ok(self, self.plugin.activate_engagement_draft(self.actor, child))["engagementId"]
    self.host()
    nodes = ok(self, self.admission_service().get_engagement_launch_nodes(self.actor, tenant_id, engagement_id))
    self.assertEqual([(node["nodeAddress"], node["eligible"]) for node in nodes["nodes"]], [("Node-C", True)])

  def test_the_record_changed_while_a_file_is_stored_is_refused(self):
    draft_id = self.draft()
    put = self.documents.put

    def redeclaring_put(*args, **kwargs):
      self.host()
      return put(*args, **kwargs)
    for step in (lambda: self.generate(draft_id, snapshot=snapshot_of(OWN_NODE)), lambda: self.upload(draft_id)):
      ok(self, self.declare("Node-C"))
      self.documents.put = redeclaring_put
      self.assert_third_party(step(), "Node-C", "first_contract")
      self.documents.put = put
      ok(self, self.declare("Node-C"))
      ok(self, step())
