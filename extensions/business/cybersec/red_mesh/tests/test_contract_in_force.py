"""RM-249 phase 1a: one contract in force per tenant. The highest-numbered contract nobody replaced is
in force; every other contract is archived and authorizes nothing (launch, a new pass, the running job's
end-stop), while the running pass itself is never refused. Real plugin endpoints, service and adapters."""
import copy
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied

from .test_tenant_contracts import PRIVATE_B, SHARED_A, _ContractSetCase
from .test_tenant_drafts import ok, refused


class TestContractInForce(_ContractSetCase):
  def replaced_with_a_live_first_engagement(self):
    """`c_1` carries an admitted engagement, then `c_2` replaces it: (tenant_id, e1, binding of e1, e2 on c_2)."""
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.store.grant("acme.admin", tenant_id)
    first = ok(self, self.engagement(tenant_id))
    self.service = self.admission_service()
    admission = self.service.resolve_execution_admission(self.actor, tenant_id, first["engagementId"], "ea_1")
    self.before = admission.to_dict()["engagement"]
    binding = admission.build_binding("coordinator", ["Node-A"])
    ok(self, self.activate_contract(tenant_id, self.ready_contract(tenant_id, [SHARED_A, PRIVATE_B])))
    return tenant_id, first, binding, ok(self, self.engagement(tenant_id, contract_id="c_2"))

  def test_an_engagement_on_a_replaced_contract_cannot_launch_or_start_a_pass_and_its_job_stops(self):
    tenant_id, first, binding, second = self.replaced_with_a_live_first_engagement()
    with self.assertRaises(AdministrationDenied) as denied:
      self.service.resolve_execution_admission(self.actor, tenant_id, first["engagementId"], "ea_1")
    self.assertEqual((denied.exception.status_code, denied.exception.error), (409, "contract_archived"))
    with self.assertRaises(AdministrationDenied) as denied:
      self.service.reauthorize_execution(binding, new_pass=True)
    self.assertEqual((denied.exception.status_code, denied.exception.error), (409, "contract_archived"))
    self.assertEqual(self.service.engagement_end_reason(tenant_id, first["engagementId"]), "contract_archived")
    self.assertIsNone(self.service.engagement_end_reason(tenant_id, second["engagementId"]))
    # The running pass is never refused: finalization, analysis and events reauthorize without `new_pass`.
    self.service.reauthorize_execution(binding)
    self.assertIs(ok(self, self.plugin.get_engagement(self.actor, tenant_id, first["engagementId"]))["engagement"]["contractArchived"], True)
    # RM-255: the job's authorization block cites the engagement's own contract, not `c_1`.
    after = self.service.resolve_execution_admission(self.actor, tenant_id, second["engagementId"], "ea_1").to_dict()["engagement"]
    signed = self.repo.get("tenant", tenant_id)["contracts"]["c_2"]["contract"]
    self.assertEqual(after["authorization"]["document_sha256"], after["contract_sha256"])
    self.assertEqual({key: after["authorization"]["document_" + key] for key in ("filename", "size_bytes")},
                     {key: signed[key] for key in ("filename", "size_bytes")})
    # A job admitted before the amendment keeps its stored `c_1` snapshot.
    self.assertEqual(self.before["authorization"]["document_sha256"], self.repo.get("tenant", tenant_id)["contract"]["sha256"])
    self.assertNotEqual(self.before["authorization"]["document_sha256"], after["contract_sha256"])

  def test_the_older_of_two_contracts_added_side_by_side_is_archived(self):
    """Rows written before the deploy: `c_2` and `c_3` both nobody replaced. `c_3`, the higher, is in force."""
    tenant_id, second = self.second_contract_tenant()
    on_second = ok(self, self.engagement(tenant_id, contract_id=second))
    tenant = self.tenant_row(tenant_id)
    block = copy.deepcopy(tenant["contracts"][second])
    block["contract"]["sha256"] = "e" * 64
    block["contract_generated"]["sha256"] = "d" * 64
    block["supersedes"] = None
    self.repo.put("tenant", tenant_id, record={**tenant, "contracts": {**tenant["contracts"], "c_3": block}})
    contracts = ok(self, self.plugin.get_tenant(self.actor, tenant_id))["contracts"]
    self.assertEqual([(entry["contractId"], entry["state"], entry["supersededBy"]) for entry in contracts],
                     [("c_1", "archived", second), (second, "archived", None), ("c_3", "active", None)])
    self.assertIs(ok(self, self.plugin.get_engagement(self.actor, tenant_id, on_second["engagementId"]))["engagement"]["contractArchived"], True)
    refused(self, self.engagement(tenant_id, contract_id=second), 409, "contract_superseded")
    self.assertEqual(ok(self, self.engagement(tenant_id, contract_id="c_3"))["contractSha256"], "e" * 64)
    child = self.child(tenant_id)["engagement_draft_id"]
    refused(self, self.update_child(child, {"contract_id": second}), 409, "contract_superseded")
    ok(self, self.update_child(child, {"contract_id": "c_3"}))

  def test_a_pick_is_part_of_the_intent_on_a_tenant_with_only_the_first_contract(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    request_id = str(uuid4())
    ok(self, self.engagement(tenant_id, request_id))
    self.assertIs(ok(self, self.engagement(tenant_id, request_id))["replayed"], True)
    refused(self, self.engagement(tenant_id, request_id, contract_id="c_1"), 409, "conflict")

  def test_a_node_only_the_archived_contract_lists_reads_retired_and_is_released_by_hand(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    ok(self, self.activate_contract(tenant_id, self.ready_contract(tenant_id, [PRIVATE_B])))
    # A tenant amended before the deploy still holds the dropped node: the rule reads it retired.
    self.repo.put("tenant_node", tenant_id, "Node-A", record={
      "tenant_id": tenant_id, "node_address": "Node-A", "active": True, "mode": "shared", "draining": False,
      "changed_by": "creator", "changed_at": "2026-11-01T00:00:00+00:00"})
    nodes = {node["nodeAddress"]: node for node in ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))["nodes"]}
    self.assertEqual((nodes["Node-A"]["state"], nodes["Node-B"]["state"]), ("retired", "assigned"))
    ok(self, self.plugin.set_tenant_node_assignment(self.actor, tenant_id, "Node-A", False))
    self.assertEqual([node["nodeAddress"] for node in ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))["nodes"]], ["Node-B"])

  def test_a_retired_node_is_not_a_held_node_in_the_drift_read(self):
    """RM-213: Node-A (retired) and Node-B (assigned) are both off the peer list; only Node-B is held."""
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    ok(self, self.activate_contract(tenant_id, self.ready_contract(tenant_id, [PRIVATE_B])))
    self.repo.put("tenant_node", tenant_id, "Node-A", record={
      "tenant_id": tenant_id, "node_address": "Node-A", "active": True, "mode": "shared", "draining": False,
      "changed_by": "creator", "changed_at": "2026-11-01T00:00:00+00:00"})
    self.plugin.cfg_chainstore_peers = ["Node-C"]
    held = ok(self, self.plugin.list_deployment_nodes(self.actor))["notInDeployment"]
    self.assertEqual(held, [{"nodeAddress": "Node-B", "alias": None,
                             "tenants": [{"tenantId": tenant_id, "state": "assigned"}]}])

  def test_activating_a_draft_with_no_supersedes_on_a_tenant_with_a_contract_is_refused(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    contract_id = self.ready_contract(tenant_id, [PRIVATE_B])
    self.repo.put("tenant_contract_draft", tenant_id, contract_id, record={**self.stored_contract(tenant_id, contract_id), "supersedes": None})
    refused(self, self.activate_contract(tenant_id, contract_id), 400, "supersedes_required")


def utc(day, hour=0, minute=0, second=0, month=10):
  return datetime(2026, month, day, hour, minute, second, tzinfo=timezone.utc)


class TestContractTerm(_ContractSetCase):
  """RM-358: the term of the contract in force, in UTC calendar days with the end date inclusive. Every instant is
  inside the engagement window (2026-10-01 to 2026-10-31), so only the term can refuse."""

  def set_term(self, tenant_id, contract_id, effective_from, effective_until):
    term = {"effective_from": effective_from, "effective_until": effective_until}
    tenant = self.tenant_row(tenant_id)
    if contract_id != "c_1":
      block = {**tenant["contracts"][contract_id], **term}
      self.repo.put("tenant", tenant_id, record={**tenant, "contracts": {**tenant["contracts"], contract_id: block}})
      return
    # `c_1`'s term sits in the governance block, which the tenant copies from its publication receipt.
    governance = copy.deepcopy(tenant["governance"])
    governance["effective"]["contract"] = term
    receipt = self.repo.get("receipt", tenant["actor_id"], tenant["request_id"])
    self.repo.put("receipt", tenant["actor_id"], tenant["request_id"], record={**receipt, "governance": governance})
    self.repo.put("tenant", tenant_id, record={**tenant, "governance": governance})

  def engaged(self, contract_id="c_2"):
    """An engagement on the contract in force, `c_1` or `c_2`: (tenant_id, engagement_id)."""
    if contract_id == "c_1":
      _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    else:
      tenant_id, _ = self.second_contract_tenant()
    self.store.grant("acme.admin", tenant_id)
    engagement = ok(self, self.engagement(tenant_id, contract_id=contract_id))
    self.service = self.admission_service()
    return tenant_id, engagement["engagementId"]

  def refusal(self, call):
    try:
      call()
    except AdministrationDenied as exc:
      return exc.status_code, exc.error
    return None

  def at(self, instant, call):
    self.service.clock = lambda: instant
    return self.refusal(call)

  def test_a_launch_is_admitted_only_inside_the_term_of_the_contract_in_force(self):
    early, late = (409, "contract_not_yet_effective"), (409, "contract_expired")
    east = timezone(timedelta(hours=3))
    for contract_id in ("c_1", "c_2"):
      self.setUp()  # a fresh store per contract
      tenant_id, engagement_id = self.engaged(contract_id)
      launch = lambda: self.service.resolve_execution_admission(self.actor, tenant_id, engagement_id, "ea_1")
      preview = lambda: self.service.get_engagement_launch_nodes(self.actor, tenant_id, engagement_id)
      for name, term, instant, expected in (
          ("before the start", ("2026-10-10", "2026-10-20"), utc(9, 23, 59, 59), early),
          ("first instant", ("2026-10-10", "2026-10-20"), utc(10), None),
          ("inside", ("2026-10-10", "2026-10-20"), utc(15), None),
          ("end of the last day", ("2026-10-10", "2026-10-20"), utc(20, 23, 59, 59), None),
          ("the day after", ("2026-10-10", "2026-10-20"), utc(21), late),
          ("the last day by UTC, not by local time", ("2026-10-10", "2026-10-20"), datetime(2026, 10, 21, 2, tzinfo=east), None),
          ("no end date", ("2026-10-10", None), utc(30), None),
          ("no start date", (None, "2026-10-20"), utc(1), None),
          ("no start date, ended", (None, "2026-10-20"), utc(21), late),
          ("no term", (None, None), utc(15), None)):
        with self.subTest(contract=contract_id, case=name):
          self.set_term(tenant_id, contract_id, *term)
          self.assertEqual(self.at(instant, launch), expected)
          # The console's launch preview shows the same blocker before a submit.
          answer = preview()
          self.assertEqual(None if answer["success"] else (answer["status_code"], answer["error"]), expected)

  def test_after_the_term_a_running_job_stops_and_no_pass_starts(self):
    tenant_id, engagement_id = self.engaged()
    self.set_term(tenant_id, "c_2", "2026-10-10", "2026-10-20")
    self.service.clock = lambda: utc(15)
    binding = self.service.resolve_execution_admission(
      self.actor, tenant_id, engagement_id, "ea_1").build_binding("coordinator", ["Node-A"])
    new_pass = lambda: self.service.reauthorize_execution(binding, new_pass=True)
    reason = lambda: (self.service.engagement_end_reason(tenant_id, engagement_id),
                      self.service.engagement_stop_state(tenant_id, engagement_id)["ended"])
    self.assertEqual((self.at(utc(20, 23, 59, 59), new_pass), reason()), (None, (None, None)))
    self.assertEqual((self.at(utc(21), new_pass), reason()),
                     ((409, "contract_expired"), ("contract_expired", "contract_expired")))
    # The running pass is never refused: finalization, analysis and events reauthorize without `new_pass`.
    self.assertIsNone(self.at(utc(21), lambda: self.service.reauthorize_execution(binding)))
    # A job admitted before the term was checked: its next pass is held, and it is not stopped as ended.
    self.assertEqual((self.at(utc(9), new_pass), reason()), ((409, "contract_not_yet_effective"), (None, None)))
