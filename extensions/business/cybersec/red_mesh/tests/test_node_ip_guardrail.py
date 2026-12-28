"""RM-343: the pack prints each node's IP; activation refuses a drifted or unknown IP, the launch set
shows a node whose IP left its contract as not selectable with both IPs, and an amendment clears it.
The IP is self-published (D-11): this is drift detection, not access control. Real plugin endpoints."""
from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
from extensions.business.cybersec.red_mesh.tenancy.deployment_nodes import ip_reason, node_info_entry, published_ip
from extensions.business.cybersec.red_mesh.tenancy.drafts import valid_node_ips

from .signed_pdf_fixture import signed_variant
from .test_tenant_contracts import PRIVATE_B, SHARED_A, _ContractSetCase
from .test_tenant_drafts import SCHEDULE_PDF, ok, refused, snapshot_of

IP_A, IP_B = "34.62.240.212", "34.62.240.99"
V6, V6_EXPANDED = "2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111"
HKEY = "jobs:node_info"


def snapshot_with_ips(plan, ips):
  """The snapshot as the Navigator sends it, each planned node carrying the IP the pack printed (or none)."""
  nodes = [{"nodeAddress": entry["node_address"], "mode": entry["mode"], "alias": None, "ip": ips.get(entry["node_address"])}
           for entry in plan]
  return snapshot_of(plan, nodes=nodes)


class TestIpReason(_ContractSetCase):
  def test_recorded_against_current(self):
    self.assertEqual([ip_reason(IP_A, IP_A), ip_reason(IP_A, IP_B), ip_reason(IP_A, None), ip_reason(None, IP_B),
                      ip_reason(None, None)], [None, "ip_changed", "ip_unknown", None, None])

  def test_one_ipv6_address_in_two_spellings_is_no_drift(self):
    self.assertEqual([ip_reason(V6, V6_EXPANDED), ip_reason(V6, V6.upper()), ip_reason(V6, "2606:4700:4700::1112")],
                     [None, None, "ip_changed"])

  def test_an_ipv4_mapped_ipv6_is_the_same_ip_as_the_plain_ipv4(self):
    self.assertEqual([ip_reason("::ffff:" + IP_A, IP_A), ip_reason(IP_A, "::ffff:" + IP_A), ip_reason("::ffff:" + IP_A, IP_B)],
                     [None, None, "ip_changed"])

  def test_a_publish_of_exactly_two_hours_is_fresh_and_a_second_older_is_not(self):
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    self.assertEqual([published_ip(node_info_entry(IP_A, now - timedelta(hours=2)), now),
                      published_ip(node_info_entry(IP_A, now - timedelta(hours=2, seconds=1)), now)], [IP_A, None])

  def test_a_stored_node_ip_must_be_a_global_ip_string(self):
    plan = [{"node_address": "Node-A", "mode": "shared"}]
    self.assertEqual([valid_node_ips({"Node-A": IP_A}, plan), valid_node_ips({"Node-A": None}, plan),
                      valid_node_ips({"Node-A": 5}, plan), valid_node_ips({"Node-A": "10.0.0.1"}, plan)],
                     [True, False, False, False])


class _IpCase(_ContractSetCase):
  def publish(self, address, ip, age=timedelta(0)):
    self.plugin.chainstore_hset(hkey=HKEY, key=address, value=node_info_entry(ip, datetime.now(timezone.utc) - age))

  def pending_first_contract(self, ips, publish=None):
    """A draft whose pack printed `ips` for Node-A, prepared: (draft_id, request_id, tenant_id), tenant inactive."""
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {"display_name": "acme", "domain_id": "acme", "legal": dict(self.legal()),
                                    "items": {"contract": {"effective_from": "2026-10-01"}}, "nodes": [SHARED_A]}))
    ok(self, self.generate(draft_id, snapshot=snapshot_with_ips([SHARED_A], ips)))
    ok(self, self.upload(draft_id))
    if ips:
      self.publish("Node-A", ips["Node-A"])  # preparation checks the pack's IP too; the tests drift it afterwards
    request_id = str(uuid4())
    tenant_id = ok(self, self.activate(draft_id, request_id))["tenantId"]
    return draft_id, request_id, tenant_id

  def legal(self):
    from .test_tenant_drafts import LEGAL
    return LEGAL

  def amendment(self, tenant_id, ips, nodes=(SHARED_A,)):
    contract_id = ok(self, self.contract_draft(tenant_id))["contract_id"]
    ok(self, self.update_contract(tenant_id, contract_id, {"effective_from": "2026-10-01", "nodes": list(nodes)}))
    label = str(uuid4())
    ok(self, self.generate_contract(tenant_id, contract_id, snapshot=snapshot_with_ips(list(nodes), ips),
                                    raw=f"%PDF-1.7\n%generated {label}\n%%EOF\n".encode()))
    ok(self, self.upload_contract(tenant_id, contract_id, raw=signed_variant(f"signed {label}")))
    return contract_id

  def launch_nodes(self, tenant_id, engagement):
    return ok(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, engagement["engagementId"]))["nodes"]

  def refusal(self, tenant_id, engagement, peers=None):
    with self.assertRaises(AdministrationDenied) as denied:
      self.service.resolve_execution_admission(self.actor, tenant_id, engagement["engagementId"], "ea_1", peers)
    self.assertEqual((denied.exception.status_code, denied.exception.error), (400, "ineligible_node"))
    return denied.exception.details["nodes"]

  def amended_tenant(self, ips):
    """`c_1` (no IP, legacy) lists Node-A; `c_2` replaces it and printed `ips`: (tenant_id, engagement on c_2)."""
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.store.grant("acme.admin", tenant_id)
    self.publish("Node-A", IP_A)
    ok(self, self.activate_contract(tenant_id, self.amendment(tenant_id, ips)))
    self.service = self.admission_service()
    return tenant_id, ok(self, self.engagement(tenant_id, contract_id="c_2"))


class TestPackIpStorage(_IpCase):
  def test_the_pack_stores_the_ip_it_printed_and_a_node_without_one_has_none(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {"nodes": [SHARED_A, {"node_address": "Node-B", "mode": "shared"}]}))
    generated = ok(self, self.generate(draft_id, snapshot=snapshot_with_ips(
      self.stored(draft_id)["nodes"], {"Node-A": IP_A, "Node-B": "10.0.0.1"})))["items"]["contract"]["generated"]
    self.assertEqual(generated["node_ips"], {"Node-A": IP_A})
    ok(self, self.generate(draft_id, snapshot=snapshot_with_ips(self.stored(draft_id)["nodes"], {}), raw=SCHEDULE_PDF))
    self.assertNotIn("node_ips", self.stored(draft_id)["items"]["contract"]["generated"])


class TestActivationChecksTheIp(_IpCase):
  def test_the_first_contract_is_refused_on_drift_or_unknown_ip_and_writes_nothing(self):
    _, request_id, tenant_id = self.pending_first_contract({"Node-A": IP_A})
    before = self.repo.get("tenant", tenant_id)
    self.publish("Node-A", IP_B)
    result = self.plugin.activate_tenant(self.actor, request_id)
    refused(self, result, 409, "node_ip_mismatch")
    self.assertEqual(result["nodes"], [{"nodeAddress": "Node-A", "reason": "ip_changed", "contractIp": IP_A, "currentIp": IP_B}])
    self.publish("Node-A", IP_A, age=timedelta(hours=2, minutes=1))
    result = self.plugin.activate_tenant(self.actor, request_id)
    refused(self, result, 409, "node_ip_mismatch")
    self.assertEqual(result["nodes"][0]["reason"], "ip_unknown")
    self.assertEqual((self.repo.get("tenant", tenant_id), self.node_rows(tenant_id)), (before, []))
    # The retry keeps the baseline: the node republishes the pack's IP and the same request activates.
    self.publish("Node-A", IP_A)
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertIs(self.repo.get("tenant", tenant_id)["active"], True)

  def test_a_first_contract_without_a_recorded_ip_activates_whatever_the_node_publishes(self):
    _, request_id, tenant_id = self.pending_first_contract({})
    self.publish("Node-A", IP_B, age=timedelta(hours=3))
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertIs(self.repo.get("tenant", tenant_id)["active"], True)
    read = ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))
    # The console's "IP not certified" notice reads exactly this: fixed by contract, no contractIp.
    self.assertEqual(("contractIp" in read["nodes"][0], "ipReason" in read["nodes"][0], read["nodesFixed"]), (False, False, True))

  def test_a_first_preparation_with_a_drifted_pack_ip_writes_nothing(self):
    draft_id = self.create()["draft_id"]
    ok(self, self.update(draft_id, {"display_name": "acme", "domain_id": "acme", "legal": dict(self.legal()),
                                    "items": {"contract": {"effective_from": "2026-10-01"}}, "nodes": [SHARED_A]}))
    ok(self, self.generate(draft_id, snapshot=snapshot_with_ips([SHARED_A], {"Node-A": IP_A})))
    ok(self, self.upload(draft_id))
    self.publish("Node-A", IP_B)
    result = self.activate(draft_id, str(uuid4()))
    refused(self, result, 409, "node_ip_mismatch")
    self.assertEqual(result["nodes"][0]["reason"], "ip_changed")
    self.assertEqual([self.stored(draft_id)["activation"], self.rows("receipt"), self.rows("domain"), self.rows("tenant")],
                     [None, [], [], []])

  def test_an_amendment_printing_ip_a_is_refused_while_the_node_is_at_b_and_an_amended_pack_b_activates(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.publish("Node-A", IP_B)
    first = self.amendment(tenant_id, {"Node-A": IP_A})
    before = self.repo.get("tenant", tenant_id)
    result = self.activate_contract(tenant_id, first)
    refused(self, result, 409, "node_ip_mismatch")
    self.assertEqual(result["nodes"][0]["reason"], "ip_changed")
    self.assertEqual(self.repo.get("tenant", tenant_id), before)
    ok(self, self.activate_contract(tenant_id, self.amendment(tenant_id, {"Node-A": IP_B})))


class TestLaunchSetChecksTheIp(_IpCase):
  def test_a_changed_or_unknown_ip_is_not_selectable_and_an_amendment_with_the_new_ip_clears_it(self):
    tenant_id, engagement = self.amended_tenant({"Node-A": IP_A})
    self.assertEqual([(n["eligible"], n["reason"], n["contractIp"], n["currentIp"]) for n in self.launch_nodes(tenant_id, engagement)],
                     [(True, None, IP_A, IP_A)])
    self.publish("Node-A", IP_B)
    self.assertEqual([(n["eligible"], n["reason"], n["contractIp"], n["currentIp"]) for n in self.launch_nodes(tenant_id, engagement)],
                     [(False, "ip_changed", IP_A, IP_B)])
    self.assertEqual(self.refusal(tenant_id, engagement, ["Node-A"]),
                     [{"nodeAddress": "Node-A", "reason": "ip_changed", "alias": None, "contractIp": IP_A, "currentIp": IP_B}])
    # Every node blocked: the default launch names them too.
    self.assertEqual(self.refusal(tenant_id, engagement),
                     [{"nodeAddress": "Node-A", "reason": "ip_changed", "alias": None, "contractIp": IP_A, "currentIp": IP_B}])
    # Nothing published for two hours and a minute: unknown, current IP none.
    self.publish("Node-A", IP_A, age=timedelta(hours=2, minutes=1))
    self.assertEqual([(n["reason"], n["currentIp"]) for n in self.launch_nodes(tenant_id, engagement)], [("ip_unknown", None)])
    # An amendment recording B: a new engagement under it launches; the old one is archived.
    self.publish("Node-A", IP_B)
    ok(self, self.activate_contract(tenant_id, self.amendment(tenant_id, {"Node-A": IP_B})))
    renewed = ok(self, self.engagement(tenant_id, contract_id="c_3"))
    self.assertEqual([(n["eligible"], n["contractIp"]) for n in self.launch_nodes(tenant_id, renewed)], [(True, IP_B)])
    refused(self, self.service.get_engagement_launch_nodes(self.actor, tenant_id, engagement["engagementId"]), 409, "contract_archived")

  def test_a_contract_without_a_recorded_ip_keeps_launching_and_shows_no_contract_ip(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.store.grant("acme.admin", tenant_id)
    self.service = self.admission_service()
    engagement = ok(self, self.engagement(tenant_id))
    self.assertEqual([(n["eligible"], n["reason"], n.get("contractIp"), n.get("currentIp")) for n in self.launch_nodes(tenant_id, engagement)],
                     [(True, None, None, None)])

  def test_the_ip_reason_comes_before_the_egress_reasons_and_after_the_assignment_ones(self):
    tenant_id, _ = self.amended_tenant({"Node-A": IP_A})
    engagement = ok(self, self.engagement(tenant_id, contract_id="c_2", declared_source_ips=["8.8.8.8"]))
    self.assertEqual(self.launch_nodes(tenant_id, engagement)[0]["reason"], "egress_not_declared")
    self.publish("Node-A", IP_B)
    self.assertEqual(self.launch_nodes(tenant_id, engagement)[0]["reason"], "ip_changed")
    row = self.repo.get("tenant_node", tenant_id, "Node-A")
    self.repo.put("tenant_node", tenant_id, "Node-A", record={**row, "draining": True})
    self.assertEqual(self.launch_nodes(tenant_id, engagement)[0]["reason"], "draining")

  def test_a_directory_that_cannot_be_read_reads_as_ip_unknown(self):
    tenant_id, engagement = self.amended_tenant({"Node-A": IP_A})

    def explode(addresses):
      raise RuntimeError("store")
    self.service.node_directory_reader = explode
    self.assertEqual(self.launch_nodes(tenant_id, engagement)[0]["reason"], "ip_unknown")

  def test_a_running_pass_is_not_cut_when_the_ip_changes_but_the_next_pass_is_refused(self):
    tenant_id, engagement = self.amended_tenant({"Node-A": IP_A})
    binding = self.service.resolve_execution_admission(
      self.actor, tenant_id, engagement["engagementId"], "ea_1").build_binding("coordinator", ["Node-A"])
    self.publish("Node-A", IP_B)
    self.service.reauthorize_execution(binding)  # owner Q2: the current pass finishes
    with self.assertRaises(AdministrationDenied) as denied:
      self.service.reauthorize_execution(binding, new_pass=True)
    self.assertEqual((denied.exception.status_code, denied.exception.error), (409, "ip_changed"))

  def test_a_node_that_publishes_nothing_is_not_drift_and_holds_no_next_pass(self):
    tenant_id, engagement = self.amended_tenant({"Node-A": IP_A})
    binding = self.service.resolve_execution_admission(
      self.actor, tenant_id, engagement["engagementId"], "ea_1").build_binding("coordinator", ["Node-A"])
    self.publish("Node-A", IP_A, age=timedelta(hours=3))
    self.service.reauthorize_execution(binding, new_pass=True)

  def test_the_tenant_node_rows_carry_the_contract_ip_without_a_reason_field(self):
    tenant_id, _ = self.amended_tenant({"Node-A": IP_A})
    self.publish("Node-A", IP_B)
    node = ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))["nodes"][0]
    self.assertEqual((node["contractIp"], node["ip"], node["ipReason"], node["state"]), (IP_A, IP_B, "ip_changed", "assigned"))
    self.assertNotIn("currentIp", node)
    self.assertNotIn("reason", node)

  def test_a_retired_tenant_node_row_keeps_its_reason_and_carries_no_ip_decoration(self):
    _, tenant_id = self.tenant("acme", nodes=[SHARED_A], fixed=True)
    self.publish("Node-A", IP_A)
    self.publish("Node-B", IP_B)
    ok(self, self.activate_contract(tenant_id, self.amendment(tenant_id, {"Node-B": IP_B}, nodes=(PRIVATE_B,))))
    # A tenant amended before RM-249 still holds the dropped node: it reads retired.
    self.repo.put("tenant_node", tenant_id, "Node-A", record={
      "tenant_id": tenant_id, "node_address": "Node-A", "active": True, "mode": "shared", "draining": False,
      "changed_by": "creator", "changed_at": "2026-11-01T00:00:00+00:00"})
    rows = {node["nodeAddress"]: node for node in ok(self, self.plugin.get_tenant_nodes(self.actor, tenant_id))["nodes"]}
    self.assertEqual((rows["Node-A"]["state"], rows["Node-A"]["reason"], "contractIp" in rows["Node-A"], "ipReason" in rows["Node-A"]),
                     ("retired", "not in c_2", False, False))
    self.assertEqual((rows["Node-B"]["contractIp"], rows["Node-B"]["ipReason"]), (IP_B, None))
