"""Assignment APIs through the real plugin, identity and administration adapters."""
import inspect
import json
import unittest
from unittest.mock import PropertyMock, patch
from uuid import uuid4

from pydantic import create_model

from .test_tenant_administration import FakeAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from .contract_fixture import declare_nodes, install_contract, install_attestation
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError


class TestTenantNodePlugin(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.storage = FakeAdministrationStore()
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.cfg_chainstore_peers = ["Node-A", "Node-B"]
    # RM-102: the jobs reader lists this instance's job hkey; a real instance id so an empty
    # enumeration reads as "no jobs", not a storage failure.
    self.plugin.cfg_instance_id = "pentester-api-01"
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.storage, name))
    declare_nodes(CstoreTenantAdministrationStore(self.storage, "deployment"), "Node-A", "Node-B")
    install_attestation(self.plugin)  # RM-339: an activation queues its anchor
    self.actor = {"account_id": "creator"}
    self.tenant = self.create_tenant("one")

  def create_tenant(self, domain):
    request = str(uuid4())
    # RM-083: an account belongs to one tenant, so each further tenant gets its own initial admin.
    admin = "initial" if domain == "one" else f"initial-{domain}"
    if admin != "initial":
      self.storage.account(admin)
    result = self.plugin.prepare_tenant(self.actor, request, domain, domain, admin, **install_contract(self.plugin, ref=f"doc-{domain}"))
    self.assertTrue(result["success"], result)
    tenant = result["data"]["tenantId"]
    self.storage.grant(admin, tenant)
    self.assertTrue(self.plugin.activate_tenant(self.actor, request)["success"])
    return tenant

  def request_model(self):
    # The core template copies these exact endpoint annotations/defaults into Pydantic.
    fields = {parameter.name: (parameter.annotation, parameter.default)
              for parameter in inspect.signature(self.plugin.set_tenant_node_assignment).parameters.values()}
    return create_model("TenantNodeAssignmentRequest", **fields)

  def test_json_mutation_is_visible_through_the_tenant_read_endpoint(self):
    request = self.request_model().model_validate_json(json.dumps({
      "actor": self.actor, "tenant_id": self.tenant, "node_address": "Node-A", "active": True,
    }))
    result = self.plugin.set_tenant_node_assignment(**request.model_dump())
    self.assertEqual(result, {"success": True, "status_code": 200, "data": {
      "tenantId": self.tenant, "nodeAddress": "Node-A", "active": True, "mode": "shared", "state": "assigned",
    }})
    self.assertEqual(self.plugin.get_tenant_nodes({"account_id": "initial"}, self.tenant)["data"], {
      "tenantId": self.tenant,
      "nodes": [{"nodeAddress": "Node-A", "mode": "shared", "state": "assigned", "alias": None, "tags": [], "ip": None,
                 # RM-212: no network monitor here, so a configured peer reads as `unknown`.
                 "readiness": {"online": None, "lastSeen": None, "inDeployment": True, "state": "unknown"}}],
      "canManageAssignments": False, "nodesFixed": False,
    })

  def test_generated_json_model_does_not_coerce_assignment_input(self):
    model = self.request_model()
    self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", True)
    values = (True, False, 0, 1, 0.0, 1.0, "true", "false", "1", "yes", None, [], {})
    for value in values:
      with self.subTest(active=value):
        request = model.model_validate_json(json.dumps({
          "actor": self.actor, "tenant_id": self.tenant, "node_address": "Node-A", "active": value,
        }))
        before = len(self.storage.writes)
        result = self.plugin.set_tenant_node_assignment(**request.model_dump())
        self.assertEqual(result["status_code"], 200 if type(value) is bool else 400, result)
        if type(value) is not bool:
          self.assertEqual(len(self.storage.writes), before)
    for address in (None, 17, True, [], {}, "", " Node-A", "Node\ufeffA", "a" * 257):
      with self.subTest(address=address):
        request = model.model_validate_json(json.dumps({
          "actor": self.actor, "tenant_id": self.tenant, "node_address": address, "active": True,
        }))
        before = len(self.storage.writes)
        self.assertEqual(self.plugin.set_tenant_node_assignment(**request.model_dump())["status_code"], 400)
        self.assertEqual(len(self.storage.writes), before)
    for missing in ("active", "node_address"):
      body = {"actor": self.actor, "tenant_id": self.tenant, "node_address": "Node-A", "active": True}
      del body[missing]
      request = model.model_validate_json(json.dumps(body))
      self.assertEqual(self.plugin.set_tenant_node_assignment(**request.model_dump())["status_code"], 400)

  def test_plugin_rechecks_stored_roles_and_scope_before_configuration_access(self):
    foreign = self.create_tenant("two")
    # RM-083: a tenant-scoped Super-Tenant Admin is not a valid account; only full-portfolio is.
    self.storage.account("platform", memberships=[{"role": "super_tenant_admin", "tenant_id": None}])
    self.assertTrue(self.plugin.set_tenant_node_assignment({"account_id": "platform"}, self.tenant, "Node-A", True)["success"])
    self.storage.account("scoped", memberships=[{"role": "super_tenant_admin", "tenant_id": self.tenant}])
    denied = [({"account_id": "scoped"}, self.tenant, 404), ({"account_id": "scoped"}, foreign, 404)]
    for role in ("super_pentester", "tenant_admin", "tenant_pentester", "tenant_user"):
      self.storage.account(role, memberships=[{"role": role, "tenant_id": self.tenant}])
      denied.append(({"account_id": role, "role": "super_tenant_admin",
                      "tenant_memberships": [{"role": "super_tenant_admin", "tenant_id": None}]},
                     self.tenant, 403))
    self.storage.account("mixed", memberships=[{"role": "tenant_user", "tenant_id": self.tenant},
                                              {"role": "super_tenant_admin", "tenant_id": None}])
    denied.append(({"account_id": "mixed"}, self.tenant, 404))
    with patch.object(self.Plugin, "cfg_chainstore_peers", new_callable=PropertyMock,
                      create=True, side_effect=RuntimeError("private configuration")) as config:
      for actor, tenant, status in denied:
        with self.subTest(actor=actor["account_id"], tenant=tenant):
          before = len(self.storage.writes)
          for active in (True, False):
            result = self.plugin.set_tenant_node_assignment(actor, tenant, "Node-A", active)
            self.assertEqual(result["status_code"], status, result)
          self.assertEqual(len(self.storage.writes), before)
          config.assert_not_called()
      self.storage.account("platform", memberships=[])
      platform = {"account_id": "platform"}
      self.assertEqual(self.plugin.set_tenant_node_assignment(platform, self.tenant, "Node-A", True)["status_code"], 404)
      self.assertEqual(self.plugin.get_tenant_nodes(platform, self.tenant)["status_code"], 404)
      config.assert_not_called()

  def test_unreadable_peers_read_answers_removal_skips_assignment_refuses(self):
    self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", True)
    with patch.object(self.Plugin, "cfg_chainstore_peers", new_callable=PropertyMock,
                      create=True, side_effect=RuntimeError("private configuration")) as config:
      # RM-212: the read evaluates the peers once for `readiness.inDeployment`; an unreadable list still answers.
      read = self.plugin.get_tenant_nodes(self.actor, self.tenant)
      self.assertTrue(read["success"])
      self.assertIsNone(read["data"]["nodes"][0]["readiness"]["inDeployment"])
      config.assert_called_once()
      config.reset_mock()
      self.assertTrue(self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", False)["success"])
      self.assertTrue(self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", False)["success"])
      config.assert_not_called()
      self.assertEqual(self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", True), {
        "success": False, "status": "error", "status_code": 503, "error": "unavailable",
      })
      config.assert_called_once()

  def test_jobs_reader_predicate_checks_cid_status_tenant_binding_and_workers(self):
    """RM-102. The injected `tenant_node_jobs_reader` reuses the `_tenant_job_ids` read path: a
    live job needs no `job_cid`, a non-terminal status (absent counts as running), a binding bound
    to this namespace and tenant, and the node among `workers` or `participant_order`."""
    self.assertTrue(self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", True)["success"])
    reader = self.plugin._execution_service().tenant_node_jobs_reader
    binding = {"namespace": "deployment", "tenant_id": self.tenant, "participant_order": ["Node-A"]}
    cases = {
      "worker_entry": ({"execution_binding": binding, "workers": {"Node-A": {}}, "job_status": "RUNNING"}, True),
      "participant_order_only": ({"execution_binding": binding, "workers": {}}, True),
      "absent_status_counts_as_running": ({"execution_binding": binding, "workers": {"Node-A": {}}}, True),
      "terminal_status": ({"execution_binding": binding, "workers": {"Node-A": {}},
                           "job_status": "FINALIZED"}, False),
      "stopped_status": ({"execution_binding": binding, "workers": {"Node-A": {}},
                          "job_status": "STOPPED"}, False),
      "unreadable_status_of_own_job_counts_as_running": (
        {"execution_binding": binding, "workers": {"Node-A": {}}, "job_status": ["RUNNING"]}, True),
      "malformed_record_of_another_tenant_is_skipped": (
        {"execution_binding": {**binding, "tenant_id": "tn_other", "participant_order": 7},
         "workers": 5, "job_status": {"bad": 1}}, False),
      "malformed_worker_containers": ({"execution_binding": {**binding, "participant_order": 7}, "workers": 5}, False),
      "has_job_cid": ({"execution_binding": binding, "workers": {"Node-A": {}}, "job_cid": "cid-1"}, False),
      "other_tenant": ({"execution_binding": {**binding, "tenant_id": "tn_other"},
                        "workers": {"Node-A": {}}}, False),
      "other_namespace": ({"execution_binding": {**binding, "namespace": "foreign"},
                          "workers": {"Node-A": {}}}, False),
      "neither_worker_nor_participant": ({"execution_binding": {**binding, "participant_order": ["Node-B"]},
                                         "workers": {}}, False),
    }
    for name, (record, expected) in cases.items():
      with self.subTest(case=name):
        self.storage.data.pop(("pentester-api-01", "job-under-test"), None)
        self.storage.chainstore_hset(hkey="pentester-api-01", key="job-under-test", value=record)
        self.assertEqual(reader(self.tenant, "Node-A"), expected)
    self.storage.data.pop(("pentester-api-01", "job-under-test"), None)
    with patch.object(self.plugin, "chainstore_hgetall", side_effect=RuntimeError("private storage")):
      with self.assertRaises(TenantStoreError):
        reader(self.tenant, "Node-A")

  def test_mode_passthrough_preserves_json_types_and_rejects_invalid_values(self):
    model = self.request_model()
    for mode, status in (("private", 200), ("shared", 200), (None, 200),
                         ("Private", 400), (1, 400), (True, 400), ([], 400), ({}, 400)):
      with self.subTest(mode=mode):
        request = model.model_validate_json(json.dumps({
          "actor": self.actor, "tenant_id": self.tenant, "node_address": "Node-A", "active": True,
          "mode": mode,
        }))
        result = self.plugin.set_tenant_node_assignment(**request.model_dump())
        self.assertEqual(result["status_code"], status, result)
        if status == 200:
          self.assertEqual(result["data"]["mode"], mode if mode is not None else "shared")
          self.assertTrue(self.plugin.set_tenant_node_assignment(self.actor, self.tenant, "Node-A", False)["success"])
