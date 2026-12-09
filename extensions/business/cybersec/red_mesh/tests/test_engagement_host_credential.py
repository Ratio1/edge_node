"""RM-167 Phase 2: a host credential on an engagement asset (design/scanning/credentialed-host-audit.md).

The row keeps the public part and the secret store reference, outside the engagement hash; the password
or private key goes to the secret store alone and never into the row, a response or an audit event.
"""
from datetime import datetime, timezone
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import uuid4

from . import test_tenant_engagements as engagements
from . import test_tenant_engagement_plugin as plugin_tests
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
from extensions.business.cybersec.red_mesh.tenancy.engagements import (
  EngagementInvalid, normalize_host_credential_request, validate_engagement)

PASSWORD = "synthetic-host-password"
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nc3ludGhldGljLWtleQ==\n-----END OPENSSH PRIVATE KEY-----\n"
FINGERPRINT = "SHA256:" + "A" * 43
SSH = {"kind": "ssh", "username": "rm-audit", "private_key": KEY, "host_key_sha256": FINGERPRINT}


class TestHostCredentialRequest(unittest.TestCase):
  def test_the_public_part_and_the_secret_are_split(self):
    self.assertEqual(normalize_host_credential_request(SSH),
                     ({"kind": "ssh", "username": "rm-audit", "host_key_sha256": FINGERPRINT}, {"private_key": KEY}))
    self.assertEqual(normalize_host_credential_request({"kind": "ssh", "username": "root", "password": PASSWORD}),
                     ({"kind": "ssh", "username": "root"}, {"password": PASSWORD}))
    # The model accepts WinRM (Phase 5 runs it; the launch refuses it until then).
    self.assertEqual(normalize_host_credential_request({"kind": "winrm", "username": "Administrator",
                                                        "password": PASSWORD}),
                     ({"kind": "winrm", "username": "Administrator"}, {"password": PASSWORD}))

  def test_invalid_requests_are_refused_without_the_secret_in_the_error(self):
    for change in ({"kind": "rdp"}, {"username": ""}, {"username": "a b"}, {"username": "-x"},
                   {"password": PASSWORD},  # both secrets
                   {"private_key": None}, {"private_key": ""}, {"private_key": PASSWORD},  # not a key
                   {"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----" + "x" * 20000},
                   {"host_key_sha256": "SHA256:short"}, {"host_key_sha256": "A" * 43}, {"extra": 1}):
      with self.subTest(change=change):
        request = {key: value for key, value in {**SSH, **change}.items() if value is not None}
        with self.assertRaises(EngagementInvalid) as caught:
          normalize_host_credential_request(request)
        self.assertEqual(caught.exception.code, "host_credential_invalid")
        text = "".join(traceback.format_exception(caught.exception))
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn("c3ludGhldGljLWtleQ", text)
    for request in (None, [], {"kind": "winrm", "username": "a", "private_key": KEY},
                    {"kind": "winrm", "username": "a", "password": PASSWORD, "host_key_sha256": FINGERPRINT},
                    {"kind": "ssh", "username": "a"}):
      with self.subTest(request=request), self.assertRaises(EngagementInvalid):
        normalize_host_credential_request(request)


class TestHostCredentialService(unittest.TestCase):
  """Through the real administration service and CStore store, as the RM-165 RoE service tests."""
  setUp_engagements = engagements.TestTenantEngagements.setUp
  new_tenant = engagements.TestTenantEngagements.new_tenant
  fields = engagements.TestTenantEngagements.fields
  default_assets = engagements.TestTenantEngagements.default_assets
  create = engagements.TestTenantEngagements.create
  refused = engagements.TestTenantEngagements.refused

  def setUp(self):
    self.setUp_engagements()
    self.service.clock = lambda: datetime(2026, 10, 15, tzinfo=timezone.utc)
    self.engagement = self.create()["data"]
    self.id = self.engagement["engagementId"]

  def put(self, credential, asset="ea_1", actor=None):
    return self.service.set_engagement_host_credential(actor or self.actor, self.tenant, self.id, asset, credential)

  def row(self):
    return self.store.get("engagement", self.tenant, self.id)

  def test_set_replace_and_clear_keep_the_hash_and_read_back_without_the_reference(self):
    network, webapp, model = self.engagement["assets"]
    self.assertEqual(network["hostCredential"], {"set": False})
    self.assertNotIn("hostCredential", webapp)
    self.assertNotIn("hostCredential", model)
    result = self.put({"kind": "ssh", "username": "rm-audit", "host_key_sha256": FINGERPRINT, "secret_ref": "ref-1", "secret_store_unsafe_fallback": True})
    self.assertTrue(result["success"], result)
    self.assertEqual(result["data"]["assets"][0]["hostCredential"],
                     {"kind": "ssh", "username": "rm-audit", "hostKeySha256": FINGERPRINT, "set": True})
    self.assertEqual(result["data"]["engagementHash"], self.engagement["engagementHash"])
    self.assertNotIn("ref-1", json.dumps(result))
    self.assertNotIn("previousSecretRef", result["data"])
    self.assertNotIn("Fallback", json.dumps(result))
    self.assertEqual(self.row()["host_credentials"]["ea_1"]["secret_ref"], "ref-1")
    # F1: the fallback flag sits beside the reference, so the data-maintenance backup withholds the file.
    self.assertIs(self.row()["host_credentials"]["ea_1"]["secret_store_unsafe_fallback"], True)
    # Replace: the new reference wins.
    replaced = self.put({"kind": "winrm", "username": "Administrator", "secret_ref": "ref-2",
                         "secret_store_unsafe_fallback": False})
    # F2: the replaced reference goes back to the plugin (which deletes the file and drops the key).
    self.assertEqual(replaced["data"]["previousSecretRef"], "ref-1")
    read = self.service.get_engagement(self.actor, self.tenant, self.id)["data"]["engagement"]
    self.assertEqual(read["assets"][0]["hostCredential"],
                     {"kind": "winrm", "username": "Administrator", "hostKeySha256": None, "set": True})
    self.assertEqual(self.row()["host_credentials"]["ea_1"]["secret_ref"], "ref-2")
    # A set that yields the same reference hands back nothing to delete: the file is the one just bound.
    same = self.put({"kind": "winrm", "username": "Administrator", "secret_ref": "ref-2",
                     "secret_store_unsafe_fallback": False})
    self.assertNotIn("previousSecretRef", same["data"])
    cleared = self.put(None)
    self.assertEqual(cleared["data"]["previousSecretRef"], "ref-2")
    self.assertEqual((cleared["data"]["assets"][0]["hostCredential"], cleared["data"]["replayed"]),
                     ({"set": False}, False))
    self.assertNotIn("host_credentials", self.row())
    writes = len(self.owner.writes)
    self.assertIs(self.put(None)["data"]["replayed"], True)
    self.assertEqual(len(self.owner.writes), writes)

  def test_other_writes_keep_the_credential(self):
    self.assertTrue(self.put({"kind": "ssh", "username": "u", "secret_ref": "ref-1", "secret_store_unsafe_fallback": True})["success"])
    self.assertTrue(self.service.suspend_engagement(self.actor, self.tenant, self.id, "Hold")["success"])
    self.assertEqual(self.row()["host_credentials"]["ea_1"]["secret_ref"], "ref-1")

  def test_only_a_network_asset_of_an_active_engagement_takes_one_and_only_an_asset_manager_sets_it(self):
    credential = {"kind": "ssh", "username": "u", "secret_ref": "ref-1", "secret_store_unsafe_fallback": True}
    for asset in ("ea_2", "ea_3"):
      self.refused(self.put(credential, asset), 400, "host_credential_asset_kind")
    self.refused(self.put(credential, "ea_9"), 400, "engagement_asset_not_locked")
    self.refused(self.put(credential, "ea_x"), 400, "invalid_request")
    self.owner.account("platform-pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.refused(self.put(credential, actor={"account_id": "platform-pentester"}), 403, "forbidden")
    self.refused(self.service.set_engagement_host_credential(self.actor, self.tenant, "en_" + str(uuid4()), "ea_1",
                                                            credential), 404, "not_found")
    # The administration takes only the stored shape: a secret field is refused, never stored.
    self.refused(self.put({**credential, "password": PASSWORD}), 400, "host_credential_invalid")
    self.assertTrue(self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")["success"])
    self.refused(self.put(credential), 400, "engagement_revoked")
    self.assertNotIn("host_credentials", self.row())

  def test_a_stored_credential_of_another_shape_makes_the_row_invalid(self):
    self.assertTrue(self.put({"kind": "ssh", "username": "u", "secret_ref": "ref-1", "secret_store_unsafe_fallback": True})["success"])
    row = self.row()
    entry = row["host_credentials"]["ea_1"]
    validate_engagement(row, (self.tenant, self.id))
    for credentials in ({"ea_1": {**entry, "password": PASSWORD}}, {"ea_2": entry}, {"ea_9": entry},
                        {"ea_1": {**entry, "kind": "winrm", "host_key_sha256": FINGERPRINT}},
                        {"ea_1": {**entry, "secret_ref": ""}}, {}, [],
                        {"ea_1": {key: value for key, value in entry.items() if key != "secret_store_unsafe_fallback"}},
                        {"ea_1": {**entry, "secret_store_unsafe_fallback": "yes"}}):
      with self.subTest(credentials=credentials), self.assertRaises(ValueError):
        validate_engagement({**row, "host_credentials": credentials}, (self.tenant, self.id))


class TestHostCredentialAdmission(unittest.TestCase):
  """`kind: winrm` is accepted by the model and refused at launch until Phase 5 (D-03)."""
  setUp_engagements = engagements.TestTenantEngagements.setUp
  new_tenant = engagements.TestTenantEngagements.new_tenant
  fields = engagements.TestTenantEngagements.fields
  default_assets = engagements.TestTenantEngagements.default_assets
  create = engagements.TestTenantEngagements.create
  setUp_service = TestHostCredentialService.setUp
  put = TestHostCredentialService.put

  def setUp(self):
    self.setUp_service()
    self.service.configured_peers_reader = lambda: ["node-a"]
    self.assertTrue(self.service.set_tenant_node_assignment(self.actor, self.tenant, "node-a", True)["success"])

  def test_a_winrm_credential_refuses_the_launch_and_an_ssh_one_does_not(self):
    self.assertTrue(self.put({"kind": "winrm", "username": "Administrator", "secret_ref": "ref-1", "secret_store_unsafe_fallback": True})["success"])
    with self.assertRaises(AdministrationDenied) as caught:
      self.service.resolve_execution_admission(self.actor, self.tenant, self.id, "ea_1")
    self.assertEqual((caught.exception.status_code, caught.exception.error), (400, "host_credential_winrm_unsupported"))
    self.assertTrue(self.put({"kind": "ssh", "username": "u", "secret_ref": "ref-2", "secret_store_unsafe_fallback": True})["success"])
    context = self.service.resolve_execution_admission(self.actor, self.tenant, self.id, "ea_1")
    # The launch facts never carry the credential or its reference.
    self.assertNotIn("ref-2", json.dumps(context.to_dict()))


class TestHostCredentialEndpoint(unittest.TestCase):
  """The plugin endpoint: authorize, write the secret to the secret store, then bind its reference."""
  setUp_plugin = plugin_tests.TestTenantEngagementPlugin.setUp
  call_json = plugin_tests.TestTenantEngagementPlugin.call_json
  upload = plugin_tests.TestTenantEngagementPlugin.upload
  create = plugin_tests.TestTenantEngagementPlugin.create
  refused = plugin_tests.TestTenantEngagementPlugin.refused

  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh import pentester_api_01
    cls.Plugin = pentester_api_01.PentesterApi01Plugin
    cls.module = pentester_api_01

  def setUp(self):
    self.setUp_plugin()
    self.engagement = self.create()["data"]
    self.events.clear()
    self.saved, self.deleted, self.delete_fails = [], [], False
    test = self

    class FakeSecretStore:
      def __init__(self, owner):
        test.assertIs(owner, test.plugin)

      def save_host_credentials(self, **kwargs):
        test.saved.append(kwargs)
        self.last_key_metadata = {"unsafe_fallback": True}
        return "ref-%d" % len(test.saved)

      def delete_secret(self, secret_ref):
        test.deleted.append(secret_ref)
        if test.delete_fails:
          raise RuntimeError("boom")
        return True
    patcher = patch.object(self.module, "R1fsSecretStore", FakeSecretStore)
    patcher.start()
    self.addCleanup(patcher.stop)

  def call(self, credential, actor=None):
    return self.call_json("set_engagement_host_credential", actor=actor or self.actor, tenant_id=self.tenant,
                          engagement_id=self.engagement["engagementId"], engagement_asset_id="ea_1",
                          host_credential=credential)

  def test_the_secret_reaches_only_the_secret_store(self):
    result = self.call(SSH)
    self.assertTrue(result["success"], result)
    self.assertEqual(self.saved, [{"tenant_id": self.tenant, "engagement_id": self.engagement["engagementId"],
                                   "asset_id": "ea_1", "payload": {"private_key": KEY}}])
    self.assertEqual(result["data"]["assets"][0]["hostCredential"],
                     {"kind": "ssh", "username": "rm-audit", "hostKeySha256": FINGERPRINT, "set": True})
    stored = repr(self.storage.data)
    self.assertIn("ref-1", stored)
    for text in (json.dumps(result), stored, json.dumps(self.events)):
      self.assertNotIn("c3ludGhldGljLWtleQ", text)
    self.assertEqual(self.events, [("engagement_host_credential_set", {
      "tenant_id": self.tenant, "engagement_id": self.engagement["engagementId"],
      "engagement_hash": self.engagement["engagementHash"], "actor": "creator",
      "engagement_asset_id": "ea_1", "kind": "ssh"})])
    self.assertIn("'secret_store_unsafe_fallback': True", stored)
    self.assertEqual(self.deleted, [])
    self.events.clear()
    # F2: a replace deletes the replaced file, best effort; a failed delete does not fail the request.
    logged = []
    self.plugin.P = lambda message, **kwargs: logged.append(message)
    self.delete_fails = True
    replaced = self.call(SSH)
    self.assertTrue(replaced["success"], replaced)
    self.assertEqual(self.deleted, ["ref-1"])
    self.assertEqual(logged, ["Host credential file delete failed: RuntimeError"])
    self.delete_fails = False
    cleared = self.call(None)
    self.assertEqual(cleared["data"]["assets"][0]["hostCredential"], {"set": False})
    self.assertEqual(self.deleted, ["ref-1", "ref-2"])
    self.call(None)
    self.assertEqual(self.deleted, ["ref-1", "ref-2"])
    self.assertEqual([event for event, _ in self.events],
                     ["engagement_host_credential_set", "engagement_host_credential_cleared"])
    for text in (json.dumps(replaced), json.dumps(cleared), json.dumps(self.events)):
      self.assertNotIn("ref-1", text)
      self.assertNotIn("ref-2", text)
      self.assertNotIn("previousSecretRef", text)

  def test_a_winrm_launch_refusal_is_audited(self):
    self.assertTrue(self.call({"kind": "winrm", "username": "Administrator", "password": PASSWORD})["success"])
    self.events.clear()
    _, _, denial = self.plugin._admit_execution(self.actor, self.tenant, self.engagement["engagementId"], "ea_1",
                                                scan_type="network", target="192.0.2.10")
    self.assertEqual((denial["status_code"], denial["error"]), (400, "host_credential_winrm_unsupported"))
    self.assertEqual([(event, details["reason"]) for event, details in self.events],
                     [("launch_refused", "host_credential_winrm_unsupported")])

  def test_a_refused_caller_or_request_writes_no_secret(self):
    self.storage.account("viewer-2", memberships=[{"role": "tenant_user", "tenant_id": self.tenant}])
    self.refused(self.call(SSH, actor={"account_id": "viewer-2"}), 403, "forbidden")
    self.refused(self.call({**SSH, "password": PASSWORD}), 400, "host_credential_invalid")
    self.refused(self.call("not-a-credential"), 400, "host_credential_invalid")
    self.assertEqual((self.saved, self.events), ([], []))

  def test_a_secret_store_failure_binds_nothing(self):
    def fail(**kwargs):
      raise ValueError("host_credential_store_failed")
    with patch.object(self.module.R1fsSecretStore, "save_host_credentials", side_effect=fail, create=True):
      self.refused(self.call(SSH), 503, "host_credential_store_failed")
    read = self.call_json("get_engagement", actor=self.actor, tenant_id=self.tenant,
                          engagement_id=self.engagement["engagementId"])
    self.assertEqual(read["data"]["engagement"]["assets"][0]["hostCredential"], {"set": False})
    self.assertEqual(self.events, [])

  def test_an_unexpected_failure_answers_opaquely_so_the_web_layer_never_logs_the_arguments(self):
    logged = []
    self.plugin.P = lambda message, **kwargs: logged.append(message)
    with patch.object(self.Plugin, "_call_tenant_administration", side_effect=RuntimeError(KEY)):
      self.refused(self.call(SSH), 503, "unavailable")
    self.assertEqual(logged, ["Host credential write failed: RuntimeError"])


if __name__ == "__main__":
  unittest.main()
