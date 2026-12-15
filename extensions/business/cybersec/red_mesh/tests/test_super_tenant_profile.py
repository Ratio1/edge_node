"""RM-110 phase 1: the super-tenant profile through the real plugin endpoints, service and adapters."""
import copy
import json
import unittest
from uuid import uuid4

from .test_tenant_administration import FakeAdministrationStore
from .test_tenant_drafts import TENANCY_HKEY, ok, refused

PROFILE_KEY = (TENANCY_HKEY, '["super_tenant_profile","deployment","deployment"]')
FIELDS = ("legal_name", "registration_id", "vat_id", "address", "signer_name", "signer_role", "contact_email",
          "contact_phone")
EMPTY = {**{key: "" for key in FIELDS}, "updated_by": None, "updated_at": None}
# RM-134 adds `edit_branding`; RM-314 locks it by default, company details stay open.
OPEN = {"edit_company_details": True, "edit_branding": False}
PROVIDER = {"legal_name": "RedMesh Security SRL", "registration_id": "RO98765432", "vat_id": "RO98765432",
            "address": "Bd. Exemplu 10, Bucuresti", "signer_name": "Maria Ionescu", "signer_role": "CEO",
            "contact_email": "legal@redmesh.example", "contact_phone": "+40 700 100 100"}


class _ProfileCase(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.store = FakeAdministrationStore()
    self.store.account("other-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": None}])
    self.store.account("pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.store.account("scoped-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": "tn_" + str(uuid4())}])
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.P = lambda *args, **kwargs: None
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.store, name))
    self.events = []
    self.plugin._log_audit_event = lambda event, details, **kwargs: (self.events.append((event, details)) or {"seq": len(self.events)})
    self.actor = {"account_id": "creator"}

  def get(self, actor=None):
    """The profile out of the RM-132 envelope `{"profile", "permissions"}` (`permissions` asserted
    in `TestProfilePermissions`)."""
    result = self.plugin.get_super_tenant_profile(actor or self.actor)
    if result.get("success"):
      self.assertEqual(set(result["data"]), {"profile", "permissions"})
      return {**result, "data": result["data"]["profile"]}
    return result

  def update(self, changes, actor=None):
    return self.plugin.update_super_tenant_profile(actor or self.actor, changes)


class TestProfileRecord(_ProfileCase):
  def test_the_empty_profile_is_answered_without_a_write(self):
    self.assertEqual(ok(self, self.get()), EMPTY)
    self.assertEqual(self.store.writes, [])
    self.assertNotIn(PROFILE_KEY, self.store.data)
    self.assertEqual(self.events, [])

  def test_a_partial_update_writes_the_row_with_its_attribution_and_is_audited_by_key(self):
    del self.plugin._log_audit_event
    self.plugin.cfg_instance_id = "jobs"
    self.plugin.ee_addr = "test-node"
    self.plugin._audit_log = []
    profile = ok(self, self.update({"legal_name": " RedMesh Security SRL ", "contact_email": PROVIDER["contact_email"]}))
    self.assertEqual(profile, {**EMPTY, "legal_name": PROVIDER["legal_name"], "contact_email": PROVIDER["contact_email"],
                               "updated_by": "creator", "updated_at": profile["updated_at"]})
    self.assertTrue(profile["updated_at"])
    row = self.store.data[PROFILE_KEY]
    self.assertEqual((row["kind"], row["ids"], row["namespace"]), ("super_tenant_profile", ["deployment"], "deployment"))
    # The keys that changed, never their values.
    decision, = self.plugin._audit_store().list()["entries"]
    self.assertEqual(decision["action"], "super_tenant_profile_updated")
    self.assertEqual(decision["actor"]["account_id"], "creator")
    self.assertEqual(self.plugin._audit_log[-1]["changed"], ["contact_email", "legal_name"])
    self.assertNotIn(PROVIDER["legal_name"], json.dumps([decision, self.plugin._audit_log]))
    self.assertEqual(ok(self, self.get()), profile)
    # The other fields are kept; another Super-Tenant Admin's update is attributed to them.
    again = ok(self, self.update({"signer_name": PROVIDER["signer_name"]}, actor={"account_id": "other-sta"}))
    self.assertEqual((again["legal_name"], again["signer_name"], again["updated_by"]),
                     (PROVIDER["legal_name"], PROVIDER["signer_name"], "other-sta"))
    second = self.plugin._audit_store().list()["entries"][-1]
    self.assertEqual((second["action"], second["actor"]["account_id"]), ("super_tenant_profile_updated", "other-sta"))
    self.assertEqual(self.plugin._audit_log[-1]["changed"], ["signer_name"])
    # Unchanged values write nothing and audit nothing.
    writes, events = len(self.store.writes), len(self.plugin._audit_store().list()["entries"])
    self.assertEqual(ok(self, self.update({"signer_name": PROVIDER["signer_name"]})), again)
    self.assertEqual(ok(self, self.update({})), again)
    self.assertEqual((len(self.store.writes), len(self.plugin._audit_store().list()["entries"])), (writes, events))
    # Emptiness is allowed; the full block round-trips.
    cleared = ok(self, self.update({"legal_name": ""}))
    self.assertEqual((cleared["legal_name"], cleared["updated_by"]), ("", "creator"))
    full = ok(self, self.update(dict(PROVIDER)))
    self.assertEqual({key: full[key] for key in FIELDS}, PROVIDER)
    self.assertEqual(ok(self, self.get()), full)
    self.assertFalse(any(PROVIDER["legal_name"] in json.dumps(details) for _, details in self.events))

  def test_malformed_changes_are_refused_without_a_write(self):
    cases = {"not a dict": None, "list": [], "unknown key": {"name": "x"}, "nested": {"legal_name": {"x": 1}},
             "type": {"vat_id": 7}, "long": {"address": "x" * 201}, "control character": {"legal_name": "A\x00B"}}
    for label, changes in cases.items():
      with self.subTest(label):
        refused(self, self.update(changes), 400, "invalid_request")
    self.assertEqual(self.store.writes, [])
    self.assertEqual(self.events, [])
    # A refused change leaves a stored profile as it was.
    ok(self, self.update({"legal_name": "X"}))
    before = copy.deepcopy(self.store.data[PROFILE_KEY])
    refused(self, self.update({"legal_name": "Y", "nope": "1"}), 400, "invalid_request")
    self.assertEqual(self.store.data[PROFILE_KEY], before)
    self.assertEqual(len(self.events), 1)

  def test_contact_formats_are_refused_by_field_without_a_write(self):
    # RM-132: the provider contacts have a format; emptiness stays allowed.
    for field, code in (("contact_email", "contact_email_invalid"), ("contact_phone", "contact_phone_invalid")):
      with self.subTest(field=field):
        refused(self, self.update({"legal_name": "X", field: "foo"}), 400, code)
    self.assertEqual((self.store.writes, self.events), ([], []))
    profile = ok(self, self.update({"contact_email": "a@b.co", "contact_phone": ""}))
    self.assertEqual((profile["contact_email"], profile["contact_phone"]), ("a@b.co", ""))


class TestProfilePermissions(_ProfileCase):
  """RM-132: `SUPER_TENANT_PERMISSIONS`, deployment configuration read through the plugin's `cfg_*`."""

  def permissions(self):
    result = self.plugin.get_super_tenant_profile(self.actor)
    return ok(self, result)["permissions"]

  def test_the_read_reports_the_flags_and_the_default_is_open(self):
    # The test plugin has no `cfg_super_tenant_permissions`: the class CONFIG default applies.
    self.assertEqual(self.permissions(), OPEN)
    self.assertEqual(ok(self, self.update({"legal_name": "X"}))["legal_name"], "X")

  def test_a_locked_deployment_refuses_the_update_before_any_read_and_still_answers_the_profile(self):
    ok(self, self.update({"legal_name": "X"}))
    before, events = copy.deepcopy(self.store.data), list(self.events)
    self.plugin.cfg_super_tenant_permissions = {"edit_company_details": False}
    refused(self, self.update({"legal_name": "Y"}), 403, "company_details_locked")
    self.assertEqual((self.store.data, self.events), (before, events))
    data = ok(self, self.plugin.get_super_tenant_profile(self.actor))
    self.assertEqual((data["profile"]["legal_name"], data["permissions"]),
                     ("X", {"edit_company_details": False, "edit_branding": False}))
    # The PUT answer stays the bare profile on the wire; the GET carries the envelope.
    self.plugin.cfg_super_tenant_permissions = {"edit_company_details": True}
    self.assertEqual(set(ok(self, self.update({"legal_name": "Z"}))), set(EMPTY))

  def test_the_flag_is_coerced_and_unknown_keys_are_dropped(self):
    cases = {"absent": {}, "yes": {"edit_company_details": "yes"}, "one": {"edit_company_details": 1},
             "true string": {"edit_company_details": "True"}, "extra": {"edit_company_details": True, "edit_logo": False},
             "not a dict": "nope"}
    for label, value in cases.items():
      with self.subTest(label):
        self.plugin.cfg_super_tenant_permissions = value
        self.assertEqual(self.permissions(), OPEN)
    for label, value in {"false": False, "zero": 0, "false string": " False ", "no": "no", "off": "OFF", "zero string": "0",
                         "empty string": ""}.items():
      with self.subTest(label):
        self.plugin.cfg_super_tenant_permissions = {"edit_company_details": value}
        self.assertEqual(self.permissions(), {**OPEN, "edit_company_details": False})
        refused(self, self.update({"legal_name": "Y"}), 403, "company_details_locked")

  def test_the_service_without_a_reader_is_open(self):
    from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
    self.assertEqual(TenantAdministrationService(None, None)._super_tenant_permissions(), OPEN)
    broken = TenantAdministrationService(None, None, super_tenant_permissions_reader=lambda: "nope")
    self.assertEqual(broken._super_tenant_permissions(), OPEN)


class TestProfileRoles(_ProfileCase):
  def test_only_a_full_portfolio_super_tenant_admin_reads_or_writes(self):
    ok(self, self.update({"legal_name": "X"}))
    data, events = copy.deepcopy(self.store.data), list(self.events)
    calls = {"get": lambda actor: self.plugin.get_super_tenant_profile(actor),
             "update": lambda actor: self.plugin.update_super_tenant_profile(actor, {"legal_name": "Y"})}
    actors = {"tenant account": {"account_id": "initial"}, "super pentester": {"account_id": "pentester"},
              "tenant-scoped STA": {"account_id": "scoped-sta"}, "unknown": {"account_id": "nobody"},
              "no actor": None}
    for label, actor in actors.items():
      for name, call in calls.items():
        with self.subTest(actor=label, operation=name):
          result = call(actor)
          self.assertFalse(result["success"], result)
          if label in ("tenant account", "super pentester"):
            self.assertEqual((result["status_code"], result["error"]), (403, "forbidden"))
          else:
            self.assertEqual(result["status_code"], 404)
          self.assertNotIn("data", result)
    self.assertEqual(self.store.data, data)
    self.assertEqual(self.events, events)

  def test_no_namespace_means_unavailable_before_any_storage_access(self):
    self.plugin._stream_id = None
    for name in ("get_super_tenant_profile", "update_super_tenant_profile", "get_super_tenant_provider"):
      with self.subTest(name):
        self.assertEqual(getattr(self.Plugin, name).__http_method__, "post")
        self.assertEqual(getattr(self.plugin, name)(actor=self.actor)["status_code"], 503)
    self.assertEqual(self.store.writes, [])


class TestProviderRead(_ProfileCase):
  """The provider block printed on every report: the eight profile fields, read by any active account;
  never the attribution or the deployment's permission flags."""

  def provider(self, actor):
    return self.plugin.get_super_tenant_provider(actor)

  def test_an_empty_profile_is_answered_to_any_active_account_without_a_write(self):
    for account_id in ("creator", "initial", "pentester"):
      with self.subTest(actor=account_id):
        self.assertEqual(ok(self, self.provider({"account_id": account_id})), {key: "" for key in FIELDS})
    self.assertEqual((self.store.writes, self.events), ([], []))
    self.assertNotIn(PROFILE_KEY, self.store.data)

  def test_a_tenant_account_reads_exactly_the_eight_fields(self):
    ok(self, self.update(dict(PROVIDER)))
    data = ok(self, self.provider({"account_id": "initial"}))
    self.assertEqual(data, PROVIDER)
    for key in ("updated_by", "updated_at", "permissions", "profile"):
      self.assertNotIn(key, data)

  def test_unknown_inactive_and_no_actor_are_refused(self):
    ok(self, self.update(dict(PROVIDER)))
    self.store.account("gone", active=False)
    for actor in ({"account_id": "nobody"}, {"account_id": "gone"}, {}, None):
      with self.subTest(actor=actor):
        result = self.provider(actor)
        self.assertFalse(result["success"], result)
        self.assertEqual(result["status_code"], 404)
        self.assertNotIn("data", result)


if __name__ == "__main__":
  unittest.main()
