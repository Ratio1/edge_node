"""A real audit writer backed by isolated in-memory CStore fields for boundary doubles."""
from contextlib import contextmanager
from types import MethodType, SimpleNamespace

from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy import tenancy_namespace
from .read_endpoint_fixtures import read_endpoint_fixture


class AuditOwner(SimpleNamespace):
  def _log_audit_event(self, event, details, *, required=True, projection=None, fail_open=False):
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin._log_audit_event(self, event, details, required=required, projection=projection,
                                             fail_open=fail_open)


def install_audit_store(owner, Plugin):
  fields = {}
  storage = SimpleNamespace(ee_addr=getattr(owner, "ee_addr", "test-node"),
                            cfg_instance_id=owner.cfg_instance_id)
  storage.chainstore_hget = lambda *, hkey, key: fields.get((hkey, key))
  storage.chainstore_hset = lambda *, hkey, key, value: fields.__setitem__((hkey, key), value) or True
  storage.chainstore_hkeys = lambda *, hkey: [key for store, key in fields if store == hkey]
  owner.ee_addr = storage.ee_addr
  owner._audit_store = lambda: CstoreAuditStore(storage, tenancy_namespace(owner))
  owner._get_job_state_repository = MethodType(Plugin._get_job_state_repository, owner)
  return fields


@contextmanager
def audited_read_endpoint_fixture(**kwargs):
  with read_endpoint_fixture(**kwargs, owner_cls=AuditOwner) as fixture:
    fixture.audit_fields = install_audit_store(fixture.owner, fixture.Plugin)
    yield fixture


class AdministrativeAuditProbe:
  """Run real decision writes against a fake CStore and inspect domain state at the append."""
  def __init__(self, plugin):
    self.reject = None
    self.observe = lambda event: None
    plugin.cfg_instance_id = "jobs"
    install_audit_store(plugin, type(plugin))
    self.store = plugin._audit_store
    storage = self.store().owner
    original = storage.chainstore_hset

    def write(*, hkey, key, value):
      if hkey == self.store().chain_key and isinstance(value, dict) and "action" in value:
        self.observe(value["action"])
        if value["action"] == self.reject:
          return False
      return original(hkey=hkey, key=key, value=value)

    storage.chainstore_hset = write
    plugin._log_audit_event = MethodType(type(plugin)._log_audit_event, plugin)

  def entries(self):
    return self.store().list()["entries"]

  def check_change(self, case, operation, event, state, *, actor="creator", tenant_id=None,
                   object_kind=None, object_id=None):
    """Refuse the same action, then allow it, asserting durable chain and state independently."""
    from copy import deepcopy
    previous = deepcopy(state())
    start = len(self.entries())
    self.reject = event
    result = operation()
    case.assertEqual((result.get("status_code"), result.get("error")), (404, "not_found"))
    case.assertEqual(state(), previous)
    case.assertNotIn(event, [row["action"] for row in self.entries()[start:]])
    self.reject = None
    observed = []

    def observe(action):
      if action == event:
        observed.append(deepcopy(state()))

    self.observe = observe
    result = operation()
    self.observe = lambda event: None
    case.assertTrue(result.get("success"), result)
    case.assertEqual(observed, [previous])
    case.assertNotEqual(state(), previous)
    entries = [row for row in self.entries()[start:] if row["action"] == event]
    case.assertEqual(len(entries), 1)
    entry = entries[0]
    case.assertEqual((entry["actor"]["account_id"], entry["tenant_id"], entry["outcome"]),
                     (actor, tenant_id, "allowed"))
    case.assertEqual(entry["actor"]["source"], "api")
    case.assertEqual(entry["actor"]["role"], "tenant_admin" if actor == "initial" else "super_tenant_admin")
    if object_kind:
      case.assertEqual(entry["object"], {"kind": object_kind, "id": object_id})
    return result["data"]
