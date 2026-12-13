"""RM-292 phase 4b, fix round 1: the forwarded access decision over the real HTTP guard, the lock around its
lookup and append, the shared scope of a state change, and the policy-read fallback (contract §14.1, §14.4, §14.6)."""
import ast
import asyncio
import json
import queue
import sys
import threading
import types
from uuid import uuid4
from copy import deepcopy
from functools import partial
from unittest.mock import patch

from jinja2 import Environment, FileSystemLoader

from extensions.business.cybersec.red_mesh.services import action_wallet_signature as action
from .test_membership_signing import TOKEN, AccessCase, prior_hash
from .test_signing_policy import TENANCY_HKEY
from .test_tenant_execution_native import FRAMEWORK_ROOT, PLUGIN_PATH, _Comms

ROUTE = "record_audit_event"


def render_audit_route():
  """The generated native server with the real `record_audit_event` route (the shared harness renders only the
  read and effect routes). Same assembly as `test_tenant_execution_native._render_native`."""
  plugin = next(node for node in ast.parse(PLUGIN_PATH.read_text()).body
                if isinstance(node, ast.ClassDef) and node.name == "PentesterApi01Plugin")
  original = next(node for node in plugin.body if isinstance(node, ast.FunctionDef) and node.name == ROUTE)
  decorator = next(item for item in original.decorator_list
                   if isinstance(item, ast.Call) and getattr(item.func, "attr", None) == "endpoint")
  options = {keyword.arg: ast.literal_eval(keyword.value) for keyword in decorator.keywords}
  method = deepcopy(original)
  method.body, method.decorator_list = [ast.Pass()], []
  native_path = FRAMEWORK_ROOT / "business/default/web_app/fast_api_web_app.py"
  native = next(node for node in ast.parse(native_path.read_text()).body
                if isinstance(node, ast.ClassDef) and node.name == "FastApiWebAppPlugin")
  init = deepcopy(next(node for node in native.body if isinstance(node, ast.FunctionDef) and node.name == "_init_endpoints"))
  harness = ast.ClassDef(name="Harness", bases=[], keywords=[], body=[method, init], decorator_list=[])
  namespace = {}
  exec(compile(ast.fix_missing_locations(ast.Module(body=[harness], type_ignores=[])), "<audit-route>", "exec"), namespace)
  instance = namespace["Harness"]()
  instance.cfg_endpoints = []
  instance.P = lambda *_args, **_kwargs: None
  route = getattr(namespace["Harness"], ROUTE)
  route.__endpoint__ = True
  route.__http_method__ = options["method"]
  route.__require_token__ = options.get("require_token", False)
  instance._init_endpoints()
  instance.render_args = dict(
    additional_fastapi_data={}, manager_port=1, manager_auth=repr(b"fixture-only"), request_timeout=1,
    api_title=repr("audit fixture"), api_summary=repr("fixture"), api_description=repr("fixture"),
    api_version=repr("fixture"), static_directory=".", debug_web_app=False, debug_timings=False,
    debug_timings_steps=False, default_route=None, profile_rate=0, profile_log_per_request=False,
    node_comm_params=instance._node_comms_jinja_args, html_files=[])
  return Environment(loader=FileSystemLoader(str(FRAMEWORK_ROOT / "business/base/uvicorn_templates"))).get_template(
    "basic_server.j2").render(instance.render_args)


class Wire:
  """The route through the real generated server, the framework's response formatting and the HTTP guard."""

  def __init__(self, case, response_format):
    from fastapi import FastAPI  # noqa: F401  (imported outside the sys.modules rollback)
    from extensions.business.cybersec.red_mesh.tenancy import http_runtime
    from .test_postponed_analyze_native_ipc import _SchedulerHarness
    scheduler = _SchedulerHarness.__new__(_SchedulerHarness)
    scheduler.cfg_log_requests = False
    scheduler.cfg_response_format = response_format
    scheduler.get_additional_fastapi_data = lambda: {}
    scheduler.on_response = lambda *_args: None
    scheduler._client_queue = queue.Queue()
    scheduler._endpoints = {ROUTE: partial(case.Plugin.record_audit_event, case.plugin)}

    class Comms(_Comms):
      async def call_plugin(self, name, *args, **kwargs):
        self.calls.append((name, args, kwargs))
        scheduler._process_incoming_request({"id": "audit-fixture", "value": [name, *args]})
        return scheduler._client_queue.get_nowait()["value"]

    self.module = types.ModuleType("_rm292_audit_route")
    comms = types.ModuleType("naeural_core.utils.uvicorn_fast_api_ipc_manager")
    comms.UvicornPluginComms = Comms
    self.patch = patch.dict(sys.modules, {comms.__name__: comms, self.module.__name__: self.module})
    self.patch.start()
    case.addCleanup(self.patch.stop)
    exec(compile(render_audit_route(), "<audit-route-server>", "exec"), self.module.__dict__)
    with patch.object(http_runtime, "_READ_FIELDS", {}):  # the install pins the read routes; this app has one route
      http_runtime.install_generated_read_api(self.module.app, self.module.__dict__)

  def post(self, body):
    """`(status, parsed body)` of one authenticated POST."""
    return asyncio.run(self._post(body))

  async def _post(self, body):
    events = []
    data = json.dumps(body).encode()
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/" + ROUTE, "raw_path": ("/" + ROUTE).encode(), "query_string": b"", "root_path": "",
             "headers": [(b"content-type", b"application/json"), (b"authorization", b"Bearer " + TOKEN.encode())],
             "server": ("fixture", 80), "client": ("fixture", 0)}

    async def receive():
      return {"type": "http.request", "body": data, "more_body": False}

    async def send(event):
      events.append(event)

    await self.module.app(scope, receive, send)
    start = next(event for event in events if event["type"] == "http.response.start")
    raw = b"".join(event.get("body", b"") for event in events if event["type"] == "http.response.body")
    return start["status"], json.loads(raw)


class TestForwardedDecisionOverHttp(AccessCase):
  def test_a_typed_data_mismatch_keeps_its_field_where_the_framework_carries_it(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    wrong = self.signature_for(call, "role_grant", operation="role_remove")
    status, body = Wire(self, "WRAPPED").post({**call, "wallet_signature": wrong})
    self.assertEqual((status, body), (400, {"success": False, "error": "wallet_typed_data_mismatch",
                                            "status_code": 400, "detail": {"field": "operation"}}))
    # RAW formatting reduces the refusal to its code before the guard sees it: the code survives, the field cannot.
    status, body = Wire(self, "RAW").post({**call, "wallet_signature": wrong})
    self.assertEqual((status, body["error"]), (400, "wallet_typed_data_mismatch"))
    self.assertEqual(self.chain(), [])

  def test_a_client_supplied_signature_field_is_refused_by_the_guard_before_the_plugin(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    wire = Wire(self, "WRAPPED")
    for extra in ({"actor_signature": "sha256:" + "a" * 64}, {"wallet_signed": True}):
      self.assertEqual(wire.post({**call, **extra}), (400, {"success": False, "error": "invalid_request", "status_code": 400}))
    self.assertEqual(self.chain(), [])

  def test_a_null_tenant_change_by_a_platform_role_holder_that_is_not_the_super_tenant_admin_is_refused(self):
    sta, _ = self.post("account_created", "account_create", "platform-3", tenant=None, role="super_pentester")
    wire = Wire(self, "WRAPPED")
    # the Navigator omits `tenant_id` for a platform change
    body = {key: value for key, value in sta.items() if key != "tenant_id"}
    pent = {**body, "actor": {"account_id": "pent", "role": "super_tenant_admin"}}
    status, answer = wire.post(pent)
    self.assertEqual((status, answer["error"]), (400, "invalid_request"))
    self.assertEqual(self.chain(), [])
    status, answer = wire.post(body)  # the control: the same body from the Super-Tenant Admin is appended
    self.assertEqual((status, answer["result"]["success"]), (200, True))
    self.assertEqual(len(self.chain()), 1)


class TestStateChangeScope(AccessCase):
  def test_a_super_tenant_admin_with_an_allowlisted_pentester_row_is_archived_with_every_role(self):
    """The Navigator describes a state change over every row of the account and forwards the one tenant as the
    entry's tenant (contract 14.1, policy scope of a platform-console operation); the edge must read the same."""
    self.storage.account("dual", memberships=[{"role": "super_tenant_admin", "tenant_id": None},
                                              {"role": "super_pentester", "tenant_id": self.tenant}])
    roles = "super_pentester,super_tenant_admin"
    call = {"event": "account_state_changed", "request_id": "11111111-aaaa-4aaa-8aaa-111111111111", "tenant_id": self.tenant,
            "actor": {"account_id": "creator", "role": "super_tenant_admin"}, "object_ref": {"kind": "account", "id": "dual"},
            "decision": True, "outcome": "allowed",
            "payload": {"operation": "account_archive", "target_account_id": "dual", "role": "", "state": "deactivated",
                        "before_roles": roles, "after_roles": roles, "prior_state_hash": prior_hash(self.storage, "dual")}}
    self.ok(self.record(call))
    self.assertEqual(self.chain()[-1]["tenant_id"], self.tenant)
    self.assertEqual(self.view("account_archive", "dual", self.tenant)["before_roles"],
                     self.view("account_archive", "dual", None)["before_roles"])


class TestPolicyReadFailure(AccessCase):
  def corrupt_default(self):
    for (hkey, field), value in list(self.storage.data.items()):
      if hkey == TENANCY_HKEY and value is not None and "signing_policy_default" in field:
        self.storage.data[(hkey, field)] = {**value, "policy": {"membership_grant": "maybe"}}

  def test_a_corrupt_default_row_does_not_block_a_platform_account_write(self):
    self.set_user_wallet("membership_grant")
    call, _ = self.post("account_created", "account_create", "platform-2", tenant=None, role="super_pentester")
    self.corrupt_default()
    data = self.ok(self.record(call))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"]), (False, False))
    self.assertEqual(self.chain()[-1]["action"], "account_created")
    self.assertIs(self.chain()[-1]["wallet_signed"], False)  # the stored entry says it was not wallet-signed

  def test_a_corrupt_tenant_row_does_not_block_a_tenant_membership_write_and_a_signature_still_commits(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    self.change_row(self.tenant, signing_policy_revision="x")  # some of the five policy fields only: invalid
    data = self.ok(self.record(call, wallet_signature=self.signature_for(call, "role_grant")))
    self.assertEqual((data["wallet_signed"], data["wallet_signature_committed"]), (True, True))
    again = {**call, "request_id": str(uuid4())}
    self.assertEqual(self.ok(self.record(again))["wallet_signed"], False)
    self.assertIs(self.chain()[-1]["wallet_signed"], False)


class TestOneDecisionTwoSubmissions(AccessCase):
  def test_a_signed_and_an_unsigned_submission_of_one_decision_append_once_and_a_signature_follows_its_entry(self):
    call, _ = self.post("membership_changed", "role_set", "bob", role="tenant_user")
    signed = self.signature_for(call, "role_grant")
    barrier, unsigned_done = threading.Barrier(2, timeout=0.5), threading.Event()
    real_lookup, real_write = self.Plugin._lookup_decision, action.write_record
    writes, results = [], {}

    def lookup(plugin, *args, **kwargs):
      found = real_lookup(plugin, *args, **kwargs)
      try:  # both submissions reach here before either appends, unless something serializes them
        barrier.wait()
      except threading.BrokenBarrierError:
        pass
      if threading.current_thread().name == "signed":  # and the unsigned one gets in first
        unsigned_done.wait(timeout=0.5)
      return found

    def write(*args, **kwargs):
      writes.append(threading.current_thread().name)
      return real_write(*args, **kwargs)

    def submit(name, **extra):
      results[name] = self.record(call, **extra)
      if name == "unsigned":
        unsigned_done.set()

    with patch.object(self.Plugin, "_lookup_decision", lookup), patch.object(action, "write_record", write):
      threads = [threading.Thread(target=submit, args=("signed",), kwargs={"wallet_signature": signed}, name="signed"),
                 threading.Thread(target=submit, args=("unsigned",), name="unsigned")]
      for thread in threads:
        thread.start()
      for thread in threads:
        thread.join(timeout=10)
    self.assertFalse(any(thread.is_alive() for thread in threads))
    self.assertEqual(set(results), {"signed", "unsigned"})
    entries = self.chain()
    self.assertEqual(len(entries), 1)
    self.assertTrue(all(result["success"] for result in results.values()), results)
    # a signature record exists only when the entry this call appended carries it
    self.assertEqual(len(writes), 1 if "actor_signature" in entries[0] else 0, (writes, entries[0]))
    for name, result in results.items():
      data = result["data"]
      self.assertFalse(data["wallet_signature_committed"] and data["already_decided"], (name, data))
      self.assertEqual(data["wallet_signed"], "actor_signature" in entries[0], (name, data))
