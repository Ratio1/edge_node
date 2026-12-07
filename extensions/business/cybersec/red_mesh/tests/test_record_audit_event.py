"""RM-115 phase 3: the Navigator audit emitter endpoint `record_audit_event`."""
import inspect
import sys
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash
from extensions.business.cybersec.red_mesh.tenancy.audit_emitter import EMITTED_ACTIONS
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError

from .audit_fixtures import AuditOwner, install_audit_store
from .conftest import mock_plugin_modules

TOKEN = "emitter-token-material-at-least-32-bytes"
TENANT = "tn_2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"


@pytest.fixture
def plugin():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  lines = []
  host = AuditOwner(_stream_id="namespace", cfg_instance_id="jobs", ee_addr="test-node",
                    _audit_log=[], lines=lines, P=lambda text, *_a, **_k: lines.append(str(text)))
  fields = install_audit_store(host, PentesterApi01Plugin)
  host.fields = fields
  host.endpoint = lambda **kwargs: PentesterApi01Plugin.record_audit_event(host, TOKEN, **kwargs)
  host.denied = lambda token: PentesterApi01Plugin.record_audit_event(host, token, **call())
  return host


@pytest.fixture(autouse=True)
def configured_token():
  with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": TOKEN}):
    yield


def call(**overrides):
  body = {"event": "membership_changed", "request_id": str(uuid4()), "tenant_id": TENANT,
          "actor": {"account_id": "alice", "role": "super_tenant_admin"},
          "object_ref": {"kind": "account", "id": "bob"}, "payload": {"role": "reader", "remove": False}}
  body.update(overrides)
  return body


def _deep(levels):
  value = {}
  for _ in range(levels):
    value = {"k": value}
  return value


def chain(plugin):
  return plugin._audit_store().list()["entries"]


def test_valid_call_appends_one_linked_console_entry(plugin):
  first = plugin.endpoint(**call())
  second = plugin.endpoint(**call(event="login_succeeded", tenant_id=None))
  assert first["success"] is True and set(first["data"]) == {"seq", "entry_hash", "already_decided"}
  entries = chain(plugin)
  assert [entry["seq"] for entry in entries] == [1, 2] == [first["data"]["seq"], second["data"]["seq"]]
  assert entries[0]["entry_hash"] == first["data"]["entry_hash"]
  assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
  assert entries[0]["actor"] == {"account_id": "alice", "role": "super_tenant_admin", "source": "console"}
  assert entries[0]["action"] == "membership_changed" and entries[0]["tenant_id"] == TENANT
  assert entries[1]["tenant_id"] is None
  for entry in entries:
    body = {key: value for key, value in entry.items() if key not in ("prev_hash", "entry_hash")}
    assert entry_hash(body, entry["prev_hash"]) == entry["entry_hash"]


def test_same_request_id_gives_one_entry_and_the_stored_answer(plugin):
  request = call()
  first = plugin.endpoint(**request)
  again = plugin.endpoint(**request)
  assert len(chain(plugin)) == 1
  assert again["data"] == {**first["data"], "already_decided": True}
  assert first["data"]["already_decided"] is False
  other = plugin.endpoint(**{**request, "object_ref": {"kind": "account", "id": "carol"}})
  assert other["success"] is False and other["status_code"] == 404 and len(chain(plugin)) == 1


@pytest.mark.parametrize("action", sorted(EMITTED_ACTIONS))
def test_every_allowed_action_is_accepted(plugin, action):
  result = plugin.endpoint(**call(event=action))
  assert result["success"] is True
  assert chain(plugin)[-1]["action"] == action


def test_navigator_wallet_and_password_mark_events_are_allowed():
  assert {"wallet_set", "wallet_confirmed", "wallet_removed", "wallet_refused", "wallet_write_unconfirmed",
          "account_own_password_mark_failed"} <= EMITTED_ACTIONS


@pytest.mark.parametrize("token,configured,status,error_class", [
  ("", TOKEN, 401, "backend_auth_required"),
  ("wrong-token-wrong-token-wrong-token-xx", TOKEN, 403, "backend_auth_invalid"),
  (TOKEN, "", 401, "backend_auth_unavailable"),
  (TOKEN, "short", 401, "backend_auth_unavailable"),
])
def test_unauthenticated_call_is_refused_unrecorded_and_logged_without_the_token(
    plugin, token, configured, status, error_class):
  with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": configured}):
    result = plugin.denied(token)
  assert result["status_code"] == status and result["error_class"] == error_class
  assert plugin.fields == {}
  assert [row["reason"] for row in plugin._audit_log] == [error_class]
  assert not token or token not in repr(plugin._audit_log)


def test_repeated_denials_do_not_flood_the_in_memory_log(plugin):
  for _ in range(50):
    plugin.denied("")
  assert len(plugin._audit_log) == 1
  last, count = plugin.__dict__["_emitter_denial_logged"]["backend_auth_required"]
  plugin.__dict__["_emitter_denial_logged"]["backend_auth_required"] = (last - 61, count)  # the minute passes
  plugin.denied("")
  assert [row["suppressed"] for row in plugin._audit_log] == [0, 49]


def test_denial_window_ignores_the_wall_clock_and_the_count_is_capped(plugin):
  key = "backend_auth_required"
  with patch("extensions.business.cybersec.red_mesh.pentester_api_01.time") as clock:
    clock.time.return_value = 1_000_000.0
    clock.monotonic.return_value = 5_000.0
    plugin.denied("")
    clock.time.return_value = 10.0  # wall clock rolled back: must not extend the window
    clock.monotonic.return_value = 5_061.0
    plugin.denied("")
    assert [row["suppressed"] for row in plugin._audit_log] == [0, 0]
    state = plugin.__dict__["_emitter_denial_logged"]
    state[key] = (state[key][0], 10**6)
    plugin.denied("")  # same window
  assert state[key][1] == 10**6


@pytest.mark.parametrize("overrides", [
  {"event": "scan_launched"}, {"event": ""}, {"event": None},
  {"request_id": ""}, {"request_id": "not-a-uuid"}, {"request_id": str(uuid4()).upper()},
  {"tenant_id": "tenant-1"}, {"tenant_id": "tn_x"}, {"tenant_id": 5},
  {"actor": None}, {"actor": {"account_id": "alice"}},
  {"actor": {"account_id": "alice", "role": "x", "source": "api"}},   # client-sent source
  {"actor": {"account_id": "bad id!", "role": "reader"}},
  {"object_ref": None}, {"object_ref": {"kind": "account"}}, {"object_ref": {"kind": "a", "id": "b", "x": 1}},
  {"outcome": "applied"}, {"outcome": "refused", "reason": "Abc"}, {"reason": "Not A Code"}, {"reason": 3},
  {"outcome": "allowed", "reason": "denied_by_policy"},   # a reason on an allowed entry is dropped by the writer
  {"payload": "text"}, {"payload": {"n": 1.5}}, {"payload": {"blob": "x" * 5000}},
  {"payload": {"k": "bad\ud800text"}}, {"payload": {"bad\ud800key": "v"}},
  {"actor": {"account_id": "alice\ud800", "role": "reader"}}, {"reason": "ab\ud800"},
  {"payload": _deep(5000)},
  {"payload": {"password": "\ud800"}}, {"payload": {"password\ud800": "x"}},   # a field redaction would remove
])
def test_malformed_call_is_refused_and_not_recorded(plugin, overrides):
  result = plugin.endpoint(**call(**overrides))
  assert result == {"success": False, "error": "invalid_request", "status_code": 400}
  assert plugin.fields == {}
  logged = repr(plugin._audit_log) + " ".join(plugin.lines)
  assert TOKEN not in logged and "text" not in logged and "alice" not in logged


def test_payload_that_passes_the_size_precheck_but_overflows_the_chain_canonicaliser_is_refused(plugin):
  depth, frame = 0, sys._getframe()
  while frame:
    depth, frame = depth + 1, frame.f_back
  limit = sys.getrecursionlimit()
  sys.setrecursionlimit(depth + 800)  # the JSON precheck needs ~500 frames here, the canonicaliser ~1000
  try:
    result = plugin.endpoint(**call(payload=_deep(500)))
  finally:
    sys.setrecursionlimit(limit)
  assert result == {"success": False, "error": "invalid_request", "status_code": 400}
  assert plugin.fields == {}


def test_client_chain_fields_are_not_parameters():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  params = set(inspect.signature(PentesterApi01Plugin.record_audit_event).parameters)
  assert not params & {"source", "seq", "prev_hash", "entry_hash", "node", "chain_id", "occurred_at",
                       "actor_signature", "wallet_signed"}


def test_append_failure_answers_audit_append_failed(plugin):
  with patch.object(CstoreAuditStore, "append", side_effect=AuditStoreError("fixture")):
    result = plugin.endpoint(**call())
  assert result == {"success": False, "error": "audit_append_failed", "status_code": 503}
  assert plugin.fields == {}  # a failure before any write leaves nothing
  assert plugin.endpoint(**call())["success"] is True  # the store recovers: a new call appends


def test_half_written_append_is_unconfirmed_and_a_same_id_retry_returns_the_adopted_receipt(plugin):
  storage = plugin._audit_store().owner
  original = storage.chainstore_hset
  broken = {"head": True}

  def refuse_head(*, hkey, key, value):
    return False if key == "head" and broken["head"] else original(hkey=hkey, key=key, value=value)

  storage.chainstore_hset = refuse_head
  plugin._audit_store = lambda: CstoreAuditStore(storage, "namespace")
  request = call()
  result = plugin.endpoint(**request)
  assert result == {"success": False, "error": "audit_append_failed", "status_code": 503}
  assert "head" not in {key for _hkey, key in plugin.fields}
  assert any(key == "000000000001" for _hkey, key in plugin.fields)  # the entry itself is on the store
  broken["head"] = False
  retry = plugin.endpoint(**request)
  assert retry["success"] is True and retry["data"]["seq"] == 1 and retry["data"]["already_decided"] is True
  assert len(chain(plugin)) == 1


def test_route_is_registered_with_bearer_and_strict_transport():
  mock_plugin_modules()
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  from extensions.business.cybersec.red_mesh.tenancy import http_runtime
  endpoint = PentesterApi01Plugin.record_audit_event
  fields = http_runtime._EFFECT_FIELDS["record_audit_event"]
  assert [name for name, _type, _default in fields] == list(inspect.signature(endpoint).parameters)[2:]
  assert [default for _name, _type, default in fields] == [
    p.default for p in list(inspect.signature(endpoint).parameters.values())[2:]]
  assert (503, "audit_append_failed") in http_runtime._TYPED_READ_ERRORS["/record_audit_event"]
  assert "/record_audit_event" not in http_runtime._NO_STORE_PATHS  # the strict transport stamps no-store
