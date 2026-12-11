"""RM-115 phase 3: the Navigator audit emitter endpoint `record_audit_event`."""
import inspect
import sys
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash
from extensions.business.cybersec.red_mesh.tenancy.audit_emitter import EMITTED_ACTIONS, FAILURE_ACTIONS
from extensions.business.cybersec.red_mesh.tenancy.access_change import ACCESS_EVENTS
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


# the access events carry a strict payload and an access decision parent: test_membership_signing.py shows them
@pytest.mark.parametrize("action", sorted(a for a in EMITTED_ACTIONS if not (a in FAILURE_ACTIONS and a.removesuffix("_failed") in ACCESS_EVENTS)))
def test_every_allowed_action_is_accepted(plugin, action):
  extra = {}
  if action in FAILURE_ACTIONS:  # a failure entry names an existing decision of its parent action
    parent = plugin.endpoint(**call(event=action[:-len("_failed")], decision=True))
    extra = {"ref_seq": parent["data"]["seq"], "outcome": "failed"}
  result = plugin.endpoint(**call(event=action, **extra))
  assert result["success"] is True
  assert chain(plugin)[-1]["action"] == action


def test_navigator_wallet_and_password_mark_events_are_allowed():
  assert {"account_wallet_changed", "account_wallet_changed_failed", "wallet_refused",
          "wallet_write_unconfirmed", "account_own_password_mark_failed"} <= EMITTED_ACTIONS
  assert not {"wallet_set", "wallet_confirmed", "wallet_removed"} & EMITTED_ACTIONS  # one refused-class event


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


# --- phase 4: write-ahead decision, `<event>_failed` with `ref_seq` -------------------------------

# The generic write-ahead plumbing is shown with a refused-class event that is not an access change; an access
# decision has a strict payload (RM-292 phase 4b) and is tested in test_membership_signing.py.
GENERIC = {"event": "account_wallet_changed", "payload": {"action": "set"}}


def decision(plugin, **overrides):
  return plugin.endpoint(**call(decision=True, **{**GENERIC, **overrides}))


def failed(plugin, parent_seq, **overrides):
  return plugin.endpoint(**call(**{**GENERIC, "event": "account_wallet_changed_failed", "payload": None},
                                outcome="failed", ref_seq=parent_seq, **overrides))


def test_decision_flag_is_stored_and_hashed_with_the_entry(plugin):
  marked = decision(plugin)
  plain = plugin.endpoint(**call())
  marked_entry, plain_entry = chain(plugin)
  assert marked_entry["decision"] is True and "decision" not in plain_entry
  body = {key: value for key, value in marked_entry.items() if key not in ("prev_hash", "entry_hash")}
  assert entry_hash(body, marked_entry["prev_hash"]) == marked_entry["entry_hash"]
  without = {key: value for key, value in body.items() if key != "decision"}
  assert entry_hash(without, marked_entry["prev_hash"]) != marked_entry["entry_hash"]  # the flag is in the hash
  assert marked["success"] and plain["success"]


def test_failed_entry_links_to_its_decision_and_writes_the_ref_index(plugin):
  parent = decision(plugin)["data"]["seq"]
  child = failed(plugin, parent)
  assert child["success"] is True
  entry = chain(plugin)[1]
  assert entry["ref_seq"] == parent and entry["outcome"] == "failed" and entry["action"] == "account_wallet_changed_failed"
  assert plugin.fields[(plugin._audit_store().request_key, f"ref:{parent}")] == child["data"]["seq"]


def test_replay_of_a_request_referenced_by_a_failed_entry_is_refused(plugin):
  request = call(decision=True, **GENERIC)
  parent = plugin.endpoint(**request)["data"]["seq"]
  failed(plugin, parent)
  again = plugin.endpoint(**request)
  assert again == {"success": False, "error": "not_found", "status_code": 404} and len(chain(plugin)) == 2


@pytest.mark.parametrize("overrides", [
  {"event": "membership_changed", "ref_seq": 1},                       # not a _failed event
  {"event": "membership_changed_failed", "outcome": "failed"},          # a _failed event must reference
  {"event": "membership_changed_failed", "outcome": "allowed", "ref_seq": 1},
  {"event": "membership_changed_failed", "outcome": "failed", "ref_seq": 1, "decision": True},
  {"decision": True, "outcome": "refused"},                             # a decision is an allowed entry
])
def test_ref_seq_and_decision_shape_is_refused_when_wrong(plugin, overrides):
  plugin.endpoint(**call())
  result = plugin.endpoint(**call(**overrides))
  assert result == {"success": False, "error": "invalid_request", "status_code": 400}
  assert len(chain(plugin)) == 1


@pytest.mark.parametrize("seq", [99, 2])
def test_ref_seq_must_name_an_existing_decision_of_the_same_action_and_tenant(plugin, seq):
  plugin.endpoint(**call())
  plugin.endpoint(**call(event="account_removed", object_ref={"kind": "account", "id": "x"}))  # seq 2: other action
  result = failed(plugin, seq)
  assert result["success"] is False and result["status_code"] == 503
  assert len(chain(plugin)) == 2


def test_ref_seq_of_another_tenant_is_refused(plugin):
  other = "tn_3a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d"
  parent = decision(plugin, tenant_id=other)["data"]["seq"]
  assert failed(plugin, parent)["success"] is False and len(chain(plugin)) == 1


def test_second_failure_for_one_decision_is_refused(plugin):
  parent = decision(plugin)["data"]["seq"]
  assert failed(plugin, parent)["success"] is True
  assert failed(plugin, parent)["success"] is False and len(chain(plugin)) == 2


# --- phase 4 fix 1: a Navigator `_failed` entry may follow only its own account's decision ---------

@pytest.mark.parametrize("parent_overrides", [
  {},                                                          # unmarked: not a write-ahead decision
  {"decision": True, "object_ref": {"kind": "account", "id": "carol"}},   # another account's decision
])
def test_failed_entry_cannot_reference_an_unmarked_or_foreign_decision(plugin, parent_overrides):
  parent = plugin.endpoint(**call(**GENERIC, **parent_overrides))["data"]["seq"]
  result = failed(plugin, parent)
  assert result["success"] is False
  assert len(chain(plugin)) == 1 and (plugin._audit_store().request_key, f"ref:{parent}") not in plugin.fields
  # the unrelated request is not poisoned: its replay still returns the stored entry
  assert plugin.endpoint(**call(request_id=chain(plugin)[0]["request_id"], **GENERIC, **parent_overrides))["success"] is True


def test_failed_entry_cannot_reference_a_bootstrap_entry(plugin):
  parent = plugin.endpoint(**call(event="account_created", tenant_id=None, payload={"bootstrap": True}))["data"]["seq"]
  result = plugin.endpoint(**call(event="account_created_failed", outcome="failed", ref_seq=parent, tenant_id=None))
  assert result["success"] is False and len(chain(plugin)) == 1


@pytest.mark.parametrize("event", ["report_exported", "membership_changed", "evidence_exported"])
def test_a_demo_tenant_id_is_refused_and_nothing_reaches_the_deployment_chain(plugin, event):
  # RM-308 Codex r1: the Live emitter appended a reserved Demo tenant id to the Live chain
  answer = plugin.endpoint(**call(event=event, tenant_id="tn_00000000-0000-4000-8000-0000000000de"))
  assert (answer["success"], answer["status_code"]) == (False, 400)
  assert chain(plugin) == []
