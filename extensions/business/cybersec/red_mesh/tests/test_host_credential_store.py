import traceback
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from extensions.business.cybersec.red_mesh.services.secrets import R1fsSecretStore


SCOPE = dict(tenant_id="tenant-one", engagement_id="engagement-one", asset_id="asset-one")
PAYLOAD = {"password": "synthetic-password"}


@pytest.fixture
def store(monkeypatch):
  monkeypatch.delenv("REDMESH_SECRET_STORE_KEY", raising=False)
  owner = SimpleNamespace(r1fs=Mock(), P=Mock(), cfg_redmesh_secret_store_key="synthetic-key")
  owner.r1fs.add_json.return_value = "fixture-ref"
  return R1fsSecretStore(owner)


def saved_document(store):
  ref = store.save_host_credentials(**SCOPE, payload=PAYLOAD)
  assert ref == "fixture-ref"
  return store.owner.r1fs.add_json.call_args.args[0]


def test_round_trip_uses_key_and_keeps_secret_out_of_metadata_and_logs(store):
  doc = saved_document(store)
  assert doc["kind"] == "redmesh_host_credentials"
  assert store.owner.r1fs.add_json.call_args.kwargs == {"show_logs": False, "secret": "synthetic-key"}
  store.owner.r1fs.get_json.return_value = doc
  assert store.load_host_credentials("fixture-ref", **SCOPE) == PAYLOAD
  store.owner.r1fs.get_json.assert_called_once_with("fixture-ref", secret="synthetic-key")
  assert PAYLOAD["password"] not in repr(store.last_key_metadata)
  store.owner.P.assert_not_called()


@pytest.mark.parametrize("field", SCOPE)
def test_requires_every_owner_field_on_write_and_read(store, field):
  blank_scope = {**SCOPE, field: " "}
  with pytest.raises(ValueError, match="^host_credential_scope_invalid$"):
    store.save_host_credentials(**blank_scope, payload=PAYLOAD)
  store.owner.r1fs.add_json.assert_not_called()
  assert store.load_host_credentials("fixture-ref", **blank_scope) is None
  store.owner.r1fs.get_json.assert_not_called()
  store.owner.r1fs.get_json.return_value = saved_document(store)
  assert store.load_host_credentials("fixture-ref", **{**SCOPE, field: "another"}) is None


@pytest.mark.parametrize("change", [
  {"kind": "redmesh_graybox_credentials"}, {"storage_mode": "plaintext"}, {"payload": None},
])
def test_invalid_document_refused(store, change):
  store.owner.r1fs.get_json.return_value = {**saved_document(store), **change}
  assert store.load_host_credentials("fixture-ref", **SCOPE) is None


def test_shared_default_key_document_loads(store):
  # Per-deployment keys are postponed (RM-167, 2026-12-02): a document under the shared key is read.
  store.owner.r1fs.get_json.return_value = {**saved_document(store), "unsafe_key_fallback": True}
  assert store.load_host_credentials("fixture-ref", **SCOPE) == PAYLOAD


def test_repository_failure_keeps_secret_out_of_error_and_logs(store):
  store.owner.r1fs.add_json.side_effect = RuntimeError(PAYLOAD["password"])
  with pytest.raises(ValueError, match="^host_credential_store_failed$") as failure:
    store.save_host_credentials(**SCOPE, payload=PAYLOAD)
  assert PAYLOAD["password"] not in "".join(traceback.format_exception(failure.value))
  store.owner.r1fs.get_json.side_effect = RuntimeError(PAYLOAD["password"])
  assert store.load_host_credentials("fixture-ref", **SCOPE) is None
  store.owner.P.assert_not_called()


def test_failed_delete_logs_neither_the_reference_nor_the_error_text(store):
  # RM-167 Phase 2: a replaced host credential file is deleted best effort; the log names neither.
  store.owner.r1fs.delete_file.side_effect = RuntimeError("fixture-ref")
  assert store.delete_secret("fixture-ref") is False
  logged = repr(store.owner.P.call_args_list)
  assert store.owner.P.called and "fixture-ref" not in logged
