"""Wallet-signed report approval, edge side (RM-292 phase 3).

Contract: `docs/resources/redmesh/contracts/wallet-signed-report-approval.md` §4, §6, §12, §13.
The section 12 vector is pinned at the function level; the rest runs through the real endpoints on
the admission fixture, with a real audit chain, so the entry sequences are the stored ones.
"""
import asyncio
import hashlib
from contextlib import contextmanager
from copy import deepcopy
from unittest.mock import patch
from uuid import UUID

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data

from extensions.business.cybersec.red_mesh.models.report_review import ReportReviewState
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services import report_review
from extensions.business.cybersec.red_mesh.services import report_wallet_signature as wallet
from extensions.business.cybersec.red_mesh.services.jcs import canonicalize
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError

from .audit_fixtures import audited_read_endpoint_fixture
from .test_tenant_read_native import install, read_native, request, scheduler_comms  # noqa: F401  (read_native is a fixture)
from .read_endpoint_fixtures import allow_pentester, as_role, designate_reviewer

# Hardhat account 0: a public test key, never a real one.
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OTHER_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
NOW = 10_000
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


# --- contract §12 vector ------------------------------------------------------------------------

VECTOR_CONTENT = '{"job_id":"job-0001","pass_nr":1,"schema":"redmesh.report-content/1"}'
VECTOR_NIS2 = {"cid": "bafy-test-cid", "profile_id": "nis2-default", "revision": 2}
VECTOR_SIGNATURE = ("0xa438d06d42966bf8166d929721bccb59e6c5e3234e6cca88fccd35532855169359dbc43c97963eac1f8caa4b9dc1e4276"
                    "639822586007f0a8753eb678751573d1b")


def _vector_message():
  return wallet.build_message(
    deployment="redmesh-test", tenant_id="tenant-a", job_id="job-0001",
    report_sha256=wallet.sha256_hex(VECTOR_CONTENT), report_revision=1, nis2_ref=VECTOR_NIS2,
    reviewer={"accountId": "reviewer-1", "fullName": "Ada Reviewer",
              "signatureLine": "Ada Reviewer, Lead Pentester", "organization": "Example Org"},
    signed_at=1796000000)


def test_the_contract_vector_hashes_signs_and_verifies_exactly():
  assert canonicalize({"schema": "redmesh.report-content/1", "job_id": "job-0001", "pass_nr": 1}) == VECTOR_CONTENT
  assert wallet.sha256_hex(VECTOR_CONTENT) == "0x83fa2e0f3f2a1fe41115209fa8dbc70bdc2dc77cef7e4e487f93477aa36b41f7"
  assert wallet.nis2_submission_hash(VECTOR_NIS2) == "0x2c18f245024ec896c29031808700a7b75eadc9eaf54840b845abc95ffa83e6cb"
  assert wallet.nis2_submission_hash("") == "0x" + "00" * 32
  message = _vector_message()
  assert message["tenantIdHash"] == "0x6b46283e0af9c53ce87bca5b931e9c59144ed725fe055fcfba7290ef7d01e26c"
  typed = wallet.build_typed_data(message)
  encoded = encode_typed_data(full_message=typed)
  assert "0x" + encoded.header.hex() == "0x9384c1bd019a67f8135c355f749259788de29dd4c63b6107bd1977e38cd43076"
  assert "0x" + encoded.body.hex() == "0x71f11d07d9c1d6e66a1cccd844d8fc531cdc063247c6b30d786281972d6eafbc"
  assert wallet.typed_data_digest(typed) == "0x64e21852f2c1cca791bf3b2509e05107a1252afdcf6fc7450f568cb467df7749"
  signed = Account.sign_message(encoded, KEY)
  assert "0x" + signed.signature.hex() == VECTOR_SIGNATURE
  assert Account.recover_message(encoded, signature=signed.signature) == ADDRESS
  assert wallet.actor_signature(VECTOR_SIGNATURE) == (
    "sha256:09168717c3c1dc7d6a0d22433a5feb0ad35b54a53799f528f8dd76c1f0002c1e")
  verified = wallet.match_approval(
    wallet.recover_signer({"address": ADDRESS, "signature": VECTOR_SIGNATURE, "typed_data": typed}),
    message, now=1796000000)
  assert verified["address"] == ADDRESS
  assert verified["digest"] == "0x64e21852f2c1cca791bf3b2509e05107a1252afdcf6fc7450f568cb467df7749"


# An old archive: no `archive_version`, fields no model knows, floats, non-ASCII, a nested list. The
# `/1` projection is the stored object as is, so the pinned bytes and hash must not move when the
# archive models change. The binding is fixed (tenant and engagement ids), so the endpoint output is
# static: PINNED_CONTENT is the exact text, PINNED_SHA256 its hash, both literal.
FIXED_UUID = UUID("00000000-0000-4000-8000-000000000001")
OLD_ARCHIVE = {
  "job_id": "job-1", "duration": 300.25, "date_created": 1.7700000005e9, "legacy_field": {"é": [1, 2.5, None]},
  "job_config": {"target": "192.0.2.10"}, "passes": [{"pass_nr": 1, "open_ports": [443], "ratio": 0.1}],
}
PINNED_CONTENT = (
  '{"archive":{"date_created":1770000000.5,"duration":300.25,"job_config":{"execution_binding":{"actor_generation'
  '":"generation-1","actor_id":"actor","asset_target":{"address":"192.0.2.10","kind":"network"},"asset_target_dig'
  'est":"b1224a722dc62b2bdc9b43b977f3fcdbc7680551e0979abe3b0522734dca3f6d","engagement_asset_id":"ea_1","engageme'
  'nt_hash":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","engagement_id":"en_00000000-0000-'
  '4000-8000-000000000001","namespace":"deployment","node_failure_policy":"stop","original_launcher":"coordinator'
  '","participant_order":["node-b","node-a"],"schema_version":2,"tenant_id":"tn_00000000-0000-4000-8000-000000000'
  '001"},"target":"192.0.2.10"},"job_id":"job-1","legacy_field":{"é":[1,2.5,null]},"passes":[{"open_ports":[443],'
  '"pass_nr":1,"ratio":0.1}]},"job_id":"job-1","pass_nr":1,"schema":"redmesh.report-content/1"}')
PINNED_SHA256 = "0x4ca3b81df1fabda7e540bb359e1f22fb873488fee17729563b6497b9bde175fd"


@contextmanager
def _fixed_binding_fixture():
  from extensions.business.cybersec.red_mesh.tenancy import administration
  from . import test_execution_binding_models as binding_models
  with patch.object(administration, "uuid4", return_value=FIXED_UUID), \
       patch.object(binding_models, "uuid4", return_value=FIXED_UUID):
    with audited_read_endpoint_fixture() as fixture:
      yield fixture


def test_an_old_archive_is_served_as_pinned_bytes_through_the_endpoint_without_a_model_round_trip():
  with _fixed_binding_fixture() as fixture:
    tenant_id = _ready(fixture)
    archive = deepcopy(OLD_ARCHIVE)
    archive["job_config"]["execution_binding"] = deepcopy(fixture.job["execution_binding"])
    fixture.artifacts["archive"] = archive
    content = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    assert content["canonical_json"] == PINNED_CONTENT
    assert content["report_sha256"] == PINNED_SHA256


def test_a_malformed_stored_signature_reads_as_none_and_a_good_one_round_trips():
  row = ReportReviewState(job_id="j", pass_nr=1, wallet_signature={
    "address": ADDRESS, "signature": VECTOR_SIGNATURE, "typed_data": {"message": {}}, "verified_at": "t"}).to_dict()
  assert ReportReviewState.from_dict(row).wallet_signature == row["wallet_signature"]
  assert "wallet_signature" not in ReportReviewState(job_id="j", pass_nr=1).to_dict()
  for bad in ({**row["wallet_signature"], "address": ADDRESS[:-1]},
              {**row["wallet_signature"], "signature": "0x12"},
              {**row["wallet_signature"], "typed_data": "text"}, "text", ["x"],
              {key: value for key, value in row["wallet_signature"].items() if key != "verified_at"},
              {**row["wallet_signature"], "verified_at": {"at": "t"}}, {**row["wallet_signature"], "verified_at": 5},
              {**row["wallet_signature"], "verified_at": ""}, {**row["wallet_signature"], "verified_at": "t" * 41}):
    assert ReportReviewState.from_dict({**row, "wallet_signature": bad}).wallet_signature is None


# --- the endpoints -------------------------------------------------------------------------------

def _call(fixture, name, tenant_id, **extra):
  return getattr(fixture.Plugin, name)(fixture.owner, "job-1", request_actor=fixture.actor,
                                      tenant_id=tenant_id, **extra)


def _chain(fixture):
  return fixture.owner._audit_store().list()["entries"]


def _actions(fixture):
  return [entry["action"] for entry in _chain(fixture)]


def _ready(fixture):
  tenant_id = as_role(fixture, "tenant_pentester")
  allow_pentester(fixture)
  designate_reviewer(fixture)
  fixture.owner.time = lambda: NOW
  return tenant_id


def _payload(fixture, tenant_id, revision=0):
  result = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=revision)
  assert result["status"] == "ok", result
  return result


def _sign(typed, key=KEY):
  return Account.sign_message(encode_typed_data(full_message=typed), key)


def _wallet(typed, key=KEY, address=None):
  return {"address": address or Account.from_key(key).address,
          "signature": "0x" + _sign(typed, key).signature.hex(), "typed_data": typed}


def _approve(fixture, tenant_id, wallet_signature, revision=0):
  return _call(fixture, "approve_report", tenant_id, expected_review_revision=revision,
               wallet_signature=wallet_signature)


def _tamper(typed, field, value):
  typed = deepcopy(typed)
  typed["message"][field] = value
  return typed


def _assert_refused_cleanly(fixture, result, code, before=None):
  assert result.get("error_code") == code, result
  assert "error" not in result, result
  assert "report_wallet_signed" not in _actions(fixture)
  assert _call(fixture, "get_report_review", fixture.tenant_id)["review"] is None
  if before is not None:
    assert _actions(fixture) == before


def test_a_signed_approve_stores_the_signature_and_writes_the_audit_sequence():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    payload = _payload(fixture, tenant_id)
    assert (payload["pass_nr"], payload["report_revision"], payload["schema"], payload["deployment"]) == (
      1, 1, "redmesh.report-approval/1", "deployment")
    assert payload["reviewer"] == {"account_id": "reader", "full_name": "Rita Reader",
                                   "signature_line": "Rita Reader", "organization": "Example Holdings SRL"}
    assert payload["nis2_submission_ref"] == "" and payload["signed_at"] == NOW
    assert "canonical_json" not in payload
    assert _actions(fixture) == []  # the payload writes nothing and audits nothing
    content = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    assert content["report_sha256"] == payload["report_sha256"] == wallet.sha256_hex(content["canonical_json"])
    signed = _wallet(payload["typed_data"])
    result = _approve(fixture, tenant_id, signed)
    assert result["status"] == "ok", result
    stored = result["review"]["wallet_signature"]
    assert stored == {**signed, "verified_at": result["review"]["decided_at"]}
    assert _call(fixture, "get_report_review", tenant_id)["review"]["wallet_signature"] == stored
    assert _actions(fixture) == ["report_exported", "review_decision", "report_review_approved", "report_wallet_signed"]
    approved, entry = _chain(fixture)[2], _chain(fixture)[3]
    assert entry["wallet_signed"] is True and entry["ref_seq"] == approved["seq"]
    assert entry["actor_signature"] == wallet.actor_signature(signed["signature"])
    assert entry["actor"]["account_id"] == "reader" and "wallet_signed" not in approved


@pytest.mark.parametrize("mutate", (
  lambda w: {**w, "address": w["address"].lower()},                       # not EIP-55
  lambda w: {**w, "signature": w["signature"][:-2]},                      # short
  lambda w: {**w, "signature": "0x" + "00" * 65},                         # not recoverable
  lambda w: {**w, "extra": 1},
  lambda w: {**w, "typed_data": {**w["typed_data"], "domain": {"name": "RedMesh Report Approval", "version": "2"}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "primaryType": "Other"}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "types": {**w["typed_data"]["types"], "Extra": []}}},
  lambda w: {**w, "typed_data": {**w["typed_data"], "message": {**w["typed_data"]["message"], "x": 1}}},
  lambda w: {**w, "typed_data": _tamper(w["typed_data"], "reportRevision", "1")},
  lambda w: {**w, "typed_data": _tamper(w["typed_data"], "signedAt", 1.5)},
  lambda w: {**w, "typed_data": _tamper(w["typed_data"], "reportSha256", "0xAB")},
  lambda w: {**w, "typed_data": _tamper(w["typed_data"], "jobId", 7)},
  lambda w: {**w, "typed_data": _tamper(w["typed_data"], "reviewer", {"accountId": "reader"})},
  lambda w: "text",
))
def test_a_malformed_signature_is_refused_and_stores_nothing(mutate):
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    good = _wallet(_payload(fixture, tenant_id)["typed_data"])
    result = _approve(fixture, tenant_id, mutate(good))
    _assert_refused_cleanly(fixture, result, "wallet_signature_invalid", before=[])


def test_another_key_than_the_stated_address_is_a_signer_mismatch():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    typed = _payload(fixture, tenant_id)["typed_data"]
    result = _approve(fixture, tenant_id, _wallet(typed, OTHER_KEY, address=ADDRESS))
    _assert_refused_cleanly(fixture, result, "wallet_signer_mismatch", before=[])


def _archive_down(fixture):
  fixture.artifacts["archive"] = RuntimeError("down")
  return len(fixture.artifact_reads)


@pytest.mark.parametrize("make,code", (
  (lambda w: {**w, "signature": "0x12"}, "wallet_signature_invalid"),
  (lambda w: "text", "wallet_signature_invalid"),
  (lambda w: _wallet(w["typed_data"], OTHER_KEY, address=ADDRESS), "wallet_signer_mismatch"),
))
def test_the_cheap_checks_refuse_before_the_archive_is_read(make, code):
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    good = _wallet(_payload(fixture, tenant_id)["typed_data"])
    reads = _archive_down(fixture)
    result = _approve(fixture, tenant_id, make(good))
    assert result.get("error_code") == code, result
    assert [cid for cid, _ in fixture.artifact_reads[reads:]] == []
    # A well-formed signature on a job whose archive is gone is still `report_content_unavailable`.
    assert _approve(fixture, tenant_id, good)["error_code"] == "report_content_unavailable"


def _twin(signature):
  """The same signature with `s` replaced by `n - s` and `v` flipped: it recovers to the same address."""
  r, s, v = signature[2:66], int(signature[66:130], 16), int(signature[130:], 16)
  return "0x" + r + "%064x" % (SECP256K1_N - s) + "%02x" % (27 + 28 - v)


@pytest.mark.parametrize("make", (
  lambda signature: _twin(signature),
  lambda signature: signature[:-2] + "%02x" % (int(signature[-2:], 16) - 27),
  lambda signature: signature[:-2] + "1d",
))
def test_a_non_canonical_signature_form_is_refused(make):
  typed = wallet.build_typed_data(_vector_message())
  good = {"address": ADDRESS, "signature": VECTOR_SIGNATURE, "typed_data": typed}
  assert wallet.recover_signer(good)["signature"] == VECTOR_SIGNATURE
  with pytest.raises(wallet.WalletRefusal) as refusal:
    wallet.recover_signer({**good, "signature": make(VECTOR_SIGNATURE)})
  assert refusal.value.code == "wallet_signature_invalid"


def test_the_twin_of_the_contract_signature_recovers_to_the_same_address():
  """Guards the test above: the twin is a real signature, so only the canonical-form rule refuses it."""
  encoded = encode_typed_data(full_message=wallet.build_typed_data(_vector_message()))
  assert Account.recover_message(encoded, signature=_twin(VECTOR_SIGNATURE)) == ADDRESS


def test_the_signature_is_stored_lowercase():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    signed = _wallet(_payload(fixture, tenant_id)["typed_data"])
    signed["signature"] = "0x" + signed["signature"][2:].upper()
    stored = _approve(fixture, tenant_id, signed)["review"]["wallet_signature"]["signature"]
    assert stored == stored.lower() and stored == "0x" + signed["signature"][2:].lower()


@pytest.mark.parametrize("field,value", (
  ("schema", "redmesh.report-approval/2"),
  ("deployment", "another-deployment"),
  ("tenantIdHash", wallet.tenant_id_hash("another-tenant")),
  ("jobId", "job-2"),
  ("reportSha256", "0x" + "ab" * 32),
  ("reportRevision", 2),
  ("nis2Submission", "0x" + "cd" * 32),
  ("reviewer", {"accountId": "someone-else", "fullName": "Rita Reader", "signatureLine": "Rita Reader",
                "organization": "Example Holdings SRL"}),
  ("decision", "reject"),
))
def test_each_signed_field_must_match_what_the_edge_would_write(field, value):
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    typed = _tamper(_payload(fixture, tenant_id)["typed_data"], field, value)
    result = _approve(fixture, tenant_id, _wallet(typed))
    _assert_refused_cleanly(fixture, result, "wallet_typed_data_mismatch", before=[])
    assert result["detail"] == {"field": field}


def test_a_profile_edit_between_payload_and_approve_is_a_reviewer_mismatch():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    signed = _wallet(_payload(fixture, tenant_id)["typed_data"])
    designate_reviewer(fixture, full_name="Rita Renamed")
    result = _approve(fixture, tenant_id, signed)
    _assert_refused_cleanly(fixture, result, "wallet_typed_data_mismatch", before=[])
    assert result["detail"] == {"field": "reviewer"}


def _nis2(revision, cid):
  return {"profile_id": "nis2-default", "submission": {"revision": revision, "cid": cid, "pass_nr": 1}}


def test_a_changed_nis2_submission_between_payload_and_approve_is_refused_and_a_match_is_stored():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    with patch.object(report_review, "current_rulebook_submission", lambda *_: _nis2(2, "cid-a")):
      payload = _payload(fixture, tenant_id)
      assert payload["nis2_submission_ref"] == {"profile_id": "nis2-default", "revision": 2, "cid": "cid-a"}
      signed = _wallet(payload["typed_data"])
    with patch.object(report_review, "current_rulebook_submission", lambda *_: _nis2(3, "cid-b")):
      result = _approve(fixture, tenant_id, signed)
    _assert_refused_cleanly(fixture, result, "wallet_typed_data_mismatch", before=[])
    assert result["detail"] == {"field": "nis2Submission"}
    with patch.object(report_review, "current_rulebook_submission", lambda *_: _nis2(2, "cid-a")):
      assert _approve(fixture, tenant_id, signed)["review"]["wallet_signature"]["address"] == ADDRESS


@pytest.mark.parametrize("signed_at,code", (
  (NOW - 600, None), (NOW - 601, "wallet_signature_stale"),
  (NOW + 60, None), (NOW + 61, "wallet_signature_stale"),
))
def test_signed_at_must_be_within_the_window(signed_at, code):
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    typed = _tamper(_payload(fixture, tenant_id)["typed_data"], "signedAt", signed_at)
    result = _approve(fixture, tenant_id, _wallet(typed))
    if code:
      _assert_refused_cleanly(fixture, result, code, before=[])
    else:
      assert result["review"]["wallet_signature"]["address"] == ADDRESS


def test_a_replay_stores_no_signature_and_a_reopened_approval_stores_the_new_one():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    with patch.object(report_review, "current_rulebook_submission", lambda *_: _nis2(2, "cid-a")):
      first = _approve(fixture, tenant_id, _wallet(_payload(fixture, tenant_id)["typed_data"]))
      chain = _actions(fixture)
      replay = _approve(fixture, tenant_id, _wallet(_payload(fixture, tenant_id, 1)["typed_data"]), revision=1)
    assert replay["idempotent_replay"] is True and _actions(fixture) == chain
    assert replay["review"]["wallet_signature"] == first["review"]["wallet_signature"]
    with patch.object(report_review, "current_rulebook_submission", lambda *_: _nis2(3, "cid-b")):
      view = _call(fixture, "get_report_review", tenant_id)
      assert view["review_status"] == "reopened"
      assert view["reopened"]["review"]["wallet_signature"] == first["review"]["wallet_signature"]
      fixture.owner.time = lambda: NOW + 5
      payload = _payload(fixture, tenant_id, 1)
      assert payload["report_revision"] == 2
      second = _approve(fixture, tenant_id, _wallet(payload["typed_data"], OTHER_KEY), revision=1)
    assert second["review_revision"] == 2
    assert second["review"]["wallet_signature"]["address"] == Account.from_key(OTHER_KEY).address
    assert second["review"]["wallet_signature"] != first["review"]["wallet_signature"]


def test_a_replay_with_a_garbage_signature_is_still_an_idempotent_replay():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    first = _approve(fixture, tenant_id, _wallet(_payload(fixture, tenant_id)["typed_data"]))
    chain = _actions(fixture)
    replay = _approve(fixture, tenant_id, "garbage", revision=1)
    assert replay["idempotent_replay"] is True and _actions(fixture) == chain
    assert replay["review"]["wallet_signature"] == first["review"]["wallet_signature"]


def test_a_failed_append_of_the_wallet_entry_compensates_the_approval_entry():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    signed = _wallet(_payload(fixture, tenant_id)["typed_data"])
    original = CstoreAuditStore.append

    def append(store, body):
      if body["action"] == "report_wallet_signed":
        raise AuditStoreError("refused")
      return original(store, body)

    with patch.object(CstoreAuditStore, "append", append):
      _approve(fixture, tenant_id, signed)
    assert _actions(fixture) == ["review_decision", "report_review_approved",
                                 "report_review_approved_failed", "review_decision_failed"]
    entries = _chain(fixture)
    assert entries[2]["ref_seq"] == entries[1]["seq"] and entries[3]["ref_seq"] == entries[0]["seq"]
    assert _call(fixture, "get_report_review", tenant_id)["review"] is None


def test_a_failed_put_compensates_every_entry_newest_first():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    signed = _wallet(_payload(fixture, tenant_id)["typed_data"])
    with patch.object(JobStateRepository, "put_report_review", side_effect=RuntimeError("down")):
      _approve(fixture, tenant_id, signed)
    assert _actions(fixture) == [
      "review_decision", "report_review_approved", "report_wallet_signed", "report_wallet_signed_failed",
      "report_review_approved_failed", "review_decision_failed"]
    entries = _chain(fixture)
    assert [entry["ref_seq"] for entry in entries[3:]] == [entries[2]["seq"], entries[1]["seq"], entries[0]["seq"]]
    assert _call(fixture, "get_report_review", tenant_id)["review"] is None


def test_an_unsigned_approve_writes_no_wallet_entry():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    result = _call(fixture, "approve_report", tenant_id, expected_review_revision=0)
    assert "wallet_signature" not in result["review"]
    assert _actions(fixture) == ["review_decision", "report_review_approved"]


# --- content and the wire ------------------------------------------------------------------------

def test_the_report_content_is_the_raw_archive_through_the_tenant_checked_loader():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    archive = fixture.artifacts["archive"]
    archive.update(legacy_field={"é": [1, 2.5]}, duration=300.25)  # unknown to the models; floats
    content = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    assert content["canonical_json"] == canonicalize(
      {"schema": wallet.SCHEMA_CONTENT, "job_id": "job-1", "pass_nr": 1, "archive": archive})
    assert '"legacy_field":{"é":[1,2.5]}' in content["canonical_json"]
    assert _actions(fixture) == ["report_exported"]


def test_a_mislinked_archive_is_refused_by_the_loader():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    fixture.artifacts["archive"]["job_id"] = "foreign-job"
    content = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    assert content["error_code"] == "report_content_unavailable" and "error" not in content
    result = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=0)
    assert result["error_code"] == "report_content_unavailable"
    assert _actions(fixture) == []  # a refused read audits nothing


def test_the_pass_must_be_present_exactly():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    fixture.job["pass_count"] = 2
    archive = fixture.artifacts["archive"]
    archive["passes"] = [{**archive["passes"][0], "pass_nr": 1}, {**archive["passes"][0], "pass_nr": 3}]
    payload = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=0)
    assert payload["error_code"] == "report_content_unavailable"
    assert _call(fixture, "get_report_content", tenant_id, pass_nr=2)["error_code"] == "pass_not_found"
    assert _call(fixture, "get_report_content", tenant_id, pass_nr=1)["status"] == "ok"


@pytest.mark.parametrize("pass_nr,code", ((None, "invalid_pass_nr"), ("1", "invalid_pass_nr"), (0, "invalid_pass_nr"),
                                          (-1, "invalid_pass_nr"), (True, "invalid_pass_nr"), (1.5, "invalid_pass_nr"),
                                          (2, "pass_not_found")))
def test_a_bad_or_unknown_pass_number_has_a_typed_code(pass_nr, code):
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    result = _call(fixture, "get_report_content", tenant_id, pass_nr=pass_nr)
    assert result["error_code"] == code and "error" not in result
    assert _actions(fixture) == []


def test_a_job_without_an_archive_has_no_content():
  with audited_read_endpoint_fixture(archived=False) as fixture:
    tenant_id = _ready(fixture)
    result = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    assert result["error_code"] == "report_content_unavailable"


def test_a_model_test_job_is_not_supported():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    fixture.job["scan_type"] = "model_test"
    content = _call(fixture, "get_report_content", tenant_id, pass_nr=1)
    payload = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=0)
    assert content.get("error_code") == "model_test_not_supported", content
    assert payload.get("error_code") == "model_test_not_supported", payload


def test_the_payload_is_fenced_and_a_revision_conflict_carries_the_current_revision():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    result = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=4)
    assert result["error_code"] == "review_revision_conflict" and result["current_review_revision"] == 0
    assert "error" not in result
    designate_reviewer(fixture, full_name="")
    assert _call(fixture, "get_report_approval_payload", tenant_id,
                 expected_review_revision=0)["error_code"] == "reviewer_profile_incomplete"


def test_the_payload_needs_the_review_operation_and_the_content_only_the_view_operation():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = as_role(fixture, "tenant_user")
    denied = _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=0)
    assert denied["success"] is False and denied["status_code"] == 403, denied
    assert _call(fixture, "get_report_content", tenant_id, pass_nr=1)["status"] == "ok"


@pytest.mark.parametrize("response_format", ("RAW", "WRAPPED"))
def test_the_full_archive_is_never_cacheable_on_the_generated_route(read_native, response_format):
  module, _ = read_native
  install(module)
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture)
    module.eng = scheduler_comms(fixture, response_format)
    status, headers, body, _calls = asyncio.run(request(module, "get_report_content",
      {"job_id": "job-1", "pass_nr": 1, "request_actor": fixture.actor, "tenant_id": tenant_id}))
    assert status == 200 and b"canonical_json" in body, (status, body)
    assert headers[b"cache-control"] == b"no-store"
