"""Wallet-signed superseding activation, tenant delete and report approval under the signing policy
(RM-292 phase 4a, contract §14.3, §14.4, §14.6, §14.8), through the real plugin endpoints."""
import base64
import json
import unittest
from copy import deepcopy
from unittest.mock import patch
from uuid import uuid4

import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data

from extensions.business.cybersec.red_mesh.services import action_wallet_signature as action
from extensions.business.cybersec.red_mesh.services import report_review
from extensions.business.cybersec.red_mesh.services import report_wallet_signature as wallet
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
  CstoreTenantAdministrationStore,
)
from extensions.business.cybersec.red_mesh.tenancy.audit import payload_digest
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError, TenantStoreError
from .asset_fixture import pick
from .audit_fixtures import audited_read_endpoint_fixture
from .contract_fixture import install_contract
from .read_endpoint_fixtures import allow_pentester, as_role, designate_reviewer
from .test_action_wallet_signature import ADDRESS, KEY, OTHER_KEY, SCOPE_HASH
from .test_engagement_drafts import COMPLETE, NOTES_PDF, PACK_PDF, SCHEDULE_PDF, _EngagementDraftCase
from .test_tenant_administration import FakeAdministrationStore
from .test_tenant_drafts import ok, refused

NOW = 1796000000
ATTEMPT = "11111111-1111-4111-8111-111111111111"
OTHER_ATTEMPT = "99999999-9999-4999-8999-999999999999"
TENANCY_HKEY = '["redmesh","tenancy",1,"deployment"]'
RECORDS = "jobs:audit-sig:deployment"
PDF = b"%PDF-1.7\n%fixture engagement agreement\n%%EOF\n"


def wallet_of(typed, key=KEY, address=None):
  encoded = encode_typed_data(full_message=typed)
  return {"address": address or Account.from_key(key).address,
          "signature": "0x" + Account.sign_message(encoded, key).signature.hex(), "typed_data": typed}


def retyped(typed, **fields):
  typed = deepcopy(typed)
  typed["message"].update(fields)
  return typed


def commitment_of(signed):
  return wallet.actor_signature(signed["signature"])


class SigningActionCase:
  """What the activation and delete cases share: the payload call, signing, and the signature records."""
  def payload_of(self, action_type, tenant_id, attempt=ATTEMPT, params=None, actor=None):
    return self.plugin.get_action_signing_payload(actor or self.actor, action_type, tenant_id, attempt, params or {})

  def typed(self, action_type, tenant_id, attempt=ATTEMPT, params=None):
    return ok(self, self.payload_of(action_type, tenant_id, attempt, params))["typed_data"]

  def records(self):
    return {key: value for (hkey, key), value in self.storage().data.items() if hkey == RECORDS}

  def assert_wallet_refusal(self, result, code, field=None):
    self.assertFalse(result["success"], result)
    self.assertEqual((result["status_code"], result["error"]), (400, code))
    self.assertNotIn("error_code", result)  # the administration shape, not the review endpoints'
    if field is not None:
      self.assertEqual(result["detail"], {"field": field})

  def set_policy(self, tenant_id, policy, revision=0):
    ok(self, self.plugin.set_signing_policy(self.actor, tenant_id, policy, revision))


# --- superseding activation --------------------------------------------------------------------

class TestSignedActivation(SigningActionCase, _EngagementDraftCase):
  def storage(self):
    return self.store

  def setUp(self):
    super().setUp()
    self.plugin.cfg_instance_id = "jobs"
    self.plugin.time = lambda: NOW
    _, self.tenant_id = self.active_tenant()
    refs = [ok(self, self.plugin.upload_engagement_document(
              self.actor, self.tenant_id, "doc.pdf", base64.b64encode(raw).decode("ascii"), kind, title, comment))["ref"]
            for raw, kind, title, comment in ((PACK_PDF, "agreement", "Signed", ""),
                                              (SCHEDULE_PDF, "third_party_consent", "Hosting consent", "ticket 42"),
                                              (NOTES_PDF, "other", "Scope notes", ""))]
    self.old_id = ok(self, self.plugin.create_engagement(
      self.actor, self.tenant_id, str(uuid4()), "Q4 external", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], [pick(self.asset_in(self.tenant_id))], refs))["engagementId"]
    self.events.clear()
    self.store.writes.clear()

  def replacement(self, supersedes=True):
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Q4 replaced", supersedes=self.old_id if supersedes else None)
    )["engagement_draft_id"]
    self.fill(draft_id)
    ok(self, self.upload_pack(draft_id))
    return draft_id

  def scope_params(self, draft_id, revoke=False):
    return {"engagement_draft_id": draft_id, "revoke_superseded": revoke}

  def signed_for(self, draft_id, revoke=False, attempt=ATTEMPT, key=KEY, **fields):
    typed = self.typed("engagement_scope_change", self.tenant_id, attempt, self.scope_params(draft_id, revoke))
    return wallet_of(retyped(typed, **fields), key)

  def supersede(self, draft_id, signed=None, attempt=ATTEMPT, **kwargs):
    extra = {} if signed is None else {"wallet_signature": signed}
    return self.plugin.activate_engagement_draft(self.actor, draft_id, attempt_id=attempt, **extra, **kwargs)

  def created(self):
    return [details for event, details in self.events if event == "engagement_created"]

  def engagement_of(self, draft_id):
    return self.repo.get("engagement", self.tenant_id, "en_" + draft_id[4:])

  def assert_nothing_written(self, draft_id, before):
    self.assertIsNone(self.engagement_of(draft_id))
    self.assertIsNotNone(self.stored_child(draft_id))
    self.assertEqual(self.records(), {})
    self.assertEqual(self.created(), [])
    self.assertEqual(len(self.store.writes), before)

  def test_the_payload_is_built_by_the_edge_for_this_draft_attempt_and_actor(self):
    draft_id = self.replacement()
    before = len(self.store.writes)
    data = ok(self, self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(draft_id)))
    self.assertEqual((data["action_type"], data["request_id"], data["signed_at"]), ("engagement_scope_change", ATTEMPT, NOW))
    message = data["typed_data"]["message"]
    self.assertEqual({key: message[key] for key in ("schema", "deployment", "tenantIdHash", "requestId", "actionType",
                                                    "actorAccountId", "engagementDraftId", "supersedesId",
                                                    "revokeSuperseded", "signedAt")},
                     {"schema": "redmesh.action/1", "deployment": "deployment",
                      "tenantIdHash": wallet.tenant_id_hash(self.tenant_id), "requestId": ATTEMPT,
                      "actionType": "engagement_scope_change", "actorAccountId": "creator",
                      "engagementDraftId": draft_id, "supersedesId": self.old_id, "revokeSuperseded": False,
                      "signedAt": NOW})
    self.assertRegex(message["scopeHash"], r"^0x[0-9a-f]{64}$")
    self.assertEqual(data["typed_data"]["types"], action.types_for("engagement_scope_change"))
    self.assertEqual((len(self.store.writes), self.events), (before, self.events))  # writes nothing, appends nothing
    # `revoke_superseded` is part of the request and of the scope.
    revoked = ok(self, self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT,
                                       self.scope_params(draft_id, True)))["typed_data"]["message"]
    self.assertEqual((revoked["revokeSuperseded"], revoked["scopeHash"] != message["scopeHash"]), (True, True))

  def test_a_signed_activation_is_recorded_audited_and_readable_by_its_commitment(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    result = ok(self, self.supersede(draft_id, signed))
    self.assertEqual(result, {"engagementId": "en_" + draft_id[4:], "replayed": False, "wallet_signature_committed": True})
    self.assertIsNotNone(self.engagement_of(draft_id))
    entry, = self.created()
    self.assertEqual((entry["actor_signature"], entry["wallet_signed"], entry["change_payload"]),
                     (commitment_of(signed), True, {"signed_attempt_id": ATTEMPT}))
    key = commitment_of(signed)[len("sha256:"):]
    self.assertEqual(list(self.records()), [key])
    record = ok(self, self.plugin.get_action_signature(self.actor, key))
    self.assertEqual({name: record[name] for name in ("address", "signature", "typed_data")},
                     {"address": ADDRESS, "signature": signed["signature"], "typed_data": signed["typed_data"]})
    self.assertEqual(wallet.actor_signature(record["signature"]), record["actor_signature"])
    self.assertEqual(wallet.typed_data_digest(record["typed_data"]), wallet.typed_data_digest(signed["typed_data"]))

  def test_the_signed_scope_hash_equals_the_one_the_locked_step_rebuilds_including_the_contract_sha(self):
    # The payload is built by the preflight and the activation verifies against the same builder: an unchanged
    # draft always matches. Its sensitivity is in test_each_refusal below (a draft changed after the payload).
    draft_id = self.replacement()
    first = self.typed("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(draft_id))
    again = self.typed("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(draft_id))
    self.assertEqual(first["message"]["scopeHash"], again["message"]["scopeHash"])
    ok(self, self.supersede(draft_id, wallet_of(first)))

  def test_a_changed_draft_after_the_payload_is_a_scope_hash_mismatch(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    ok(self, self.update_child(draft_id, {"valid_until": "2026-11-15T00:00:00Z"}))
    before = len(self.store.writes)
    self.assert_wallet_refusal(self.supersede(draft_id, signed), "wallet_typed_data_mismatch", "scopeHash")
    self.assert_nothing_written(draft_id, before)

  def test_each_refusal_comes_before_any_record_or_write(self):
    draft_id = self.replacement()
    good = self.signed_for(draft_id)
    before = len(self.store.writes)
    other_draft = self.signed_for(draft_id, engagementDraftId="ted_" + str(uuid4()))
    cases = (
      (self.supersede(draft_id, good, attempt=OTHER_ATTEMPT), "wallet_typed_data_mismatch", "requestId"),
      (self.supersede(draft_id, good, revoke_superseded=True), "wallet_typed_data_mismatch", "revokeSuperseded"),
      (self.supersede(draft_id, other_draft), "wallet_typed_data_mismatch", "engagementDraftId"),
      (self.supersede(draft_id, self.signed_for(draft_id, actionType="tenant_delete")),
       "wallet_typed_data_mismatch", "actionType"),
      (self.supersede(draft_id, self.signed_for(draft_id, scopeHash="0x" + "ee" * 32)),
       "wallet_typed_data_mismatch", "scopeHash"),
      (self.supersede(draft_id, self.signed_for(draft_id, supersedesId="en_" + str(uuid4()))),
       "wallet_typed_data_mismatch", "supersedesId"),
      (self.supersede(draft_id, self.signed_for(draft_id, tenantIdHash=wallet.tenant_id_hash("tn_other"))),
       "wallet_typed_data_mismatch", "tenantIdHash"),
      (self.supersede(draft_id, self.signed_for(draft_id, actorAccountId="other-sta")),
       "wallet_typed_data_mismatch", "actorAccountId"),
      (self.supersede(draft_id, self.signed_for(draft_id, signedAt=NOW - 601)), "wallet_signature_stale", None),
      (self.supersede(draft_id, self.signed_for(draft_id, signedAt=NOW + 61)), "wallet_signature_stale", None),
      (self.supersede(draft_id, {**good, "address": ADDRESS.lower()}), "wallet_signature_invalid", None),
      (self.supersede(draft_id, "garbage"), "wallet_signature_invalid", None),
      (self.supersede(draft_id, wallet_of(good["typed_data"], OTHER_KEY, address=ADDRESS)), "wallet_signer_mismatch", None),
    )
    for result, code, field in cases:
      with self.subTest(code=code, field=field):
        self.assert_wallet_refusal(result, code, field)
    self.assert_nothing_written(draft_id, before)
    self.assertTrue(ok(self, self.supersede(draft_id, good))["wallet_signature_committed"])  # still good

  def test_a_corrupt_value_under_the_commitment_is_not_a_confirmed_record(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    key = commitment_of(signed)[len("sha256:"):]
    self.store.data[(RECORDS, key)] = {"address": ADDRESS}  # a value `read_record` refuses
    result = ok(self, self.supersede(draft_id, signed))
    self.assertIs(result["wallet_signature_committed"], False)
    self.assertEqual(self.created()[0].keys() & {"actor_signature", "wallet_signed", "change_payload"}, set())

  def test_an_attempt_id_that_is_not_a_uuid_v4_is_refused_with_a_signature(self):
    draft_id = self.replacement()
    before = len(self.store.writes)
    for bad in ("not-a-uuid", "11111111-1111-1111-8111-111111111111", "11111111-1111-4111-8111-11111111111G"):
      with self.subTest(bad=bad):
        signed = self.signed_for(draft_id, requestId=bad)  # the signed requestId equals the attempt
        refused(self, self.supersede(draft_id, signed, attempt=bad), 400, "invalid_request")
    self.assert_nothing_written(draft_id, before)

  def test_a_first_creation_takes_no_signature_and_has_no_payload(self):
    draft_id = self.child(self.tenant_id)["engagement_draft_id"]
    self.fill(draft_id)
    ok(self, self.upload_pack(draft_id))
    typed = self.typed("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(self.replacement()))
    self.assert_wallet_refusal(self.supersede(draft_id, wallet_of(typed)), "wallet_signature_not_allowed")
    self.assert_wallet_refusal(self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT,
                                               self.scope_params(draft_id)), "wallet_signature_not_allowed")
    self.assertIsNone(self.engagement_of(draft_id))
    self.assertEqual(self.created(), [])
    result = ok(self, self.supersede(draft_id))
    self.assertEqual(result, {"engagementId": "en_" + draft_id[4:], "replayed": False})
    self.assertEqual(self.created()[-1].keys() & {"actor_signature", "wallet_signed", "change_payload"}, set())

  def test_unsigned_under_node_carries_neither_field_and_under_user_wallet_says_so(self):
    first = self.replacement()
    ok(self, self.supersede(first))
    self.assertEqual(self.created()[-1].keys() & {"actor_signature", "wallet_signed", "change_payload"}, set())
    self.set_policy(self.tenant_id, {"engagement_scope_change": "user_wallet"})
    self.old_id = "en_" + first[4:]  # replace the engagement that stands now
    second = self.replacement()
    result = ok(self, self.supersede(second))
    self.assertNotIn("wallet_signature_committed", result)  # no signature was sent
    entry = self.created()[-1]
    self.assertEqual((entry["wallet_signed"], "actor_signature" in entry, "change_payload" in entry), (False, False, False))
    self.assertEqual(self.records(), {})  # the action was not gated

  def test_a_signature_under_node_is_stored_and_under_user_wallet_too(self):
    self.set_policy(self.tenant_id, {"engagement_scope_change": "user_wallet"})
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    self.assertTrue(ok(self, self.supersede(draft_id, signed))["wallet_signature_committed"])
    entry, = self.created()
    self.assertEqual((entry["wallet_signed"], entry["actor_signature"]), (True, commitment_of(signed)))

  def test_a_record_the_store_cannot_write_leaves_the_action_unsigned_and_says_so(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    with patch.object(action, "write_record", side_effect=action.SignatureRecordError("down")):
      result = ok(self, self.supersede(draft_id, signed))
    self.assertEqual(result["wallet_signature_committed"], False)
    self.assertIsNotNone(self.engagement_of(draft_id))
    self.assertEqual(self.created()[0].keys() & {"actor_signature", "wallet_signed", "change_payload"}, set())

  def test_a_replay_verifies_nothing_records_nothing_and_ignores_a_supplied_signature(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "engagement_draft":
        raise TenantStoreError("crash between the engagement write and the row delete")
      return real_delete(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.supersede(draft_id, signed), 503, "unavailable")
    self.assertEqual(len(self.records()), 1)  # the first call recorded it, in the locked step
    self.assertEqual(self.created(), [])      # and crashed before its post-write entry, as today
    writes = len(self.store.writes)
    # A garbage signature and a wrong attempt id on the replay: neither is looked at.
    result = ok(self, self.supersede(draft_id, "garbage", attempt=OTHER_ATTEMPT))
    self.assertEqual(result, {"engagementId": "en_" + draft_id[4:], "replayed": True, "wallet_signature_committed": False})
    self.assertEqual(len(self.store.writes), writes + 1)  # only the row's tombstone
    self.assertEqual(self.created(), [])

  def test_a_replay_with_a_malformed_attempt_id_behaves_as_without_a_signature(self):
    draft_id = self.replacement()
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "engagement_draft":
        raise TenantStoreError("crash between the engagement write and the row delete")
      return real_delete(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.supersede(draft_id, self.signed_for(draft_id)), 503, "unavailable")
    result = ok(self, self.supersede(draft_id, "garbage", attempt="not-a-uuid"))
    self.assertEqual(result, {"engagementId": "en_" + draft_id[4:], "replayed": True, "wallet_signature_committed": False})

  def test_an_audit_outage_after_the_write_is_an_error_with_the_replacement_written_and_no_flag(self):
    draft_id = self.replacement()
    signed = self.signed_for(draft_id)
    real = self.plugin._log_audit_event

    def append(event, details, **kwargs):
      if event == "engagement_created":
        raise AuditStoreError("down")
      return real(event, details, **kwargs)
    with patch.object(self.plugin, "_log_audit_event", append):
      with self.assertRaises(AuditStoreError):  # an error, not `wallet_signature_committed: false`
        self.supersede(draft_id, signed)
    self.assertIsNotNone(self.engagement_of(draft_id))
    self.assertEqual(len(self.records()), 1)  # the record may survive the failed append
    # The draft row went with the write, so the retry finds nothing to activate or sign, as today.
    refused(self, self.supersede(draft_id, signed), 404, "not_found")
    self.assertEqual(self.created(), [])

  def test_a_reviewed_intent_is_compared_in_the_lock_after_the_replay_check(self):
    draft_id = self.replacement()
    typed = self.typed("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(draft_id))
    digest = typed["message"]["scopeHash"]
    before = len(self.store.writes)
    self.assert_wallet_refusal(self.supersede(draft_id, reviewed_intent={"scopeHash": "0x" + "ee" * 32, "revokeSuperseded": False}),
                               "wallet_typed_data_mismatch", "scopeHash")
    self.assert_wallet_refusal(self.supersede(draft_id, reviewed_intent={"scopeHash": digest, "revokeSuperseded": True}),
                               "wallet_typed_data_mismatch", "revokeSuperseded")
    for bad in ("x", {}, {"scopeHash": digest}, {"scopeHash": digest, "revokeSuperseded": "no"}):
      refused(self, self.supersede(draft_id, reviewed_intent=bad), 400, "invalid_request")
    self.assert_nothing_written(draft_id, before)
    # A match lets the unsigned retry through.
    ok(self, self.supersede(draft_id, reviewed_intent={"scopeHash": digest, "revokeSuperseded": False}))
    self.assertIsNotNone(self.engagement_of(draft_id))

  def test_a_replay_with_a_stale_reviewed_intent_still_returns_the_replay(self):
    draft_id = self.replacement()
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "engagement_draft":
        raise TenantStoreError("crash between the engagement write and the row delete")
      return real_delete(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.supersede(draft_id), 503, "unavailable")
    stale = {"scopeHash": "0x" + "ee" * 32, "revokeSuperseded": True}
    self.assertEqual(ok(self, self.supersede(draft_id, reviewed_intent=stale)),
                     {"engagementId": "en_" + draft_id[4:], "replayed": True})

  def test_the_payload_is_refused_for_what_it_cannot_describe(self):
    draft_id = self.replacement()
    params = self.scope_params(draft_id)
    for args, status, error in (
        (("report_approval", self.tenant_id, ATTEMPT, params), 400, "unknown_action_type"),
        (("engagement_approval", self.tenant_id, ATTEMPT, params), 400, "unknown_action_type"),  # reserved for RM-068 phase 3
        (("role_grant", self.tenant_id, ATTEMPT, params), 400, "invalid_request"),  # an access type takes access params (phase 4b)
        (("engagement_scope_change", self.tenant_id, "not-a-uuid", params), 400, "invalid_request"),
        (("engagement_scope_change", self.tenant_id, "11111111-1111-1111-8111-111111111111", params), 400, "invalid_request"),
        (("engagement_scope_change", self.tenant_id, None, params), 400, "invalid_request"),
        (("engagement_scope_change", self.tenant_id, ATTEMPT, {"engagement_draft_id": draft_id, "x": 1}), 400, "invalid_request"),
        (("engagement_scope_change", self.tenant_id, ATTEMPT, {"engagement_draft_id": draft_id, "revoke_superseded": "yes"}),
         400, "invalid_request"),
        (("engagement_scope_change", self.tenant_id, ATTEMPT, {}), 400, "invalid_request"),
        (("engagement_scope_change", "tn_" + str(uuid4()), ATTEMPT, params), 404, "not_found")):
      with self.subTest(args=args):
        refused(self, self.payload_of(*args), status, error)
    # A caller outside the tenant is refused by the activation's own admission, in its shape.
    self.store.account("stranger")
    refused(self, self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT, params, actor={"account_id": "stranger"}),
            403, "forbidden")
    # The replacement is already activated: this call would replay, which signs nothing.
    ok(self, self.supersede(draft_id))
    refused(self, self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT, params), 404, "not_found")

  def test_revoking_the_superseded_engagement_is_checked_in_the_payload_call(self):
    draft_id = self.replacement()
    self.store.account("editor", memberships=[{"role": "super_pentester", "tenant_id": None}])
    result = self.payload_of("engagement_scope_change", self.tenant_id, ATTEMPT, self.scope_params(draft_id, True),
                             actor={"account_id": "editor"})
    self.assertFalse(result["success"], result)


# --- tenant delete ----------------------------------------------------------------------------

class TestSignedTenantDelete(SigningActionCase, unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def storage(self):
    return self.store

  def setUp(self):
    self.store = FakeAdministrationStore()
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.cfg_instance_id = "jobs"
    self.plugin.P = lambda *args, **kwargs: None
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hkeys", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.store, name))
    self.plugin.ee_addr = "test-node"
    self.plugin.time = lambda: NOW
    self.actor = {"account_id": "creator"}
    request = str(uuid4())
    prepared = self.plugin.prepare_tenant(self.actor, request, "Example", "example", "initial", **install_contract(self.plugin))
    self.tenant = ok(self, prepared)["tenantId"]
    self.store.grant("initial", self.tenant)
    ok(self, self.plugin.activate_tenant(self.actor, request))
    self.store.account("initial", memberships=[])  # a tenant with members cannot be deleted
    self.cursor = self.plugin._audit_store().list()["entries"][-1]["seq"]

  def entries(self, action_name=None):
    rows = self.plugin._audit_store().list(cursor=self.cursor)["entries"]
    return [row for row in rows if action_name is None or row["action"] == action_name]

  def delete(self, signed=None, attempt=ATTEMPT):
    extra = {} if signed is None else {"wallet_signature": signed}
    return self.plugin.delete_tenant(self.actor, self.tenant, attempt_id=attempt, **extra)

  def signed(self, attempt=ATTEMPT, key=KEY, **fields):
    return wallet_of(retyped(self.typed("tenant_delete", self.tenant, attempt), **fields), key)

  def tenant_row(self):
    return next((value for (hkey, key), value in self.store.data.items()
                 if hkey == TENANCY_HKEY and value is not None and json.loads(key)[0] == "tenant"), None)

  def mark_and_stop(self, signed=None):
    """A delete that stops after the mark: the tenant stays marked, as a failed attempt leaves it."""
    stopped = {"success": False, "error": "unavailable", "status_code": 503}
    with patch.object(self.Plugin, "_delete_marked_tenant", return_value=stopped):
      return self.delete(signed)

  def test_the_payload_is_the_edges_for_this_tenant_attempt_and_actor(self):
    before = len(self.store.writes)
    data = ok(self, self.payload_of("tenant_delete", self.tenant))
    self.assertEqual((data["action_type"], data["request_id"], data["signed_at"]), ("tenant_delete", ATTEMPT, NOW))
    self.assertEqual(data["typed_data"], action.build_typed_data("tenant_delete", action.build_message(
      "tenant_delete", deployment="deployment", tenant_id=self.tenant, request_id=ATTEMPT,
      actor_account_id="creator", signed_at=NOW)))
    self.assertEqual(len(self.store.writes), before)
    refused(self, self.payload_of("tenant_delete", self.tenant, params={"x": 1}), 400, "invalid_request")
    refused(self, self.payload_of("tenant_delete", "tn_" + str(uuid4())), 404, "not_found")
    self.store.grant("initial", self.tenant)
    refused(self, self.payload_of("tenant_delete", self.tenant), 409, "tenant_has_members")

  def test_a_signed_delete_marks_with_the_signature_and_only_the_marked_entry_carries_it(self):
    signed = self.signed()
    result = ok(self, self.delete(signed))
    self.assertIs(result["wallet_signature_committed"], True)
    self.assertTrue(result["deleted"])
    marked, = self.entries("tenant_delete_marked")
    deleted, = self.entries("tenant_deleted")
    self.assertEqual((marked["actor_signature"], marked["wallet_signed"]), (commitment_of(signed), True))
    self.assertEqual(marked["payload_hash"], payload_digest({"tenant_id": self.tenant, "signed_attempt_id": ATTEMPT}))
    for field in ("actor_signature", "wallet_signed"):
      self.assertNotIn(field, deleted)
    self.assertEqual(deleted["payload_hash"], payload_digest({"tenant_id": self.tenant}))
    # The record is kept after the tenant is gone; the full-portfolio STA reads it by its commitment.
    key = commitment_of(signed)[len("sha256:"):]
    record = ok(self, self.plugin.get_action_signature(self.actor, key))
    self.assertEqual((record["address"], record["actor_signature"]), (ADDRESS, commitment_of(signed)))
    self.assertEqual(wallet.typed_data_digest(record["typed_data"]), wallet.typed_data_digest(signed["typed_data"]))

  def test_each_refusal_comes_before_the_record_the_append_and_the_mark(self):
    good = self.signed()
    before, cursor = len(self.store.writes), self.plugin._audit_store().list()["entries"][-1]["seq"]
    cases = (
      (self.delete(good, attempt=OTHER_ATTEMPT), "wallet_typed_data_mismatch", "requestId"),
      (self.delete(self.signed(actionType="engagement_scope_change")), "wallet_typed_data_mismatch", "actionType"),
      (self.delete(self.signed(tenantIdHash=wallet.tenant_id_hash("tn_other"))), "wallet_typed_data_mismatch", "tenantIdHash"),
      (self.delete(self.signed(actorAccountId="other-sta")), "wallet_typed_data_mismatch", "actorAccountId"),
      (self.delete(self.signed(deployment="elsewhere")), "wallet_typed_data_mismatch", "deployment"),
      (self.delete(self.signed(signedAt=NOW - 601)), "wallet_signature_stale", None),
      (self.delete(self.signed(signedAt=NOW + 61)), "wallet_signature_stale", None),
      (self.delete({**good, "signature": good["signature"][:-2]}), "wallet_signature_invalid", None),
      (self.delete("garbage"), "wallet_signature_invalid", None),
      (self.delete(wallet_of(good["typed_data"], OTHER_KEY, address=ADDRESS)), "wallet_signer_mismatch", None))
    for result, code, field in cases:
      with self.subTest(code=code, field=field):
        self.assert_wallet_refusal(result, code, field)
    self.assertEqual((len(self.store.writes), self.records()), (before, {}))
    self.assertEqual(self.plugin._audit_store().list()["entries"][-1]["seq"], cursor)
    self.assertIsNotNone(self.tenant_row())
    self.assertTrue(self.tenant_row()["active"])
    ok(self, self.delete(good))

  def test_a_record_the_store_cannot_write_leaves_the_delete_unsigned(self):
    with patch.object(action, "write_record", side_effect=action.SignatureRecordError("down")):
      result = ok(self, self.delete(self.signed()))
    self.assertIs(result["wallet_signature_committed"], False)
    marked, = self.entries("tenant_delete_marked")
    self.assertTrue({"actor_signature", "wallet_signed"}.isdisjoint(marked))
    self.assertEqual(marked["payload_hash"], payload_digest({"tenant_id": self.tenant}))

  def test_an_attempt_id_that_is_not_a_uuid_v4_is_refused_with_a_signature(self):
    before = len(self.store.writes)
    for bad in ("not-a-uuid", "11111111-1111-1111-8111-111111111111"):
      with self.subTest(bad=bad):
        refused(self, self.delete(self.signed(requestId=bad), attempt=bad), 400, "invalid_request")
    self.assertEqual((len(self.store.writes), self.records()), (before, {}))
    self.assertTrue(self.tenant_row()["active"])

  def test_a_resumed_delete_with_a_malformed_attempt_id_ignores_it(self):
    refused(self, self.mark_and_stop(), 503, "unavailable")
    result = ok(self, self.delete("garbage", attempt="not-a-uuid"))
    self.assertIs(result["wallet_signature_committed"], False)
    self.assertEqual(self.records(), {})

  def test_a_corrupt_value_under_the_commitment_leaves_the_delete_unsigned(self):
    signed = self.signed()
    self.store.data[(RECORDS, commitment_of(signed)[len("sha256:"):])] = "garbage"
    result = ok(self, self.delete(signed))
    self.assertIs(result["wallet_signature_committed"], False)
    marked, = self.entries("tenant_delete_marked")
    self.assertTrue({"actor_signature", "wallet_signed"}.isdisjoint(marked))

  def test_unsigned_under_node_carries_neither_field_and_under_user_wallet_the_marked_entry_says_so(self):
    self.set_policy(self.tenant, {"tenant_delete": "user_wallet"})
    result = ok(self, self.delete())
    self.assertNotIn("wallet_signature_committed", result)
    marked, = self.entries("tenant_delete_marked")
    self.assertEqual((marked["wallet_signed"], "actor_signature" in marked), (False, False))
    self.assertEqual(marked["payload_hash"], payload_digest({"tenant_id": self.tenant}))
    self.assertEqual(self.records(), {})

  def test_under_node_an_unsigned_delete_has_neither_field(self):
    ok(self, self.delete())
    marked, = self.entries("tenant_delete_marked")
    self.assertTrue({"actor_signature", "wallet_signed"}.isdisjoint(marked))

  def test_a_resumed_delete_ignores_a_supplied_signature_and_writes_what_it_writes_today(self):
    refused(self, self.mark_and_stop(), 503, "unavailable")
    marks = self.entries("tenant_delete_marked")
    self.assertEqual(len(marks), 1)
    writes = len(self.store.writes)
    result = ok(self, self.delete("garbage", attempt=OTHER_ATTEMPT))  # not looked at
    self.assertIs(result["wallet_signature_committed"], False)
    self.assertEqual(self.entries("tenant_delete_marked"), marks)  # no second mark entry
    self.assertEqual(self.records(), {})
    self.assertGreater(len(self.store.writes), writes)

  def test_a_marked_tenant_resumes_for_the_delete_and_is_deleting_for_everything_else(self):
    refused(self, self.mark_and_stop(), 503, "unavailable")
    self.assertEqual(ok(self, self.plugin.get_signing_requirement(self.actor, "tenant_delete", self.tenant)),
                     {"action_type": "tenant_delete", "mode": "node", "revision": 0, "resume": True})
    refused(self, self.payload_of("tenant_delete", self.tenant), 409, "signature_not_needed")
    for call in (lambda: self.plugin.get_signing_requirement(self.actor, "engagement_scope_change", self.tenant),
                 lambda: self.plugin.get_signing_requirement(self.actor, "report_approval", self.tenant),
                 lambda: self.plugin.get_signing_policy(self.actor, self.tenant),
                 lambda: self.plugin.set_signing_policy(self.actor, self.tenant, {"tenant_delete": "user_wallet"}, 0)):
      refused(self, call(), 409, "tenant_deleting")

  def test_the_requirement_for_an_unmarked_tenant_has_no_resume_flag(self):
    self.assertEqual(ok(self, self.plugin.get_signing_requirement(self.actor, "tenant_delete", self.tenant)),
                     {"action_type": "tenant_delete", "mode": "node", "revision": 0})

  def record_of(self, tenant_id, key=KEY):
    """A signature record for `tenant_id` written the way an action writes it."""
    typed = action.build_typed_data("tenant_delete", action.build_message(
      "tenant_delete", deployment="deployment", tenant_id=tenant_id, request_id=ATTEMPT, actor_account_id="creator",
      signed_at=NOW) if tenant_id else action.build_message(
        "tenant_delete", deployment="deployment", tenant_id="x", request_id=ATTEMPT, actor_account_id="creator",
        signed_at=NOW) | {"tenantIdHash": "0x" + "00" * 32})
    signed = wallet_of(typed, key)
    verified = {**signed, "signature": signed["signature"].lower()}
    return action.write_record(self.plugin, verified, "2026-12-07T00:00:00+00:00")

  def test_a_signature_record_is_admitted_by_its_tenant_the_sta_for_a_zero_hash_or_a_removed_tenant(self):
    self.store.grant("initial", self.tenant)
    self.store.account("initial-two", memberships=[])
    key = self.record_of(self.tenant)
    self.assertEqual(ok(self, self.plugin.get_action_signature({"account_id": "initial"}, key))["address"], ADDRESS)
    self.assertEqual(ok(self, self.plugin.get_action_signature(self.actor, key))["address"], ADDRESS)
    for stranger in ("initial-two", "nobody"):
      refused(self, self.plugin.get_action_signature({"account_id": stranger}, key), 404, "not_found")
    zero = self.record_of(None, OTHER_KEY)
    self.assertEqual(ok(self, self.plugin.get_action_signature(self.actor, zero))["address"],
                     Account.from_key(OTHER_KEY).address)
    refused(self, self.plugin.get_action_signature({"account_id": "initial"}, zero), 404, "not_found")
    removed = self.record_of("tn_" + str(uuid4()), "0x" + "11" * 32)
    self.assertEqual(ok(self, self.plugin.get_action_signature(self.actor, removed))["actor_signature"], "sha256:" + removed)
    refused(self, self.plugin.get_action_signature({"account_id": "initial"}, removed), 404, "not_found")
    refused(self, self.plugin.get_action_signature(self.actor, "0" * 64), 404, "not_found")
    refused(self, self.plugin.get_action_signature(self.actor, "XYZ"), 400, "invalid_request")


  def test_a_forged_record_is_not_found_and_a_corrupt_tenant_row_does_not_block_a_lookup(self):
    key = self.record_of(self.tenant)
    stored = self.store.data[(RECORDS, key)]
    for label, forged in (("address", {**stored, "address": Account.from_key(OTHER_KEY).address}),
                          ("typed data", {**stored, "typed_data": retyped(stored["typed_data"], requestId="other")}),
                          ("message", {**stored, "typed_data": {**stored["typed_data"], "message": "x"}})):
      with self.subTest(label):
        self.store.data[(RECORDS, key)] = forged
        refused(self, self.plugin.get_action_signature(self.actor, key), 404, "not_found")
    self.store.data[(RECORDS, key)] = stored
    self.store.account("someone")
    other = self.plugin.prepare_tenant(self.actor, str(uuid4()), "Other", "other", "someone", **install_contract(
      self.plugin, ref="doc-other"))
    other_id = ok(self, other)["tenantId"]
    row = next(value for (hkey, field), value in self.store.data.items()
               if hkey == TENANCY_HKEY and value is not None and json.loads(field) == ["tenant", "deployment", other_id])
    row["schemaVersion"] = 2  # a row the store validator refuses
    self.assertEqual(ok(self, self.plugin.get_action_signature(self.actor, key))["address"], ADDRESS)

  def test_an_unknown_actor_is_refused_before_any_tenant_is_scanned(self):
    key = self.record_of(self.tenant)
    with patch.object(CstoreTenantAdministrationStore, "list_tenant_records",
                      side_effect=AssertionError("scanned")):
      refused(self, self.plugin.get_action_signature({"account_id": "nobody"}, key), 404, "not_found")


# --- amendment copies -------------------------------------------------------------------------

from .test_amendment_activation import _AmendmentCase
from .test_tenant_contracts import SHARED_C


class TestAmendmentCopiesCarryNoSignature(_AmendmentCase):
  def test_an_amendment_copy_s_engagement_created_has_no_signature_fields_even_under_user_wallet(self):
    tenant_id, old_id = self.scenario()
    ok(self, self.plugin.set_signing_policy(self.actor, tenant_id, {"engagement_scope_change": "user_wallet"}, 0))
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    self.events.clear()
    ok(self, self.activate_contract(tenant_id, second))
    created = [details for event, details in self.events if event == "engagement_created"]
    self.assertEqual(len(created), 1)
    self.assertEqual(created[0].keys() & {"actor_signature", "wallet_signed", "change_payload"}, set())


# --- report approval under the policy ---------------------------------------------------------

def _call(fixture, name, tenant_id, **extra):
  return getattr(fixture.Plugin, name)(fixture.owner, "job-1", request_actor=fixture.actor, tenant_id=tenant_id, **extra)


def _ready(fixture, mode):
  tenant_id = as_role(fixture, "tenant_pentester")
  allow_pentester(fixture)
  designate_reviewer(fixture)
  fixture.owner.time = lambda: NOW
  tenant = fixture.tenant_store.get("tenant", tenant_id)
  if mode is not None:
    fixture.tenant_store.put("tenant", tenant_id, record={
      **tenant, "signing_policy": {"report_approval": mode}, "signing_policy_revision": 1,
      "signing_policy_changed_by": "creator", "signing_policy_changed_at": "2026-12-07T00:00:00+00:00",
      "signing_policy_changed_request_id": str(uuid4())})
  return tenant_id


def _chain(fixture):
  return fixture.owner._audit_store().list()["entries"]


def _approve(fixture, tenant_id, **extra):
  return _call(fixture, "approve_report", tenant_id, expected_review_revision=extra.pop("revision", 0), **extra)


def _payload(fixture, tenant_id, revision=0):
  return _call(fixture, "get_report_approval_payload", tenant_id, expected_review_revision=revision)


def test_user_wallet_unsigned_approve_stores_wallet_required_and_writes_wallet_signed_false():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, "user_wallet")
    result = _approve(fixture, tenant_id)
    assert result["status"] == "ok", result
    assert result["review"]["wallet_required"] is True and "wallet_signature" not in result["review"]
    assert _call(fixture, "get_report_review", tenant_id)["review"]["wallet_required"] is True
    approved = next(entry for entry in _chain(fixture) if entry["action"] == "report_review_approved")
    assert approved["wallet_signed"] is False and "actor_signature" not in approved
    assert "report_wallet_signed" not in [entry["action"] for entry in _chain(fixture)]


def test_node_unsigned_approve_has_neither_field():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, None)
    result = _approve(fixture, tenant_id)
    assert result["status"] == "ok" and "wallet_required" not in result["review"]
    approved = next(entry for entry in _chain(fixture) if entry["action"] == "report_review_approved")
    assert "wallet_signed" not in approved


def test_user_wallet_signed_approve_keeps_the_phase_3_path_and_writes_no_signature_record():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, "user_wallet")
    typed = _payload(fixture, tenant_id)["typed_data"]
    result = _approve(fixture, tenant_id, wallet_signature=wallet_of(typed))
    assert result["status"] == "ok", result
    assert result["wallet_signature_committed"] is True
    assert result["review"]["wallet_required"] is True
    assert result["review"]["wallet_signature"]["address"] == ADDRESS
    actions = [entry["action"] for entry in _chain(fixture)]
    assert actions[-2:] == ["report_review_approved", "report_wallet_signed"]
    approved = next(entry for entry in _chain(fixture) if entry["action"] == "report_review_approved")
    assert "wallet_signed" not in approved  # the signed fact is the `report_wallet_signed` entry
    assert not [hkey for hkey, _ in fixture.audit_fields if "audit-sig" in hkey]
    assert _chain(fixture)[-1]["wallet_signed"] is True


def test_a_replay_with_a_supplied_signature_says_it_committed_nothing_and_an_unsigned_call_has_no_flag():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, "user_wallet")
    assert "wallet_signature_committed" not in _approve(fixture, tenant_id, revision=0)
    typed = _payload(fixture, tenant_id, 1)["typed_data"]
    replay = _approve(fixture, tenant_id, revision=1, wallet_signature=wallet_of(typed))
    assert replay["idempotent_replay"] is True and replay["wallet_signature_committed"] is False


def test_a_reviewed_intent_that_changed_is_refused_after_the_replay_check_and_a_match_goes_through():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, "user_wallet")
    payload = _payload(fixture, tenant_id)
    message = payload["typed_data"]["message"]
    intent = {"reportSha256": message["reportSha256"], "nis2Submission": message["nis2Submission"]}
    for field, value in (("reportSha256", "0x" + "ab" * 32), ("nis2Submission", "0x" + "cd" * 32)):
      result = _approve(fixture, tenant_id, reviewed_intent={**intent, field: value})
      assert result.get("error_code") == "wallet_typed_data_mismatch" and "error" not in result, result
      assert result["detail"] == {"field": field}
    for bad in ("x", {}, {"reportSha256": 1, "nis2Submission": ""}, {**intent, "extra": "x"}):
      assert _approve(fixture, tenant_id, reviewed_intent=bad).get("error_code") == "invalid_request"
    assert _call(fixture, "get_report_review", tenant_id)["review"] is None
    assert [entry["action"] for entry in _chain(fixture)] == []
    assert _approve(fixture, tenant_id, reviewed_intent=intent)["status"] == "ok"
    # An approval that already stands is a replay: the intent is not looked at.
    replay = _approve(fixture, tenant_id, revision=1, reviewed_intent={**intent, "reportSha256": "0x" + "ab" * 32})
    assert replay["idempotent_replay"] is True


def test_a_wallet_refusal_on_the_review_endpoint_keeps_its_own_shape():
  with audited_read_endpoint_fixture() as fixture:
    tenant_id = _ready(fixture, "user_wallet")
    result = _approve(fixture, tenant_id, wallet_signature="garbage")
    assert result["error_code"] == "wallet_signature_invalid" and "error" not in result and "status_code" not in result


def test_the_review_row_reads_wallet_required_only_when_true():
  from extensions.business.cybersec.red_mesh.models.report_review import ReportReviewState
  row = ReportReviewState(job_id="j", pass_nr=1, wallet_required=True).to_dict()
  assert row["wallet_required"] is True and ReportReviewState.from_dict(row).wallet_required is True
  assert "wallet_required" not in ReportReviewState(job_id="j", pass_nr=1).to_dict()
  for bad in (False, "true", 1, None, {}, []):
    assert ReportReviewState.from_dict({**row, "wallet_required": bad}).wallet_required is None
