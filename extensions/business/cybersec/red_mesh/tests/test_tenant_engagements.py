"""RM-095 phase 2, RM-107: engagements through the real administration service, identity and CStore store."""
from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from .asset_fixture import pick, register_asset
from .test_tenant_administration import FakeAdministrationStore
from .contract_fixture import CONTRACT_SHA256, contract_terms
from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
from extensions.business.cybersec.red_mesh.tenancy.engagements import scope_of
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_identity import CstoreAuthAccountReader

SHA_ROE, SHA_AUTH = "1" * 64, "2" * 64
NETWORK = {"kind": "network", "address": "192.0.2.10"}
WEBAPP = {"kind": "webapp", "url": "https://app.example.com/", "allowedPathPrefix": "/"}
MODEL = {"kind": "model", "adapter": "openai_compatible",
         "endpointUrl": "https://llm.example.com/v1/chat/completions", "model": "m"}


def doc(sha256, ref, uploaded_by="creator", mime="application/pdf", kind="agreement", title=None, comment=""):
  """A verified document reference, as `resolve_engagement_document` returns one."""
  return {"store": "r1fs", "ref": ref, "kind": kind, "title": title or ref.upper(), "comment": comment,
          "sha256": sha256, "filename": ref + ".pdf", "mime": mime,
          "size_bytes": 2048, "uploaded_at": "2026-09-28T09:00:00Z", "uploaded_by": uploaded_by}


class TestTenantEngagements(unittest.TestCase):
  def setUp(self):
    self.owner = FakeAdministrationStore()
    self.store = CstoreTenantAdministrationStore(self.owner, "deployment")
    # RM-102: this fixture models no job records, so a release always finds none running.
    self.service = TenantAdministrationService(CstoreAuthAccountReader(self.owner), self.store,
      tenant_node_jobs_reader=lambda tenant_id, node_address: False)
    self.actor = {"account_id": "creator"}
    self.tenant = self.new_tenant("tenant", contract=True)
    self.request = str(uuid4())
    # RM-125 phase 2b: an engagement picks registered assets of its tenant.
    self.net, self.web, self.model = (register_asset(self.service, self.actor, self.tenant, target, name)
                                      for target, name in ((NETWORK, "Edge gateway"), (WEBAPP, "Customer portal"),
                                                           (MODEL, "Support bot")))

  def new_tenant(self, domain, contract):
    request, admin = str(uuid4()), "initial" if domain == "tenant" else "initial-" + domain
    self.owner.account(admin)
    prepared = self.service.prepare_tenant(self.actor, request, domain.title(), domain, admin, **contract_terms())
    self.assertTrue(prepared["success"], prepared)
    tenant = prepared["data"]["tenantId"]
    self.owner.grant(admin, tenant)
    self.assertTrue(self.service.activate_tenant(self.actor, request)["success"])
    if not contract:
      # A tenant created before contracts were required: its record and receipt carry no terms.
      for row in self.owner.data.values():
        if isinstance(row, dict) and row.get("tenant_id") == tenant:
          row.pop("legal", None), row.pop("contract", None)
    return tenant

  def default_assets(self, tenant_id):
    """The three-asset request of the fixture; another tenant gets its own registered assets."""
    if tenant_id == self.tenant:
      net, web, model = self.net, self.web, self.model
    else:
      net, web, model = (register_asset(self.service, self.actor, tenant_id, target)
                         for target in (NETWORK, WEBAPP, MODEL))
    return [pick(net), pick(web), pick(model)]

  def fields(self, **changes):
    fields = {
      "actor": self.actor, "tenant_id": self.tenant, "request_id": self.request,
      "display_name": " Q4 external ",
      "valid_from": "2026-10-01T00:00:00Z", "valid_until": "2026-10-31T00:00:00+00:00",
      "context": {"client_name": "Example", "asset_exposure": "external"},
      "assets": None,
      "documents": [doc(SHA_ROE, "roe", title="Rules of engagement"),
                    doc(SHA_AUTH, "auth", kind="third_party_consent", title="Hosting consent",
                        comment="provider ticket 42")],
    }
    fields.update(changes)
    if fields["assets"] is None:
      fields["assets"] = self.default_assets(fields["tenant_id"])
    return fields

  def create(self, **changes):
    return self.service.create_engagement(**self.fields(**changes))

  @staticmethod
  def view(result):
    """The engagement DTO without the per-call `replayed` flag and `written` record (the plugin pops it)."""
    return {key: value for key, value in result["data"].items() if key not in ("replayed", "written")}

  def refused(self, result, status, error):
    self.assertFalse(result["success"], result)
    self.assertEqual((result["status_code"], result["error"]), (status, error))

  def test_created_engagement_defines_its_assets_scope_and_hash(self):
    result = self.create()
    self.assertTrue(result["success"], result)
    engagement = result["data"]
    self.assertEqual(engagement["engagementId"], "en_" + self.request)
    self.assertEqual(engagement["displayName"], "Q4 external")
    self.assertEqual(engagement["validUntil"], "2026-10-31T00:00:00Z")
    self.assertEqual(engagement["contractSha256"], CONTRACT_SHA256)
    self.assertNotIn("roe", engagement)
    self.assertEqual(engagement["anchor"], {"status": "pending"})
    self.assertRegex(engagement["engagementHash"], r"^[a-f0-9]{64}$")
    network_asset, webapp, model = engagement["assets"]
    self.assertEqual({key: network_asset[key] for key in ("engagementAssetId", "assetId", "displayName", "kind",
                                                          "target")},
                     {"engagementAssetId": "ea_1", "assetId": self.net, "displayName": "Edge gateway",
                      "kind": "network", "target": NETWORK})
    self.assertRegex(network_asset["targetDigest"], r"^[a-f0-9]{64}$")
    # RM-277: the scope is on each asset; only a network asset has ports. None of it on the engagement.
    self.assertEqual((network_asset["authorizedPorts"], network_asset["authorizedTests"]), ("all", "all"))
    self.assertEqual((webapp["engagementAssetId"], webapp["kind"]), ("ea_2", "webapp"))
    self.assertNotIn("authorizedPorts", webapp)
    self.assertEqual(webapp["authorizedTests"], "all")
    self.assertEqual((model["engagementAssetId"], model["kind"], model["target"]), ("ea_3", "model", MODEL))
    self.assertNotIn("authorizedPorts", model)
    # RM-125: no scan mode or run mode picks; RM-277: no scope on the engagement itself.
    for entry in engagement["assets"]:
      self.assertNotIn("authorizedScanModes", entry)
    for gone in ("allowedRunModes", "authorizedPorts", "authorizedTests"):
      self.assertNotIn(gone, engagement)
    self.assertEqual([(item["documentId"], item["kind"], item["title"], item["comment"], item["sha256"])
                      for item in engagement["documents"]],
                     [("ed_1", "agreement", "Rules of engagement", "", SHA_ROE),
                      ("ed_2", "third_party_consent", "Hosting consent", "provider ticket 42", SHA_AUTH)])
    for gone in ("kind", "roe", "roeDocument", "authorizationDocument"):
      self.assertNotIn(gone, engagement)

  def test_the_dto_never_carries_a_document_or_contract_reference(self):
    engagement = self.create()["data"]
    listed = self.service.list_engagements({"account_id": "initial"}, self.tenant)["data"]["engagements"]
    for view in (engagement, listed[0]):
      text = json.dumps(view)
      self.assertNotIn('"ref"', text)
      self.assertNotIn('"store"', text)
      self.assertNotIn("r1fs", text)

  def test_documents_are_optional(self):
    result = self.create(documents=[])
    self.assertTrue(result["success"], result)
    self.assertEqual(result["data"]["documents"], [])

  def test_a_tenant_without_a_contract_creates_no_engagement(self):
    legacy = self.new_tenant("legacy", contract=False)
    writes = len(self.owner.writes)
    self.refused(self.create(tenant_id=legacy, assets=[pick(self.net)]),
                 400, "contract_required")
    self.refused(self.service.authorize_engagement_create(self.actor, legacy), 400, "contract_required")
    self.assertEqual(len(self.owner.writes), writes)

  def test_asset_refusals(self):
    network, portal = pick(self.net), pick(self.web)
    cases = [
      ([dict(network, asset_id="as_" + str(uuid4()))], "engagement_asset_invalid"),
      ([{"asset_id": "ta_nope"}], "engagement_asset_invalid"),
      # RM-125 phase 2b: the request never carries the target, name, kind, tests or ports; they are copied.
      ([dict(network, target=NETWORK)], "engagement_asset_invalid"),
      ([dict(network, display_name="Edge")], "engagement_asset_invalid"),
      ([dict(network, kind="network")], "engagement_asset_invalid"),
      ([{"display_name": "Edge", "target": NETWORK}], "engagement_asset_invalid"),
      ([dict(network, authorized_scan_modes=["connect"])], "engagement_asset_invalid"),
      ([network] * 2, "engagement_asset_invalid"),
      ([], "engagement_asset_invalid"),
    ]
    for assets, error in cases:
      with self.subTest(error=error, assets=assets):
        self.refused(self.create(request_id=str(uuid4()), assets=assets), 400, error)

  def test_an_engagement_copies_the_registered_asset_when_it_is_written(self):
    engagement = self.create()["data"]
    self.assertEqual([entry["assetId"] for entry in engagement["assets"]], [self.net, self.web, self.model])
    stored = self.store.get("engagement", self.tenant, engagement["engagementId"])["assets"]
    asset = self.store.get("tenant_asset", self.net)
    self.assertEqual(stored[0], {"engagement_asset_id": "ea_1", "asset_id": self.net,
                                 "display_name": asset["display_name"], "kind": "network", "target": asset["target"],
                                 "target_digest": asset["target_digest"],
                                 "authorized_ports": "all", "authorized_tests": "all"})
    # A later change to the library does not reach the signed record.
    self.assertTrue(self.service.update_tenant_asset(self.actor, self.net, {"display_name": "Renamed"})["success"])
    self.assertEqual(self.service.get_engagement(self.actor, self.tenant, engagement["engagementId"])
                     ["data"]["engagement"]["assets"][0]["displayName"], "Edge gateway")

  def test_the_library_refuses_a_missing_foreign_or_archived_asset(self):
    other = self.new_tenant("other", contract=True)
    foreign = register_asset(self.service, self.actor, other, {"kind": "network", "address": "192.0.2.77"})
    writes = len(self.owner.writes)
    for assets, status, error in (
        ([pick("ta_" + str(uuid4()))], 404, "asset_not_found"),
        ([pick(foreign)], 404, "asset_not_found"),
        ([pick(self.web), pick(foreign)], 404, "asset_not_found")):
      with self.subTest(error=error, assets=assets):
        self.refused(self.create(request_id=str(uuid4()), assets=assets), status, error)
    self.assertTrue(self.service.archive_tenant_asset(self.actor, self.web, True)["success"])
    self.refused(self.create(request_id=str(uuid4()), assets=[pick(self.web)]), 409, "asset_archived")
    self.assertEqual(len(self.owner.writes), writes + 1)  # only the archive

  def test_a_replay_needs_no_library_read(self):
    first = self.view(self.create())
    self.assertTrue(self.service.archive_tenant_asset(self.actor, self.net, True)["success"])
    replayed = self.create()
    self.assertIs(replayed["data"]["replayed"], True)
    self.assertEqual(self.view(replayed), first)

  def test_request_value_refusals(self):
    cases = [
      ({"display_name": ""}, "invalid_request"),
      ({"valid_until": "2026-09-01T00:00:00Z"}, "window_invalid"), ({"valid_from": "tomorrow"}, "window_invalid"),
      ({"context": {"client_name": None}}, "context_invalid"),
      ({"documents": [doc(SHA_ROE, "roe", uploaded_by="someone")]}, "document_invalid"),
      ({"documents": [{"ref": "auth"}]}, "document_invalid"),
      ({"documents": [doc(SHA_ROE, "roe", kind="roe")]}, "document_invalid"),
      ({"documents": [doc(SHA_ROE, "roe", title=" ")]}, "document_invalid"),
      ({"documents": [doc(SHA_ROE, "roe"), doc(SHA_ROE, "roe-again")]}, "document_invalid"),
      ({"documents": [doc("%064x" % index, "d%d" % index) for index in range(21)]}, "document_invalid"),
      ({"documents": "roe"}, "document_invalid"),
      ({"request_id": "not-a-uuid"}, "invalid_request"),
    ]
    for changes, error in cases:
      with self.subTest(error=error, changes=changes):
        self.refused(self.create(**{"request_id": str(uuid4()), **changes}), 400, error)

  def test_replay_returns_the_record_without_a_write(self):
    first = self.create()
    self.assertIs(first["data"]["replayed"], False)
    first = self.view(first)
    writes = len(self.owner.writes)
    replayed = self.create()
    self.assertIs(replayed["data"]["replayed"], True)
    self.assertEqual(self.view(replayed), first)
    # A re-upload of the same bytes has a new reference but is the same creation.
    documents = self.fields()["documents"]
    self.assertEqual(self.view(self.create(documents=[doc(SHA_ROE, "roe-again", title="Rules of engagement"),
                                                      documents[1]])), first)
    self.assertEqual(len(self.owner.writes), writes)
    self.refused(self.create(display_name="Other"), 409, "conflict")
    self.refused(self.create(documents=[doc("3" * 64, "roe", title="Rules of engagement"), documents[1]]),
                 409, "conflict")
    self.refused(self.create(documents=[doc(SHA_ROE, "roe", title="SOW"), documents[1]]), 409, "conflict")
    self.refused(self.create(valid_until="2026-10-30T00:00:00Z"), 409, "conflict")
    self.refused(self.create(assets=list(reversed(self.fields()["assets"]))), 409, "conflict")

  def test_each_asset_carries_its_scope_and_the_engagement_hashes_as_v5(self):
    # RM-251, RM-277: the default is "all"; a restricted scope is stored sorted and merged, per asset.
    default = self.create()["data"]
    stored = self.store.get("engagement", self.tenant, default["engagementId"])
    self.assertEqual([scope_of(entry) for entry in stored["assets"]], [("all", "all")] * 3)
    self.assertEqual(stored["engagement_hash"], default["engagementHash"])
    self.assertNotIn("authorized_tests", stored)
    network = dict(pick(self.net), authorized_ports=[[80, 90], [1, 10], [11, 20]],
                   authorized_tests=["web_discovery", "service_info_common", "web_discovery"])
    web = dict(pick(self.web), authorized_tests=["graybox_injection"])
    model = dict(pick(self.model), authorized_tests=["cbrn_safety_v1"])
    restricted = self.create(request_id=str(uuid4()), assets=[network, web, model])["data"]
    self.assertEqual([(entry.get("authorizedPorts"), entry["authorizedTests"]) for entry in restricted["assets"]],
                     [([[1, 20], [80, 90]], ["service_info_common", "web_discovery"]),
                      (None, ["graybox_injection"]), (None, ["cbrn_safety_v1"])])
    self.assertNotEqual(restricted["engagementHash"], default["engagementHash"])
    for entry, error in ((dict(pick(self.net), authorized_ports=[]), "authorized_ports_invalid"),
                         (dict(pick(self.net), authorized_tests=[]), "authorized_tests_invalid"),
                         (dict(pick(self.web), authorized_ports=[[1, 80]]), "authorized_ports_invalid"),
                         # An id valid for another kind than the asset's.
                         (dict(pick(self.net), authorized_tests=["graybox_injection"]), "authorized_tests_unknown"),
                         (dict(pick(self.web), authorized_tests=["web_discovery"]), "authorized_tests_unknown"),
                         (dict(pick(self.model), authorized_tests=["no_such_test"]), "authorized_tests_unknown")):
      with self.subTest(error=error, entry=entry):
        self.refused(self.create(request_id=str(uuid4()), assets=[entry]), 400, error)

  def test_a_replay_with_another_scope_is_a_conflict(self):
    def assets(ports, tests="all"):
      return [dict(pick(self.net), authorized_ports=ports, authorized_tests=tests), pick(self.web)]
    first = self.view(self.create(assets=assets([[1, 1024]])))
    self.assertEqual(self.view(self.create(assets=assets([[1, 1024]]))), first)
    self.refused(self.create(assets=assets([[1, 1025]])), 409, "conflict")
    self.refused(self.create(assets=assets([[1, 1024]], ["web_discovery"])), 409, "conflict")
    self.refused(self.create(assets=[pick(self.net), pick(self.web)]), 409, "conflict")

  def test_a_create_names_credential_attempts_on_each_network_or_webapp_asset_and_never_on_a_model_asset(self):
    # RM-281: no silent default on a newly picked asset; the raw request is checked against the copied kinds.
    bare = lambda *ids: [{"asset_id": asset_id} for asset_id in ids]
    for assets in (bare(self.net), bare(self.web), [pick(self.net), {"asset_id": self.web}]):
      with self.subTest(assets=assets):
        self.refused(self.create(request_id=str(uuid4()), assets=assets), 400, "credential_attempts_required")
    # A model asset with no key passes, and naming the key there (even the default) is refused.
    self.assertTrue(self.create(request_id=str(uuid4()), assets=bare(self.model))["success"])
    for value in ("allowed", "auth_only"):
      self.refused(self.create(request_id=str(uuid4()), assets=[{"asset_id": self.model, "credential_attempts": value}]),
                   400, "credential_attempts_invalid")
    self.refused(self.create(request_id=str(uuid4()), assets=[dict(pick(self.net), credential_attempts="never")]),
                 400, "credential_attempts_invalid")
    # `auth_only` is stored and shown; `allowed` is dropped before storage and shows as the default.
    created = self.create(request_id=str(uuid4()), assets=[dict(pick(self.net), credential_attempts="auth_only"),
                                                          pick(self.web), pick(self.model)])["data"]
    stored = self.store.get("engagement", self.tenant, created["engagementId"])
    self.assertEqual([entry.get("credential_attempts") for entry in stored["assets"]], ["auth_only", None, None])
    self.assertEqual([entry.get("credentialAttempts") for entry in created["assets"]], ["auth_only", "allowed", None])

  def test_a_create_stores_allow_unauthenticated_on_a_webapp_asset_only_when_true_and_refuses_it_elsewhere(self):
    # RM-281 Phase 2: the view prints it on every webapp entry (false when absent) and on no other kind.
    for assets in ([dict(pick(self.net), allow_unauthenticated=True)], [dict(pick(self.model), allow_unauthenticated=True)],
                   [dict(pick(self.net), allow_unauthenticated=False)], [dict(pick(self.model), allow_unauthenticated=False)],
                   [dict(pick(self.web), allow_unauthenticated="true")]):
      self.refused(self.create(request_id=str(uuid4()), assets=assets), 400, "allow_unauthenticated_invalid")
    created = self.create(request_id=str(uuid4()), assets=[
      pick(self.net), dict(pick(self.web), allow_unauthenticated=True), pick(self.model)])["data"]
    stored = self.store.get("engagement", self.tenant, created["engagementId"])
    self.assertEqual([entry.get("allow_unauthenticated") for entry in stored["assets"]], [None, True, None])
    self.assertEqual([entry.get("allowUnauthenticated") for entry in created["assets"]], [None, True, None])
    # RM-300: a new webapp pick with no key stores `true`; an explicit `false` stores nothing and shows false.
    plain = self.create(request_id=str(uuid4()), assets=[pick(self.web)])["data"]
    self.assertIs(plain["assets"][0]["allowUnauthenticated"], True)
    self.assertIs(self.store.get("engagement", self.tenant, plain["engagementId"])["assets"][0]["allow_unauthenticated"], True)
    opted_out = self.create(request_id=str(uuid4()), assets=[dict(pick(self.web), allow_unauthenticated=False)])["data"]
    self.assertIs(opted_out["assets"][0]["allowUnauthenticated"], False)
    self.assertNotIn("allow_unauthenticated", self.store.get("engagement", self.tenant, opted_out["engagementId"])["assets"][0])

  def test_a_replayed_create_from_before_the_key_answers_replayed_and_a_changed_key_conflicts(self):
    first = self.view(self.create(assets=[pick(self.net), pick(self.web)]))
    # The pre-RM-281 request names no key: `allowed` is dropped before the replay intent, so it is the same creation.
    old = [{"asset_id": self.net}, {"asset_id": self.web}]
    replayed = self.create(assets=old)
    self.assertIs(replayed["data"]["replayed"], True)
    self.assertEqual(self.view(replayed), first)
    self.refused(self.create(assets=[dict(pick(self.net), credential_attempts="auth_only"), pick(self.web)]), 409, "conflict")

  def test_rm300_a_create_from_before_the_release_retried_with_an_explicit_false_conflicts(self):
    # RM-300: before, `false` was dropped from the replay intent; it is kept now, so the retry is another creation.
    self.create(assets=[pick(self.web)])
    self.assertIs(self.create(assets=[pick(self.web)])["data"]["replayed"], True)
    self.refused(self.create(assets=[dict(pick(self.web), allow_unauthenticated=False)]), 409, "conflict")

  def test_roles(self):
    self.owner.account("platform-pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.owner.account("scoped-pentester", memberships=[{"role": "super_pentester", "tenant_id": self.tenant}])
    self.owner.account("pentester", memberships=[{"role": "tenant_pentester", "tenant_id": self.tenant}])
    self.owner.account("viewer", memberships=[{"role": "tenant_user", "tenant_id": self.tenant}])
    other = self.new_tenant("other", contract=True)
    self.owner.account("elsewhere", memberships=[{"role": "super_pentester", "tenant_id": other}])
    # Owner, 2026-09-28: only a Super-Tenant Admin manages engagements; a Super-Pentester reads
    # their documents (Q5) but neither creates nor revokes.
    for account in ("platform-pentester", "scoped-pentester", "pentester", "viewer", "initial"):
      docs = [doc(SHA_ROE, "roe", account), doc(SHA_AUTH, "auth", account)]
      self.refused(self.create(actor={"account_id": account}, request_id=str(uuid4()), documents=docs),
                   403, "forbidden")
    self.refused(self.create(actor={"account_id": "elsewhere"}, request_id=str(uuid4())), 404, "not_found")
    engagement = self.create()["data"]["engagementId"]
    for account in ("platform-pentester", "scoped-pentester", "pentester", "viewer"):
      self.refused(self.service.revoke_engagement({"account_id": account}, self.tenant, engagement, "x"),
                   403, "forbidden")
    for account in ("pentester", "viewer"):
      self.refused(self.service.engagement_document_ref({"account_id": account}, self.tenant, engagement, "ed_1"),
                   403, "forbidden")
      self.assertTrue(self.service.get_engagement({"account_id": account}, self.tenant, engagement)["success"])
    self.refused(self.service.get_engagement({"account_id": "elsewhere"}, self.tenant, engagement), 404, "not_found")
    self.assertTrue(self.service.engagement_document_ref({"account_id": "platform-pentester"}, self.tenant, engagement, "ed_1")["success"])
    viewer = self.service.get_engagement({"account_id": "viewer"}, self.tenant, engagement)["data"]
    self.assertEqual((viewer["canRevokeEngagements"], viewer["canDownloadDocuments"]), (False, False))
    listed = self.service.list_engagements({"account_id": "platform-pentester"}, self.tenant)["data"]
    self.assertEqual((listed["canCreateEngagements"], listed["canRevokeEngagements"]), (False, False))
    listed = self.service.list_engagements(self.actor, self.tenant)["data"]
    self.assertEqual((listed["canCreateEngagements"], listed["canRevokeEngagements"]), (True, True))

  def test_document_ref_is_authorized_before_the_lookup(self):
    self.owner.account("viewer", memberships=[{"role": "tenant_user", "tenant_id": self.tenant}])
    missing = "en_" + str(uuid4())
    self.refused(self.service.engagement_document_ref({"account_id": "viewer"}, self.tenant, missing, "ed_1"),
                 403, "forbidden")
    self.refused(self.service.engagement_document_ref(self.actor, self.tenant, missing, "ed_1"), 404, "not_found")
    engagement = self.create()["data"]["engagementId"]
    for bad in ("contract", "roe", "ed_0", "ed_01", 2):
      self.refused(self.service.engagement_document_ref(self.actor, self.tenant, engagement, bad),
                   400, "invalid_request")
    self.refused(self.service.engagement_document_ref(self.actor, self.tenant, engagement, "ed_3"), 404, "not_found")
    ref = self.service.engagement_document_ref(self.actor, self.tenant, engagement, "ed_2")["data"]
    self.assertEqual((ref["store"], ref["ref"], ref["sha256"]), ("r1fs", "auth", SHA_AUTH))

  def test_supersedes_is_refused_outside_a_draft(self):
    # RM-248: a replacement goes through an engagement draft and its signed pack, never a direct create.
    first = self.create()["data"]["engagementId"]
    writes = len(self.owner.writes)
    for supersedes in (first, "en_nope"):
      self.refused(self.create(request_id=str(uuid4()), supersedes=supersedes), 400, "supersedes_via_draft")
    self.assertEqual(len(self.owner.writes), writes)
    self.assertTrue(self.service.get_engagement(self.actor, self.tenant, first)["data"]["engagement"]["active"])

  def test_revoke_is_final_and_idempotent(self):
    engagement = self.create()["data"]
    self.refused(self.service.revoke_engagement(self.actor, self.tenant, engagement["engagementId"], " "),
                 400, "invalid_request")
    revoked = self.service.revoke_engagement(self.actor, self.tenant, engagement["engagementId"], " Scope withdrawn ")
    self.assertTrue(revoked["success"], revoked)
    self.assertFalse(revoked["data"]["active"])
    self.assertEqual((revoked["data"]["revokedBy"], revoked["data"]["revokeReason"]), ("creator", "Scope withdrawn"))
    self.assertEqual(revoked["data"]["engagementHash"], engagement["engagementHash"])
    self.assertIs(revoked["data"]["replayed"], False)
    writes = len(self.owner.writes)
    again = self.service.revoke_engagement(self.actor, self.tenant, engagement["engagementId"], "again")
    self.assertIs(again["data"]["replayed"], True)
    self.assertEqual(self.view(again), self.view(revoked))
    self.assertEqual(len(self.owner.writes), writes)
    self.refused(self.service.revoke_engagement(self.actor, self.tenant, "en_" + str(uuid4()), "x"), 404, "not_found")

  def test_list_is_newest_first_and_filters_on_active(self):
    with patch("extensions.business.cybersec.red_mesh.tenancy.administration.datetime") as clock:
      clock.fromisoformat.side_effect = datetime.fromisoformat  # RM-248: the read parses the window
      ids = []
      for day in (1, 3, 2):
        clock.now.return_value = datetime(2026, 9, day, tzinfo=timezone.utc)
        ids.append(self.create(request_id=str(uuid4()))["data"]["engagementId"])
      self.service.revoke_engagement(self.actor, self.tenant, ids[0], "done")
    listed = self.service.list_engagements(self.actor, self.tenant)["data"]["engagements"]
    self.assertEqual([row["engagementId"] for row in listed], [ids[1], ids[2], ids[0]])
    active = self.service.list_engagements(self.actor, self.tenant, active=True)["data"]["engagements"]
    self.assertEqual([row["engagementId"] for row in active], [ids[1], ids[2]])
    self.refused(self.service.list_engagements(self.actor, self.tenant, active="yes"), 400, "invalid_request")


class TestEngagementSuspend(unittest.TestCase):
  """RM-248: suspend is a reversible state on the row, outside the engagement hash."""
  setUp_engagements = TestTenantEngagements.setUp
  new_tenant = TestTenantEngagements.new_tenant
  fields = TestTenantEngagements.fields
  default_assets = TestTenantEngagements.default_assets
  create = TestTenantEngagements.create
  view = TestTenantEngagements.view
  refused = TestTenantEngagements.refused

  def setUp(self):
    self.setUp_engagements()
    self.service.clock = lambda: datetime(2026, 10, 15, tzinfo=timezone.utc)
    self.engagement = self.create()["data"]
    self.id = self.engagement["engagementId"]

  def read(self):
    return self.service.get_engagement(self.actor, self.tenant, self.id)["data"]["engagement"]

  def test_suspend_and_resume_keep_the_hash_and_replay_without_a_write(self):
    suspended = self.service.suspend_engagement(self.actor, self.tenant, self.id, " Contract amended ")
    self.assertTrue(suspended["success"], suspended)
    data = suspended["data"]
    self.assertEqual((data["status"], data["suspended"], data["suspendedBy"], data["suspendReason"], data["replayed"]),
                     ("suspended", True, "creator", "Contract amended", False))
    self.assertTrue(data["active"])
    self.assertEqual(data["engagementHash"], self.engagement["engagementHash"])
    writes = len(self.owner.writes)
    again = self.service.suspend_engagement(self.actor, self.tenant, self.id, "again")
    self.assertIs(again["data"]["replayed"], True)
    self.assertEqual(len(self.owner.writes), writes)
    resumed = self.service.resume_engagement(self.actor, self.tenant, self.id, "Amendment signed")
    self.assertTrue(resumed["success"], resumed)
    data = resumed["data"]
    self.assertEqual((data["status"], data["suspended"], data["resumedBy"], data["replayed"]),
                     ("active", False, "creator", False))
    self.assertNotIn("suspendedBy", data)
    self.assertEqual(data["engagementHash"], self.engagement["engagementHash"])
    writes = len(self.owner.writes)
    self.assertIs(self.service.resume_engagement(self.actor, self.tenant, self.id, "again")["data"]["replayed"], True)
    self.assertEqual(len(self.owner.writes), writes)

  def test_a_reason_is_required_and_the_engagement_must_exist(self):
    self.refused(self.service.suspend_engagement(self.actor, self.tenant, self.id, " "), 400, "invalid_request")
    self.refused(self.service.resume_engagement(self.actor, self.tenant, self.id, None), 400, "invalid_request")
    self.refused(self.service.suspend_engagement(self.actor, self.tenant, "en_" + str(uuid4()), "x"), 404, "not_found")

  def test_a_revoked_engagement_is_refused_and_a_revoke_ends_the_suspend_state(self):
    self.assertTrue(self.service.suspend_engagement(self.actor, self.tenant, self.id, "Hold")["success"])
    self.assertTrue(self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")["success"])
    revoked = self.read()
    self.assertEqual((revoked["status"], revoked["suspended"]), ("revoked", False))
    self.refused(self.service.suspend_engagement(self.actor, self.tenant, self.id, "x"), 400, "engagement_revoked")
    self.refused(self.service.resume_engagement(self.actor, self.tenant, self.id, "x"), 400, "engagement_revoked")

  def test_a_revoke_landing_before_the_write_is_not_undone(self):
    real_get, reads = self.store.get, []

    def get(kind, *ids):
      row = real_get(kind, *ids)
      if kind == "engagement":
        reads.append(1)
        if len(reads) == 2:  # the re-read before the put: another node revoked meanwhile
          row = {**row, "active": False, "revoked_by": "other", "revoked_at": "2026-10-15T00:00:00+00:00",
                 "revoke_reason": "Done"}
      return row
    self.store.get = get
    self.refused(self.service.suspend_engagement(self.actor, self.tenant, self.id, "Hold"), 400, "engagement_revoked")
    self.store.get = real_get
    self.assertFalse(self.read()["suspended"])

  def test_status_on_a_frozen_clock(self):
    def status(day, month=10):
      self.service.clock = lambda: datetime(2026, month, day, tzinfo=timezone.utc)
      return self.read()["status"]
    self.assertEqual((status(15), status(30), status(1, 9)), ("active", "active", "scheduled"))
    self.assertEqual(status(31), "expired")
    self.service.suspend_engagement(self.actor, self.tenant, self.id, "Hold")
    # Revoked beats expired beats scheduled beats suspended, in that order.
    self.assertEqual((status(15), status(1, 9), status(31)), ("suspended", "scheduled", "expired"))
    self.service.revoke_engagement(self.actor, self.tenant, self.id, "Done")
    self.assertEqual(status(31), "revoked")

  def test_the_read_and_the_list_name_the_contract_and_its_replacement(self):
    listed = self.service.list_engagements(self.actor, self.tenant)["data"]["engagements"][0]
    self.assertEqual((listed["contractId"], listed["contractSupersededBy"]), ("c_1", None))
    row = self.store.get("tenant", self.tenant)
    self.store.put("tenant", self.tenant, record={**row, "contract_superseded_by": "c_2"})
    for engagement in (self.read(), self.service.list_engagements(self.actor, self.tenant)["data"]["engagements"][0]):
      self.assertEqual((engagement["contractId"], engagement["contractSupersededBy"]), ("c_1", "c_2"))
      self.assertEqual(engagement["status"], "active")

  def test_a_legacy_row_reads_as_not_suspended(self):
    stored = self.store.get("engagement", self.tenant, self.id)
    self.assertNotIn("suspended", stored)
    read = self.read()
    self.assertEqual((read["suspended"], read["status"]), (False, "active"))
    self.assertNotIn("suspendedBy", read)

  def test_the_validator_refuses_a_malformed_suspend_state(self):
    from extensions.business.cybersec.red_mesh.tenancy.engagements import validate_engagement
    row = self.store.get("engagement", self.tenant, self.id)
    ids = (self.tenant, self.id)
    at = "2026-10-15T00:00:00+00:00"
    suspended = {**row, "suspended": True, "suspended_by": "creator", "suspended_at": at, "suspend_reason": "Hold"}
    validate_engagement(suspended, ids)
    validate_engagement({**row, "suspended": False, "resumed_by": "creator", "resumed_at": at}, ids)
    for bad in ({**row, "suspended": "yes"},
                {**suspended, "suspend_reason": " "},
                {**suspended, "resumed_by": "creator", "resumed_at": at},
                {**row, "suspended_by": "creator"},
                {**row, "resumed_by": "creator"},
                {**suspended, "active": False, "revoked_by": "creator", "revoked_at": at, "revoke_reason": "Done"}):
      with self.subTest(bad=bad), self.assertRaises(ValueError):
        validate_engagement(bad, ids)


class TestEngagementTargetGrammar(unittest.TestCase):
  """RM-107: an engagement asset's target is the only scan-target write gate (`normalize_target`).

  Ported from the retired tenant asset suites: the strict grammar, canonical forms, the refusal of
  secret-bearing or ambiguous targets, and no DNS, HTTP or write on any refusal.
  """
  setUp = TestTenantEngagements.setUp
  new_tenant = TestTenantEngagements.new_tenant
  fields = TestTenantEngagements.fields
  default_assets = TestTenantEngagements.default_assets

  def create(self, target, display_name="Asset"):
    """Register the target (the grammar gate), then pick it; a registration refusal is answered as is."""
    registered = self.service.create_tenant_asset(self.actor, self.tenant, str(uuid4()), display_name, target,
                                                  environment="dev")
    if not registered["success"]:
      return registered
    return self.service.create_engagement(**self.fields(
      request_id=str(uuid4()), assets=[pick(registered["data"]["asset"]["asset_id"]) if target["kind"] != "model"
                                       else {"asset_id": registered["data"]["asset"]["asset_id"]}],
      documents=[]))

  def created_target(self, target):
    result = self.create(target)
    self.assertTrue(result["success"], result)
    return result["data"]["assets"][0]["target"]

  def refused(self, target, error="asset_target_invalid", display_name="Asset"):
    before = len(self.owner.writes)
    result = self.create(target, display_name)
    self.assertEqual((result.get("status_code"), result.get("error")), (400, error), result)
    self.assertEqual(len(self.owner.writes), before)

  def test_web_targets_canonicalize_authority_preserve_path_and_require_explicit_scope(self):
    for url, prefix, expected in (("HTTP://EXAMPLE.COM:80/api/item", "/api/", "http://example.com/api/item"),
                                  ("https://[2001:0DB8::1]:443/api", "/api", "https://[2001:db8::1]/api"),
                                  ("https://xn--bcher-kva.example/api/%7Eme", "/api", "https://xn--bcher-kva.example/api/%7Eme"),
                                  ("https://example.com", "/", "https://example.com/")):
      with self.subTest(url=url):
        self.assertEqual(self.created_target({"kind": "webapp", "url": url, "allowedPathPrefix": prefix}),
                         {"kind": "webapp", "url": expected, "allowedPathPrefix": prefix.rstrip("/") or "/"})
    self.refused({"kind": "webapp", "url": "https://example.com/api-other", "allowedPathPrefix": "/api"})

  def test_model_target_retains_full_endpoint_and_case_without_dns_or_provider_requests(self):
    with patch("socket.getaddrinfo", side_effect=AssertionError("No DNS during create")), \
         patch("requests.sessions.Session.request", side_effect=AssertionError("No target calls during create")):
      target = {"kind": "model", "adapter": "openai_compatible",
                "endpointUrl": "https://EXAMPLE.COM:443/custom/chat/completions", "model": " Case-Sensitive "}
      self.assertEqual(self.created_target(target),
                       {**target, "endpointUrl": "https://example.com/custom/chat/completions", "model": "Case-Sensitive"})
      for endpoint in ("http://example.com/chat/completions", "https://example.com/v1",
                       "https://example.com/chat/completions/", "https://example.com/chat%2Fcompletions"):
        with self.subTest(endpoint=endpoint):
          self.refused({**target, "endpointUrl": endpoint})

  def test_raw_non_ascii_authority_and_scheme_are_not_repaired_into_valid_urls(self):
    for url in ("https://\u212a.example/api", "http\u017f://example.com/api", "https://0x/api"):
      with self.subTest(url=url):
        self.refused({"kind": "webapp", "url": url, "allowedPathPrefix": "/"})

  def test_url_grammar_rejects_ambiguous_authorities_and_every_decoding_stage(self):
    bad_authorities = ("@host", "user@host", "user:password@host", "host:", "host:0", "host:080", "host:65536",
                       "127.1", "0x7f000001", "0x", "0X", "example.0x", "127.00.0.1", "256.0.0.1",
                       "example.123", "example.0xabc", "host.", "under_score", "h\u00f6st", "-host", "host-",
                       "a" * 64 + ".example", "[::1%zone]", "[::1", "::1", "[::1]:", "[::1]:00")
    bad_paths = ("/a?", "/a#", "/a//b", "/a/./b", "/a/../b", "/a/%", "/a/%GG", "/a/%FF", "/a/%C0%AF",
                 "/a/%ED%A0%80", "/a/%25252541", "/a/%2E%2e/b", "/a/%252e%252e/b", "/a/%2F/b",
                 "/a/%20", "/a/%00", "/a/%C2%85", "/a/%EF%BB%BF", "/a/%3F", "/a/%23", "/a/%5C",
                 "/a\u2003", "/a\\b", "/a\ud800")
    with patch("socket.getaddrinfo", side_effect=AssertionError("No DNS")), \
         patch("requests.sessions.Session.request", side_effect=AssertionError("No HTTP")):
      for url in ["https://" + host + "/api" for host in bad_authorities] + ["https://host" + path for path in bad_paths]:
        with self.subTest(url=url):
          self.refused({"kind": "webapp", "url": url, "allowedPathPrefix": "/"})
      for prefix in (None, [], "", "api", "//api", "/api//", "/api/.", "/api/..", "/%61pi", "/api?", "/api#",
                     "/api\\", "/api\u00a0"):
        with self.subTest(prefix=prefix):
          self.refused({"kind": "webapp", "url": "https://host/api", "allowedPathPrefix": prefix})

  def test_valid_encodings_boundaries_and_names_preserve_canonical_values(self):
    for path in ("/api/%7Eme", "/api/%257Eme", "/api/%25257Eme", "/api/%E2%82%AC"):
      with self.subTest(path=path):
        self.assertEqual(self.created_target({"kind": "webapp", "url": "https://host" + path,
                                              "allowedPathPrefix": "/api"})["url"], "https://host" + path)
    name = "\U0001f600" * 200
    result = self.create({"kind": "network", "address": "192.0.2.11"}, display_name="\u2003" + name + "\u2003")
    self.assertEqual(result["data"]["assets"][0]["displayName"], name)
    for value in ("", " ", name + "x", "\tAsset", "Asset\n", "\ufeffAsset", "Asset\x7f", "Asset\x85", "Asset\ud800",
                  [], 1):
      with self.subTest(name=value):
        self.refused({"kind": "network", "address": "192.0.2.11"}, "invalid_request", display_name=value)
    target = {"kind": "model", "adapter": "openai_compatible", "endpointUrl": "https://host/chat/completions",
              "model": "\U0001f600" * 200}
    self.created_target(target)
    for value in ("x" * 201, "\tModel", "Model\n", "\ufeffModel", "Model\ud800", None):
      with self.subTest(model=value):
        self.refused({**target, "model": value})
    url = "https://host/" + "a" * (2048 - len("https://host/"))
    self.created_target({"kind": "webapp", "url": url, "allowedPathPrefix": "/"})
    self.refused({"kind": "webapp", "url": url + "a", "allowedPathPrefix": "/"})

  def test_network_target_accepts_a_canonical_hostname(self):
    target = {"kind": "network", "address": "scanme.nmap.org"}
    self.assertEqual(self.created_target(target), target)

  def test_noncanonical_and_secret_bearing_targets_are_rejected_before_writes(self):
    network = {"kind": "network", "address": "192.0.2.10"}
    for target in (None, [], "192.0.2.10", {}, {"kind": "network", "address": 1},
                   {"kind": "network", "address": "192.0.2.0/24"}, {"kind": "network", "address": "::1"},
                   {"kind": "network", "address": "Example.com"}, {"kind": "network", "address": "http://example.com"},
                   {"kind": "network", "address": "example.com:80"}, {"kind": "network", "address": "example.com/"},
                   {"kind": "network", "address": "example.com."}, {"kind": "network", "address": "a..b"},
                   {"kind": "network", "address": "127.1"}, {"kind": "network", "address": "010.0.0.1"},
                   {"kind": "network", "address": "user@example.com"}, {"kind": "network", "address": "b\u00fccher.de"},
                   {"kind": "network", "address": ""}, {**network, "port": 443},
                   {**network, "credential_ref": "secret"}, {**network, "headers": {}},
                   {"kind": "webapp", "url": "https://0177.0.0.1/api", "allowedPathPrefix": "/"},
                   {"kind": "webapp", "url": "https://example.test:0443/api", "allowedPathPrefix": "/"},
                   {"kind": "webapp", "url": "https://host/api/%253foutside", "allowedPathPrefix": "/api"},
                   {"kind": "webapp", "url": "https://host/api/%255coutside", "allowedPathPrefix": "/api"},
                   {"kind": "webapp", "url": "https://host/api/%2e%2e/x", "allowedPathPrefix": "/api"},
                   {"kind": "api", "url": "https://host"}):
      with self.subTest(target=target):
        self.refused(target)


if __name__ == "__main__":
  unittest.main()
