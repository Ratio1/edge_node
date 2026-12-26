"""RM-109 phase 4: engagement drafts inside the tenant draft, through the real plugin endpoints."""
import base64
import copy
from datetime import datetime, timezone
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
  CstoreTenantAdministrationStore,
)
from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.tenancy.engagements import scope_of
from extensions.business.cybersec.red_mesh.services.pdf_signature import verify_signed_pdf
from extensions.business.cybersec.red_mesh.services.tenant_contract import document_signer
from .signed_pdf_fixture import signed_variant
from .asset_fixture import pick, register_asset
from .engagement_fixture import legacy_document, legacy_plugin_engagement
from .contract_fixture import envelope
from .test_tenant_drafts import (GENERATED_AT, PLAN, PNG, SCHEDULE_PDF, TENANCY_HKEY, _ActivationCase, ok, refused,
                                 snapshot_of)

PACK_PDF = signed_variant("fixture signed engagement pack")
# Signed bytes: the generated file is re-uploaded unchanged as the signed copy in some tests (same sha256).
GENERATED_PDF = signed_variant("fixture generated engagement pack")
NETWORK = {"kind": "network", "address": "192.0.2.10"}
WEBAPP = {"kind": "webapp", "url": "https://app.example.com/", "allowedPathPrefix": "/"}
MODEL = {"kind": "model", "adapter": "openai_compatible",
         "endpointUrl": "https://llm.example.com/v1/chat/completions", "model": "example-model"}
COMPLETE = {"display_name": " Q4 external ",
            "valid_from": "2026-10-01T00:00:00Z", "valid_until": "2026-10-31T00:00:00+00:00",
            "context": {"client_name": "Example"}}
LIST_KEYS = {"engagement_draft_id", "parent", "display_name", "assets_count", "document_state", "created_at",
             "updated_at", "contract_id", "supersedes"}
# RM-252: an engagement pack's snapshot also names the contract it was printed for (`c_1` for a tenant draft's child).
PACK_SNAPSHOT = snapshot_of(PLAN, contractId="c_1", assets=[])
SNAPSHOT_SHA256 = hashlib.sha256(PACK_SNAPSHOT.encode("utf-8")).hexdigest()


class _EngagementDraftCase(_ActivationCase):
  def child(self, parent, display_name="Pack", request_id=None, actor=None):
    request_id = request_id or str(uuid4())
    return ok(self, self.plugin.create_engagement_draft(actor or self.actor, parent, request_id, display_name))

  def update_child(self, engagement_draft_id, changes, actor=None):
    return self.plugin.update_engagement_draft(actor or self.actor, engagement_draft_id, changes)

  def upload_pack(self, engagement_draft_id, raw=PACK_PDF, filename="pack.pdf", actor=None):
    return self.plugin.upload_engagement_draft_document(actor or self.actor, engagement_draft_id, filename,
                                                        base64.b64encode(raw).decode("ascii"))

  def stored_child(self, engagement_draft_id):
    return self.repo.get("engagement_draft", engagement_draft_id)

  def asset_in(self, parent, target=NETWORK):
    """RM-125 phase 2b: the registered asset of `target` under `parent` (`draft_id` or `tenant_id`), made once."""
    if isinstance(parent, dict):
      parent = parent.get("draft_id") or parent["tenant_id"]
    assets = self.__dict__.setdefault("_registered", {})
    key = (parent, json.dumps(target, sort_keys=True))
    if key not in assets:
      assets[key] = register_asset(self.plugin, self.actor, parent, target, target["kind"].title())
    return assets[key]

  def fill(self, engagement_draft_id, **changes):
    """Complete every creation field; `assets` defaults to the draft parent's network asset."""
    parent = self.stored_child(engagement_draft_id)["parent"]
    assets = changes.pop("assets", None) or [pick(self.asset_in(parent))]
    return ok(self, self.update_child(engagement_draft_id, {**COMPLETE, **changes, "assets": assets}))

  def active_tenant(self):
    """A tenant activated from a draft; the draft is not closed. Returns (draft_id, tenant_id)."""
    draft_id, request_id = self.ready(), str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    return draft_id, self.finish(draft_id, request_id)

  def pack_snapshot(self, engagement_draft_id, **extra):
    """The snapshot the Navigator sends: the draft's binding (`c_1` for none) and the nodes it holds now."""
    row = self.stored_child(engagement_draft_id)
    # RM-277: the console names every held asset with its scope ("all" left out).
    extra.setdefault("assets", [{"assetId": entry["asset_id"], **{
      name: entry[key] for key, name in (("authorized_ports", "authorizedPorts"), ("authorized_tests", "authorizedTests"))
      if entry.get(key, "all") != "all"},
      # RM-281: the pack prints the value for every network or webapp asset, `allowed` included.
      **({"credentialAttempts": entry.get("credential_attempts", "allowed")} if entry["kind"] != "model" else {}),
      # RM-281 Phase 2: a webapp asset prints the flag, false when absent.
      **({"allowUnauthenticated": entry.get("allow_unauthenticated", False)} if entry["kind"] == "webapp" else {})}
      for entry in row.get("assets", [])])
    if extra["assets"] is None:
      del extra["assets"]  # a snapshot with no list at all
    parent = row["parent"]
    if "draft_id" in parent:
      return snapshot_of(self.stored(parent["draft_id"])["nodes"], contractId="c_1", **extra)
    tenant = self.repo.get("tenant", parent["tenant_id"])
    contract_id = row.get("contract_id") or "c_1"
    pending = self.repo.get("tenant_contract_draft", parent["tenant_id"], contract_id)
    nodes = (pending or {}).get("nodes") if pending else (
      (tenant.get("contract_generated") or {}).get("nodes") if contract_id == "c_1" else tenant["contracts"][contract_id]["nodes"])
    return snapshot_of(nodes or [], contractId=contract_id, **extra)

  def generate_pack_raw(self, engagement_draft_id, snapshot):
    return self.generate(None, engagement_draft_id=engagement_draft_id, document_kind="engagement_pack", snapshot=snapshot)

  def generate_pack(self, engagement_draft_id, raw=GENERATED_PDF, actor=None, snapshot=None):
    """RM-110 `store_generated_document` on the pack slot; answers the `generated` block."""
    snapshot = self.pack_snapshot(engagement_draft_id) if snapshot is None else snapshot
    draft = ok(self, self.generate(None, raw=raw, snapshot=snapshot, actor=actor, document_kind="engagement_pack",
                                   engagement_draft_id=engagement_draft_id))
    return draft["document"]["generated"]

  def write_generated(self, engagement_draft_id, raw=GENERATED_PDF, uploaded_by="creator", ref="doc-generated"):
    """A generated block written directly, for an uploader the endpoint could not have recorded."""
    self.documents.envelopes[ref] = envelope(uploaded_by, raw, schema_version="1.1", document_kind="engagement_pack",
                                             engagement_draft_id=engagement_draft_id, role="generated",
                                             filename="generated.pdf", snapshot={"x": 1})
    block = {"store": "fake", "ref": ref, "filename": "generated.pdf", "mime": "application/pdf",
             "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
             "uploaded_at": "2026-09-27T12:00:00Z", "uploaded_by": uploaded_by,
             "snapshot_sha256": SNAPSHOT_SHA256, "generated_at": "2026-10-07T00:00:00Z", "generated_by": uploaded_by}
    row = self.stored_child(engagement_draft_id)
    row["document"]["generated"] = block
    self.repo.put("engagement_draft", engagement_draft_id, record=row)
    return block

  def engagement_rows(self):
    return [value for (hkey, key), value in self.store.data.items()
            if hkey == TENANCY_HKEY and value is not None and json.loads(key)[0] == "engagement"]


class TestEngagementDraftRecord(_EngagementDraftCase):
  def test_a_child_is_created_inside_a_tenant_draft_and_read_back(self):
    parent, request_id = self.create()["draft_id"], str(uuid4())
    draft = self.child(parent, " Pack ", request_id=request_id)
    self.assertEqual(draft["engagement_draft_id"], "ted_" + request_id)
    self.assertEqual(draft["parent"], {"draft_id": parent})
    self.assertEqual(draft["display_name"], "Pack")
    self.assertEqual((draft["valid_from"], draft["valid_until"], draft["assets"]), ("", "", []))
    self.assertNotIn("allowed_run_modes", draft)
    self.assertNotIn("roe", draft)
    self.assertIsInstance(draft["context"], dict)
    self.assertEqual(draft["document"], {"state": "missing", "document": None, "generated": None})
    self.assertEqual((draft["created_by"], draft["updated_by"]), ("creator", "creator"))
    self.assertEqual(draft["completeness"], {
      "complete": False,
      "missing": ["field:valid_from", "field:valid_until", "field:assets", "item:engagement_pack"],
      "reasons": {"valid_from": "window_invalid", "valid_until": "window_invalid",
                  "assets": "engagement_asset_invalid"}})
    self.assertNotIn("schemaVersion", draft)
    self.assertEqual(ok(self, self.plugin.get_engagement_draft(self.actor, draft["engagement_draft_id"])), draft)
    # A replay answers the existing draft without a write, whatever else it sends.
    writes = len(self.store.writes)
    again = ok(self, self.plugin.create_engagement_draft(self.actor, "tn_" + str(uuid4()), request_id, "Other"))
    self.assertEqual(again, draft)
    self.assertEqual(len(self.store.writes), writes)

  def test_a_child_is_created_inside_an_active_tenant_and_listed_there(self):
    _, tenant_id = self.active_tenant()
    draft = self.child(tenant_id)
    self.assertEqual(draft["parent"], {"tenant_id": tenant_id})
    rows = ok(self, self.plugin.list_engagement_drafts(self.actor, tenant_id))
    self.assertEqual([row["engagement_draft_id"] for row in rows], [draft["engagement_draft_id"]])
    self.assertEqual(set(rows[0]), LIST_KEYS)
    self.assertEqual((rows[0]["parent"], rows[0]["assets_count"], rows[0]["document_state"]),
                     ({"tenant_id": tenant_id}, 0, "missing"))

  def test_the_parent_must_be_an_existing_tenant_draft_or_a_live_tenant(self):
    pending_draft, pending_request = self.ready(), str(uuid4())
    pending = ok(self, self.activate(pending_draft, pending_request))["tenantId"]
    for label, parent in (("absent draft", "td_" + str(uuid4())), ("absent tenant", "tn_" + str(uuid4())),
                          ("pending tenant", pending)):
      with self.subTest(label):
        writes = len(self.store.writes)
        refused(self, self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "Pack"), 404, "not_found")
        self.assertEqual(len(self.store.writes), writes)
    for parent in ("", None, 7, "ted_" + str(uuid4()), "acme", "TN_" + str(uuid4())):
      with self.subTest(parent=parent):
        refused(self, self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "Pack"), 400, "invalid_request")
        refused(self, self.plugin.list_engagement_drafts(self.actor, parent), 400, "invalid_request")
    parent = self.create()["draft_id"]
    refused(self, self.plugin.create_engagement_draft(self.actor, parent, "not-a-uuid", "Pack"), 400, "invalid_request")
    refused(self, self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "x" * 121), 400, "invalid_request")
    # A parent that does not exist has no children.
    self.assertEqual(ok(self, self.plugin.list_engagement_drafts(self.actor, "td_" + str(uuid4()))), [])

  def test_update_checks_every_field_with_the_engagement_normalizers(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(engagement_draft_id)
    net, web = self.asset_in(parent), self.asset_in(parent, WEBAPP)
    entry = pick(net)
    cases = {
      "not a dict": (None, "invalid_request"),
      "unknown key": ({"tenant_id": "tn_x"}, "invalid_request"),
      "name type": ({"display_name": 7}, "invalid_request"),
      "name long": ({"display_name": "x" * 121}, "invalid_request"),
      "run modes are gone": ({"allowed_run_modes": ["single_pass"]}, "invalid_request"),
      "instant": ({"valid_from": "tomorrow"}, "window_invalid"),
      "instant type": ({"valid_until": None}, "window_invalid"),
      "window order": ({"valid_until": "2026-09-01T00:00:00Z"}, "window_invalid"),
      "context": ({"context": {"client_name": None}}, "context_invalid"),
      "engagement-level ports": ({"authorized_ports": "all"}, "invalid_request"),
      "engagement-level tests": ({"authorized_tests": "all"}, "invalid_request"),
      "ports on a webapp asset": ({"assets": [{**pick(web), "authorized_ports": [[1, 80]]}]}, "authorized_ports_invalid"),
      "tests of another kind": ({"assets": [{**entry, "authorized_tests": ["graybox_injection"]}]},
                                "authorized_tests_unknown"),
      "asset scan modes": ({"assets": [{**entry, "authorized_scan_modes": ["connect"]}]},
                           "engagement_asset_invalid"),
      "asset target": ({"assets": [{**entry, "target": NETWORK}]}, "engagement_asset_invalid"),
      "asset name": ({"assets": [{**entry, "display_name": "Edge"}]}, "engagement_asset_invalid"),
      "asset kind": ({"assets": [{**entry, "kind": "network"}]}, "engagement_asset_invalid"),
      "asset twice": ({"assets": [entry, entry]}, "engagement_asset_invalid"),
      "asset id malformed": ({"assets": [{"asset_id": "as_" + str(uuid4())}]}, "engagement_asset_invalid"),
      "stored asset echoed back": ({"assets": [{**entry, "engagement_asset_id": "ea_1"}]}, "engagement_asset_invalid"),
      "document shape": ({"document": {"document": None}}, "invalid_request"),
      "document signed": ({"document": {"state": "signed"}}, "invalid_request"),
      "document state": ({"document": {"state": "done"}}, "invalid_request"),
    }
    before = self.stored_child(engagement_draft_id)
    for label, (changes, code) in cases.items():
      with self.subTest(label):
        writes = len(self.store.writes)
        refused(self, self.update_child(engagement_draft_id, changes), 400, code)
        self.assertEqual(len(self.store.writes), writes)
    self.assertEqual(self.stored_child(engagement_draft_id), before)

  def test_update_accepts_emptiness_and_stores_normalized_values(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    draft = self.fill(engagement_draft_id)
    self.assertEqual((draft["display_name"], draft["valid_until"]), ("Q4 external", "2026-10-31T00:00:00Z"))
    self.assertNotIn("roe", draft)
    self.assertEqual(draft["context"]["client_name"], "Example")
    asset = draft["assets"][0]
    self.assertEqual((asset["engagement_asset_id"], asset["asset_id"], asset["kind"]),
                     ("ea_1", self.asset_in(parent), "network"))
    self.assertEqual((asset["authorized_ports"], asset["authorized_tests"]), ("all", "all"))
    self.assertEqual((asset["display_name"], asset["target"]), ("Network", NETWORK))
    self.assertNotIn("authorized_scan_modes", asset)
    self.assertEqual(draft["completeness"], {"complete": False, "missing": ["item:engagement_pack"], "reasons": {}})
    emptied = ok(self, self.update_child(engagement_draft_id, {
      "display_name": "", "valid_from": "", "valid_until": "", "context": None,
      "assets": []}, actor={"account_id": "other-sta"}))
    self.assertEqual((emptied["display_name"], emptied["valid_from"], emptied["assets"]), ("", "", []))
    self.assertNotIn("roe", emptied)
    self.assertEqual((emptied["updated_by"], emptied["created_by"]), ("other-sta", "creator"))
    self.assertEqual(emptied["completeness"]["reasons"]["display_name"], "invalid_request")
    writes = len(self.store.writes)
    ok(self, self.update_child(engagement_draft_id, {"display_name": ""}))
    ok(self, self.update_child(engagement_draft_id, {}))
    self.assertEqual(len(self.store.writes), writes)

  def test_the_list_is_newest_first_and_filtered_on_the_parent(self):
    parent, other = self.create("One")["draft_id"], self.create("Two")["draft_id"]
    with patch("extensions.business.cybersec.red_mesh.tenancy.administration.datetime") as clock:
      from datetime import datetime, timezone
      ids = []
      for day in (1, 3, 2):
        clock.now.return_value = datetime(2026, 10, day, tzinfo=timezone.utc)
        ids.append(self.child(parent, "Pack %d" % day)["engagement_draft_id"])
      clock.now.return_value = datetime(2026, 10, 9, tzinfo=timezone.utc)
      elsewhere = self.child(other)["engagement_draft_id"]
    self.fill(ids[0], assets=[pick(self.asset_in(parent)), pick(self.asset_in(parent, WEBAPP))])
    ok(self, self.upload_pack(ids[0]))
    rows = ok(self, self.plugin.list_engagement_drafts(self.actor, parent))
    self.assertEqual([row["engagement_draft_id"] for row in rows], [ids[1], ids[2], ids[0]])
    self.assertEqual((rows[2]["assets_count"], rows[2]["document_state"], rows[2]["display_name"]),
                     (2, "signed", "Q4 external"))
    self.assertEqual([row["engagement_draft_id"] for row in ok(self, self.plugin.list_engagement_drafts(self.actor, other))],
                     [elsewhere])

  def test_ids_are_checked_before_any_read_and_an_absent_draft_is_not_found(self):
    def calls(engagement_draft_id):
      return (lambda: self.plugin.get_engagement_draft(self.actor, engagement_draft_id),
              lambda: self.update_child(engagement_draft_id, {"display_name": "X"}),
              lambda: self.plugin.delete_engagement_draft(self.actor, engagement_draft_id),
              lambda: self.upload_pack(engagement_draft_id),
              lambda: self.plugin.download_engagement_draft_document(self.actor, engagement_draft_id),
              lambda: self.plugin.activate_engagement_draft(self.actor, engagement_draft_id),
              lambda: self.generate(None, engagement_draft_id=engagement_draft_id, document_kind="engagement_pack"))
    for engagement_draft_id in ("", "td_" + str(uuid4()), "tn_" + str(uuid4()), "ted_not-a-uuid",
                                "ted_" + str(uuid4()).upper(), None, 7):
      for call in calls(engagement_draft_id):
        with self.subTest(engagement_draft_id=engagement_draft_id):
          refused(self, call(), 400, "invalid_request")
    for call in calls("ted_" + str(uuid4())):
      with self.subTest(call=call):
        refused(self, call(), 404, "not_found")
    self.assertEqual(self.store.writes, [])
    self.assertEqual(self.documents.puts, [])


class TestEngagementDraftRoles(_EngagementDraftCase):
  def test_every_operation_refuses_anyone_but_a_full_portfolio_super_tenant_admin(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    ok(self, self.upload_pack(engagement_draft_id))
    calls = {
      "create": lambda actor: self.plugin.create_engagement_draft(actor, parent, str(uuid4()), "X"),
      "update": lambda actor: self.plugin.update_engagement_draft(actor, engagement_draft_id, {"display_name": "Y"}),
      "get": lambda actor: self.plugin.get_engagement_draft(actor, engagement_draft_id),
      "list": lambda actor: self.plugin.list_engagement_drafts(actor, parent),
      "delete": lambda actor: self.plugin.delete_engagement_draft(actor, engagement_draft_id),
      "upload": lambda actor: self.plugin.upload_engagement_draft_document(
        actor, engagement_draft_id, "s.pdf", base64.b64encode(SCHEDULE_PDF).decode("ascii")),
      "download": lambda actor: self.plugin.download_engagement_draft_document(actor, engagement_draft_id),
      "activate": lambda actor: self.plugin.activate_engagement_draft(actor, engagement_draft_id),
      "generate": lambda actor: self.plugin.store_generated_document(
        actor, engagement_draft_id=engagement_draft_id, document_kind="engagement_pack", filename="g.pdf",
        content_b64=base64.b64encode(GENERATED_PDF).decode("ascii"), snapshot=PACK_SNAPSHOT, generated_at=GENERATED_AT),
    }
    data, puts, deleted = copy.deepcopy(self.store.data), len(self.documents.puts), list(self.documents.deleted)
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
    self.assertEqual((len(self.documents.puts), self.documents.deleted), (puts, deleted))
    self.assertEqual(self.events, [])

  def test_no_namespace_means_unavailable_before_any_storage_access(self):
    self.plugin._stream_id = None
    for name in ("create_engagement_draft", "update_engagement_draft", "get_engagement_draft",
                 "list_engagement_drafts", "delete_engagement_draft", "upload_engagement_draft_document",
                 "download_engagement_draft_document", "activate_engagement_draft"):
      with self.subTest(name):
        self.assertEqual(getattr(self.Plugin, name).__http_method__, "post")
        self.assertEqual(getattr(self.plugin, name)(actor=self.actor)["status_code"], 503)
    self.assertEqual(self.store.writes, [])


class TestEngagementDraftLock(_EngagementDraftCase):
  def test_every_write_is_locked_while_the_parent_is_being_activated(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(engagement_draft_id)
    ok(self, self.upload_pack(engagement_draft_id))
    self.set_activation(parent)
    writes, puts = len(self.store.writes), len(self.documents.puts)
    for label, call in {
      "create": lambda: self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "X"),
      "update": lambda: self.update_child(engagement_draft_id, {"display_name": "X"}),
      "state": lambda: self.update_child(engagement_draft_id, {"document": {"state": "missing"}}),
      "upload": lambda: self.upload_pack(engagement_draft_id, SCHEDULE_PDF),
      "delete": lambda: self.plugin.delete_engagement_draft(self.actor, engagement_draft_id),
      "generate": lambda: self.generate(None, engagement_draft_id=engagement_draft_id, document_kind="engagement_pack"),
    }.items():
      with self.subTest(label):
        refused(self, call(), 409, "draft_locked")
    self.assertEqual((len(self.store.writes), len(self.documents.puts)), (writes, puts))
    self.assertEqual(self.documents.deleted, [])
    # Reads stay open; activation is refused for the parent still being a draft, marker or not.
    self.assertEqual(ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))["document"]["state"], "signed")
    self.assertEqual(len(ok(self, self.plugin.list_engagement_drafts(self.actor, parent))), 1)
    self.assertTrue(ok(self, self.plugin.download_engagement_draft_document(self.actor, engagement_draft_id)))
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 409, "parent_not_active")


class TestEngagementDraftDocuments(_EngagementDraftCase):
  def test_an_upload_signs_the_pack_with_the_pack_envelope(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    draft = ok(self, self.upload_pack(engagement_draft_id, filename="Signed Pack.pdf"))
    slot = draft["document"]
    self.assertEqual(slot["state"], "signed")
    self.assertEqual(slot["document"], {
      "store": "fake", "ref": "doc-1", "filename": "Signed_Pack.pdf", "mime": "application/pdf",
      "uploaded_at": slot["document"]["uploaded_at"], "uploaded_by": "creator",
      "sha256": hashlib.sha256(PACK_PDF).hexdigest(), "size_bytes": len(PACK_PDF)})
    self.assertIsNone(slot["generated"])
    stored = self.documents.puts[0]
    self.assertEqual((stored["kind"], stored["schema_version"], stored["document_kind"], stored["engagement_draft_id"]),
                     ("redmesh_tenant_contract", "1.1", "engagement_pack", engagement_draft_id))
    self.assertNotIn("draft_id", stored)
    self.assertNotIn("tenant_id", stored)
    self.assertEqual(self.stored_child(engagement_draft_id)["document"]["document"], slot["document"])
    # A replacement from another Super-Tenant Admin, from any state; the old file goes after the write.
    seen = []
    delete = self.documents.delete

    def observed_delete(ref):
      seen.append((ref, self.stored_child(engagement_draft_id)["document"]["document"]["ref"]))
      delete(ref)
    self.documents.delete = observed_delete
    again = ok(self, self.upload_pack(engagement_draft_id, SCHEDULE_PDF, actor={"account_id": "other-sta"}))
    self.assertEqual((again["document"]["document"]["ref"], again["document"]["document"]["uploaded_by"]),
                     ("doc-2", "other-sta"))
    self.assertEqual(seen, [("doc-1", "doc-2")])
    downloaded = ok(self, self.plugin.download_engagement_draft_document(self.actor, engagement_draft_id))
    self.assertEqual(downloaded, {"filename": "pack.pdf", "mime": "application/pdf",
                                  "content_b64": base64.b64encode(SCHEDULE_PDF).decode("ascii"),
                                  "sha256": hashlib.sha256(SCHEDULE_PDF).hexdigest()})

  def test_a_wrong_file_is_document_invalid_and_an_empty_slot_is_not_found(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    # RM-338: the signed pack must be a PDF, named as such; an empty file keeps `document_invalid`.
    for raw, code in ((PNG, "document_type_not_pdf"), (b"", "document_invalid")):
      with self.subTest(raw=raw):
        refused(self, self.upload_pack(engagement_draft_id, raw), 400, code)
    refused(self, self.plugin.upload_engagement_draft_document(self.actor, engagement_draft_id, "p.pdf", "not base64!"),
            400, "document_invalid")
    self.assertEqual(self.documents.puts, [])
    refused(self, self.plugin.download_engagement_draft_document(self.actor, engagement_draft_id), 404, "not_found")
    self.documents.fail = True
    refused(self, self.upload_pack(engagement_draft_id), 503, "unavailable")
    self.assertEqual(self.stored_child(engagement_draft_id)["document"]["state"], "missing")

  def test_a_failed_source_read_writes_nothing(self):
    # RM-252: the pack source is read before the write, so a 503 never leaves a written row behind.
    from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    before = self.stored_child(engagement_draft_id)
    with patch.object(TenantAdministrationService, "_pack_source", side_effect=TenantStoreError("unreadable")):
      refused(self, self.update_child(engagement_draft_id, {"display_name": "Renamed"}), 503, "unavailable")
    self.assertEqual(self.stored_child(engagement_draft_id), before)

  def test_a_tenant_draft_plan_change_after_the_pack_makes_it_stale_and_a_pack_of_another_plan_is_refused(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    other = [{"node_address": "Node-Z", "mode": "private"}]
    refused(self, self.generate_pack_raw(engagement_draft_id, snapshot_of(other, contractId="c_1")), 409, "draft_changed")
    refused(self, self.generate_pack_raw(engagement_draft_id, snapshot_of(PLAN, contractId="c_2")), 409, "draft_changed")
    refused(self, self.generate_pack_raw(engagement_draft_id, snapshot_of(PLAN)), 409, "draft_changed")
    self.generate_pack(engagement_draft_id)
    row = self.stored_child(engagement_draft_id)
    self.assertEqual((row["pack_contract_id"], row["pack_nodes"]), ("c_1", PLAN))
    stale = "item:engagement_pack_stale"
    self.assertNotIn(stale, ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))["completeness"]["missing"])
    ok(self, self.update(parent, {"nodes": other}))
    self.assertIn(stale, ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))["completeness"]["missing"])
    self.generate_pack(engagement_draft_id)
    self.assertNotIn(stale, ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))["completeness"]["missing"])

  def test_generation_stores_the_pack_with_its_snapshot_in_the_pack_envelope(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    draft = ok(self, self.generate(None, raw=GENERATED_PDF, engagement_draft_id=engagement_draft_id, snapshot=PACK_SNAPSHOT,
                                   document_kind="engagement_pack", actor={"account_id": "other-sta"}))
    slot = draft["document"]
    self.assertEqual((slot["state"], slot["document"]), ("generated", None))
    generated = slot["generated"]
    self.assertEqual((generated["sha256"], generated["snapshot_sha256"], generated["uploaded_by"], generated["generated_by"],
                      generated["generated_at"]),
                     (hashlib.sha256(GENERATED_PDF).hexdigest(), SNAPSHOT_SHA256, "other-sta", "other-sta", GENERATED_AT))
    stored, = self.documents.puts
    self.assertEqual((stored["kind"], stored["schema_version"], stored["document_kind"], stored["engagement_draft_id"],
                      stored["role"], stored["snapshot"]),
                     ("redmesh_tenant_contract", "1.1", "engagement_pack", engagement_draft_id, "generated", PACK_SNAPSHOT))
    self.assertNotIn("draft_id", stored)
    self.assertNotIn("tenant_id", stored)
    self.assertEqual(self.stored_child(engagement_draft_id)["document"]["generated"], generated)
    # Not signed: the list says so, completeness still waits, the signed download is empty.
    self.assertEqual(ok(self, self.plugin.list_engagement_drafts(self.actor, parent))[0]["document_state"], "generated")
    self.assertIn("item:engagement_pack", draft["completeness"]["missing"])
    refused(self, self.plugin.download_engagement_draft_document(self.actor, engagement_draft_id), 404, "not_found")
    for raw in (PNG, b""):
      with self.subTest(raw=raw):
        refused(self, self.generate(None, raw=raw, engagement_draft_id=engagement_draft_id, snapshot=PACK_SNAPSHOT,
                                    document_kind="engagement_pack"), 400, "document_invalid")

  def test_the_generated_bytes_may_be_uploaded_as_the_signed_copy(self):
    # RM-128: the generated pack can be signed and re-uploaded unchanged; the signed slot binds it
    # and the generated block survives beside it.
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    generated = self.generate_pack(engagement_draft_id)
    slot = ok(self, self.upload_pack(engagement_draft_id, GENERATED_PDF))["document"]
    self.assertEqual(slot["state"], "signed")
    self.assertEqual(slot["generated"], generated)
    self.assertEqual(slot["document"]["sha256"], generated["sha256"])

  def test_state_transitions_as_a_tenant_item_and_missing_keeps_generated(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    generated = self.generate_pack(engagement_draft_id)
    draft = ok(self, self.update_child(engagement_draft_id, {"document": {"state": "awaiting_signature"}}))
    self.assertEqual((draft["document"]["state"], draft["document"]["generated"]), ("awaiting_signature", generated))
    ok(self, self.upload_pack(engagement_draft_id))
    refused(self, self.update_child(engagement_draft_id, {"document": {"state": "awaiting_signature"}}), 400, "invalid_request")
    draft = ok(self, self.update_child(engagement_draft_id, {"document": {"state": "missing"}}))
    self.assertEqual(draft["document"], {"state": "missing", "document": None, "generated": generated})
    self.assertEqual(self.documents.deleted, ["doc-2"])
    self.assertIn("doc-1", self.documents.envelopes)
    # `generated` is set by generation alone, from missing here; the previous generated file goes
    # after the write. Once signed, generation is refused.
    refused(self, self.update_child(engagement_draft_id, {"document": {"state": "generated"}}), 400, "invalid_request")
    again = self.generate_pack(engagement_draft_id, raw=SCHEDULE_PDF)
    self.assertEqual((again["ref"], self.documents.deleted), ("doc-3", ["doc-2", "doc-1"]))
    self.assertEqual(self.stored_child(engagement_draft_id)["document"]["state"], "generated")
    ok(self, self.upload_pack(engagement_draft_id))
    puts = len(self.documents.puts)
    refused(self, self.generate(None, engagement_draft_id=engagement_draft_id, document_kind="engagement_pack"),
            409, "already_signed")
    self.assertEqual(len(self.documents.puts), puts)
    self.assertEqual(self.stored_child(engagement_draft_id)["document"]["generated"], again)

  def test_delete_removes_the_generated_file_then_the_record(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    self.generate_pack(engagement_draft_id)
    ok(self, self.update_child(engagement_draft_id, {"document": {"state": "awaiting_signature"}}))
    present = []
    delete = self.documents.delete

    def observed_delete(ref):
      present.append(self.stored_child(engagement_draft_id) is not None)
      delete(ref)
    self.documents.delete = observed_delete
    data = ok(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual(data, {"engagement_draft_id": engagement_draft_id, "files_deleted": 1})
    self.assertEqual(present, [True])
    self.assertEqual(self.documents.deleted, ["doc-1"])
    self.assertIsNone(self.stored_child(engagement_draft_id))
    self.assertEqual(self.events, [("engagement_draft_deleted", {
      "engagement_draft_id": engagement_draft_id, "actor": "creator", "files_deleted": 1})])

  def test_a_draft_without_a_pack_file_is_deleted(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    data = ok(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual(data, {"engagement_draft_id": engagement_draft_id, "files_deleted": 0})
    self.assertIsNone(self.stored_child(engagement_draft_id))

  def test_a_signed_pack_keeps_the_draft_and_its_files(self):
    # RM-112: as a tenant draft holding a signed document; unsigning (`missing`) first allows it.
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    self.generate_pack(engagement_draft_id)
    ok(self, self.upload_pack(engagement_draft_id))
    data = copy.deepcopy(self.store.data)
    refused(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id), 409, "draft_has_signed_documents")
    self.assertEqual((self.store.data, self.documents.deleted, self.events), (data, [], []))
    ok(self, self.update_child(engagement_draft_id, {"document": {"state": "missing"}}))
    self.assertEqual(ok(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id))["files_deleted"], 1)
    self.assertEqual(sorted(self.documents.deleted), ["doc-1", "doc-2"])

  def test_a_failed_file_delete_keeps_the_record_and_a_late_upload_is_a_conflict(self):
    engagement_draft_id = self.child(self.create()["draft_id"])["engagement_draft_id"]
    self.generate_pack(engagement_draft_id)
    self.documents.fail_delete = {"doc-1"}
    refused(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id), 503, "unavailable")
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    self.documents.fail_delete = set()
    service = self.plugin._execution_service()
    refused(self, service.finish_engagement_draft_delete(self.actor, engagement_draft_id, []), 409, "conflict")
    self.assertEqual(ok(self, self.plugin.delete_engagement_draft(self.actor, engagement_draft_id))["files_deleted"], 1)


class TestEngagementDraftActivation(_EngagementDraftCase):
  def ready_child(self, parent, generated=True, uploader=None):
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(engagement_draft_id)
    if generated:
      self.generate_pack(engagement_draft_id, actor=uploader)
    ok(self, self.upload_pack(engagement_draft_id, actor=uploader))
    return engagement_draft_id

  def test_activation_keeps_the_drafted_copy_after_the_asset_is_renamed_archived_or_changed(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    asset_id = self.asset_in(tenant_id)
    drafted = self.stored_child(engagement_draft_id)["assets"]
    self.assertEqual((drafted[0]["asset_id"], drafted[0]["display_name"]), (asset_id, "Network"))
    ok(self, self.plugin.update_tenant_asset(self.actor, asset_id, {"display_name": "Renamed"}))
    ok(self, self.plugin.archive_tenant_asset(self.actor, asset_id, True))
    # The target is locked by the draft; the signed copy is the one drafted.
    refused(self, self.plugin.update_tenant_asset(self.actor, asset_id, {"target": WEBAPP}), 409, "asset_linked")
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    engagement, = self.engagement_rows()
    self.assertEqual(engagement["assets"], drafted)
    self.assertEqual(engagement["assets"][0]["display_name"], "Network")
    # The activated engagement links the asset, whatever the asset was renamed to.
    linked = ok(self, self.plugin.get_tenant_asset(self.actor, asset_id))["asset"]
    self.assertEqual([(link["source"], link["id"]) for link in linked["links"]],
                     [("engagement", engagement["engagement_id"])])
    self.assertEqual(linked["display_name"], "Renamed")

  def test_a_draft_save_keeps_its_copy_of_a_held_asset(self):
    # Contract: to take a newer copy into a draft, remove and re-pick the asset.
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    asset_id = self.asset_in(tenant_id)
    drafted = self.stored_child(engagement_draft_id)["assets"]
    ok(self, self.plugin.update_tenant_asset(self.actor, asset_id, {"display_name": "Renamed"}))
    ok(self, self.plugin.archive_tenant_asset(self.actor, asset_id, True))
    ok(self, self.update_child(engagement_draft_id, {"assets": [pick(asset_id)]}))
    kept = self.stored_child(engagement_draft_id)["assets"]
    self.assertEqual(kept, drafted)
    # Re-picked (removed, then picked again): the archived asset is refused, a live one is re-copied.
    ok(self, self.update_child(engagement_draft_id, {"assets": []}))
    refused(self, self.update_child(engagement_draft_id, {"assets": [pick(asset_id)]}), 409, "asset_archived")
    ok(self, self.plugin.archive_tenant_asset(self.actor, asset_id, False))
    ok(self, self.update_child(engagement_draft_id, {"assets": [pick(asset_id)]}))
    self.assertEqual(self.stored_child(engagement_draft_id)["assets"][0]["display_name"], "Renamed")

  def test_the_parent_must_be_a_tenant(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.ready_child(parent)
    writes = len(self.store.writes)
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 409, "parent_not_active")
    self.assertEqual(len(self.store.writes), writes)
    self.assertIsNotNone(self.stored_child(engagement_draft_id))

  def test_an_incomplete_draft_is_refused_with_its_gaps_and_writes_nothing(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.child(tenant_id, "")["engagement_draft_id"]
    writes = len(self.store.writes)
    result = self.plugin.activate_engagement_draft(self.actor, engagement_draft_id)
    refused(self, result, 409, "draft_incomplete")
    self.assertEqual(result["missing"], ["field:display_name", "field:valid_from",
                                         "field:valid_until", "field:assets", "item:engagement_pack"])
    self.assertEqual(result["reasons"]["display_name"], "invalid_request")
    self.fill(engagement_draft_id)
    result = self.plugin.activate_engagement_draft(self.actor, engagement_draft_id)
    refused(self, result, 409, "draft_incomplete")
    self.assertEqual((result["missing"], result["reasons"]), (["item:engagement_pack"], {}))
    # The writes are the asset registration and the fill; neither refusal wrote.
    self.assertEqual(len(self.store.writes) - writes, 2)
    self.assertEqual(self.engagement_rows(), [])

  def test_a_draft_stored_with_a_malformed_contact_is_incomplete_until_fixed(self):
    # RM-132: completeness re-normalizes the stored context, so a contact written before the
    # format rule surfaces as a gap at activation; the row itself still reads.
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.child(tenant_id, "")["engagement_draft_id"]
    self.fill(engagement_draft_id)
    row = self.store.data[(TENANCY_HKEY, json.dumps(["engagement_draft", "deployment", engagement_draft_id], separators=(",", ":")))]
    row["context"] = {**row["context"], "point_of_contact": {"name": "Ana", "email": "foo", "phone": "", "role": ""}}
    draft = ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual(draft["context"]["point_of_contact"]["email"], "foo")
    self.assertIn("field:context", draft["completeness"]["missing"])
    result = self.plugin.activate_engagement_draft(self.actor, engagement_draft_id)
    refused(self, result, 409, "draft_incomplete")
    self.assertEqual(result["reasons"]["context"], "context_invalid")
    ok(self, self.plugin.update_engagement_draft(self.actor, engagement_draft_id,
                                                {"context": {"point_of_contact": {"name": "Ana", "email": "ana@example.com"}}}))
    draft = ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))
    self.assertNotIn("field:context", draft["completeness"]["missing"])

  def test_the_engagement_is_created_from_the_draft_with_both_packs(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    row = self.stored_child(engagement_draft_id)
    signed, generated = row["document"]["document"], row["document"]["generated"]
    printed = self.pack_snapshot(engagement_draft_id)
    self.events.clear()
    result = ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    engagement_id = "en_" + engagement_draft_id[4:]
    self.assertEqual(result, {"engagementId": engagement_id, "replayed": False})
    self.assertIsNone(self.stored_child(engagement_draft_id))
    self.assertEqual(self.documents.deleted, [])
    engagement, = self.engagement_rows()
    self.assertEqual((engagement["tenant_id"], engagement["engagement_id"], engagement["request_id"]),
                     (tenant_id, engagement_id, engagement_draft_id[4:]))
    self.assertEqual((engagement["display_name"], engagement["valid_until"]),
                     ("Q4 external", "2026-10-31T00:00:00Z"))
    self.assertNotIn("allowed_run_modes", engagement)
    # RM-338: the signed pack carries its signer into the engagement; the generated pack has none.
    self.assertEqual(document_signer(self.documents, signed), verify_signed_pdf(PACK_PDF))
    self.assertIsNone(document_signer(self.documents, generated))
    self.assertEqual(engagement["assets"], row["assets"])
    self.assertEqual(engagement["context"], row["context"])
    self.assertEqual(engagement["documents"], [
      {"document_id": "ed_1", **signed, "kind": "agreement", "title": "Engagement pack",
       "comment": "baseline sha256 " + generated["sha256"]},
      {"document_id": "ed_2", **{key: generated[key] for key in signed}, "kind": "other",
       "title": "Generated engagement pack (unsigned)", "comment": "snapshot sha256 " + generated["snapshot_sha256"]}])
    self.assertEqual(self.events, [("engagement_created", {
      "tenant_id": tenant_id, "engagement_id": engagement_id, "engagement_hash": engagement["engagement_hash"],
      "actor": "creator"})])
    # Read as any engagement, with both packs downloadable through the engagement document path.
    view = ok(self, self.plugin.get_engagement(self.actor, tenant_id, engagement_id))["engagement"]
    self.assertEqual([(item["documentId"], item["kind"], item["title"]) for item in view["documents"]],
                     [("ed_1", "agreement", "Engagement pack"), ("ed_2", "other", "Generated engagement pack (unsigned)")])
    for document_id, raw in (("ed_1", PACK_PDF), ("ed_2", GENERATED_PDF)):
      downloaded = ok(self, self.plugin.download_engagement_document(self.actor, tenant_id, engagement_id, document_id))
      self.assertEqual(downloaded["sha256"], hashlib.sha256(raw).hexdigest())
      self.assertEqual(base64.b64decode(downloaded["content_b64"]), raw)
    # The baseline readers (RM-111, RM-068) find the snapshot in the second document's envelope.
    baseline = self.documents.get(engagement["documents"][1]["ref"])
    self.assertEqual((baseline["role"], baseline["snapshot"], baseline["engagement_draft_id"]),
                     ("generated", printed, engagement_draft_id))
    self.assertEqual(hashlib.sha256(baseline["snapshot"].encode("utf-8")).hexdigest(), generated["snapshot_sha256"])
    self.assertEqual([item["engagement_draft_id"] for item in ok(self, self.plugin.list_engagement_drafts(self.actor, tenant_id))], [])

  def test_go_live_with_the_generated_file_as_the_signed_copy_binds_both(self):
    # RM-128: the signed pack may be byte-identical to the generated one. Both are bound (one
    # `agreement`, one `other`), with the same sha256 but distinct refs, so deleting a replaced
    # signed copy cannot delete the generated pack.
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.child(tenant_id)["engagement_draft_id"]
    self.fill(engagement_draft_id)
    self.generate_pack(engagement_draft_id)
    ok(self, self.upload_pack(engagement_draft_id, raw=GENERATED_PDF))
    row = self.stored_child(engagement_draft_id)
    signed, generated = row["document"]["document"], row["document"]["generated"]
    self.assertEqual(signed["sha256"], generated["sha256"])
    self.assertNotEqual(signed["ref"], generated["ref"])
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    engagement, = self.engagement_rows()
    self.assertEqual([(doc["kind"], doc["sha256"], doc["ref"]) for doc in engagement["documents"]],
                     [("agreement", generated["sha256"], signed["ref"]),
                      ("other", generated["sha256"], generated["ref"])])
    engagement_id = "en_" + engagement_draft_id[4:]
    for document_id, ref in (("ed_1", signed["ref"]), ("ed_2", generated["ref"])):
      downloaded = ok(self, self.plugin.download_engagement_document(self.actor, tenant_id, engagement_id, document_id))
      self.assertEqual(downloaded["sha256"], hashlib.sha256(GENERATED_PDF).hexdigest())
    # Tenant delete collects files by ref, so both copies are deleted with the tenant.
    collected = [ref["ref"] for ref in self.plugin._execution_service()._tenant_document_refs({"tenant_id": tenant_id})]
    self.assertIn(signed["ref"], collected)
    self.assertIn(generated["ref"], collected)

  def test_without_a_generated_pack_the_signed_pack_is_the_only_document(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id, generated=False)
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    engagement, = self.engagement_rows()
    self.assertEqual([(item["document_id"], item["kind"], item["comment"]) for item in engagement["documents"]],
                     [("ed_1", "agreement", "")])

  def test_a_crash_after_create_engagement_is_finished_by_the_next_call_whoever_makes_it(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    self.events.clear()
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "engagement_draft":
        raise TenantStoreError("crash between the engagement write and the row delete")
      return real_delete(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 503, "unavailable")
    self.assertEqual(len(self.engagement_rows()), 1)
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    self.assertEqual([event for event, _ in self.events], ["engagement_created"])  # audited before the delete
    writes = len(self.store.writes)
    result = ok(self, self.plugin.activate_engagement_draft({"account_id": "other-sta"}, engagement_draft_id))
    self.assertEqual(result, {"engagementId": "en_" + engagement_draft_id[4:], "replayed": True})
    self.assertIsNone(self.stored_child(engagement_draft_id))
    self.assertEqual(len(self.engagement_rows()), 1)
    # The replay removed the row (one tombstone); the anchors were written before the crash. Nothing audited again.
    self.assertEqual(len(self.store.writes), writes + 1)
    self.assertIn(result["engagementId"], json.dumps(list(JobStateRepository(self.plugin).list_attest(tenant_id).values())))
    self.assertEqual([event for event, _ in self.events], ["engagement_created"])
    # a retry after the row is gone answers the same engagement, not 404, and still audits nothing
    self.assertEqual(ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id)), result)
    self.assertEqual([event for event, _ in self.events], ["engagement_created"])

  def test_a_draft_id_that_never_existed_does_not_replay_a_direct_engagement_with_the_same_uuid(self):
    _, tenant_id = self.active_tenant()
    request_id = str(uuid4())
    ok(self, legacy_plugin_engagement(self.plugin, self.actor, tenant_id, request_id, COMPLETE["display_name"],
                                      COMPLETE["valid_from"], COMPLETE["valid_until"], COMPLETE["context"],
                                      [pick(self.asset_in(tenant_id))]))
    refused(self, self.plugin.activate_engagement_draft(self.actor, "ted_" + request_id), 404, "not_found")

  def test_a_direct_engagement_with_a_drafts_uuid_neither_locks_nor_replays_that_draft(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    ok(self, legacy_plugin_engagement(self.plugin, self.actor, tenant_id, engagement_draft_id[4:], COMPLETE["display_name"],
                                      COMPLETE["valid_from"], COMPLETE["valid_until"], COMPLETE["context"],
                                      [pick(self.asset_in(tenant_id))]))
    ok(self, self.update_child(engagement_draft_id, {"display_name": "Still editable"}))
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 409, "conflict")
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    engagement, = self.engagement_rows()
    self.assertEqual(engagement["documents"], [])  # the direct engagement, not overwritten by the draft's

  def test_a_pack_uploader_must_hold_the_platform_role(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id, uploader={"account_id": "other-sta"})
    self.store.account("other-sta", memberships=[])
    writes = len(self.store.writes)
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 400, "document_invalid")
    self.assertEqual(len(self.store.writes), writes)
    self.assertEqual(self.engagement_rows(), [])
    # The generated pack's uploader too.
    other = self.ready_child(tenant_id, generated=False)
    self.write_generated(other, uploaded_by="nobody", ref="doc-generated-2")
    refused(self, self.plugin.activate_engagement_draft(self.actor, other), 400, "document_invalid")
    # Another Super-Tenant Admin than the uploaders activates.
    self.store.account("other-sta", memberships=[{"role": "super_tenant_admin", "tenant_id": None}])
    self.assertTrue(ok(self, self.plugin.activate_engagement_draft({"account_id": "other-sta"}, engagement_draft_id)))

  def test_a_signed_pack_bound_to_an_engagement_is_in_use(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    ref = self.stored_child(engagement_draft_id)["document"]["document"]["ref"]
    # Any engagement row naming the file counts, raw and under any tenant.
    self.store.data[(TENANCY_HKEY, '["engagement","deployment","tn_x","en_x"]')] = {"documents": [{"ref": ref}]}
    writes = len(self.store.writes)
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 409, "contract_in_use")
    self.assertEqual(len(self.store.writes), writes)

  def test_a_pack_that_does_not_verify_or_moved_is_refused(self):
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.ready_child(tenant_id)
    row = self.stored_child(engagement_draft_id)
    resolved = {"signed": row["document"]["document"], "generated": {key: row["document"]["generated"][key]
                                                                      for key in row["document"]["document"]}}
    # A ref changed between resolution and the locked step.
    ok(self, self.upload_pack(engagement_draft_id, SCHEDULE_PDF))
    writes = len(self.store.writes)
    result = self.plugin._call_tenant_administration("activate_engagement_draft", self.actor,
                                                     engagement_draft_id=engagement_draft_id, documents=resolved)
    refused(self, result, 409, "draft_changed")
    self.assertEqual(len(self.store.writes), writes)
    # A pack whose envelope names another draft, or whose bytes changed, does not verify.
    ref = self.stored_child(engagement_draft_id)["document"]["document"]["ref"]
    self.documents.envelopes[ref]["engagement_draft_id"] = "ted_" + str(uuid4())
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 400, "document_invalid")
    self.documents.envelopes[ref]["engagement_draft_id"] = engagement_draft_id
    generated_ref = self.stored_child(engagement_draft_id)["document"]["generated"]["ref"]
    self.documents.envelopes[generated_ref]["content_b64"] = base64.b64encode(PNG).decode("ascii")
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 400, "document_invalid")
    self.assertEqual(self.engagement_rows(), [])


class TestTenantDraftCascade(_EngagementDraftCase):
  def test_delete_tenant_draft_removes_the_children_their_files_then_its_own(self):
    # RM-112: a draft holding a signed document is kept, so every file here is an unsigned pack.
    parent = self.create()["draft_id"]
    ok(self, self.generate(parent))
    first, second = (self.child(parent)["engagement_draft_id"] for _ in range(2))
    self.generate_pack(first)
    self.generate_pack(second, raw=SCHEDULE_PDF)
    order = []
    delete = self.documents.delete

    def observed_delete(ref):
      order.append((ref, self.stored(parent) is not None, self.stored_child(first) is not None))
      delete(ref)
    self.documents.delete = observed_delete
    data = ok(self, self.plugin.delete_tenant_draft(self.actor, parent))
    self.assertEqual(data, {"draft_id": parent, "files_deleted": 3, "engagement_drafts_deleted": 2,
                            "assets_deleted": 0})
    # Children's files (the parent row still there), their rows, then the parent's own file and row.
    self.assertEqual(order[:2], [("doc-2", True, True), ("doc-3", True, False)])
    self.assertEqual(order[2][:2], ("doc-1", True))
    self.assertEqual(sorted(self.documents.deleted), ["doc-1", "doc-2", "doc-3"])
    for engagement_draft_id in (first, second):
      self.assertIsNone(self.stored_child(engagement_draft_id))
    self.assertIsNone(self.stored(parent))
    self.assertEqual(self.events[-1], ("tenant_draft_deleted", {
      "draft_id": parent, "actor": "creator", "files_deleted": 3, "engagement_drafts_deleted": 2,
      "assets_deleted": 0}))

  def test_a_child_created_meanwhile_is_a_conflict_and_a_failed_child_file_keeps_everything(self):
    parent = self.create()["draft_id"]
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    self.generate_pack(engagement_draft_id)
    service = self.plugin._execution_service()
    refused(self, service.finish_tenant_draft_delete(self.actor, parent, []), 409, "conflict")
    self.documents.fail_delete = {"doc-1"}
    refused(self, self.plugin.delete_tenant_draft(self.actor, parent), 503, "unavailable")
    self.assertIsNotNone(self.stored(parent))
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    self.documents.fail_delete = set()
    self.assertEqual(ok(self, self.plugin.delete_tenant_draft(self.actor, parent))["engagement_drafts_deleted"], 1)

  def test_a_child_deleted_meanwhile_does_not_stop_the_cascade(self):
    parent = self.create()["draft_id"]
    ok(self, self.generate(parent))
    engagement_draft_id = self.child(parent)["engagement_draft_id"]
    self.generate_pack(engagement_draft_id)
    call = self.plugin._call_tenant_administration

    def racing(operation, actor, **kwargs):
      if operation == "finish_engagement_draft_delete":
        # Another call removed the child between the file deletes and its row delete.
        self.repo.delete("engagement_draft", kwargs["engagement_draft_id"])
      return call(operation, actor, **kwargs)
    self.plugin._call_tenant_administration = racing
    data = ok(self, self.plugin.delete_tenant_draft(self.actor, parent))
    self.assertEqual(data, {"draft_id": parent, "files_deleted": 2, "engagement_drafts_deleted": 1,
                            "assets_deleted": 0})
    self.assertIsNone(self.stored(parent))
    self.assertIsNone(self.stored_child(engagement_draft_id))

  def test_close_re_homes_the_children_and_a_crash_between_the_two_is_finished_by_the_next_call(self):
    draft_id, request_id = self.ready(), str(uuid4())
    children = [self.child(draft_id, "Pack %d" % index)["engagement_draft_id"] for index in range(2)]
    ok(self, self.activate(draft_id, request_id))
    tenant_id = self.finish(draft_id, request_id)
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "tenant_draft":
        raise TenantStoreError("crash between the re-home and the row delete")
      return real_delete(store, kind, *ids)
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.plugin.close_tenant_draft(self.actor, draft_id), 503, "unavailable")
    for engagement_draft_id in children:
      self.assertEqual(self.stored_child(engagement_draft_id)["parent"], {"tenant_id": tenant_id})
    self.assertIsNotNone(self.stored(draft_id))
    closed = ok(self, self.plugin.close_tenant_draft({"account_id": "other-sta"}, draft_id))
    self.assertEqual(closed, {"draft_id": draft_id, "tenant_id": tenant_id})
    self.assertIsNone(self.stored(draft_id))
    self.assertEqual(self.documents.deleted, [])
    listed = ok(self, self.plugin.list_engagement_drafts(self.actor, tenant_id))
    self.assertEqual({row["engagement_draft_id"] for row in listed}, set(children))
    self.assertTrue(all(row["parent"] == {"tenant_id": tenant_id} for row in listed))
    self.assertEqual(ok(self, self.plugin.list_engagement_drafts(self.actor, draft_id)), [])
    # The Navigator then activates the signed children under the tenant.
    self.fill(children[0])
    ok(self, self.upload_pack(children[0]))
    activated = ok(self, self.plugin.activate_engagement_draft(self.actor, children[0]))
    self.assertEqual(activated["engagementId"], "en_" + children[0][4:])
    self.assertEqual(self.engagement_rows()[0]["tenant_id"], tenant_id)
    self.assertEqual([row["engagement_draft_id"] for row in ok(self, self.plugin.list_engagement_drafts(self.actor, tenant_id))],
                     [children[1]])

  def test_a_tenant_deleted_with_children_leaves_them_behind(self):
    draft_id, tenant_id = self.active_tenant()
    ok(self, self.plugin.close_tenant_draft(self.actor, draft_id))
    engagement_draft_id = self.child(tenant_id)["engagement_draft_id"]
    self.fill(engagement_draft_id)  # picks an asset: deleting the tenant deletes its library
    self.plugin.cfg_instance_id = "jobs"
    self.store.account("acme.admin", memberships=[])
    self.assertTrue(ok(self, self.plugin.delete_tenant(self.actor, tenant_id))["deleted"])
    # No cascade from `delete_tenant` (accepted): the row stays for data maintenance, and activation
    # finds no tenant.
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    ok(self, self.upload_pack(engagement_draft_id))
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id), 404, "not_found")


NOTES_PDF = b"%PDF-1.7\n%fixture scope notes\n%%EOF\n"


class TestEngagementReplacement(_EngagementDraftCase):
  """RM-248 phase 3: an engagement is replaced through an engagement draft that `supersedes` it."""

  def setUp(self):
    super().setUp()
    _, self.tenant_id = self.active_tenant()
    refs = [legacy_document(self.plugin, self.actor, self.tenant_id, "doc.pdf", base64.b64encode(raw).decode("ascii"),
                            kind, title, comment)
            for raw, kind, title, comment in ((PACK_PDF, "agreement", "Signed", ""),
                                              (SCHEDULE_PDF, "third_party_consent", "Hosting consent", "ticket 42"),
                                              (NOTES_PDF, "other", "Scope notes", ""))]
    self.old_id = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Q4 external", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], [pick(self.asset_in(self.tenant_id))], refs))["engagementId"]
    self.old = self.repo.get("engagement", self.tenant_id, self.old_id)

  def replacement(self, sign=True):
    engagement_draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Q4 replaced", supersedes=self.old_id))["engagement_draft_id"]
    if sign:
      self.fill(engagement_draft_id)
      ok(self, self.upload_pack(engagement_draft_id))
    return engagement_draft_id

  def read(self, engagement_id):
    return ok(self, self.plugin.get_engagement(self.actor, self.tenant_id, engagement_id))["engagement"]

  def engagement(self, engagement_id):
    return self.repo.get("engagement", self.tenant_id, engagement_id)

  def active_ids(self):
    return sorted(row["engagement_id"] for row in self.engagement_rows() if row["active"])

  def test_the_list_row_names_the_engagement_a_draft_replaces(self):
    engagement_draft_id = self.replacement(sign=False)
    rows = {row["engagement_draft_id"]: row for row in ok(self, self.plugin.list_engagement_drafts(self.actor, self.tenant_id))}
    self.assertEqual(rows[engagement_draft_id]["supersedes"], self.old_id)

  def test_the_draft_carries_the_asset_copies_and_documents_and_keeps_them_after_an_archive(self):
    engagement_draft_id = self.replacement(sign=False)
    draft = ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual((draft["supersedes"], draft["assets"]), (self.old_id, self.old["assets"]))
    self.assertEqual(draft["carried_documents"], self.old["documents"][1:])
    asset_id = self.asset_in(self.tenant_id)
    ok(self, self.plugin.update_tenant_asset(self.actor, asset_id, {"display_name": "Renamed"}))
    ok(self, self.plugin.archive_tenant_asset(self.actor, asset_id, True))
    # A save that names the held asset keeps the copy; the archived library row is not read.
    self.fill(engagement_draft_id)
    ok(self, self.upload_pack(engagement_draft_id))
    pack = self.stored_child(engagement_draft_id)["document"]["document"]["ref"]
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    new = self.engagement("en_" + engagement_draft_id[4:])
    self.assertEqual((new["assets"], new["supersedes"]), (self.old["assets"], self.old_id))
    labels = lambda doc: (doc["kind"], doc["ref"], doc["title"], doc["comment"])
    self.assertEqual([labels(doc) for doc in new["documents"]],
                     [("agreement", pack, "Engagement pack", "")] + [labels(doc) for doc in self.old["documents"][1:]])
    self.assertEqual([doc["document_id"] for doc in new["documents"]], ["ed_1", "ed_2", "ed_3"])

  def test_the_old_generated_pack_is_not_carried(self):
    # A replacement activated with a generated pack holds that pack beside the carried documents.
    first = self.replacement(sign=False)
    self.fill(first)
    self.generate_pack(first)
    ok(self, self.upload_pack(first))
    ok(self, self.plugin.activate_engagement_draft(self.actor, first))
    first_id = "en_" + first[4:]
    titles = [doc["title"] for doc in self.engagement(first_id)["documents"]]
    self.assertIn("Generated engagement pack (unsigned)", titles)
    draft = ok(self, self.plugin.create_engagement_draft(self.actor, self.tenant_id, str(uuid4()), "Again",
                                                         supersedes=first_id))
    self.assertEqual([(doc["kind"], doc["title"]) for doc in draft["carried_documents"]],
                     [("third_party_consent", "Hosting consent"), ("other", "Scope notes")])

  def test_an_operator_file_titled_like_the_generated_pack_is_carried(self):
    from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_hash
    # Titles are reserved on upload now, so the look-alike is a stored legacy engagement: no signed pack names
    # its hash as a baseline, so the file is the operator's and is carried.
    request_id = str(uuid4())
    legacy = "en_" + request_id
    documents = [dict(doc, title="Generated engagement pack (unsigned)") if doc["kind"] == "other" else dict(doc)
                 for doc in self.old["documents"]]
    row = {**{key: value for key, value in self.old.items() if key not in ("schemaVersion", "namespace", "kind", "ids")},
           "engagement_id": legacy, "request_id": request_id, "documents": documents}
    self.repo.put("engagement", self.tenant_id, legacy, record={**row, "engagement_hash": engagement_hash(row)})
    draft = ok(self, self.plugin.create_engagement_draft(self.actor, self.tenant_id, str(uuid4()), "Again",
                                                         supersedes=legacy))
    self.assertEqual([(doc["kind"], doc["title"]) for doc in draft["carried_documents"]],
                     [("third_party_consent", "Hosting consent"), ("other", "Generated engagement pack (unsigned)")])

  def test_carried_documents_can_be_removed_before_signing_and_their_files_stay(self):
    engagement_draft_id = self.replacement(sign=False)
    draft = ok(self, self.update_child(engagement_draft_id, {"carried_documents": ["ed_3"]}))
    self.assertEqual([doc["document_id"] for doc in draft["carried_documents"]], ["ed_3"])
    # Only a removal: an id the draft does not hold, or a duplicate, is refused.
    for kept in (["ed_2"], ["ed_3", "ed_3"], ["ed_1"], "ed_3"):
      with self.subTest(kept=kept):
        refused(self, self.update_child(engagement_draft_id, {"carried_documents": kept}), 400, "invalid_request")
    self.fill(engagement_draft_id)
    ok(self, self.upload_pack(engagement_draft_id))
    # Only before signing: the signed pack covers what the draft held when it was signed.
    refused(self, self.update_child(engagement_draft_id, {"carried_documents": []}), 409, "already_signed")
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual([doc["kind"] for doc in self.engagement("en_" + engagement_draft_id[4:])["documents"]],
                     ["agreement", "other"])
    self.assertEqual(self.documents.deleted, [])

  def test_a_replacement_keeps_each_assets_scope_and_never_widens_it(self):
    # RM-251, RM-277: the Replace path, which an amendment copy takes too (both are `supersedes` drafts).
    net, web = self.asset_in(self.tenant_id), self.asset_in(self.tenant_id, WEBAPP)
    scoped = [dict(pick(net), authorized_ports=[[1, 1024]], authorized_tests=["web_discovery"]),
              dict(pick(web), authorized_tests=["graybox_injection"])]
    restricted = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Restricted", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], scoped, []))["engagementId"]
    engagement_draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Replaced", supersedes=restricted))["engagement_draft_id"]
    shown = lambda draft: [(entry["authorized_ports"] if "authorized_ports" in entry else None, entry["authorized_tests"])
                           for entry in draft["assets"]]
    draft = ok(self, self.plugin.get_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual(shown(draft), [([[1, 1024]], ["web_discovery"]), (None, ["graybox_injection"])])
    self.assertNotIn("authorized_ports", draft)
    # An asset added in the copy starts at "all"; the others are sent with the scope the draft shows.
    model = self.asset_in(self.tenant_id, MODEL)
    ok(self, self.update_child(engagement_draft_id, {**COMPLETE, "assets": [
      dict(scoped[0]), dict(scoped[1]), pick(model)]}))
    ok(self, self.upload_pack(engagement_draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    new = self.engagement("en_" + engagement_draft_id[4:])
    self.assertEqual([scope_of(entry) for entry in new["assets"]],
                     [([[1, 1024]], ["web_discovery"]), ("all", ["graybox_injection"]), ("all", "all")])
    # The same plain replacement of an engagement with no scope keys (`/4`) starts at "all".
    legacy = self.engagement(self.old_id)
    plain = ok(self, self.plugin.get_engagement_draft(self.actor, self.replacement(sign=False)))
    self.assertEqual([scope_of(entry) for entry in plain["assets"]], [("all", "all")] * len(legacy["assets"]))

  def test_an_rm251_draft_reads_with_its_scope_derived_per_asset_and_never_widens(self):
    parent = self.tenant_id
    draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(draft_id, assets=[pick(self.asset_in(parent)), pick(self.asset_in(parent, WEBAPP))])
    row = self.stored_child(draft_id)
    # RM-300: an RM-251 row predates `allow_unauthenticated` too, so the copy drops the write-time default.
    row["assets"] = [{key: value for key, value in entry.items() if not key.startswith("authorized_") and key != "allow_unauthenticated"}
                     for entry in row["assets"]]
    row.update(authorized_ports=[[1, 1024]], authorized_tests=["web_discovery"])
    self.repo.put("engagement_draft", draft_id, record=row)
    read = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertNotIn("authorized_ports", read)
    self.assertEqual([scope_of(entry) for entry in read["assets"]], [([[1, 1024]], ["web_discovery"]), ("all", [])])
    # Nothing authorized for the webapp asset: not complete until its scope is set.
    self.assertEqual(read["completeness"]["reasons"], {"assets": "authorized_tests_invalid"})
    self.assertEqual(self.stored_child(draft_id)["assets"], read["assets"])
    # Any write stores the per-asset form; a held asset re-sent without keys keeps its derived scope.
    fixed = ok(self, self.update_child(draft_id, {"assets": [pick(self.asset_in(parent)), dict(
      pick(self.asset_in(parent, WEBAPP)), authorized_tests=["graybox_injection"])]}))
    self.assertEqual([scope_of(entry) for entry in fixed["assets"]],
                     [([[1, 1024]], ["web_discovery"]), ("all", ["graybox_injection"])])
    self.assertNotIn("authorized_ports", self.stored_child(draft_id))
    # A stale list-form `pack_scope` of 2.10.810 stays stale.
    self.generate_pack(draft_id, snapshot=self.pack_snapshot(
      draft_id, assets=[{"assetId": self.asset_in(parent), "authorizedPorts": [[1, 1024]], "authorizedTests": ["web_discovery"]},
                        {"assetId": self.asset_in(parent, WEBAPP), "authorizedTests": ["graybox_injection"]}]))
    row = self.stored_child(draft_id)
    row["pack_scope"] = ["all", "all"]
    self.repo.put("engagement_draft", draft_id, record=row)
    self.assertIn("item:engagement_pack_stale", ok(
      self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]["missing"])

  def test_a_held_asset_sent_without_scope_keeps_its_scope_and_only_an_explicit_all_resets_it(self):
    net, web = self.asset_in(self.tenant_id), self.asset_in(self.tenant_id, WEBAPP)
    restricted = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Restricted", COMPLETE["valid_from"], COMPLETE["valid_until"],
      COMPLETE["context"], [dict(pick(net), authorized_ports=[[1, 1024]])], []))["engagementId"]
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Replaced", supersedes=restricted))["engagement_draft_id"]
    kept = ok(self, self.update_child(draft_id, {"assets": [pick(net), pick(web)]}))
    self.assertEqual([scope_of(entry) for entry in kept["assets"]], [([[1, 1024]], "all"), ("all", "all")])
    reset = ok(self, self.update_child(draft_id, {"assets": [dict(pick(net), authorized_ports="all"), pick(web)]}))
    self.assertEqual([scope_of(entry) for entry in reset["assets"]], [("all", "all")] * 2)

  def test_the_scope_is_per_asset_default_all_checked_when_written_and_complete_only_if_valid(self):
    parent = self.tenant_id
    draft = self.child(parent)
    self.assertNotIn("authorized_ports", draft)
    draft_id = draft["engagement_draft_id"]
    filled = self.fill(draft_id)
    self.assertEqual([scope_of(entry) for entry in filled["assets"]], [("all", "all")])
    # A row written before the scope has entries without keys: it reads "all" and stays complete.
    row = self.stored_child(draft_id)
    for entry in row["assets"]:
      entry.pop("authorized_ports"), entry.pop("authorized_tests")
    self.repo.put("engagement_draft", draft_id, record=row)
    read = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertEqual(read["completeness"]["missing"], ["item:engagement_pack"])
    net = pick(self.asset_in(parent))
    edited = ok(self, self.update_child(draft_id, {"assets": [dict(net, authorized_ports=[[20, 30], [1, 25]])]}))
    self.assertEqual(scope_of(edited["assets"][0]), ([[1, 30]], "all"))
    for scope, code in (({"authorized_ports": []}, "authorized_ports_invalid"),
                        ({"authorized_tests": []}, "authorized_tests_invalid"),
                        ({"authorized_tests": ["graybox_injection"]}, "authorized_tests_unknown")):
      refused(self, self.update_child(draft_id, {"assets": [dict(net, **scope)]}), 400, code)
    self.assertEqual(self.stored_child(draft_id)["assets"], edited["assets"])
    # A scope the kind no longer knows (the catalogue changed) shows in completeness.
    row = self.stored_child(draft_id)
    row["assets"][0]["authorized_tests"] = ["retired_test_id"]
    self.repo.put("engagement_draft", draft_id, record=row)
    other = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertEqual(other["completeness"]["reasons"], {"assets": "authorized_tests_unknown"})

  def test_the_pack_prints_the_scope_and_a_later_scope_change_makes_it_stale(self):
    # RM-251, RM-277, as RM-252's nodes: the snapshot's scope by asset must be the draft's, and the pack is stale once it moves.
    parent = self.tenant_id
    draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(draft_id)
    net = self.asset_in(parent)
    narrowed = [{"assetId": net, "authorizedPorts": [[1, 80]]}]
    stale = lambda: "item:engagement_pack_stale" in ok(
      self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]["missing"]
    for printed in (narrowed, [{"assetId": net, "authorizedTests": ["web_discovery"]}],
                    [{"assetId": "ta_" + str(uuid4())}], [], None):
      refused(self, self.generate_pack_raw(draft_id, self.pack_snapshot(draft_id, assets=printed)), 409, "draft_changed")
    self.assertIsNone(self.stored_child(draft_id)["document"]["generated"])
    # The authorization refuses on its own, before any file is stored.
    ask = lambda **extra: self.plugin._call_tenant_administration(
      "authorize_generated_document", self.actor, draft_id=None, engagement_draft_id=draft_id,
      document_kind="engagement_pack", snapshot=self.pack_snapshot(draft_id, **extra), generated_at=GENERATED_AT,
      tenant_id=None, contract_id=None)
    refused(self, ask(assets=narrowed), 409, "draft_changed")
    self.assertEqual(ok(self, ask())["scope"], {net: ["all", "all"]})
    # The scope moves between the authorization and the attach: refused under the lock, nothing written.
    from extensions.business.cybersec.red_mesh.tenancy.administration import TenantAdministrationService
    real = TenantAdministrationService._pack_snapshot

    def moved(service, row, snapshot):
      answer = real(service, row, snapshot)
      changed = self.stored_child(draft_id)
      changed["assets"][0]["authorized_ports"] = [[1, 80]]
      self.repo.put("engagement_draft", draft_id, record=changed)
      return answer
    with patch.object(TenantAdministrationService, "_pack_snapshot", autospec=True, side_effect=moved):
      refused(self, self.generate_pack_raw(draft_id, self.pack_snapshot(draft_id)), 409, "draft_changed")
    self.assertIsNone(self.stored_child(draft_id)["document"]["generated"])
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(net), authorized_ports="all")]}))
    self.generate_pack(draft_id)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {net: ["all", "all"]})
    self.assertFalse(stale())
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(net), authorized_ports=[[1, 80]])]}))
    self.assertTrue(stale())
    self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, assets=narrowed))
    self.assertFalse(stale())
    # A pack stored before the scope has no `pack_scope` and printed "all": stale only once a restriction is set.
    row = self.stored_child(draft_id)
    del row["pack_scope"]
    row["assets"][0]["authorized_ports"] = "all"
    self.repo.put("engagement_draft", draft_id, record=row)
    self.assertFalse(stale())
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(net), authorized_tests=["web_discovery"])]}))
    self.assertTrue(stale())
    # A pack from before RM-252 stores no contract, nodes or scope: a restricted scope still makes it stale.
    row = self.stored_child(draft_id)
    for key in ("pack_scope", "pack_contract_id", "pack_nodes"):
      row.pop(key, None)
    self.repo.put("engagement_draft", draft_id, record=row)
    self.assertTrue(stale())

  def test_a_draft_names_credential_attempts_on_a_new_asset_and_keeps_a_held_value_unless_it_is_reset(self):
    # RM-281.
    parent = self.tenant_id
    web = self.asset_in(parent, WEBAPP)
    held = ok(self, self.update_child(self.child(parent)["engagement_draft_id"], {"assets": [
      dict(pick(self.asset_in(parent)), credential_attempts="auth_only")]}))
    draft_id = held["engagement_draft_id"]
    self.assertEqual([entry.get("credential_attempts") for entry in held["assets"]], ["auth_only"])
    # A new asset must name it (the held one need not); a model asset must not.
    refused(self, self.update_child(draft_id, {"assets": [{"asset_id": self.asset_in(parent)}, {"asset_id": web}]}),
            400, "credential_attempts_required")
    refused(self, self.update_child(draft_id, {"assets": [
      {"asset_id": self.asset_in(parent)}, dict(pick(self.asset_in(parent, MODEL)), credential_attempts="allowed")]}),
            400, "credential_attempts_invalid")
    kept = ok(self, self.update_child(draft_id, {"assets": [
      {"asset_id": self.asset_in(parent)}, {"asset_id": web, "credential_attempts": "allowed"},
      {"asset_id": self.asset_in(parent, MODEL)}]}))
    self.assertEqual([entry.get("credential_attempts") for entry in kept["assets"]], ["auth_only", None, None])
    # An explicit `allowed` resets a held `auth_only`; the stored form drops it.
    reset = ok(self, self.update_child(draft_id, {"assets": [pick(self.asset_in(parent))]}))
    self.assertNotIn("credential_attempts", reset["assets"][0])

  def test_a_draft_with_an_allowed_asset_and_a_replace_copy_of_a_row_without_the_key_activate_and_print_allowed(self):
    # RM-281: the Replace copy keeps the old row as it is (no key) and the activation never asks for one.
    draft_id = self.replacement(sign=False)
    copy = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertNotIn("credential_attempts", copy["assets"][0])
    self.fill(draft_id, assets=[{"asset_id": self.asset_in(self.tenant_id)}])
    self.generate_pack(draft_id)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {self.asset_in(self.tenant_id): ["all", "all"]})
    self.assertNotIn("item:engagement_pack_stale", ok(
      self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]["missing"])
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    self.assertNotIn("credential_attempts", self.engagement("en_" + draft_id[4:])["assets"][0])
    # A Replace copy of a row that holds `auth_only` keeps it, and the activation stores it.
    keyed = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Keyed", COMPLETE["valid_from"], COMPLETE["valid_until"], COMPLETE["context"],
      [dict(pick(self.asset_in(self.tenant_id, WEBAPP)), credential_attempts="auth_only")], []))["engagementId"]
    again = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Keyed again", supersedes=keyed))["engagement_draft_id"]
    self.assertEqual(ok(self, self.plugin.get_engagement_draft(self.actor, again))["assets"][0]["credential_attempts"], "auth_only")
    self.fill(again, assets=[{"asset_id": self.asset_in(self.tenant_id, WEBAPP)}])
    ok(self, self.upload_pack(again))
    ok(self, self.plugin.activate_engagement_draft(self.actor, again))
    self.assertEqual(self.engagement("en_" + again[4:])["assets"][0]["credential_attempts"], "auth_only")

  def test_rm300_a_replace_copy_of_a_webapp_row_without_allow_unauthenticated_keeps_it_absent(self):
    # RM-300: the write-time default reaches a newly picked asset only; a re-issue keeps the held entry as it is.
    web = self.asset_in(self.tenant_id, WEBAPP)
    old = ok(self, legacy_plugin_engagement(
      self.plugin, self.actor, self.tenant_id, str(uuid4()), "Unmarked", COMPLETE["valid_from"], COMPLETE["valid_until"], COMPLETE["context"],
      [dict(pick(web), allow_unauthenticated=False)], []))["engagementId"]
    self.assertNotIn("allow_unauthenticated", self.engagement(old)["assets"][0])
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, self.tenant_id, str(uuid4()), "Unmarked again", supersedes=old))["engagement_draft_id"]
    self.assertNotIn("allow_unauthenticated", ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))["assets"][0])
    self.fill(draft_id, assets=[{"asset_id": web}])
    self.assertNotIn("allow_unauthenticated", self.stored_child(draft_id)["assets"][0])
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    self.assertNotIn("allow_unauthenticated", self.engagement("en_" + draft_id[4:])["assets"][0])

  def test_rm300_a_webapp_newly_picked_in_a_draft_allows_unauthenticated_through_the_pack_and_activation(self):
    # RM-300: the write-time default reaches a draft pick too; an explicit false on the pick stores nothing.
    web = self.asset_in(self.tenant_id, WEBAPP)
    opted_out = self.child(self.tenant_id)["engagement_draft_id"]
    self.fill(opted_out, assets=[dict(pick(web), allow_unauthenticated=False)])
    self.assertNotIn("allow_unauthenticated", self.stored_child(opted_out)["assets"][0])
    draft_id = self.child(self.tenant_id)["engagement_draft_id"]
    self.fill(draft_id, assets=[pick(web)])
    self.assertIs(self.stored_child(draft_id)["assets"][0]["allow_unauthenticated"], True)
    # The pack must print `allowUnauthenticated: true`; one that prints false is `draft_changed`.
    refused(self, self.generate_pack_raw(draft_id, self.pack_snapshot(draft_id, assets=[
      {"assetId": web, "credentialAttempts": "allowed", "allowUnauthenticated": False}])), 409, "draft_changed")
    snapshot = self.pack_snapshot(draft_id)
    self.assertIn('"allowUnauthenticated":true', snapshot.replace(" ", ""))
    self.generate_pack(draft_id, snapshot=snapshot)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {web: ["all", "all", {"allow_unauthenticated": True}]})
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    self.assertIs(self.engagement("en_" + draft_id[4:])["assets"][0]["allow_unauthenticated"], True)

  def test_the_pack_scope_carries_the_key_as_a_third_element_and_a_pack_from_before_it_stays_valid(self):
    # RM-281: `[ports, tests]` stays the shape for an asset without a non-default key.
    parent = self.tenant_id
    draft_id = self.child(parent)["engagement_draft_id"]
    net = self.asset_in(parent)
    self.fill(draft_id, assets=[pick(net)])
    stale = lambda: "item:engagement_pack_stale" in ok(
      self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]["missing"]
    # A pack generated at 448b9fe: scope `[ports, tests]`, no key printed.
    self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, assets=[{"assetId": net}]))
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {net: ["all", "all"]})
    self.assertFalse(stale())
    # A printed `allowed` reads as absent, and a changed key makes the pack stale.
    self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, assets=[{"assetId": net, "credentialAttempts": "allowed"}]))
    self.assertFalse(stale())
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(net), credential_attempts="auth_only")]}))
    self.assertTrue(stale())
    # An `auth_only` asset whose pack omits the key, or prints another, is `draft_changed`.
    for printed in ({"assetId": net}, {"assetId": net, "credentialAttempts": "allowed"}):
      refused(self, self.generate_pack_raw(draft_id, self.pack_snapshot(draft_id, assets=[printed])), 409, "draft_changed")
    self.generate_pack(draft_id)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {net: ["all", "all", {"credential_attempts": "auth_only"}]})
    self.assertFalse(stale())

  def test_the_pack_scope_holds_allow_unauthenticated_beside_the_other_key_and_a_pack_at_the_phase_1_version_is_not_stale(self):
    # RM-281 Phase 2: the key joins the third element only when true; a webapp pack that prints false reads as absent.
    parent = self.tenant_id
    draft_id = self.child(parent)["engagement_draft_id"]
    web = self.asset_in(parent, WEBAPP)
    self.fill(draft_id, assets=[dict(pick(web), allow_unauthenticated=False)])  # RM-300: opt out of the default
    stale = lambda: "item:engagement_pack_stale" in ok(
      self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]["missing"]
    # A pack from Phase 1 prints no `allowUnauthenticated`; one from this phase prints false.
    for printed in ({"assetId": web, "credentialAttempts": "allowed"},
                    {"assetId": web, "credentialAttempts": "allowed", "allowUnauthenticated": False}):
      self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, assets=[printed]))
      self.assertEqual(self.stored_child(draft_id)["pack_scope"], {web: ["all", "all"]})
      self.assertFalse(stale())
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(web), allow_unauthenticated=True)]}))
    self.assertTrue(stale())
    refused(self, self.generate_pack_raw(draft_id, self.pack_snapshot(draft_id, assets=[
      {"assetId": web, "credentialAttempts": "allowed"}])), 409, "draft_changed")
    self.generate_pack(draft_id)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"], {web: ["all", "all", {"allow_unauthenticated": True}]})
    self.assertFalse(stale())
    # A held `true` stays when the request does not name it, and `false` clears it.
    held = ok(self, self.update_child(draft_id, {"assets": [{"asset_id": web}]}))
    self.assertIs(held["assets"][0]["allow_unauthenticated"], True)
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(web), allow_unauthenticated=False)]}))
    self.assertNotIn("allow_unauthenticated", self.stored_child(draft_id)["assets"][0])
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(web), allow_unauthenticated=True)]}))
    ok(self, self.update_child(draft_id, {"assets": [dict(pick(web), credential_attempts="auth_only")]}))
    self.generate_pack(draft_id)
    self.assertEqual(self.stored_child(draft_id)["pack_scope"],
                     {web: ["all", "all", {"credential_attempts": "auth_only", "allow_unauthenticated": True}]})
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    self.assertIs(self.engagement("en_" + draft_id[4:])["assets"][0]["allow_unauthenticated"], True)

  def test_a_draft_refuses_allow_unauthenticated_on_a_network_or_model_asset(self):
    # RM-281 Phase 2.
    parent = self.tenant_id
    draft_id = self.child(parent)["engagement_draft_id"]
    for kind in (NETWORK, MODEL):
      refused(self, self.update_child(draft_id, {"assets": [
        dict(pick(self.asset_in(parent, kind)), allow_unauthenticated=True)]}), 400, "allow_unauthenticated_invalid")

  def test_a_draft_with_a_pack_generated_or_signed_at_448b9fe_is_not_stale_and_activates(self):
    # RM-281: the old pack scope (`[ports, tests]`, no key) is what an unchanged `allowed` asset prints.
    for signed in (False, True):
      with self.subTest(signed=signed):
        parent = self.tenant_id
        draft_id = self.child(parent)["engagement_draft_id"]
        net = self.asset_in(parent)
        self.fill(draft_id, assets=[pick(net)])
        self.generate_pack(draft_id, snapshot=self.pack_snapshot(draft_id, assets=[{"assetId": net}]))
        if signed:
          ok(self, self.upload_pack(draft_id))
        completeness = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))["completeness"]
        self.assertNotIn("item:engagement_pack_stale", completeness["missing"])
        # A generated pack still needs the signed copy; a signed one is complete.
        self.assertEqual(completeness["complete"], signed)
        if not signed:
          ok(self, self.upload_pack(draft_id))
        ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
        self.assertNotIn("credential_attempts", self.engagement("en_" + draft_id[4:])["assets"][0])

  def test_a_replacement_whose_documents_would_exceed_the_limit_is_refused_at_create(self):
    from extensions.business.cybersec.red_mesh.tenancy import administration
    writes = len(self.store.writes)
    # Two carried documents and up to two packs do not fit under a limit of three.
    with patch.object(administration, "MAX_ENGAGEMENT_DOCUMENTS", 3):
      refused(self, self.plugin.create_engagement_draft(self.actor, self.tenant_id, str(uuid4()), "X",
                                                        supersedes=self.old_id), 409, "document_limit")
    self.assertEqual(len(self.store.writes), writes)

  def test_without_revoke_the_old_engagement_stays_active_and_links_its_replacement(self):
    engagement_draft_id = self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    self.events.clear()
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    old, new = self.read(self.old_id), self.read(new_id)
    self.assertEqual((old["active"], old["supersededBy"], old["engagementHash"]),
                     (True, new_id, self.old["engagement_hash"]))
    self.assertEqual((new["supersedes"], new["supersededBy"]), (self.old_id, None))
    self.assertEqual([event for event, _ in self.events], ["engagement_created"])

  def test_with_revoke_the_old_engagement_is_revoked_in_the_same_call_and_audited(self):
    ok(self, self.plugin.suspend_engagement(self.actor, self.tenant_id, self.old_id, "hold"))
    engagement_draft_id = self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded="yes"),
            400, "invalid_request")
    self.events.clear()
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True))
    old = self.read(self.old_id)
    self.assertEqual((old["active"], old["status"], old["suspended"], old["supersededBy"], old["revokeReason"],
                      old["revokedBy"]), (False, "revoked", False, new_id, "Replaced by " + new_id, "creator"))
    self.assertIs(self.engagement(new_id)["revoke_superseded"], True)
    self.assertEqual([(event, details["engagement_id"], details.get("reason")) for event, details in self.events],
                     [("engagement_created", new_id, None), ("engagement_revoked", self.old_id, "Replaced by " + new_id)])

  def test_revoke_needs_the_revoke_permission_and_a_draft_that_supersedes(self):
    from extensions.business.cybersec.red_mesh.tenancy import policy
    engagement_draft_id = self.replacement()
    writes = len(self.store.writes)
    without = policy._ROLE_OPERATIONS["super_tenant_admin"] - {"engagements:revoke"}
    with patch.dict(policy._ROLE_OPERATIONS, {"super_tenant_admin": without}):
      refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True),
              403, "forbidden")
    self.assertEqual(len(self.store.writes), writes)
    plain = self.child(self.tenant_id)["engagement_draft_id"]
    self.fill(plain)
    ok(self, self.upload_pack(plain))
    refused(self, self.plugin.activate_engagement_draft(self.actor, plain, revoke_superseded=True), 400, "invalid_request")

  def test_an_activation_interrupted_after_the_new_row_ends_after_replay_with_one_active_engagement(self):
    engagement_draft_id, second = self.replacement(), self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    real_put = CstoreTenantAdministrationStore.put

    def put(store, kind, *ids, record):
      if kind == "engagement" and ids[-1] == self.old_id:
        raise TenantStoreError("crash between the new row and the revoke of the old one")
      return real_put(store, kind, *ids, record=record)
    self.events.clear()
    with patch.object(CstoreTenantAdministrationStore, "put", put):
      refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True),
              503, "unavailable")
    self.assertEqual(self.active_ids(), sorted([self.old_id, new_id]))
    self.assertIsNotNone(self.stored_child(engagement_draft_id))
    # The interrupted replacement already counts: another replacement of the old engagement is refused.
    refused(self, self.plugin.activate_engagement_draft(self.actor, second), 409, "engagement_superseded")
    # The replay finishes the missing steps, whoever calls and whatever it asks.
    result = ok(self, self.plugin.activate_engagement_draft({"account_id": "other-sta"}, engagement_draft_id))
    self.assertEqual(result, {"engagementId": new_id, "replayed": True})
    self.assertEqual(self.active_ids(), [new_id])
    self.assertEqual(self.read(self.old_id)["supersededBy"], new_id)
    self.assertIsNone(self.stored_child(engagement_draft_id))
    # The replay audits the revoke it wrote but not `engagement_created`: a known gap, kept as it is.
    self.assertEqual([(event, details["engagement_id"]) for event, details in self.events],
                     [("engagement_revoked", self.old_id)])

  def test_an_activation_takes_its_times_from_the_draft_row_so_every_writer_stamps_the_same(self):
    engagement_draft_id = self.replacement()
    stamped = self.stored_child(engagement_draft_id)["updated_at"]
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True))
    new = self.engagement("en_" + engagement_draft_id[4:])
    # the anchored times (activation, the revoke of the replaced one) come from stored rows, not a writer's clock
    self.assertEqual((new["created_at"], self.engagement(self.old_id)["revoked_at"]), (stamped, stamped))

  def test_a_crash_before_the_draft_delete_is_audited_by_the_call_that_crashed(self):
    engagement_draft_id = self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    real_delete = CstoreTenantAdministrationStore.delete

    def delete(store, kind, *ids):
      if kind == "engagement_draft":
        raise TenantStoreError("crash between the revoke of the old row and the draft delete")
      return real_delete(store, kind, *ids)
    self.events.clear()
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      refused(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True),
              503, "unavailable")
    audited = [(event, details["engagement_id"], details.get("reason")) for event, details in self.events]
    # The change is audited before the draft delete; the replay that finishes it audits nothing again.
    self.assertEqual((self.read(self.old_id)["active"], audited), (False, [
      ("engagement_created", new_id, None), ("engagement_revoked", self.old_id, "Replaced by " + new_id)]))
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    self.assertEqual([event for event, _ in self.events[len(audited):]], [])

  def test_a_revoke_that_lands_before_the_link_write_is_kept(self):
    engagement_draft_id = self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    real_get, real_put = CstoreTenantAdministrationStore.get, CstoreTenantAdministrationStore.put
    landed = []

    def get(store, kind, *ids):
      row = real_get(store, kind, *ids)
      # Once the new row exists, a manual revoke lands right after this read of the old row.
      if (kind == "engagement" and ids[-1] == self.old_id and not landed
          and real_get(store, "engagement", self.tenant_id, new_id) is not None):
        landed.append(True)
        real_put(store, kind, *ids, record={**row, "active": False, "revoked_by": "creator",
                                            "revoked_at": "2026-11-23T00:00:00+00:00", "revoke_reason": "manual"})
      return row
    with patch.object(CstoreTenantAdministrationStore, "get", get):
      ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    old = self.read(self.old_id)
    self.assertEqual((landed, old["active"], old["revokeReason"], old["supersededBy"]), ([True], False, "manual", new_id))

  def launch_gate(self):
    """The launch gate and its two readings of the old engagement: (binding taken now, launch, running, next pass)."""
    self.store.grant("acme.admin", self.tenant_id)
    # The fixture's contract starts after the engagement window; the term is test_contract_in_force.py's subject.
    term = patch("extensions.business.cybersec.red_mesh.tenancy.tenant_contracts.term_refusal", return_value=None)
    term.start()
    self.addCleanup(term.stop)
    service = self.service = self.plugin._execution_service()
    service.clock = lambda: datetime(2026, 10, 15, tzinfo=timezone.utc)
    admit = lambda: service.resolve_execution_admission(self.actor, self.tenant_id, self.old_id, "ea_1")
    binding = admit().build_binding("coordinator", ["Node-A"])

    def refusal(call):
      try:
        call()
      except AdministrationDenied as exc:
        return exc.status_code, exc.error, exc.details.get("replacedBy")
      return None
    return (lambda: refusal(admit), lambda: refusal(lambda: service.reauthorize_execution(binding)),
            lambda: refusal(lambda: service.reauthorize_execution(binding, new_pass=True)))

  def test_an_activated_replacement_refuses_new_launches_and_passes_but_not_the_running_one(self):
    launch, running, next_pass = self.launch_gate()
    ok(self, self.plugin.suspend_engagement(self.actor, self.tenant_id, self.old_id, "hold"))
    engagement_draft_id = self.replacement()
    new_id = "en_" + engagement_draft_id[4:]
    self.assertEqual((launch()[1], next_pass()[1]), ("engagement_suspended",) * 2)  # a draft replaces nothing
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id))
    replaced = (409, "engagement_replaced", new_id)
    self.assertEqual((launch(), running(), next_pass()), (replaced, None, replaced))
    preview = self.plugin.get_engagement_launch_nodes(self.actor, self.tenant_id, self.old_id)
    self.assertEqual((preview["status_code"], preview["error"], preview["replacedBy"]), replaced)
    self.assertIsNone(self.service.engagement_end_reason(self.tenant_id, self.old_id))  # not an end reason
    # A crash between the two writes, or a replacement made before RM-248: only the new row holds the link. An
    # unrelated malformed row changes nothing.
    old = {key: value for key, value in self.engagement(self.old_id).items() if key != "superseded_by"}
    self.repo.put("engagement", self.tenant_id, self.old_id, record=old)
    malformed = json.dumps(["engagement", "deployment", self.tenant_id, "en_x"], separators=(",", ":"))
    self.store.data[(TENANCY_HKEY, malformed)] = {"tenant_id": self.tenant_id}
    self.assertEqual((launch(), next_pass()), (replaced, replaced))

  def test_an_undecodable_engagement_row_of_another_tenant_changes_no_launch_answer(self):
    launch, _, next_pass = self.launch_gate()
    row = lambda tenant_id: (TENANCY_HKEY, json.dumps(["engagement", "deployment", tenant_id, "en_x"], separators=(",", ":")))
    self.store.data[row("tn_other")] = "{not json"
    self.assertEqual((launch(), next_pass()), (None, None))
    self.store.data[row(self.tenant_id)] = "{not json"  # the tenant's own row may be the replacement: fail closed
    refused(self, self.plugin.get_engagement_launch_nodes(self.actor, self.tenant_id, self.old_id), 503, "unavailable")

  def test_a_replacement_row_without_an_engagement_id_still_refuses_and_names_none(self):
    launch, running, next_pass = self.launch_gate()
    damaged = (TENANCY_HKEY, json.dumps(["engagement", "deployment", self.tenant_id, "en_x"], separators=(",", ":")))
    self.store.data[damaged] = {"tenant_id": self.tenant_id, "supersedes": self.old_id}
    replaced = (409, "engagement_replaced", None)
    self.assertEqual((launch(), running(), next_pass()), (replaced, None, replaced))
    self.assertNotIn("replacedBy", self.plugin.get_engagement_launch_nodes(self.actor, self.tenant_id, self.old_id))

  def test_an_engagement_launches_while_its_replacement_is_a_draft_and_revoked_with_it_names_the_replacement(self):
    launch, running, next_pass = self.launch_gate()
    engagement_draft_id = self.replacement()
    self.assertEqual((launch(), next_pass()), (None, None))
    ok(self, self.plugin.activate_engagement_draft(self.actor, engagement_draft_id, revoke_superseded=True))
    revoked = (400, "engagement_revoked", "en_" + engagement_draft_id[4:])
    self.assertEqual(launch(), revoked)
    preview = self.plugin.get_engagement_launch_nodes(self.actor, self.tenant_id, self.old_id)
    self.assertEqual((preview["status_code"], preview["error"], preview["replacedBy"]), revoked)
    self.assertIsNone(running())

  def test_a_revoked_engagement_without_a_readable_replacement_is_refused_as_revoked_and_names_none(self):
    launch, _, _ = self.launch_gate()
    ok(self, self.plugin.revoke_engagement(self.actor, self.tenant_id, self.old_id, "done"))
    self.assertEqual(launch(), (400, "engagement_revoked", None))
    self.assertNotIn("replacedBy", self.plugin.get_engagement_launch_nodes(self.actor, self.tenant_id, self.old_id))
    undecodable = json.dumps(["engagement", "deployment", self.tenant_id, "en_x"], separators=(",", ":"))
    self.store.data[(TENANCY_HKEY, undecodable)] = "{not json"
    self.assertEqual(launch(), (400, "engagement_revoked", None))

  def test_a_second_replacement_of_the_same_engagement_is_refused(self):
    first, second = self.replacement(), self.replacement()
    ok(self, self.plugin.activate_engagement_draft(self.actor, first))
    writes = len(self.store.writes)
    refused(self, self.plugin.activate_engagement_draft(self.actor, second), 409, "engagement_superseded")
    self.assertEqual(len(self.store.writes), writes)
    refused(self, self.plugin.create_engagement_draft(self.actor, self.tenant_id, str(uuid4()), "Again",
                                                      supersedes=self.old_id), 409, "engagement_superseded")

  def test_a_replacement_made_before_rm248_shows_on_the_read_of_the_old_engagement(self):
    # A legacy replacement row wrote only `supersedes`; the old row has no `superseded_by`.
    from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_hash
    request_id = str(uuid4())
    legacy = "en_" + request_id
    row = {**{key: value for key, value in self.old.items() if key not in ("schemaVersion", "namespace", "kind", "ids")},
           "engagement_id": legacy, "request_id": request_id, "supersedes": self.old_id}
    self.repo.put("engagement", self.tenant_id, legacy, record={**row, "engagement_hash": engagement_hash(row)})
    self.assertEqual(self.read(self.old_id)["supersededBy"], legacy)
    listed = ok(self, self.plugin.list_engagements(self.actor, self.tenant_id))["engagements"]
    self.assertEqual({item["engagementId"]: item["supersededBy"] for item in listed}, {self.old_id: legacy, legacy: None})

  def test_supersedes_names_an_engagement_of_the_parent_tenant(self):
    draft_parent = self.create()["draft_id"]
    # A real engagement row under another tenant.
    from extensions.business.cybersec.red_mesh.tenancy.engagements import engagement_hash
    request_id = str(uuid4())
    other_tenant, elsewhere = "tn_" + str(uuid4()), "en_" + request_id
    row = {**{key: value for key, value in self.old.items() if key not in ("schemaVersion", "namespace", "kind", "ids")},
           "tenant_id": other_tenant, "engagement_id": elsewhere, "request_id": request_id}
    self.repo.put("engagement", other_tenant, elsewhere, record={**row, "engagement_hash": engagement_hash(row)})
    self.assertIsNotNone(self.repo.get("engagement", other_tenant, elsewhere))
    for parent, supersedes in ((self.tenant_id, "en_" + str(uuid4())), (self.tenant_id, "bad"),
                               (draft_parent, self.old_id), (self.tenant_id, elsewhere)):
      with self.subTest(parent=parent, supersedes=supersedes):
        refused(self, self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "X", supersedes=supersedes),
                400, "supersedes_invalid")


class TestEngagementDraftIdsNeverResolve(_EngagementDraftCase):
  def test_an_engagement_draft_id_is_neither_a_tenant_nor_an_engagement_id(self):
    from extensions.business.cybersec.red_mesh.tenancy.administration import AdministrationDenied
    _, tenant_id = self.active_tenant()
    engagement_draft_id = self.child(tenant_id)["engagement_draft_id"]
    calls = {
      "tenant": lambda: self.plugin.get_tenant(self.actor, engagement_draft_id),
      "nodes": lambda: self.plugin.get_tenant_nodes(self.actor, engagement_draft_id),
      "node assignment": lambda: self.plugin.set_tenant_node_assignment(self.actor, engagement_draft_id, "0xai_node", True),
      "membership": lambda: self.plugin.authorize_tenant_membership(self.actor, engagement_draft_id, "acme.admin", "tenant_user"),
      "engagements": lambda: self.plugin.list_engagements(self.actor, engagement_draft_id),
      "engagement create": lambda: self.plugin.create_engagement(self.actor, engagement_draft_id, str(uuid4())),
      "tenant document": lambda: self.plugin.download_tenant_document(self.actor, engagement_draft_id, "contract"),
      "engagement": lambda: self.plugin.get_engagement(self.actor, tenant_id, engagement_draft_id),
      "revoke": lambda: self.plugin.revoke_engagement(self.actor, tenant_id, engagement_draft_id, "x"),
      "engagement document": lambda: self.plugin.download_engagement_document(self.actor, tenant_id, engagement_draft_id, "ed_1"),
      "tenant draft": lambda: self.plugin.get_tenant_draft(self.actor, engagement_draft_id),
    }
    for label, call in calls.items():
      with self.subTest(label):
        result = call()
        self.assertEqual(result["status_code"], 404 if label != "tenant draft" else 400, result)
    service = self.plugin._execution_service()
    with self.assertRaises(AdministrationDenied) as denied:
      service.resolve_execution_admission(self.actor, tenant_id, engagement_draft_id, "ea_1")
    self.assertEqual((denied.exception.status_code, denied.exception.error), (404, "not_found"))
    self.assertEqual(service.engagement_end_reason(tenant_id, engagement_draft_id), "engagement_not_found")


if __name__ == "__main__":
  unittest.main()
