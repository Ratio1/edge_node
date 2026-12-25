"""RM-339 phase 1: agreement anchors. The contract, the engagement, their signed documents and their
lifecycle are anchored by one pass that derives the events from committed rows: the request runs it before it
answers (a stop-all after its halt), and every node's process loop runs it for what an outage or a crash left. Real plugin
endpoints, administration service and CStore adapter, with the RM-337 outbox on the same in-memory store.

Transition matrix (new anchors per path; event / item codes, `p` parent, `d` document):

| path                                              | anchors                                              |
|---------------------------------------------------|------------------------------------------------------|
| activate_tenant, first contract                   | 1/1 c_1 (p); 1/3 and 1/4 for its two slots (d)       |
| create_engagement, direct                         | 1/2 (p); 1/7 other, 1/6 consent, 1/7 agreement (d)   |
| activate_engagement_draft (signed + generated)    | 1/2 (p, sent as the signed pack's SHA-256)           |
| activate_tenant_contract, amendment + one move    | 1/1 c_2 (p); 1/2 new engagement; 3/2 old (revoke)    |
| amendment refused (engagements_to_move)           | none                                                 |
| suspend, resume (x2), revoke, stop-all            | 4/2, 5/2, 4/2, 5/2, 3/2, 4/2: one each, depends_on   |
| supporting upload on a live parent / withdraw     | 2/7 (d); 6/7 (d) depends_on the upload               |
| supporting upload on a draft parent               | none until the parent activates, then 1/7            |
| replay of any call above                          | none                                                 |
| draft save, sign, generate                        | none                                                 |
"""
import base64
import hashlib
import json
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.attestation_v2 import anchor_event, read_body
from extensions.business.cybersec.red_mesh.attestation_v2.body import ATTEST_V2_CUTOFF, agreement_events, is_v2
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import drain, is_owed, owed_event
from extensions.business.cybersec.red_mesh.attestation_v2.sink import FakeAnchorSink, SinkReverted
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.tenancy import engagement_drafts, supporting_documents
from extensions.business.cybersec.red_mesh.services.engagement_documents import store_engagement_document
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError
from extensions.business.cybersec.red_mesh.repositories.cstore import AttestationStoreError
from extensions.business.cybersec.red_mesh.services.tenant_contract import document_signer

from .asset_fixture import pick
from .signed_pdf_fixture import signed_variant
from .test_engagement_drafts import SCHEDULE_PDF
from .test_supporting_documents import PNG_A, PNG_B, PNG_C, _SupportingCase, b64
from .test_tenant_contracts import SHARED_A, SHARED_C, SIGNED_2
from .test_tenant_drafts import TENANCY_HKEY, ok, refused

PLUGIN = "extensions.business.cybersec.red_mesh.pentester_api_01"
ACTIVATED, UPLOADED, REVOKED, SUSPENDED, RESUMED, WITHDRAWN = 1, 2, 3, 4, 5, 6
CONTRACT, ENGAGEMENT, FRAMEWORK, HANDLING, CONSENT, OTHER = 1, 2, 3, 4, 6, 7


class _Crash(BaseException):
  pass


class _ScriptedSink(FakeAnchorSink):
  """The fake chain, refusing the hashes in `reverting` for good."""

  def __init__(self, reverting=()):
    super().__init__()
    self.reverting = set(reverting)

  def send(self, hash_hex, *codes):
    if hash_hex in self.reverting:
      raise SinkReverted("refused")
    return super().send(hash_hex, *codes)


class _AnchorCase(_SupportingCase):
  def setUp(self):
    super().setUp()
    self.r1fs = self.plugin.r1fs

  def outbox(self, tenant_id):
    """The tenant's anchor rows by event key, as stored (an owed record, the intent of a row to come, left out)."""
    return {key: value for key, value in JobStateRepository(self.plugin).list_attest(tenant_id).items()
            if not is_owed(value)}

  def intents(self, tenant_id):
    """The tenant's attached owed events by event key: what the anchor pass writes rows for."""
    return {key: owed_event(value) for key, value in JobStateRepository(self.plugin).list_attest(tenant_id).items()
            if owed_event(value) is not None}

  def anchored(self, tenant_id):
    """Every anchor as (event, item, subject), sorted."""
    return sorted((row["event_type"], row["item_type"], row["subject_id"]) for row in self.outbox(tenant_id).values())

  def delta(self, tenant_id, before):
    after = self.anchored(tenant_id)
    for entry in before:
      after.remove(entry)
    return after

  def body(self, tenant_id, event_key):
    return json.loads(read_body(self.plugin, tenant_id, event_key))

  def hash_of(self, tenant_id, event_key):
    return self.outbox(tenant_id)[event_key]["hash"]

  def keys(self, tenant_id):
    return sorted(self.outbox(tenant_id))

  def failed_keys(self):
    return [data.get("event_key") for event, data in self.events if event == "attestation_anchor_failed"]

  def other_node(self):
    """Another node on the same CStore, R1FS and document store: it has confirmed no row itself."""
    node = object.__new__(type(self.plugin))
    node.__dict__.update({key: value for key, value in self.plugin.__dict__.items()
                          if key not in ("_attest_confirmed", "_agreement_reconcile_thread", "_last_agreement_reconcile")})
    node.ee_addr = "0xai_node2"
    return node

  def upload_document(self, tenant_id, kind, title, raw=PNG_A):
    uploaded = self.plugin.upload_engagement_document(self.actor, tenant_id, "file.pdf" if raw.startswith(b"%PDF") else "file.png",
                                                      b64(raw), kind, title, "")
    return ok(self, uploaded)["ref"]

  def engagement_with(self, tenant_id, *documents, request_id=None):
    refs = [self.upload_document(tenant_id, *document) for document in documents]
    return self.engagement(tenant_id, request_id=request_id, document_refs=refs)

  def slots_tenant(self):
    """An active tenant whose first contract also has a framework agreement and a data handling schedule."""
    draft_id = self.ready_without_admin(nodes=[SHARED_A])
    ok(self, self.update(draft_id, {"items": {"framework_agreement": {"effective_from": "2026-11-01"}}}))
    ok(self, self.upload(draft_id, "framework_agreement", signed_variant("agreement")))
    ok(self, self.upload(draft_id, "data_handling", SCHEDULE_PDF))
    request_id = str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    return tenant_id

  def plain_tenant(self):
    return self.tenant("plain%d" % uuid4().int, nodes=[SHARED_A], fixed=True)[1]

  def ready_child(self, tenant_id):
    """An engagement draft with its generated pack and its signed pack."""
    draft_id = self.child(tenant_id)["engagement_draft_id"]
    self.fill(draft_id)
    self.generate_pack(draft_id)
    ok(self, self.upload_pack(draft_id))
    return draft_id

  def tenant_with_engagement(self):
    tenant_id, engagement_id = self.scenario()
    return tenant_id, engagement_id, "%s:%s:activated:1" % (tenant_id, engagement_id)


class TestActivationAnchors(_AnchorCase):
  def test_the_contract_and_engagement_activations_send_the_sha256_of_their_stored_signed_files(self):
    tenant_id = self.plain_tenant()
    draft_id = self.ready_child(tenant_id)
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    engagement_id = "en_" + draft_id[4:]
    sink = FakeAnchorSink()
    drain(self.plugin, sink)
    stored = lambda ref: hashlib.sha256(base64.b64decode(self.documents.get(ref)["content_b64"])).hexdigest()
    documents = self.repo.get("engagement", tenant_id, engagement_id)["documents"]
    [pack] = [document for document in documents if document["title"] == engagement_drafts.SIGNED_PACK_TITLE]
    for event_key, ref in (("%s:c_1:activated:1" % tenant_id, self.tenant_row(tenant_id)["contract"]["ref"]),
                           ("%s:%s:activated:1" % (tenant_id, engagement_id), pack["ref"])):
      row = self.outbox(tenant_id)[event_key]
      self.assertEqual(row["hash"], stored(ref), event_key)
      self.assertIn(row["hash"], sink.sends)
      self.assertNotIn(row["body_hash"], sink.sends)
      self.assertEqual(self.body(tenant_id, event_key)["payload"]["document_sha256"], row["hash"])

  def test_an_activation_whose_anchor_write_is_not_confirmed_answers_503_and_the_retry_writes_it(self):
    draft_id = self.ready_without_admin(nodes=[SHARED_A])
    request_id = str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.activate_tenant(self.actor, request_id), 503, "unavailable")
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id))

  def test_a_deployment_without_an_attestation_key_anchors_nothing_and_its_requests_succeed(self):
    self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    self.plugin._anchor_all_agreements()
    self.assertEqual((self.outbox(tenant_id), self.r1fs.bodies), ({}, {}))
    self.plugin.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32}  # the key arrives: the loop writes what is owed
    self.plugin._anchor_all_agreements()
    self.assertEqual(self.anchored(tenant_id), sorted([
      (ACTIVATED, CONTRACT, "c_1"), (ACTIVATED, ENGAGEMENT, engagement_id), (REVOKED, ENGAGEMENT, engagement_id)]))

  def test_first_contract_its_slots_and_a_direct_engagement_anchor_once_with_the_contract_payloads(self):
    tenant_id = self.slots_tenant()
    contract = self.tenant_row(tenant_id)["contract"]
    self.assertEqual(self.anchored(tenant_id), sorted([
      (ACTIVATED, CONTRACT, "c_1"), (ACTIVATED, FRAMEWORK, "c_1-framework_agreement"),
      (ACTIVATED, HANDLING, "c_1-data_handling")]))
    body = self.body(tenant_id, "%s:c_1:activated:1" % tenant_id)["payload"]
    self.assertEqual(set(body), {"version", "nodes", "document_sha256", "signer"})  # no engagement hash, no term
    self.assertEqual((body["version"], body["document_sha256"]), (1, contract["sha256"]))
    self.assertEqual([node["ip"] for node in body["nodes"]], [None] * len(body["nodes"]))  # legacy: no IP printed
    signers = document_signer(self.documents, contract)
    self.assertTrue(all(signer["subject"] for signer in signers))  # the envelope keeps the subject; the body does not
    self.assertEqual(body["signer"], [{"fingerprint": signer["fingerprint"]} for signer in signers])
    before = self.anchored(tenant_id)
    created = ok(self, self.engagement_with(tenant_id, ("other", "Scope", PNG_A), ("third_party_consent", "Consent", PNG_B),
                                            ("agreement", "Letter", signed_variant("letter"))))
    engagement_id = created["engagementId"]
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, ENGAGEMENT, engagement_id), (ACTIVATED, OTHER, "ed_1"), (ACTIVATED, CONSENT, "ed_2"),
      (ACTIVATED, OTHER, "ed_3")]))
    packless = self.body(tenant_id, "%s:%s:activated:1" % (tenant_id, engagement_id))["payload"]
    self.assertEqual((set(packless), packless["signer"]), ({"version", "nodes", "signer"}, []))  # no PDF: an empty list
    key = lambda document: "%s:%s:activated:1" % (engagement_id, document)
    self.assertEqual(self.body(tenant_id, key("ed_1"))["payload"]["signer"], [])  # unsigned: an empty list
    self.assertEqual(set(self.body(tenant_id, key("ed_3"))["payload"]), {"parent_id", "file_sha256", "signer"})
    self.assertEqual(self.body(tenant_id, key("ed_3"))["payload"]["parent_id"], engagement_id)

  def test_draft_saves_signing_and_generating_anchor_nothing_and_a_replay_anchors_nothing_more(self):
    tenant_id, _, _ = self.tenant_with_engagement()
    before = self.anchored(tenant_id)
    self.ready_contract(tenant_id, [SHARED_C])  # create, plan, generate, sign
    self.signed_draft(tenant_id, [PNG_A])
    self.assertEqual(self.anchored(tenant_id), before)
    request_id, created = str(uuid4()), None
    created = ok(self, self.engagement(tenant_id, request_id=request_id))
    after = self.anchored(tenant_id)
    bodies = len(self.r1fs.bodies)
    for _ in range(2):
      self.assertTrue(ok(self, self.engagement(tenant_id, request_id=request_id))["replayed"])
    self.assertEqual((self.anchored(tenant_id), len(self.r1fs.bodies)), (after, bodies))
    self.assertEqual(self.delta(tenant_id, before), [(ACTIVATED, ENGAGEMENT, created["engagementId"])])

  def test_an_engagement_draft_anchors_its_signed_pack_inside_the_engagement_and_never_the_generated_one(self):
    tenant_id = self.plain_tenant()
    before = self.anchored(tenant_id)
    draft_id = self.ready_child(tenant_id)
    self.assertEqual(self.anchored(tenant_id), before)
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    engagement_id = "en_" + draft_id[4:]
    self.assertEqual(self.delta(tenant_id, before), [(ACTIVATED, ENGAGEMENT, engagement_id)])
    documents = self.repo.get("engagement", tenant_id, engagement_id)["documents"]
    self.assertEqual([doc["kind"] for doc in documents], ["agreement", "other"])
    payload = self.body(tenant_id, "%s:%s:activated:1" % (tenant_id, engagement_id))["payload"]
    self.assertEqual(payload["document_sha256"], documents[0]["sha256"])
    self.assertIn("signer", payload)

  def test_an_amendment_anchors_the_contract_the_new_engagement_and_the_revoke_of_the_old_one(self):
    tenant_id, old_id, old_key = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    other_tenant, _ = self.scenario()  # preflight: a refused amendment anchors nothing
    refused_contract = self.ready_contract(other_tenant, [SHARED_C])
    other_before = self.anchored(other_tenant)
    refused(self, self.activate_contract(other_tenant, refused_contract), 409, "engagements_to_move")
    self.assertEqual(self.anchored(other_tenant), other_before)
    before = self.anchored(tenant_id)
    ok(self, self.activate_contract(tenant_id, second))
    new_id = next(row["engagement_id"] for row in self.repo.list_engagements(tenant_id) if row["engagement_id"] != old_id)
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, CONTRACT, "c_2"), (ACTIVATED, ENGAGEMENT, new_id), (REVOKED, ENGAGEMENT, old_id)]))
    amendment = self.body(tenant_id, "%s:c_2:activated:2" % tenant_id)["payload"]
    self.assertEqual(amendment["version"], 2)
    self.assertEqual(self.hash_of(tenant_id, "%s:c_2:activated:2" % tenant_id), hashlib.sha256(SIGNED_2).hexdigest())
    self.assertEqual(self.body(tenant_id, "%s:%s:revoked:1" % (tenant_id, old_id))["payload"],
                     {"depends_on": self.hash_of(tenant_id, old_key)})
    again = self.anchored(tenant_id)
    ok(self, self.activate_contract(tenant_id, second))  # replay
    self.assertEqual(self.anchored(tenant_id), again)

  def test_a_document_with_several_signers_anchors_every_signer_in_the_list(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Two", signed_variant("two"))
    two = self.documents.envelopes[ref]
    two["signer"] = two["signer"] + two["signer"]
    created = ok(self, self.engagement(tenant_id, document_refs=[ref]))
    payload = self.body(tenant_id, "%s:ed_1:activated:1" % created["engagementId"])["payload"]
    self.assertEqual(len(payload["signer"]), 2)


  def test_a_signed_document_whose_envelope_cannot_be_read_answers_503_never_success_until_a_retry_can_read_it(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    request_id = str(uuid4())
    real_get, reads = self.documents.get, []
    unreadable = lambda key: None if key == ref and reads.append(key) is None and len(reads) > 1 else real_get(key)
    self.documents.get = unreadable  # read once to bind it, then R1FS cannot read it
    refused(self, self.engagement(tenant_id, request_id=request_id, document_refs=[ref]), 503, "unavailable")
    engagement_id = self.repo.list_engagements(tenant_id)[0]["engagement_id"]  # committed before the anchors
    key = "%s:ed_1:activated:1" % engagement_id
    self.assertNotIn(key, self.keys(tenant_id))  # not anchored as unsigned
    self.assertIn(key, self.failed_keys())
    self.plugin._anchor_all_agreements()  # the loop cannot either
    self.assertNotIn(key, self.keys(tenant_id))
    self.documents.get = real_get
    self.assertTrue(ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=[ref]))["replayed"])
    self.assertTrue(self.body(tenant_id, key)["payload"]["signer"])

  def test_a_user_document_cannot_take_the_title_of_the_signed_or_the_generated_pack(self):
    tenant_id, engagement_id = self.scenario()
    draft_id = self.signed_draft(tenant_id)
    open_draft = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Open"))["engagement_draft_id"]
    puts = len(self.documents.puts)
    for title in ("Engagement pack", " Generated engagement pack (unsigned) "):
      for raw, kind in ((signed_variant("letter"), "agreement"), (PNG_A, "other")):
        refused(self, self.plugin.upload_engagement_document(
          self.actor, tenant_id, "file.pdf" if kind == "agreement" else "file.png", b64(raw), kind, title, ""), 400, "document_invalid")
        refused(self, self.add_to_draft(open_draft, raw, kind, title), 400, "document_invalid")
        refused(self, self.add(tenant_id, engagement_id, raw, kind=kind, title=title), 400, "document_invalid")
    self.assertEqual(len(self.documents.puts), puts)  # nothing was stored


  def test_a_stored_envelope_with_a_reserved_title_cannot_be_bound_to_a_new_engagement_but_a_replay_is_unchanged(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "other", "Scope letter")
    self.documents.envelopes[ref] = {**self.documents.envelopes[ref], "title": "Engagement pack"}  # stored before the title was reserved
    request_id = str(uuid4())
    with patch.object(engagement_drafts, "RESERVED_TITLES", ()):  # the engagement as it was created before the upgrade
      created = ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=[ref]))
    for title in engagement_drafts.RESERVED_TITLES:
      self.documents.envelopes[ref] = {**self.documents.envelopes[ref], "title": title}
      before = (self.outbox(tenant_id), len(self.repo.list_engagements(tenant_id)))
      refused(self, self.engagement(tenant_id, document_refs=[ref]), 400, "document_invalid")
      self.assertEqual((self.outbox(tenant_id), len(self.repo.list_engagements(tenant_id))), before)
    self.documents.envelopes[ref] = {**self.documents.envelopes[ref], "title": "Engagement pack"}
    replayed = ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=[ref]))
    self.assertEqual((replayed["replayed"], replayed["engagementId"]), (True, created["engagementId"]))


class TestLifecycleGuards(_AnchorCase):
  def test_a_caller_without_the_endpoints_permission_is_refused_and_writes_nothing_to_the_outbox(self):
    tenant_id = self.plain_tenant()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.engagement(tenant_id), 503, "unavailable")  # committed; its activation anchor is still owed
    engagement_id = self.repo.list_engagements(tenant_id)[0]["engagement_id"]
    reader = self.member(tenant_id, "reader", "tenant_user")
    rows = dict(self.outbox(tenant_id))
    calls = [self.plugin.revoke_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.suspend_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.resume_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.stop_engagement_jobs(reader, tenant_id, engagement_id, str(uuid4()), "why")]
    self.assertEqual([call["status_code"] for call in calls], [403] * 4)
    self.assertEqual(self.outbox(tenant_id), rows)

@contextmanager
def racing_overwrite(written):
  """Every write over an existing engagement row is undone at once by a racing write that puts the replaced row back
  (CStore has no compare-and-set). `written` collects the records the request put."""
  real = CstoreTenantAdministrationStore.put
  def put(store, kind, *ids, record):
    prior = store.get(kind, *ids) if kind == "engagement" else None
    result = real(store, kind, *ids, record=record)
    if prior is not None:
      written.append(record)
      real(store, kind, *ids, record=prior)
    return result
  with patch.object(CstoreTenantAdministrationStore, "put", put):
    yield


def lifecycle_key(record):
  """The kind 8/9 event key a written engagement record owes: its revoke, else its latest suspension step."""
  prefix = "%s:%s" % (record["tenant_id"], record["engagement_id"])
  if not record["active"]:
    return prefix + ":revoked:1"
  step = record["suspension_log"][-1]
  return "%s:%s:%s" % (prefix, step["event"], step["at"])


class TestLifecycleAnchors(_AnchorCase):
  def racing_calls(self):
    """The six handlers that write a kind 8/9 step: a setup returning (tenant id, the call). An amendment revokes the
    engagement it moves."""
    calls = {name: setup for name, setup in self.handler_calls().items()
             if name in ("revoke_engagement", "suspend_engagement", "resume_engagement", "stop_engagement_jobs",
                         "activate_tenant_contract")}
    def replacement():
      tenant_id, engagement_id, _ = self.tenant_with_engagement()
      draft_id = ok(self, self.plugin.create_engagement_draft(
        self.actor, tenant_id, str(uuid4()), "Replacement", supersedes=engagement_id))["engagement_draft_id"]
      self.fill(draft_id)
      self.generate_pack(draft_id)
      ok(self, self.upload_pack(draft_id))
      return tenant_id, lambda: self.plugin.activate_engagement_draft(self.actor, draft_id, revoke_superseded=True)
    return {**calls, "activate_engagement_draft": replacement}

  def test_each_writer_anchors_the_step_it_wrote_when_a_racing_write_drops_it_from_the_row(self):
    for name, setup in self.racing_calls().items():
      with self.subTest(handler=name):
        tenant_id, call = setup()
        written = []
        with racing_overwrite(written):
          reply = call()
        self.assertTrue(written)
        self.assertNotIn("written", json.dumps(reply))  # the internal record is never answered
        if name != "stop_engagement_jobs":  # stop-all reads back no marker: 503 for a retry, its halt stands
          self.assertTrue(reply.get("success"), reply)
        for record in written:
          self.assertIn(lifecycle_key(record), self.keys(tenant_id))

  def test_a_suspend_whose_engagement_reads_none_in_the_listing_is_anchored_from_the_record_it_wrote(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch.object(CstoreTenantAdministrationStore, "list_engagements", return_value=[]):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    record = self.repo.get("engagement", tenant_id, engagement_id)
    self.assertIn(lifecycle_key(record), self.keys(tenant_id))

  def test_a_hung_r1fs_upload_never_holds_a_suspend_past_the_deadline_and_its_anchor_is_written_later(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    release, real_add = threading.Event(), self.r1fs.add_json
    def hung_add(*args, **kwargs):
      release.wait(10)
      return real_add(*args, **kwargs)
    try:
      with patch(PLUGIN + ".AGREEMENT_ANCHOR_REQUEST_SECONDS", 0.2), patch.object(self.r1fs, "add_json", hung_add):
        started = time.monotonic()
        ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
        self.assertLess(time.monotonic() - started, 5)
    finally:
      release.set()
    record = self.repo.get("engagement", tenant_id, engagement_id)
    self.assertTrue(record["suspended"])  # committed and acknowledged, its anchor owed by the row
    self.plugin._anchor_all_agreements()
    self.assertIn(lifecycle_key(record), self.keys(tenant_id))

  def test_a_suspend_whose_anchor_send_hangs_answers_within_3_seconds_with_its_intent_recorded(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    release, real_add = threading.Event(), self.r1fs.add_json
    def hung_add(*args, **kwargs):
      release.wait(10)
      return real_add(*args, **kwargs)
    try:
      with patch.object(self.r1fs, "add_json", hung_add):  # the shipped deadline, not a patched one
        started = time.monotonic()
        ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
        self.assertLessEqual(time.monotonic() - started, 3)  # under the Navigator's 10 s proxy timeout
        record = self.repo.get("engagement", tenant_id, engagement_id)
        self.assertIn(lifecycle_key(record), self.intents(tenant_id))  # recorded before the answer, not anchored
        self.assertNotIn(lifecycle_key(record), self.keys(tenant_id))
    finally:
      release.set()

  def test_a_suspend_anchors_from_its_written_record_only_without_a_whole_tenant_pass(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    real, passes = type(self.plugin)._anchor_agreements, []
    def counted(owner, tenant, written=None, lenient=False):
      passes.append(written is not None)
      return real(owner, tenant, written, lenient)
    with patch.object(type(self.plugin), "_anchor_agreements", counted):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    self.assertEqual(passes, [True])
    self.assertIn(lifecycle_key(self.repo.get("engagement", tenant_id, engagement_id)), self.keys(tenant_id))

  def test_repeated_timeouts_on_a_hung_r1fs_keep_the_anchor_threads_bounded_and_later_requests_answer_at_once(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    release, real_add = threading.Event(), self.r1fs.add_json
    def hung_add(*args, **kwargs):
      release.wait(10)
      return real_add(*args, **kwargs)
    def anchor_threads():
      return sum(thread.name == "anchor-request" for thread in threading.enumerate())
    limit = type(self.plugin)._ANCHOR_REQUEST_THREADS
    try:
      with patch(PLUGIN + ".AGREEMENT_ANCHOR_REQUEST_SECONDS", 0.2), patch.object(self.r1fs, "add_json", hung_add):
        for step in range(limit + 3):
          handler = self.plugin.resume_engagement if step % 2 else self.plugin.suspend_engagement
          ok(self, handler(self.actor, tenant_id, engagement_id, "step %d" % step))
          self.assertLessEqual(anchor_threads(), limit)
        started = time.monotonic()
        ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "saturated"))
        self.assertLess(time.monotonic() - started, 0.2)  # no free thread: answered without waiting
        refused(self, self.plugin.delete_tenant(self.actor, tenant_id), 503, "unavailable")
        self.assertLessEqual(anchor_threads(), limit)
    finally:
      release.set()
    deadline = time.monotonic() + 5
    while anchor_threads() and time.monotonic() < deadline:
      time.sleep(0.01)
    self.assertEqual(anchor_threads(), 0)
    self.plugin._anchor_all_agreements()
    self.assertIn(lifecycle_key(self.repo.get("engagement", tenant_id, engagement_id)), self.keys(tenant_id))

  def held_anchor_threads(self):
    """Every anchor-request thread of the node taken, as by requests whose R1FS calls hang."""
    slots = threading.BoundedSemaphore(type(self.plugin)._ANCHOR_REQUEST_THREADS)
    while slots.acquire(blocking=False):
      pass
    return patch.dict(self.plugin.__dict__, {"_anchor_request_slots": slots})

  def test_a_suspend_answered_with_every_anchor_thread_held_records_its_intent_and_survives_a_racing_overwrite(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    written = []
    with self.held_anchor_threads(), racing_overwrite(written):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    step = lifecycle_key(written[0])
    self.assertNotIn("suspended", self.repo.get("engagement", tenant_id, engagement_id))  # the row lost the step
    self.assertIn(step, self.intents(tenant_id))  # acknowledged only after its intent was recorded
    self.assertNotIn(step, self.keys(tenant_id))
    self.plugin._anchor_all_agreements()
    self.assertEqual(self.body(tenant_id, step)["payload"], {"depends_on": self.hash_of(tenant_id, activation)})
    self.assertNotIn(step, self.intents(tenant_id))

  def test_a_suspend_whose_intent_cannot_be_recorded_with_every_anchor_thread_held_answers_503(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with self.held_anchor_threads(), patch(PLUGIN + ".record_owed", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"), 503, "unavailable")
    # owner Q8: the suspend took effect; its step stays owed by the row, and the replay records the intent
    self.assertTrue(self.repo.get("engagement", tenant_id, engagement_id)["suspended"])
    with self.held_anchor_threads():
      self.assertTrue(ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))["replayed"])
    self.assertIn(lifecycle_key(self.repo.get("engagement", tenant_id, engagement_id)), self.intents(tenant_id))

  def test_a_suspend_replay_finding_an_intent_applied_locally_but_unconfirmed_answers_503_until_it_is_confirmed(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    put = JobStateRepository.put_attest

    def local_only(repo, *args):  # CStore applies the write here, then times out waiting for its peers
      put(repo, *args)
      raise AttestationStoreError("unconfirmed")
    with self.held_anchor_threads(), patch.object(JobStateRepository, "put_attest", local_only):
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"), 503, "unavailable")
      step = lifecycle_key(self.repo.get("engagement", tenant_id, engagement_id))
      self.assertIn(step, self.intents(tenant_id))  # visible on this node, never confirmed
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"), 503, "unavailable")
    with self.held_anchor_threads(), patch.object(JobStateRepository, "put_attest", autospec=True,
                                                  side_effect=put) as confirmed:
      self.assertTrue(ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))["replayed"])
    self.assertIn(step, [call.args[2] for call in confirmed.call_args_list])  # the replay wrote the intent again

  def test_a_dropped_step_whose_anchor_is_refused_answers_503_and_a_fresh_retry_anchors_one_step(self):
    for name in ("suspend_engagement", "stop_engagement_jobs"):
      with self.subTest(handler=name):
        tenant_id, engagement_id, _ = self.tenant_with_engagement()
        call = lambda: self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause")
        if name == "stop_engagement_jobs":
          call = lambda: self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt")
        with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
          with racing_overwrite([]), patch.object(JobStateRepository, "put_attest",
                                                 side_effect=AttestationStoreError("unconfirmed")):
            refused(self, call(), 503, "unavailable")
          ok(self, call())  # the row holds no step: a fresh request writes a new one
        stood = self.repo.get("engagement", tenant_id, engagement_id)["suspension_log"]
        self.assertEqual(len(stood), 1)
        self.assertEqual([key for key in self.keys(tenant_id) if ":suspended:" in key], [lifecycle_key(
          {"tenant_id": tenant_id, "engagement_id": engagement_id, "active": True, "suspension_log": stood})])

  def test_two_suspend_resume_cycles_a_stop_all_and_a_revoke_each_anchor_once_after_the_activation(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    call = lambda name: ok(self, getattr(self.plugin, name)(self.actor, tenant_id, engagement_id, "why"))
    for _ in range(2):
      call("suspend_engagement"), call("resume_engagement")
    with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
      ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
      suspended_by_stop_all = self.anchored(tenant_id)
      call("resume_engagement")
    call("revoke_engagement")
    call("revoke_engagement")  # a repeat writes and anchors nothing
    self.assertEqual(self.delta(tenant_id, base), sorted([
      (SUSPENDED, ENGAGEMENT, engagement_id)] * 3 + [(RESUMED, ENGAGEMENT, engagement_id)] * 3
      + [(REVOKED, ENGAGEMENT, engagement_id)]))
    self.assertEqual(len(suspended_by_stop_all) - len(base), 5)
    depends = self.hash_of(tenant_id, activation)
    lifecycle = [key for key in self.keys(tenant_id) if ":suspended:" in key or ":resumed:" in key or ":revoked:" in key]
    self.assertEqual(len(lifecycle), 7)
    for key in lifecycle:
      self.assertEqual(self.body(tenant_id, key)["payload"], {"depends_on": depends})

  def test_a_stop_all_halts_the_jobs_before_its_anchor_is_written(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    order = []
    real = JobStateRepository.put_attest
    def write(store, *args, **kwargs):
      order.append("anchor")
      return real(store, *args, **kwargs)
    with patch.object(JobStateRepository, "put_attest", write), \
         patch(PLUGIN + ".serve_stop_all", lambda owner, data: order.append("halt") or data):
      ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
    self.assertEqual(order[0], "halt")
    self.assertIn("anchor", order)

  def test_a_slow_anchor_write_delays_the_stop_all_answer_never_its_halt(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    release, served, result = threading.Event(), threading.Event(), []
    real = anchor_event
    with patch(PLUGIN + ".anchor_event", lambda *args, **kwargs: release.wait(10) and real(*args, **kwargs)), \
         patch(PLUGIN + ".serve_stop_all", lambda owner, data: served.set() or data):
      call = threading.Thread(target=lambda: result.append(
        self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt")))
      call.start()
      self.assertTrue(served.wait(5))  # halted while the anchor write still waits
      self.assertTrue(call.is_alive())
      release.set()
      call.join(10)
    ok(self, result[0])
    self.assertEqual(self.delta(tenant_id, base), [(SUSPENDED, ENGAGEMENT, engagement_id)])

  def handler_calls(self):
    """Each handler that owes an anchor: a setup that builds its own tenant and returns (tenant id, the call)."""
    def lifecycle(name):
      def setup():
        tenant_id, engagement_id, _ = self.tenant_with_engagement()
        if name == "resume_engagement":
          ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
        return tenant_id, lambda: getattr(self.plugin, name)(self.actor, tenant_id, engagement_id, "why")
      return setup
    def stop_all():
      tenant_id, engagement_id, _ = self.tenant_with_engagement()
      request_id = str(uuid4())
      def call():
        with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
          return self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, request_id, "halt")
      return tenant_id, call
    def activate_tenant():
      draft_id = self.ready_without_admin(nodes=[SHARED_A])
      request_id = str(uuid4())
      ok(self, self.activate(draft_id, request_id))
      return None, lambda: self.plugin.activate_tenant(self.actor, request_id)  # the tenant id comes with the answer
    def activate_contract():
      tenant_id, old_id = self.scenario()
      second = self.ready_contract(tenant_id, [SHARED_C])
      self.copy(tenant_id, old_id, second)
      return tenant_id, lambda: self.activate_contract(tenant_id, second)
    def activate_engagement_draft():
      tenant_id = self.plain_tenant()
      draft_id = self.ready_child(tenant_id)
      return tenant_id, lambda: self.plugin.activate_engagement_draft(self.actor, draft_id)
    def create_engagement():
      tenant_id, request_id = self.plain_tenant(), str(uuid4())
      return tenant_id, lambda: self.engagement(tenant_id, request_id=request_id)
    def supporting(withdraw):
      def setup():
        tenant_id, engagement_id, _ = self.tenant_with_engagement()
        if withdraw:
          document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
          return tenant_id, lambda: self.withdraw(tenant_id, engagement_id, document_id)
        request_id = str(uuid4())
        return tenant_id, lambda: self.add(tenant_id, engagement_id, PNG_A, request_id=request_id)
      return setup
    return {"activate_tenant": activate_tenant, "activate_tenant_contract": activate_contract,
            "activate_engagement_draft": activate_engagement_draft, "create_engagement": create_engagement,
            "revoke_engagement": lifecycle("revoke_engagement"), "suspend_engagement": lifecycle("suspend_engagement"),
            "resume_engagement": lifecycle("resume_engagement"), "stop_engagement_jobs": stop_all,
            "add_supporting_document": supporting(False), "withdraw_supporting_document": supporting(True)}

  def test_every_handler_whose_anchor_write_fails_audits_once_answers_503_and_its_retry_succeeds_with_every_anchor(self):
    plain = lambda: [event for event, _ in self.events if not event.startswith("attestation_")]
    for name, setup in self.handler_calls().items():
      with self.subTest(handler=name):
        tenant_id, call = setup()
        audited = len(plain())
        with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
          refused(self, call(), 503, "unavailable")
        once = plain()[audited:]
        if name == "withdraw_supporting_document":  # its intent is recorded before the row: nothing was committed
          self.assertEqual(once, [])
        elif name not in ("activate_tenant", "stop_engagement_jobs"):  # the two that log no audit event of their own
          self.assertTrue(once)  # the change is audited before the anchors, so the 503 cannot skip it
        retried = call()
        self.assertTrue(retried.get("success"), retried)
        once = once or plain()[audited:]
        self.assertEqual(plain()[audited:], once)  # audited once whichever call committed
        tenant_id = tenant_id or retried["data"]["tenantId"]
        owed = {event["key"] for event in agreement_events(self.plugin._execution_service().attestation_facts(tenant_id))}
        self.assertTrue(owed)
        self.assertEqual(owed - set(self.keys(tenant_id)), set())

  def test_a_suspend_then_revoke_while_a_slow_pass_blocks_on_an_anchor_leave_one_identical_row_per_event(self):
    tenant_id = self.plain_tenant()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):  # committed, nothing anchored
      refused(self, self.engagement_with(tenant_id, ("other", "Scope letter", PNG_A)), 503, "unavailable")
      refused(self, self.engagement(tenant_id), 503, "unavailable")
    second = sorted(row["engagement_id"] for row in self.repo.list_engagements(tenant_id))[-1]
    release, started, real_anchor = threading.Event(), threading.Event(), anchor_event
    def anchor(*args, **kwargs):
      if not started.is_set():  # only the first anchor, the slow pass's, waits
        started.set()
        release.wait(10)
      return real_anchor(*args, **kwargs)
    slow = threading.Thread(target=self.other_node()._anchor_all_agreements)
    try:
      with patch(PLUGIN + ".anchor_event", anchor):
        slow.start()
        self.assertTrue(started.wait(10))  # the slow pass is inside its first anchor
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, second, "pause"))
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, second, "done"))
      release.set()
      slow.join(10)
      self.assertFalse(slow.is_alive())
    finally:
      release.set()
    anchors = self.anchored(tenant_id)
    self.assertEqual([anchors.count((event, ENGAGEMENT, second)) for event in (SUSPENDED, REVOKED)], [1, 1])
    for key in self.keys(tenant_id):
      self.body(tenant_id, key)  # the row's body is the body its hash names, whichever writer won

  def test_a_revoke_while_suspended_still_anchors_the_suspend_it_overwrites(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))  # overwrites the row's suspend
    self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id), (REVOKED, ENGAGEMENT, engagement_id)]))

  def test_a_caller_with_no_access_to_the_tenant_reads_and_writes_no_anchor_on_any_lifecycle_endpoint(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    for key in [key for key in self.store.data if key[0] == "jobs:attest:rows"]:
      del self.store.data[key]  # every anchor of the tenant is owed again
    self.store.account("stranger")
    stranger = {"account_id": "stranger"}
    attest = lambda: {key: value for key, value in self.store.data.items() if str(key[0]).startswith("jobs:attest:")}
    before, bodies = attest(), len(self.r1fs.bodies)
    for name in ("revoke_engagement", "suspend_engagement", "resume_engagement"):
      self.assertFalse(getattr(self.plugin, name)(stranger, tenant_id, engagement_id, "why")["success"], name)
    with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
      self.assertFalse(self.plugin.stop_engagement_jobs(stranger, tenant_id, engagement_id, str(uuid4()), "halt")["success"])
    self.assertFalse(self.plugin.activate_tenant_contract(stranger, tenant_id, second)["success"])
    self.assertEqual((attest(), len(self.r1fs.bodies)), (before, bodies))

  def test_a_suspend_and_a_resume_during_an_outage_commit_and_anchor_later_with_their_original_time(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"), 503, "unavailable")
      refused(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"), 503, "unavailable")
    row = self.repo.get("engagement", tenant_id, engagement_id)
    self.assertFalse(row["suspended"])
    self.assertEqual([(step["event"], step["by"]) for step in row["suspension_log"]],
                     [("suspended", self.actor["account_id"]), ("resumed", self.actor["account_id"])])
    self.assertEqual(self.anchored(tenant_id), base)
    stamps = [step["at"] for step in row["suspension_log"]]
    time.sleep(1.1)  # the outage ends later than the transitions
    self.plugin._anchor_all_agreements()
    self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id),
                                                          (RESUMED, ENGAGEMENT, engagement_id)]))
    for event, stamp in zip(("suspended", "resumed"), stamps):
      key = next(key for key in self.keys(tenant_id) if ":%s:" % event in key)
      self.assertEqual(self.body(tenant_id, key)["occurred_at"], stamp[:19] + "Z")

  def suspended_during_outage(self):
    """A suspend committed while no anchor can be written: (tenant, engagement, the key its anchor owes)."""
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"), 503, "unavailable")
    suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
    return tenant_id, engagement_id, "%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at)

  def test_a_revoke_goes_ahead_during_the_outage_and_logs_the_key_of_the_suspend_it_could_not_anchor(self):
    tenant_id, engagement_id, suspend = self.suspended_during_outage()
    self.events.clear()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"), 503, "unavailable")
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn(suspend, self.failed_keys())

  def test_a_replacement_that_revokes_goes_ahead_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, suspend = self.suspended_during_outage()
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, tenant_id, str(uuid4()), "Replacement", supersedes=engagement_id))["engagement_draft_id"]
    self.fill(draft_id)
    self.generate_pack(draft_id)
    ok(self, self.upload_pack(draft_id))
    self.events.clear()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.activate_engagement_draft(self.actor, draft_id, revoke_superseded=True), 503, "unavailable")
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn(suspend, self.failed_keys())

  def test_a_stop_all_halts_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, suspend = self.suspended_during_outage()
    self.events.clear()
    served = []
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")), \
         patch(PLUGIN + ".serve_stop_all", lambda owner, data: served.append(data) or data):
      refused(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"), 503, "unavailable")
    self.assertEqual(len(served), 1)
    self.assertIn(suspend, self.failed_keys())

  def test_an_amendment_goes_ahead_during_the_outage_and_the_suspend_it_revokes_is_anchored_later(self):
    tenant_id, old_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, old_id, "pause"), 503, "unavailable")
      refused(self, self.activate_contract(tenant_id, second), 503, "unavailable")
    self.assertFalse(self.repo.get("engagement", tenant_id, old_id)["active"])
    self.plugin._anchor_all_agreements()
    self.assertIn((SUSPENDED, ENGAGEMENT, old_id), self.delta(tenant_id, base))

  def test_an_anchor_failure_never_undoes_the_transition_and_the_next_pass_recovers_in_order(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"), 503, "unavailable")
      self.plugin._anchor_all_agreements()
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertEqual(self.anchored(tenant_id), base)
    self.assertIn("attestation_anchor_failed", [event for event, _ in self.events])
    self.assertNotIn("outage", json.dumps(self.events))  # the class name only
    self.plugin._anchor_all_agreements()
    self.assertEqual(self.delta(tenant_id, base), [(REVOKED, ENGAGEMENT, engagement_id)])
    self.assertEqual(self.body(tenant_id, "%s:%s:revoked:1" % (tenant_id, engagement_id))["payload"],
                     {"depends_on": self.hash_of(tenant_id, activation)})

  def test_a_crash_after_the_first_of_several_anchors_is_finished_by_a_replay_without_doubling(self):
    tenant_id = self.plain_tenant()
    before, request_id = self.anchored(tenant_id), str(uuid4())
    refs = [self.upload_document(tenant_id, "other", "A", PNG_A), self.upload_document(tenant_id, "other", "B", PNG_B)]
    bodies = len(self.r1fs.bodies)

    def crash_on_second(owner, **kwargs):
      if kwargs["event_key"].endswith(":ed_1:activated:1"):
        raise _Crash()  # not an `Exception`: the node dies here, nothing can catch it and continue
      return anchor_event(owner, **kwargs)
    with patch(PLUGIN + ".anchor_event", crash_on_second), self.assertRaises(_Crash):
      self.engagement(tenant_id, request_id=request_id, document_refs=refs)
    self.assertEqual(len(self.delta(tenant_id, before)), 1)  # the engagement row is committed, one of three anchors exists
    replayed = ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=refs))
    self.assertTrue(replayed["replayed"])
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, ENGAGEMENT, replayed["engagementId"]), (ACTIVATED, OTHER, "ed_1"), (ACTIVATED, OTHER, "ed_2")]))
    self.assertEqual(len(self.r1fs.bodies), bodies + 3)  # nothing re-anchored: one body per event
    self.assertEqual({row["status"] for row in self.outbox(tenant_id).values()}, {"queued"})  # phase 1 hands nothing to the sender

  def test_a_row_visible_locally_but_never_confirmed_is_written_again_by_the_next_call(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    real = JobStateRepository.put_attest
    revoke = "%s:%s:revoked:1" % (tenant_id, engagement_id)

    def unconfirmed(store, tenant, key, value):
      real(store, tenant, key, value)  # visible here, as after a peer timeout
      if not is_owed(value):  # the request's intent is confirmed; its anchor row is not
        raise AttestationStoreError("not confirmed")
    with patch.object(JobStateRepository, "put_attest", unconfirmed):
      refused(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"), 503, "unavailable")
    self.assertIn(revoke, self.keys(tenant_id))  # stored here, not trusted
    written = []

    def spy(store, tenant, key, value):
      written.append(key)
      return real(store, tenant, key, value)
    with patch.object(JobStateRepository, "put_attest", spy):
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    self.assertEqual(written, [revoke])  # written again once, confirmed, then trusted


class TestSupportingAnchors(_AnchorCase):
  def test_a_supporting_file_is_anchored_on_upload_and_its_withdrawal_follows_it(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    added = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]
    again = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=added["documentId"][3:]))
    self.assertTrue(again["replayed"])
    document_id = added["documentId"]
    self.assertEqual(self.delta(tenant_id, base), [(UPLOADED, OTHER, document_id)])
    upload = "%s:%s:uploaded:1" % (engagement_id, document_id)
    ok(self, self.withdraw(tenant_id, engagement_id, document_id))
    ok(self, self.withdraw(tenant_id, engagement_id, document_id))
    self.assertEqual(self.delta(tenant_id, base), sorted([(UPLOADED, OTHER, document_id), (WITHDRAWN, OTHER, document_id)]))
    self.assertEqual(set(self.body(tenant_id, "%s:%s:withdrawn:1" % (engagement_id, document_id))["payload"]),
                     {"parent_id", "file_sha256", "depends_on"})
    self.assertEqual(self.body(tenant_id, "%s:%s:withdrawn:1" % (engagement_id, document_id))["payload"]["depends_on"],
                     self.hash_of(tenant_id, upload))

  def test_a_replayed_upload_whose_anchor_never_landed_is_anchored_by_the_replay(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base, request_id = self.anchored(tenant_id), str(uuid4())
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id), 503, "unavailable")
    self.assertEqual(self.anchored(tenant_id), base)
    replayed = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))
    self.assertTrue(replayed["replayed"])
    self.assertEqual(self.delta(tenant_id, base), [(UPLOADED, OTHER, replayed["document"]["documentId"])])

  def test_a_file_added_to_a_contract_draft_is_anchored_with_the_contract_when_it_activates(self):
    tenant_id, old_id = self.scenario()
    second = self.ready_contract(tenant_id, [SHARED_C])
    added = ok(self, self.add(tenant_id, second, PNG_A))["document"]
    self.copy(tenant_id, old_id, second)
    before = self.anchored(tenant_id)
    self.assertNotIn(added["documentId"], [subject for _, _, subject in before])
    ok(self, self.activate_contract(tenant_id, second))
    self.assertIn((ACTIVATED, OTHER, added["documentId"]), self.anchored(tenant_id))
    self.assertEqual(self.body(tenant_id, "%s:%s:activated:1" % (second, added["documentId"]))["payload"]["parent_id"], second)


  def test_a_file_added_to_a_draft_in_the_second_the_contract_activates_is_still_event_one(self):
    tenant_id, old_id = self.scenario()
    second = self.ready_contract(tenant_id, [SHARED_C])
    frozen = datetime.now(timezone.utc)

    class Frozen(datetime):
      @classmethod
      def now(cls, tz=None):
        return frozen if tz is None else frozen.astimezone(tz)
    with patch("extensions.business.cybersec.red_mesh.tenancy.administration.datetime", Frozen), \
         patch("extensions.business.cybersec.red_mesh.services.engagement_documents.datetime", Frozen):
      added = ok(self, self.add(tenant_id, second, PNG_A))["document"]
      self.copy(tenant_id, old_id, second)
      with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
        refused(self, self.activate_contract(tenant_id, second), 503, "unavailable")
    row = self.repo.get("supporting_document", tenant_id, second, added["documentId"])
    self.assertEqual(row["uploaded_at"], frozen.strftime("%Y-%m-%dT%H:%M:%SZ"))
    self.plugin._anchor_all_agreements()
    self.assertIn((ACTIVATED, OTHER, added["documentId"]), self.anchored(tenant_id))
    self.assertNotIn((UPLOADED, OTHER, added["documentId"]), self.anchored(tenant_id))

  def test_a_file_added_after_the_contract_activated_but_before_its_draft_row_is_deleted_is_an_upload(self):
    tenant_id, old_id = self.scenario()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    service = type(self.plugin._execution_service())
    with patch.object(service, "finish_tenant_contract_activation",
                      return_value={"success": False, "status_code": 409, "error": "conflict"}):
      self.activate_contract(tenant_id, second)
    self.assertIsNotNone(self.stored_contract(tenant_id, second))  # the draft row is still there
    added = ok(self, self.add(tenant_id, second, PNG_A))["document"]
    self.assertFalse(self.repo.get("supporting_document", tenant_id, second, added["documentId"]).get("on_draft"))
    self.assertIn((UPLOADED, OTHER, added["documentId"]), self.anchored(tenant_id))
    self.assertNotIn((ACTIVATED, OTHER, added["documentId"]), self.anchored(tenant_id))


  def stale_lookup(self):
    """A node whose replica has not seen this request's supporting row yet: its reads of that row answer None until it
    writes one itself (CStore has no compare-and-set)."""
    real_get, real_put, state = CstoreTenantAdministrationStore.get, CstoreTenantAdministrationStore.put, {"stale": True}
    def get(store, kind, *ids):
      return None if kind == "supporting_document" and state["stale"] else real_get(store, kind, *ids)
    def put(store, kind, *ids, record):
      if kind == "supporting_document":
        state["stale"] = False
      return real_put(store, kind, *ids, record=record)
    return patch.multiple(CstoreTenantAdministrationStore, get=get, put=put)

  def test_a_second_node_that_replaces_an_anchored_upload_never_answers_its_file_with_the_first_files_anchor(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    first = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]
    upload = "%s:%s:uploaded:1" % (engagement_id, first["documentId"])
    self.assertEqual(self.body(tenant_id, upload)["payload"]["file_sha256"], first["sha256"])
    node, self.plugin = self.plugin, self.other_node()
    try:
      with self.stale_lookup():
        refused(self, self.add(tenant_id, engagement_id, PNG_B, request_id=request_id), 409, "anchor_conflict")
    finally:
      self.plugin = node
    self.assertIn("attestation_anchor_conflict", [event for event, _ in self.events])

  def test_a_row_replaced_by_another_nodes_file_reads_its_anchor_as_mismatch_and_a_matching_row_is_unchanged(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    first = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]
    kept = ok(self, self.add(tenant_id, engagement_id, PNG_C))["document"]
    node, self.plugin = self.plugin, self.other_node()
    try:
      with self.stale_lookup():  # the second node's row (PNG_B) replaces the first under the first file's anchor
        refused(self, self.add(tenant_id, engagement_id, PNG_B, request_id=request_id), 409, "anchor_conflict")
    finally:
      self.plugin = node
    listed = {document["documentId"]: document
              for document in ok(self, self.plugin.list_supporting_documents(self.actor, tenant_id, engagement_id))["documents"]}
    self.assertNotEqual(listed[first["documentId"]]["sha256"], first["sha256"])  # the stored row holds PNG_B now
    self.assertEqual(listed[first["documentId"]]["attestation"]["status"], "mismatch")
    self.assertNotIn("txHash", listed[first["documentId"]]["attestation"])
    self.assertEqual(listed[kept["documentId"]]["attestation"]["status"], "queued")
    log = {row["eventKey"]: row["status"] for row in ok(self, self.plugin.list_attestation_log(self.actor, tenant_id))["rows"]}
    self.assertEqual((log["%s:%s:uploaded:1" % (engagement_id, first["documentId"])],
                      log["%s:%s:uploaded:1" % (engagement_id, kept["documentId"])]), ("mismatch", "queued"))

  def test_a_row_replaced_between_the_write_and_the_anchor_answers_the_stored_row_and_drops_this_nodes_file(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    documents, creator = self.plugin._document_store(), self.actor["account_id"]
    other = store_engagement_document(documents, filename="letter.png", content_b64=b64(PNG_B), tenant_id=tenant_id,
                                      uploaded_by=creator, kind="other", title="Scope letter", comment="from the client")
    real_put, mine = CstoreTenantAdministrationStore.put, []
    def put(store, kind, *ids, record):
      result = real_put(store, kind, *ids, record=record)
      if kind == "supporting_document" and not mine:  # the second node's write lands right after this one
        mine.append(record["ref"])
        real_put(store, kind, *ids, record=supporting_documents.new_row(*ids, {**other, "store": documents.name}))
      return result
    with patch.object(CstoreTenantAdministrationStore, "put", put):
      reply = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))
    self.assertTrue(reply["replayed"])
    self.assertEqual(reply["document"]["sha256"], other["sha256"])
    upload = "%s:%s:uploaded:1" % (engagement_id, reply["document"]["documentId"])
    self.assertEqual(self.body(tenant_id, upload)["payload"]["file_sha256"], other["sha256"])
    self.assertIsNone(self.documents.get(mine[0]))  # this node's file, named by no row, is gone

  def test_a_withdrawal_of_a_file_stored_under_another_files_upload_anchor_is_refused_and_never_linked_to_it(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    first = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]
    node, self.plugin = self.plugin, self.other_node()
    try:
      with self.stale_lookup():  # the stored row holds PNG_B now, under PNG_A's upload anchor
        refused(self, self.add(tenant_id, engagement_id, PNG_B, request_id=request_id), 409, "anchor_conflict")
    finally:
      self.plugin = node
    document_id, withdrawal = first["documentId"], "%s:%s:withdrawn:1" % (engagement_id, first["documentId"])
    refused(self, self.withdraw(tenant_id, engagement_id, document_id), 409, "anchor_conflict")
    self.assertIsNone(self.repo.get("supporting_document", tenant_id, engagement_id, document_id)["withdrawn"])
    self.assertNotIn(withdrawal, JobStateRepository(self.plugin).list_attest(tenant_id))  # no intent either
    row = self.repo.get("supporting_document", tenant_id, engagement_id, document_id)  # withdrawn by a path without the check
    self.repo.put("supporting_document", tenant_id, engagement_id, document_id, record=supporting_documents.withdraw(
      row, "Superseded", self.actor["account_id"], datetime.now(timezone.utc).isoformat()))
    self.plugin._anchor_all_agreements()
    self.assertNotIn(withdrawal, self.keys(tenant_id))
    self.assertIn(withdrawal, self.failed_keys())

  def test_a_malformed_outbox_row_is_written_whole_again_and_never_fails_a_withdrawal(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
    upload = "%s:%s:uploaded:1" % (engagement_id, document_id)
    field = ("jobs:attest:rows", tenant_id + "\x1f" + upload)
    row = self.store.data[field]
    self.store.data[field] = {key: value for key, value in row.items() if key != "hash"}
    withdrawn = ok(self, self.withdraw(tenant_id, engagement_id, document_id))
    self.assertIsNotNone(withdrawn["document"]["withdrawn"])
    self.assertEqual(self.hash_of(tenant_id, upload), row["hash"])  # the event's body, so the hash it always had

  def hang(self, target, attribute):
    """Patches `target.attribute` to block until the returned event is set (a hung R1FS relay)."""
    release, real = threading.Event(), getattr(target, attribute)
    def hung(*args, **kwargs):
      release.wait(10)
      return real(*args, **kwargs)
    return release, patch.object(target, attribute, hung)

  def test_an_upload_whose_anchor_pass_outlives_the_deadline_answers_503_and_its_replay_is_anchored(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    release, hung = self.hang(self.r1fs, "add_json")
    try:
      with patch.multiple(PLUGIN, AGREEMENT_ANCHOR_REQUEST_SECONDS=0.2, AGREEMENT_ANCHOR_GATE_SECONDS=0.2), hung:
        refused(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id), 503, "unavailable")
    finally:
      release.set()
    replayed = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))
    self.assertTrue(replayed["replayed"])
    self.assertIn((UPLOADED, OTHER, replayed["document"]["documentId"]), self.anchored(tenant_id))

  def test_an_upload_whose_conflict_check_read_outlives_the_deadline_answers_503(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    request_id = str(uuid4())
    release, hung = self.hang(self.r1fs, "get_json")
    try:
      with patch.multiple(PLUGIN, AGREEMENT_ANCHOR_REQUEST_SECONDS=0.2, AGREEMENT_ANCHOR_GATE_SECONDS=0.2), hung:
        started = time.monotonic()
        refused(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id), 503, "unavailable")
        self.assertLess(time.monotonic() - started, 5)
    finally:
      release.set()
    self.assertTrue(ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["replayed"])

  def test_a_tenant_delete_whose_anchor_pass_outlives_the_deadline_answers_503_and_keeps_its_files(self):
    tenant_id = self.slots_tenant()
    contract = self.tenant_row(tenant_id)["contract"]
    gate = threading.Event()
    def hung_pass(owner, tenant, written=None, lenient=False):
      gate.wait(10)
      return {}
    try:
      with patch.multiple(PLUGIN, AGREEMENT_ANCHOR_REQUEST_SECONDS=0.2, AGREEMENT_ANCHOR_GATE_SECONDS=0.2), \
           patch.object(type(self.plugin), "_anchor_agreements", hung_pass):
        refused(self, self.plugin.delete_tenant(self.actor, tenant_id), 503, "unavailable")
    finally:
      gate.set()
    self.assertIsNotNone(self.documents.get(contract["ref"]))


class TestAttestationField(_AnchorCase):
  def test_items_carry_the_raw_status_and_a_tx_hash_only_when_one_exists_beside_the_untouched_anchor(self):
    tenant_id, _ = self.scenario()
    ids = [ok(self, self.engagement_with(tenant_id, ("other", "Scope", raw)))["engagementId"] for raw in (PNG_A, PNG_B, PNG_C)]
    shown = lambda owner: ok(self, self.plugin.get_engagement(self.actor, tenant_id, owner))["engagement"]
    view = shown(ids[0])
    self.assertEqual(view["anchor"], {"status": "pending"})
    self.assertEqual(set(view["attestation"]), {"status", "hash"})
    self.assertEqual((view["attestation"]["status"], view["documents"][0]["attestation"]["status"]), ("queued", "queued"))
    hashes = [shown(owner)["attestation"]["hash"] for owner in ids]
    sink = _ScriptedSink(reverting={hashes[2]})
    sink.accepted[hashes[1]] = (1, 2, 2)  # already sent by an earlier tick: the resend is a duplicate, no tx hash known
    attestation = lambda owner: {key: value for key, value in shown(owner)["attestation"].items() if key != "hash"}
    drain(self.plugin, sink)
    activation = "%s:%s:activated:1" % (tenant_id, ids[0])
    tx_hash = self.outbox(tenant_id)[activation]["tx_hash"]
    self.assertEqual([attestation(owner) for owner in ids],
                     [{"status": "sent", "txHash": tx_hash}, {"status": "sent"}, {"status": "failed"}])
    sink.mine()
    drain(self.plugin, sink)
    self.assertEqual([attestation(owner) for owner in ids],
                     [{"status": "anchored", "txHash": tx_hash}, {"status": "anchored"}, {"status": "failed"}])
    row = self.outbox(tenant_id)[activation]
    self.store.data[("jobs:attest:rows", tenant_id + "\x1f" + activation)] = {**row, "status": "odd"}  # a status no sender writes
    self.assertNotIn("attestation", shown(ids[0]))
    self.store.data[("jobs:attest:rows", tenant_id + "\x1f" + activation)] = row
    calls = []
    real = JobStateRepository.list_attest
    with patch.object(JobStateRepository, "list_attest", lambda store, tenant: calls.append(tenant) or real(store, tenant)):
      listed = ok(self, self.plugin.list_engagements(self.actor, tenant_id))["engagements"]
    self.assertEqual((len(calls), len(listed), all("attestation" in item for item in listed)), (1, 4, True))

  def test_two_tenants_and_two_engagements_sharing_document_ids_keep_their_own_anchors(self):
    first, _ = self.scenario()
    second, _ = self.scenario()
    one = ok(self, self.engagement_with(first, ("other", "Scope", PNG_A)))["engagementId"]
    two = ok(self, self.engagement_with(first, ("other", "Scope", PNG_B)))["engagementId"]
    three = ok(self, self.engagement_with(second, ("other", "Scope", PNG_A)))["engagementId"]
    for tenant_id, owner in ((first, one), (first, two), (second, three)):
      self.assertIn("%s:ed_1:activated:1" % owner, self.keys(tenant_id))
    self.assertEqual(len([key for key in self.keys(first) if key.endswith(":ed_1:activated:1")]), 2)
    self.assertEqual(len([key for key in self.keys(second) if key.endswith(":ed_1:activated:1")]), 1)

  def test_an_item_stamped_before_the_cutoff_has_no_anchor_and_no_attestation_field(self):
    self.assertFalse(is_v2("2026-12-18T23:59:59Z"))
    self.assertTrue(is_v2(ATTEST_V2_CUTOFF.isoformat()))
    self.assertFalse(is_v2(None))
    with patch("extensions.business.cybersec.red_mesh.attestation_v2.body.ATTEST_V2_CUTOFF",
               datetime(2100, 1, 1, tzinfo=timezone.utc)):
      tenant_id, engagement_id = self.scenario()
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
      self.plugin._anchor_all_agreements()
      view = ok(self, self.plugin.get_engagement(self.actor, tenant_id, engagement_id))["engagement"]
    self.assertEqual(self.anchored(tenant_id), [])
    self.assertNotIn("attestation", view)


class TestAnyNodeAnchors(_AnchorCase):
  """Every node writes what any other writer of an event writes, so any node may write any anchor at any time."""

  def test_a_tenant_deleted_after_its_requests_keeps_its_anchors_and_their_signers(self):
    tenant_id = self.slots_tenant()
    contract = self.tenant_row(tenant_id)["contract"]
    signers = [{"fingerprint": signer["fingerprint"]} for signer in document_signer(self.documents, contract)]
    self.assertTrue(signers)
    ok(self, self.plugin.delete_tenant(self.actor, tenant_id))  # the files go with the tenant
    self.assertIsNone(self.documents.get(contract["ref"]))
    self.plugin._anchor_all_agreements()
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id))
    self.assertEqual(self.body(tenant_id, "%s:c_1:activated:1" % tenant_id)["payload"]["signer"], signers)

  def test_two_nodes_writing_one_tenants_anchors_at_once_leave_one_identical_row_per_event(self):
    node2 = self.other_node()
    tenant_id, engagement_id, _ = self.tenant_with_engagement()  # handled by node 1
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    ok(self, node2.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))  # a replay on node 2
    ok(self, node2.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
    hashes = {key: row["hash"] for key, row in self.outbox(tenant_id).items()}
    for key in [key for key in self.store.data if key[0] == "jobs:attest:rows"]:
      del self.store.data[key]  # lost: both nodes write every anchor again at once
    gate = threading.Barrier(2, timeout=10)
    passes = [threading.Thread(target=lambda node=node: gate.wait() is None or node._anchor_all_agreements())
              for node in (self.plugin, node2)]
    for thread in passes:
      thread.start()
    for thread in passes:
      thread.join(20)
    rows = self.outbox(tenant_id)
    self.assertEqual({key: row["hash"] for key, row in rows.items()}, hashes)
    self.assertFalse([row for row in rows.values() if "node" in row])

  def test_the_process_loop_tick_writes_the_anchors_a_crash_left_owed(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    for key in [key for key in self.store.data if key[0] == "jobs:attest:rows"]:
      del self.store.data[key]
    with patch(PLUGIN + ".AGREEMENT_RECONCILE_SECONDS", 0):
      self.run_process_tick()  # the real loop starts the pass; nothing here calls it
      self.plugin._agreement_reconcile_thread.join(10)
    self.assertIn(activation, self.keys(tenant_id))

  def test_an_anchor_pass_that_cannot_start_never_keeps_the_tick_from_halting_jobs(self):
    halted = []

    def no_thread(*args, **kwargs):
      raise RuntimeError("can't start new thread")
    with patch(PLUGIN + ".AGREEMENT_RECONCILE_SECONDS", 0), patch(PLUGIN + ".threading.Thread.start", no_thread):
      self.run_process_tick(halt=lambda owner: halted.append(owner))
    self.assertEqual(halted, [self.plugin])

  def run_process_tick(self, halt=lambda owner: None):
    """`process()` as the plugin loop runs it, with every other duty of the loop stubbed out."""
    cls = type(self.plugin)
    self.plugin.time = time.time
    self.plugin._PentesterApi01Plugin__warmupstart = 0
    self.plugin._PentesterApi01Plugin__warmup_done = True
    self.plugin.cfg_warmup_delay = 0
    self.plugin._semaphore_get_keys = lambda: []
    others = ("_discard_drained_manual_analysis", "_maybe_retire_tenant_integration_records", "_maybe_cleanup_checkpoints")
    plain = ("_maybe_publish_node_ip", "_maybe_launch_jobs", "_maybe_launch_model_test_jobs", "_publish_live_progress",
             "_maybe_stop_canceled_jobs", "_maybe_close_jobs", "_maybe_close_model_test_jobs",
             "_maybe_finalize_finished_model_test_jobs", "_maybe_fail_stale_model_test_jobs", "_maybe_hsync_live_progress",
             "_maybe_reannounce_worker_assignments", "_maybe_finalize_pass")
    for name in plain:
      setattr(self.plugin, name, lambda *args, **kwargs: None)
    with patch.multiple(cls, **{name: lambda *args, **kwargs: None for name in others}), \
         patch(PLUGIN + ".halt_local_engagement_jobs", halt), \
         patch(PLUGIN + ".BasePlugin.process", lambda owner: None, create=True):
      cls.process(self.plugin)


  def test_the_plugin_loop_ticks_the_signed_report_sweep(self):
    ticked = []
    with patch(PLUGIN + ".signed_sweep", ticked.append):
      self.run_process_tick()
    self.assertEqual(ticked, [self.plugin])


class TestAnchorInputsAndScope(_AnchorCase):
  def test_a_draft_whose_engagement_is_live_cannot_drop_or_replace_its_signed_pack(self):
    tenant_id = self.plain_tenant()
    draft_id = self.ready_child(tenant_id)
    with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.activate_engagement_draft(self.actor, draft_id), 503, "unavailable")
    pack = self.stored_child(draft_id)["document"]["document"]["ref"]
    refused(self, self.update_child(draft_id, {"document": {"state": "missing"}}), 409, "draft_locked")
    refused(self, self.upload_pack(draft_id), 409, "draft_locked")
    self.assertIn(pack, self.documents.envelopes)  # the live engagement's agreement file stays pinned
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    self.assertIn("%s:%s:activated:1" % (tenant_id, "en_" + draft_id[4:]), self.keys(tenant_id))

  def test_a_signed_envelope_is_read_once_per_anchor_so_a_later_outage_cannot_anchor_an_empty_signer(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    real_get, armed, reads = self.documents.get, [], []

    def get(key):  # from the anchor pass on, the first read works and any later one times out
      if armed and key == ref:
        reads.append(key)
        if len(reads) > 1:
          return None
      return real_get(key)
    self.documents.get = get
    with patch(PLUGIN + ".agreement_events", lambda facts: armed.append(1) or agreement_events(facts)):
      created = ok(self, self.engagement(tenant_id, document_refs=[ref]))
    self.assertEqual(len(reads), 1)
    self.assertTrue(self.body(tenant_id, "%s:ed_1:activated:1" % created["engagementId"])["payload"]["signer"])

  def test_an_engagement_whose_anchor_cannot_be_written_never_fails_another_engagements_requests(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    real_get, gone = self.documents.get, []
    # bound while readable, then its envelope is gone for good: that engagement's own anchor fails on every call
    self.documents.get = lambda key: None if key == ref and gone else real_get(key)
    with patch(PLUGIN + ".agreement_events", lambda facts: gone.append(1) or agreement_events(facts)):
      refused(self, self.engagement(tenant_id, document_refs=[ref]), 503, "unavailable")
    stuck = self.repo.list_engagements(tenant_id)[0]["engagement_id"]
    other = ok(self, self.engagement(tenant_id))["engagementId"]  # another engagement of the same tenant
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, other, "why"))
    refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, stuck, "why"), 503, "unavailable")
    self.assertIn("%s:ed_1:activated:1" % stuck, self.failed_keys())

  def test_a_deployment_without_a_key_shows_a_disabled_anchor_on_the_engagement_view(self):
    self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    shown = self.plugin.get_engagement(self.actor, tenant_id, engagement_id)
    self.assertEqual((shown["anchorStatus"], ok(self, shown)["engagement"]["anchor"]), ("disabled", {"status": "disabled"}))
    listed = ok(self, self.plugin.list_engagements(self.actor, tenant_id))
    self.assertEqual({view["anchor"]["status"] for view in listed["engagements"]}, {"disabled"})

  def test_a_deployment_without_a_key_says_so_on_its_replies_and_logs_it_once(self):
    logged = []
    self.plugin.P = lambda message, **kwargs: logged.append(message)
    self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    listed = self.plugin.list_supporting_documents(self.actor, tenant_id, engagement_id)
    self.assertEqual((listed["success"], listed["anchorStatus"]), (True, "disabled"))
    draft_id, request_id = self.ready_without_admin(nodes=[SHARED_A], domain_id="nokey"), str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    activated = self.plugin.activate_tenant(self.actor, request_id)
    other = activated["data"]["tenantId"]
    amended = self.plain_tenant()
    replies = [activated, self.plugin.activate_engagement_draft(self.actor, self.ready_child(other)),
               self.engagement(other), self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"),
               self.activate_contract(amended, self.ready_contract(amended, [SHARED_C]))]
    replies += [self.plugin.suspend_engagement(self.actor, other, ok(self, replies[2])["engagementId"], "why"),
                self.plugin.get_engagement(self.actor, tenant_id, engagement_id),
                self.plugin.list_engagements(self.actor, tenant_id)]
    self.assertEqual([(reply["success"], reply.get("anchorStatus")) for reply in replies], [(True, "disabled")] * 8)
    shown = [view["anchor"]["status"] for reply in replies for view in
             [reply["data"].get("engagement", reply["data"])] + reply["data"].get("engagements", []) if "anchor" in view]
    self.assertTrue(shown and set(shown) == {"disabled"})  # no engagement view promises an anchor, whatever its row
    self.plugin._anchor_all_agreements()
    self.assertEqual(len([message for message in logged if "ATTESTATION.PRIVATE_KEY" in message]), 1)


class TestActivationDecidesAnchoring(_AnchorCase):
  """Whether an activation is anchored is decided when it is committed; the draft's last save stays its time."""
  SAVED = "2026-12-18T10:00:00+00:00"

  def saved_before_the_cutoff(self, kind, *ids):
    self.repo.put(kind, *ids, record={**self.repo.get(kind, *ids), "updated_at": self.SAVED})

  def test_a_tenant_a_contract_and_an_engagement_saved_before_the_cutoff_and_activated_after_it_are_anchored(self):
    draft_id, request_id = self.ready_without_admin(nodes=[SHARED_A]), str(uuid4())
    tenant_id = ok(self, self.activate(draft_id, request_id))["tenantId"]
    for (hkey, key), value in self.store.data.items():  # prepared before the cutoff: the receipt and the tenant row
      if hkey == TENANCY_HKEY and json.loads(key)[0] in ("receipt", "tenant") and value.get("tenant_id") == tenant_id:
        value["created_at"] = self.SAVED
    ok(self, self.plugin.activate_tenant(self.actor, request_id))
    child = self.ready_child(tenant_id)
    self.saved_before_the_cutoff("engagement_draft", child)
    ok(self, self.plugin.activate_engagement_draft(self.actor, child))
    engagement_id = "en_" + child[4:]
    amended = self.plain_tenant()
    contract_id = self.ready_contract(amended, [SHARED_C])
    self.saved_before_the_cutoff("tenant_contract_draft", amended, contract_id)
    ok(self, self.activate_contract(amended, contract_id))
    for owner, key in ((tenant_id, "c_1:activated:1"), (tenant_id, "%s:activated:1" % engagement_id),
                       (amended, "%s:activated:2" % contract_id)):
      self.assertEqual(self.body(owner, "%s:%s" % (owner, key))["occurred_at"], "2026-12-18T10:00:00Z")
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))  # its lifecycle follows
    self.assertIn((SUSPENDED, ENGAGEMENT, engagement_id), self.anchored(tenant_id))

  def test_an_activation_committed_before_the_cutoff_is_never_anchored(self):
    tenant_id = self.plain_tenant()
    child = self.ready_child(tenant_id)
    with patch("extensions.business.cybersec.red_mesh.attestation_v2.body.ATTEST_V2_CUTOFF",
               datetime(2100, 1, 1, tzinfo=timezone.utc)):
      ok(self, self.plugin.activate_engagement_draft(self.actor, child))
      self.plugin._anchor_all_agreements()
    self.assertNotIn("%s:%s:activated:1" % (tenant_id, "en_" + child[4:]), self.keys(tenant_id))


class TestRequestScope(_AnchorCase):
  def stuck_engagement(self, tenant_id):
    """A revoked engagement whose agreement envelope is gone for good: its anchors fail on every call."""
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    real_get, gone = self.documents.get, []
    self.documents.get = lambda key: None if key == ref and gone else real_get(key)
    with patch(PLUGIN + ".agreement_events", lambda facts: gone.append(1) or agreement_events(facts)):
      refused(self, self.engagement(tenant_id, document_refs=[ref]), 503, "unavailable")
    stuck = self.repo.list_engagements(tenant_id)[0]["engagement_id"]
    refused(self, self.plugin.revoke_engagement(self.actor, tenant_id, stuck, "done"), 503, "unavailable")
    return stuck

  def test_a_tenant_activation_replay_and_an_amendment_never_fail_for_another_engagements_anchor(self):
    draft_id, request_id = self.ready_without_admin(nodes=[SHARED_A]), str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    stuck = self.stuck_engagement(tenant_id)
    ok(self, self.plugin.activate_tenant(self.actor, request_id))  # replay
    contract_id = self.ready_contract(tenant_id, [SHARED_C])
    ok(self, self.activate_contract(tenant_id, contract_id))
    ok(self, self.activate_contract(tenant_id, contract_id))  # replay
    self.assertIn("%s:ed_1:activated:1" % stuck, self.failed_keys())

  def test_an_amendment_replay_still_answers_503_while_a_moved_engagements_anchor_is_missing(self):
    tenant_id, old_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    ok(self, self.activate_contract(tenant_id, second))
    new_id = next(row["engagement_id"] for row in self.repo.list_engagements(tenant_id) if row["engagement_id"] != old_id)
    del self.store.data[("jobs:attest:rows", "%s\x1f%s:%s:activated:1" % (tenant_id, tenant_id, new_id))]
    with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.activate_contract(tenant_id, second), 503, "unavailable")
    ok(self, self.activate_contract(tenant_id, second))
    self.assertIn("%s:%s:activated:1" % (tenant_id, new_id), self.keys(tenant_id))

  def test_an_amendment_replay_does_not_answer_for_a_later_replacement_under_its_contract(self):
    tenant_id, old_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    ok(self, self.activate_contract(tenant_id, second))
    moved = next(row["engagement_id"] for row in self.repo.list_engagements(tenant_id) if row["engagement_id"] != old_id)
    later = self.copy(tenant_id, moved, second)  # a standalone replacement under the contract now in force
    with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.activate_engagement_draft(self.actor, later), 503, "unavailable")
    del self.documents.envelopes[self.stored_child(later)["document"]["document"]["ref"]]  # its anchor can never be built
    replayed = ok(self, self.activate_contract(tenant_id, second))
    self.assertTrue(replayed["replayed"])


class TestDraftActivationRetry(_AnchorCase):
  def committed_unanchored(self):
    tenant_id = self.plain_tenant()
    draft_id = self.ready_child(tenant_id)
    with patch.object(JobStateRepository, "put_attest", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.activate_engagement_draft(self.actor, draft_id), 503, "unavailable")
    return tenant_id, draft_id, self.stored_child(draft_id)["document"]

  def test_a_retry_whose_generated_pack_is_gone_replays_and_anchors(self):
    tenant_id, draft_id, slot = self.committed_unanchored()
    del self.documents.envelopes[slot["generated"]["ref"]]
    self.assertTrue(ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))["replayed"])
    self.assertIn("%s:%s:activated:1" % (tenant_id, "en_" + draft_id[4:]), self.keys(tenant_id))

  def test_a_retry_whose_signed_pack_is_gone_answers_503_not_a_document_refusal(self):
    _, draft_id, slot = self.committed_unanchored()
    del self.documents.envelopes[slot["document"]["ref"]]
    refused(self, self.plugin.activate_engagement_draft(self.actor, draft_id), 503, "unavailable")

  def test_a_draft_not_activated_yet_whose_pack_is_gone_is_still_refused(self):
    draft_id = self.ready_child(self.plain_tenant())
    del self.documents.envelopes[self.stored_child(draft_id)["document"]["document"]["ref"]]
    result = self.plugin.activate_engagement_draft(self.actor, draft_id)
    self.assertEqual((result["success"], result["status_code"]), (False, 400))


class TestTenantDeleteSettlesAgreements(_AnchorCase):
  """RM-335 R5d: a tenant delete writes its agreement anchors, confirmed, before the first document goes."""

  def test_a_delete_whose_owed_anchor_cannot_be_written_answers_503_after_the_mark_and_its_retry_finishes(self):
    tenant_id = self.slots_tenant()
    contract = self.tenant_row(tenant_id)["contract"]
    for key in [key for key in self.store.data if key[0] == "jobs:attest:rows"]:
      del self.store.data[key]  # lost: every anchor of the tenant is owed again
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.plugin.delete_tenant(self.actor, tenant_id), 503, "unavailable")
    self.assertIsInstance(self.repo.get("tenant", tenant_id)["deleting"], dict)  # marked: settled from a marked row
    self.assertIsNotNone(self.documents.get(contract["ref"]))
    ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    self.assertIsNone(self.documents.get(contract["ref"]))
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id))

  def test_a_withdrawal_committed_after_the_delete_settled_is_anchored_before_its_row_is_tombstoned(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
    withdrawal = "%s:%s:withdrawn:1" % (engagement_id, document_id)
    service = type(self.plugin._execution_service())
    real_finish = service.finish_tenant_delete
    def late_withdrawal(service_, actor, tenant_id, **kwargs):  # another node's withdrawal lands after the settle
      row = self.repo.get("supporting_document", tenant_id, engagement_id, document_id)
      if row["withdrawn"] is None:
        self.repo.put("supporting_document", tenant_id, engagement_id, document_id, record=supporting_documents.withdraw(
          row, "Superseded", self.actor["account_id"], datetime.now(timezone.utc).isoformat()))
      return real_finish(service_, actor, tenant_id, **kwargs)
    with patch.object(service, "finish_tenant_delete", late_withdrawal):
      with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
        refused(self, self.plugin.delete_tenant(self.actor, tenant_id), 503, "unavailable")
      self.assertIsNotNone(self.repo.get("supporting_document", tenant_id, engagement_id, document_id))  # kept: owed
      self.assertNotIn(withdrawal, self.keys(tenant_id))
      ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    self.assertIn(withdrawal, self.keys(tenant_id))
    self.assertIsNone(self.repo.get("tenant", tenant_id))

  def test_a_withdrawal_committed_between_the_deletes_row_read_and_its_tombstone_is_anchored_from_its_intent(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
    upload, withdrawal = ("%s:%s:%s:1" % (engagement_id, document_id, event) for event in ("uploaded", "withdrawn"))
    real_delete, landed = CstoreTenantAdministrationStore.delete, []
    def delete(store, kind, *ids):  # another node's withdrawal, authorized before the mark, commits right here
      if kind == "supporting_document" and not landed:
        row = real_get(store, kind, *ids)
        record = supporting_documents.withdraw(row, "Superseded", self.actor["account_id"],
                                               datetime.now(timezone.utc).isoformat())
        attach = self.plugin._owe_withdrawal(tenant_id, engagement_id, document_id)(record)  # the handler's hook
        real_put(store, kind, *ids, record=record)
        attach()
        landed.append(record)
      return real_delete(store, kind, *ids)
    real_get, real_put = CstoreTenantAdministrationStore.get, CstoreTenantAdministrationStore.put
    with patch.object(CstoreTenantAdministrationStore, "delete", delete):
      ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    self.assertTrue(landed)
    self.assertIsNone(self.repo.get("tenant", tenant_id))
    self.assertIn(withdrawal, self.intents(tenant_id))
    # the withdrawing request's own pass, after the tombstone: it anchors the intent, then answers 503 (tenant gone)
    self.assertEqual(self.plugin._agreement_anchors_unavailable(tenant_id, engagement_id)["status_code"], 503)
    self.assertEqual(self.body(tenant_id, withdrawal)["payload"]["depends_on"], self.hash_of(tenant_id, upload))
    self.assertNotIn(withdrawal, self.intents(tenant_id))

  def test_a_lifecycle_step_committed_after_the_delete_settled_is_recorded_from_its_marked_reread_and_anchored(self):
    # The writers of engagement rows and the contract block (suspend, resume, revoke, stop-all, amendment) share the
    # post-commit pass: a stale node's commit after the settle sees the mark, records its intent, then settles.
    from extensions.business.cybersec.red_mesh.tenancy.administration import _suspension_log
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    service = type(self.plugin._execution_service())
    real_finish, answers, written = service.finish_tenant_delete, [], []
    def late_suspend(service_, actor, tenant_id, **kwargs):  # another node's suspend lands after the settle
      if not written:
        row, now = self.repo.get("engagement", tenant_id, engagement_id), datetime.now(timezone.utc).isoformat()
        record = {**row, "suspension_log": _suspension_log(row, "suspended", self.actor["account_id"], now),
                  "suspended": True, "suspended_by": self.actor["account_id"], "suspended_at": now,
                  "suspend_reason": "pause"}
        self.repo.put("engagement", tenant_id, engagement_id, record=record)
        written.append(record)
        with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):  # its own pass, before the tombstone
          answers.append(self.plugin._agreement_anchors_unavailable(tenant_id, engagement_id, written=record))
      return real_finish(service_, actor, tenant_id, **kwargs)
    with patch.object(service, "finish_tenant_delete", late_suspend):
      ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    step = lifecycle_key(written[0])
    self.assertEqual(answers[0]["status_code"], 503)  # marked: it settles, never acknowledged unanchored
    self.assertIsNone(self.repo.get("tenant", tenant_id))
    self.assertIn(step, self.intents(tenant_id))
    self.plugin._anchor_all_agreements()
    self.assertEqual(self.body(tenant_id, step)["payload"], {"depends_on": self.hash_of(tenant_id, activation)})

  def test_the_anchor_pass_anchors_an_owed_withdrawal_of_a_tenant_whose_rows_are_gone(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
    withdrawal = "%s:%s:withdrawn:1" % (engagement_id, document_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      refused(self, self.withdraw(tenant_id, engagement_id, document_id), 503, "unavailable")
    self.assertIn(withdrawal, self.intents(tenant_id))
    for key in [key for key in self.store.data if key[0] == TENANCY_HKEY]:
      del self.store.data[key]  # every tenancy row gone, the outbox kept
    self.plugin._anchor_all_agreements()
    self.assertIn(withdrawal, self.keys(tenant_id))

  def test_without_a_key_a_delete_proceeds_and_logs_the_never_keyed_anchors_it_drops(self):
    logged = []
    self.plugin.P = lambda message, **kwargs: logged.append(message)
    self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
    tenant_id = self.slots_tenant()
    ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    self.assertIsNone(self.repo.get("tenant", tenant_id))
    self.assertTrue([message for message in logged if "never-keyed agreement anchor(s) of %s dropped" % tenant_id in message])

  def test_the_facts_of_a_tenant_that_cannot_be_read_raise_never_answer_empty(self):
    with self.assertRaises(TenantStoreError):
      self.plugin._execution_service().attestation_facts("t_absent")


class TestAgreementPassCoverage(_AnchorCase):
  """RM-335 R7/R8: the background pass covers marked tenants and skips a refused row without hiding its neighbours."""

  def erase_outbox(self):
    for key in [key for key in self.store.data if key[0] == "jobs:attest:rows"]:
      del self.store.data[key]

  def test_a_tenant_marked_for_delete_whose_delete_is_never_retried_gets_its_owed_anchors_from_the_pass(self):
    tenant_id = self.slots_tenant()
    self.erase_outbox()
    ok(self, self.plugin._call_tenant_administration("begin_tenant_delete", self.actor, tenant_id=tenant_id, mark=True))
    self.plugin._anchor_all_agreements()  # the process died after the mark: only the pass is left
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id))

  def test_a_malformed_tenant_row_and_a_malformed_engagement_skip_only_themselves_and_a_delete_keeps_their_sources(self):
    tenant_id, healthy_id = self.scenario()
    broken_id = ok(self, self.engagement(tenant_id))["engagementId"]
    self.erase_outbox()
    self.store.data[(TENANCY_HKEY, json.dumps(["engagement", "deployment", tenant_id, broken_id], separators=(",", ":")))] = "{"
    self.store.data[(TENANCY_HKEY, json.dumps(["tenant", "deployment", "t_broken"], separators=(",", ":")))] = "{"
    certificates = []
    with patch.object(type(self.plugin), "_anchor_all_certificates", lambda plugin: certificates.append(1)):
      self.plugin._anchor_all_agreements()
    keys = self.keys(tenant_id)
    self.assertIn("%s:%s:activated:1" % (tenant_id, healthy_id), keys)
    self.assertNotIn("%s:%s:activated:1" % (tenant_id, broken_id), keys)
    self.assertEqual(certificates, [1])
    contract = self.tenant_row(tenant_id)["contract"]
    self.assertFalse(self.plugin.delete_tenant(self.actor, tenant_id).get("success"))  # a delete reads strictly
    self.assertIsNotNone(self.documents.get(contract["ref"]))

  def test_a_marked_tenant_whose_files_are_gone_and_whose_anchor_rows_were_erased_finishes_its_delete(self):
    tenant_id = self.slots_tenant()
    service = type(self.plugin._execution_service())
    with patch.object(service, "finish_tenant_delete", return_value={"success": False, "status_code": 503}):
      self.assertFalse(self.plugin.delete_tenant(self.actor, tenant_id).get("success"))
    self.assertTrue(self.repo.get("tenant", tenant_id)["deleting"]["deleted_refs"])  # every file is gone
    self.erase_outbox()  # erasure (D2) after the files went: nothing is owed any more
    ok(self, self.plugin.delete_tenant(self.actor, tenant_id))
    self.assertIsNone(self.repo.get("tenant", tenant_id))
