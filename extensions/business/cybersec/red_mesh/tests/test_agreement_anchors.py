"""RM-339 phase 1: agreement anchors. The contract, the engagement, their signed documents and their
lifecycle are anchored by one `reconcile` that derives the events from committed rows. Real plugin
endpoints, administration service and CStore adapter, with the RM-337 outbox on the same in-memory store.

Transition matrix (new anchors per path; event / item codes, `p` parent, `d` document):

| path                                              | anchors                                              |
|---------------------------------------------------|------------------------------------------------------|
| activate_tenant, first contract                   | 1/1 c_1 (p); 1/3 and 1/4 for its two slots (d)       |
| create_engagement, direct                         | 1/2 (p); 1/7 other, 1/6 consent, 1/7 agreement (d)   |
| activate_engagement_draft (signed + generated)    | 1/2 (p, pack hash inside); the generated pack: none  |
| activate_tenant_contract, amendment + one move    | 1/1 c_2 (p); 1/2 new engagement; 3/2 old (revoke)    |
| amendment refused (engagements_to_move)           | none                                                 |
| suspend, resume (x2), revoke, stop-all            | 4/2, 5/2, 4/2, 5/2, 3/2, 4/2: one each, depends_on   |
| supporting upload on a live parent / withdraw     | 2/7 (d); 6/7 (d) depends_on the upload               |
| supporting upload on a draft parent               | none until the parent activates, then 1/7            |
| replay of any call above                          | none                                                 |
| draft save, sign, generate                        | none                                                 |
"""
import json
import threading
import time
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.attestation_v2 import anchor_event, read_body
from extensions.business.cybersec.red_mesh.attestation_v2.body import ATTEST_V2_CUTOFF, is_v2
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import drain, event_index
from extensions.business.cybersec.red_mesh.attestation_v2.sink import FakeAnchorSink, SinkReverted
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.tenancy import engagement_drafts
from extensions.business.cybersec.red_mesh.tenancy.administration import administration_unavailable
from extensions.business.cybersec.red_mesh.repositories.cstore import AttestationStoreError
from extensions.business.cybersec.red_mesh.services.tenant_contract import document_signer

from .asset_fixture import pick
from .signed_pdf_fixture import signed_variant
from .test_engagement_drafts import SCHEDULE_PDF
from .test_supporting_documents import PNG_A, PNG_B, PNG_C, _SupportingCase, b64
from .test_tenant_contracts import SHARED_A, SHARED_C
from .test_tenant_drafts import ok, refused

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
    return JobStateRepository(self.plugin).list_attest(tenant_id)

  def anchored(self, tenant_id):
    """Every anchor as (event, item, subject), sorted."""
    return sorted((row["event_type"], row["item_type"], row["subject_id"])
                  for key, row in self.outbox(tenant_id).items() if not key.startswith("ek:"))

  def delta(self, tenant_id, before):
    after = self.anchored(tenant_id)
    for entry in before:
      after.remove(entry)
    return after

  def body(self, tenant_id, event_key):
    rows = self.outbox(tenant_id)
    return json.loads(read_body(self.plugin, tenant_id, event_index(rows)[event_key]["hash"]))

  def hash_of(self, tenant_id, event_key):
    return event_index(self.outbox(tenant_id))[event_key]["hash"]

  def keys(self, tenant_id):
    return sorted(event_index(self.outbox(tenant_id)))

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
    self.assertEqual([body["signer"]], [{key: signer[key] for key in ("fingerprint", "subject")}
                                        for signer in document_signer(self.documents, contract)])
    before = self.anchored(tenant_id)
    created = ok(self, self.engagement_with(tenant_id, ("other", "Scope", PNG_A), ("third_party_consent", "Consent", PNG_B),
                                            ("agreement", "Letter", signed_variant("letter"))))
    engagement_id = created["engagementId"]
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, ENGAGEMENT, engagement_id), (ACTIVATED, OTHER, "ed_1"), (ACTIVATED, CONSENT, "ed_2"),
      (ACTIVATED, OTHER, "ed_3")]))
    key = lambda document: "%s:%s:activated:1" % (engagement_id, document)
    self.assertEqual(set(self.body(tenant_id, key("ed_1"))["payload"]), {"parent_id", "file_sha256"})  # unsigned: no signer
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
    self.assertEqual(self.body(tenant_id, "%s:c_2:activated:2" % tenant_id)["payload"]["version"], 2)
    self.assertEqual(self.body(tenant_id, "%s:%s:revoked:1" % (tenant_id, old_id))["payload"],
                     {"depends_on": self.hash_of(tenant_id, old_key)})
    again = self.anchored(tenant_id)
    ok(self, self.activate_contract(tenant_id, second))  # replay
    self.assertEqual(self.anchored(tenant_id), again)

  def test_a_document_with_several_signers_is_held_and_the_rest_anchors(self):
    tenant_id = self.plain_tenant()
    refs = [self.upload_document(tenant_id, "agreement", "Two", signed_variant("two")),
            self.upload_document(tenant_id, "other", "Note", PNG_A)]
    two = self.documents.envelopes[refs[0]]
    two["signer"] = two["signer"] + two["signer"]
    before = self.anchored(tenant_id)
    created = ok(self, self.engagement(tenant_id, document_refs=refs))
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, ENGAGEMENT, created["engagementId"]), (ACTIVATED, OTHER, "ed_2")]))


  def test_a_signed_document_whose_envelope_cannot_be_read_is_held_until_it_can_not_anchored_as_unsigned(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      created = ok(self, self.engagement(tenant_id, document_refs=[ref]))
    envelope = self.documents.envelopes.pop(ref)
    self.plugin._reconcile_agreements(tenant_id)
    key = "%s:ed_1:activated:1" % created["engagementId"]
    self.assertNotIn(key, self.keys(tenant_id))  # held, not anchored as unsigned
    self.assertIn("attestation_anchor_failed", [event for event, _ in self.events])
    self.documents.envelopes[ref] = envelope
    self.plugin._reconcile_agreements(tenant_id)
    self.assertIn("signer", self.body(tenant_id, key)["payload"])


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
      engagement_id = ok(self, self.engagement(tenant_id))["engagementId"]  # its activation anchor is still owed
    reader = self.member(tenant_id, "reader", "tenant_user")
    rows = dict(self.outbox(tenant_id))
    calls = [self.plugin.revoke_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.suspend_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.resume_engagement(reader, tenant_id, engagement_id, "why"),
             self.plugin.stop_engagement_jobs(reader, tenant_id, engagement_id, str(uuid4()), "why")]
    self.assertEqual([call["status_code"] for call in calls], [403] * 4)
    self.assertEqual(self.outbox(tenant_id), rows)

  def test_a_resume_is_refused_while_the_suspend_cannot_follow_a_held_activation_and_a_revoke_still_goes_ahead(self):
    tenant_id = self.plain_tenant()
    draft_id = self.ready_child(tenant_id)
    for envelope in self.documents.envelopes.values():
      if isinstance(envelope.get("signer"), list):
        envelope["signer"] = envelope["signer"] * 2  # several signers: the activation is held
    engagement_id = "en_" + draft_id[4:]
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "why"))
    refused(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "back"), 503, "unavailable")
    self.assertIsNotNone(self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"])
    ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))


  def test_a_resume_is_refused_and_keeps_suspended_at_when_the_pre_call_answers_503(self):
    for failing in ("authorize_engagement_operation", "get_engagement"):
      tenant_id, engagement_id, _ = self.tenant_with_engagement()
      with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
        ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
      real = self.plugin._call_tenant_administration
      outage = lambda op, actor, _real=real, _failing=failing, **kw: (
        administration_unavailable() if op == _failing else _real(op, actor, **kw))
      with patch.object(self.plugin, "_call_tenant_administration", side_effect=outage):
        refused(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"), 503, "unavailable")
      row = self.repo.get("engagement", tenant_id, engagement_id)
      self.assertEqual((row["suspended_at"], row.get("resumed_at")), (suspended_at, None), failing)


class TestLifecycleAnchors(_AnchorCase):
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

  def test_a_suspend_answers_applied_while_a_slow_reconcile_runs_on_and_completes_later(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    real, release, started = self.plugin._reconcile_agreements, threading.Event(), threading.Event()
    calls = []
    def slow_after_the_write(*args, **kwargs):
      calls.append(1)
      if len(calls) > 1:  # the pass that follows the write waits on a slow R1FS
        started.set()
        release.wait(10)
      return real(*args, **kwargs)
    with patch(PLUGIN + ".RECONCILE_BUDGET_SECONDS", 0.2), \
         patch.object(self.plugin, "_reconcile_agreements", side_effect=slow_after_the_write):
      answered = time.monotonic()
      result = ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      self.assertLess(time.monotonic() - answered, 5)
      self.assertTrue(started.is_set())
      self.assertIsNotNone(result["suspendedAt"])
      self.assertEqual(self.delta(tenant_id, base), [])  # not anchored yet
      release.set()
      deadline = time.monotonic() + 10
      while not self.delta(tenant_id, base) and time.monotonic() < deadline:
        time.sleep(0.05)
    self.assertEqual(self.delta(tenant_id, base), [(SUSPENDED, ENGAGEMENT, engagement_id)])

  def test_one_tenants_slow_reconcile_does_not_delay_another_tenants_bounded_reconcile(self):
    release, started = threading.Event(), threading.Event()
    def reconcile(tenant_id, *args, **kwargs):
      if tenant_id == "tenant-a":
        started.set()
        release.wait(10)
      return True
    try:
      with patch.object(self.plugin, "_reconcile_agreements", side_effect=reconcile):
        self.plugin._reconcile_agreements_bounded("tenant-a", budget=0.05)  # times out, keeps running on its thread
        self.assertTrue(started.wait(5))
        began = time.monotonic()
        self.assertTrue(self.plugin._reconcile_agreements_bounded("tenant-b", budget=5))
        self.assertLess(time.monotonic() - began, 2)
    finally:
      release.set()

  def test_a_suspend_and_resume_answer_promptly_while_the_document_store_blocks(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      added = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]  # an unanchored file: its anchor reads R1FS
    release = threading.Event()
    real_get = self.documents.get
    self.documents.get = lambda ref, *args, **kw: release.wait(10) and real_get(ref, *args, **kw)  # a dead relay
    try:
      with patch(PLUGIN + ".RECONCILE_BUDGET_SECONDS", 0.2), patch(PLUGIN + ".RECONCILE_PRE_CALL_BUDGET_SECONDS", 0.2):
        started = time.monotonic()
        suspended = ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
        resumed = ok(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
        self.assertLess(time.monotonic() - started, 5)
      self.assertIsNotNone(suspended["suspendedAt"])
      self.assertTrue(resumed["resumedAt"])
      self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id), (RESUMED, ENGAGEMENT, engagement_id)]))  # the gate anchored it without a document read
    finally:
      release.set()
      self.documents.get = real_get

  def test_a_revoke_while_suspended_still_anchors_the_suspend_it_overwrites(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    self.assertEqual(self.delta(tenant_id, base), [(SUSPENDED, ENGAGEMENT, engagement_id)])

  def test_a_caller_with_no_access_to_the_tenant_reads_and_writes_no_anchor_on_any_lifecycle_endpoint(self):
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      tenant_id, engagement_id, _ = self.tenant_with_engagement()
      second = self.ready_contract(tenant_id, [SHARED_C])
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

  def test_a_suspend_the_outage_kept_unanchored_is_anchored_by_the_next_resume_before_it_overwrites_the_row(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    self.assertEqual(self.anchored(tenant_id), base)
    ok(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
    self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id),
                                                          (RESUMED, ENGAGEMENT, engagement_id)]))

  def test_a_resume_is_refused_and_writes_nothing_while_the_pending_suspend_cannot_be_anchored(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
      refused(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"), 503, "unavailable")
    row = self.repo.get("engagement", tenant_id, engagement_id)
    self.assertEqual((row["suspended_at"], row.get("resumed_at")), (suspended_at, None))
    ok(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"))  # the outage over: both anchored
    self.assertEqual([event for event, _, _ in self.anchored(tenant_id) if event in (SUSPENDED, RESUMED)],
                     [SUSPENDED, RESUMED])

  def test_a_revoke_goes_ahead_during_the_outage_and_logs_the_key_of_the_suspend_it_could_not_anchor(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_a_replacement_that_revokes_goes_ahead_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
      draft_id = ok(self, self.plugin.create_engagement_draft(
        self.actor, tenant_id, str(uuid4()), "Replacement", supersedes=engagement_id))["engagement_draft_id"]
      self.fill(draft_id)
      self.generate_pack(draft_id)
      ok(self, self.upload_pack(draft_id))
      ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id, revoke_superseded=True))
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_a_stop_all_goes_ahead_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
      with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
        ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_a_suspend_is_refused_and_changes_nothing_when_the_pre_call_answers_503(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    before = dict(self.repo.get("engagement", tenant_id, engagement_id))
    real = self.plugin._call_tenant_administration
    for failing in ("authorize_engagement_operation", "get_engagement"):
      outage = lambda op, actor, _real=real, _failing=failing, **kw: (
        administration_unavailable() if op == _failing else _real(op, actor, **kw))
      with patch.object(self.plugin, "_call_tenant_administration", side_effect=outage):
        refused(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "again"), 503, "unavailable")
      self.assertEqual(self.repo.get("engagement", tenant_id, engagement_id), before, failing)

  def test_an_amendment_is_refused_and_moves_nothing_while_a_suspend_cannot_be_anchored(self):
    tenant_id, old_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, old_id, "pause"))
      before = dict(self.repo.get("engagement", tenant_id, old_id))
      refused(self, self.activate_contract(tenant_id, second), 503, "unavailable")
    self.assertEqual(self.repo.get("engagement", tenant_id, old_id), before)
    ok(self, self.activate_contract(tenant_id, second))  # the outage over

  def test_an_anchor_failure_never_fails_the_transition_and_the_next_call_recovers_in_order(self):
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      tenant_id, engagement_id, activation = self.tenant_with_engagement()
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    self.assertEqual(self.anchored(tenant_id), [])
    self.assertIn("attestation_anchor_failed", [event for event, _ in self.events])
    self.assertNotIn("outage", json.dumps(self.events))  # the class name only
    self.plugin._reconcile_agreements(tenant_id)
    self.assertEqual(self.anchored(tenant_id), sorted([
      (ACTIVATED, CONTRACT, "c_1"), (ACTIVATED, ENGAGEMENT, engagement_id), (REVOKED, ENGAGEMENT, engagement_id)]))
    self.assertEqual(self.body(tenant_id, "%s:%s:revoked:1" % (tenant_id, engagement_id))["payload"],
                     {"depends_on": self.hash_of(tenant_id, activation)})

  def test_a_crash_after_the_first_of_several_anchors_is_finished_by_a_replay_without_doubling(self):
    tenant_id = self.plain_tenant()
    before, request_id = self.anchored(tenant_id), str(uuid4())
    refs = [self.upload_document(tenant_id, "other", "A", PNG_A), self.upload_document(tenant_id, "other", "B", PNG_B)]

    def crash_on_second(owner, **kwargs):
      if kwargs["event_key"].endswith(":ed_1:activated:1"):
        raise _Crash()  # not an `Exception`: the node dies here, reconcile cannot catch and continue
      return anchor_event(owner, **kwargs)
    with patch(PLUGIN + ".anchor_event", crash_on_second), self.assertRaises(_Crash):
      self.engagement(tenant_id, request_id=request_id, document_refs=refs)
    self.assertEqual(len(self.delta(tenant_id, before)), 1)  # the engagement row is committed, one of three anchors exists
    replayed = ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=refs))
    self.assertTrue(replayed["replayed"])
    self.assertEqual(self.delta(tenant_id, before), sorted([
      (ACTIVATED, ENGAGEMENT, replayed["engagementId"]), (ACTIVATED, OTHER, "ed_1"), (ACTIVATED, OTHER, "ed_2")]))
    self.assertEqual(len(self.r1fs.bodies), len(before) + 3)  # nothing re-anchored: one body per event
    self.assertEqual({row["status"] for key, row in self.outbox(tenant_id).items() if not key.startswith("ek:")}, {"queued"})  # phase 1 hands nothing to the sender


  def test_a_row_visible_locally_but_never_confirmed_is_written_again_and_nothing_follows_it_before(self):
    real = JobStateRepository.put_attest

    def unconfirmed(store, tenant, key, value):
      real(store, tenant, key, value)  # visible here, as after a peer timeout
      if not key.startswith("ek:"):
        raise AttestationStoreError("not confirmed")
      return value
    with patch.object(JobStateRepository, "put_attest", unconfirmed):
      tenant_id, engagement_id, activation = self.tenant_with_engagement()
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
      self.assertNotIn("%s:%s:revoked:1" % (tenant_id, engagement_id), self.keys(tenant_id))  # its predecessor is unconfirmed
    written = []

    def spy(store, tenant, key, value):
      written.append(key)
      return real(store, tenant, key, value)
    with patch.object(JobStateRepository, "put_attest", spy):
      self.plugin._reconcile_agreements(tenant_id)
    self.assertIn(self.hash_of(tenant_id, activation), written)  # the unconfirmed row is written again, confirmed
    self.assertIn("%s:%s:revoked:1" % (tenant_id, engagement_id), self.keys(tenant_id))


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
      added = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]
    self.assertEqual(self.anchored(tenant_id), base)
    self.assertTrue(ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["replayed"])
    self.assertEqual(self.delta(tenant_id, base), [(UPLOADED, OTHER, added["documentId"])])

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
        ok(self, self.activate_contract(tenant_id, second))
    row = self.repo.get("supporting_document", tenant_id, second, added["documentId"])
    self.assertEqual(row["uploaded_at"], frozen.strftime("%Y-%m-%dT%H:%M:%SZ"))
    self.plugin._reconcile_agreements(tenant_id)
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
    self.plugin._reconcile_agreements(tenant_id)
    self.assertIn((UPLOADED, OTHER, added["documentId"]), self.anchored(tenant_id))
    self.assertNotIn((ACTIVATED, OTHER, added["documentId"]), self.anchored(tenant_id))


  def test_a_malformed_outbox_row_never_fails_a_withdrawal_that_succeeded(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A))["document"]["documentId"]
    upload = self.hash_of(tenant_id, "%s:%s:uploaded:1" % (engagement_id, document_id))
    row = self.store.data[("jobs:attest:t:" + tenant_id, upload)]
    self.store.data[("jobs:attest:t:" + tenant_id, upload)] = {key: value for key, value in row.items() if key != "hash"}
    withdrawn = ok(self, self.withdraw(tenant_id, engagement_id, document_id))
    self.assertIsNotNone(withdrawn["document"]["withdrawn"])
    self.assertNotIn("attestation", withdrawn["document"])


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
    drain(self.plugin, sink, [tenant_id])
    tx_hash = self.outbox(tenant_id)[hashes[0]]["tx_hash"]
    self.assertEqual([attestation(owner) for owner in ids],
                     [{"status": "sent", "txHash": tx_hash}, {"status": "sent"}, {"status": "failed"}])
    sink.mine()
    drain(self.plugin, sink, [tenant_id])
    self.assertEqual([attestation(owner) for owner in ids],
                     [{"status": "anchored", "txHash": tx_hash}, {"status": "anchored"}, {"status": "failed"}])
    row = self.outbox(tenant_id)[hashes[0]]
    self.store.data[("jobs:attest:t:" + tenant_id, row["hash"])] = {**row, "status": "odd"}  # a status no sender writes
    self.assertNotIn("attestation", shown(ids[0]))
    self.store.data[("jobs:attest:t:" + tenant_id, row["hash"])] = row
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
      view = ok(self, self.plugin.get_engagement(self.actor, tenant_id, engagement_id))["engagement"]
    self.assertEqual(self.anchored(tenant_id), [])
    self.assertNotIn("attestation", view)
