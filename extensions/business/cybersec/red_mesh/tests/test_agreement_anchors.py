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

  def raw_outbox(self, tenant_id):
    return JobStateRepository(self.plugin).list_attest(tenant_id)

  def outbox(self, tenant_id):
    """The outbox after the process loop's pass: a request only writes its row or log entry, the pass anchors."""
    self.plugin._drain_agreement_intents()
    return self.raw_outbox(tenant_id)

  def anchored(self, tenant_id, swept=True):
    """Every anchor as (event, item, subject), sorted; `swept=False` reads the outbox as it is."""
    rows = self.outbox(tenant_id) if swept else self.raw_outbox(tenant_id)
    return sorted((row["event_type"], row["item_type"], row["subject_id"])
                  for key, row in rows.items() if not key.startswith("ek:"))

  def delta(self, tenant_id, before, swept=True):
    after = self.anchored(tenant_id, swept)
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
  def test_an_activation_whose_intent_write_is_not_confirmed_is_refused_and_the_retry_queues_it(self):
    draft_id = self.ready_without_admin(nodes=[SHARED_A])
    request_id = str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    with patch.object(JobStateRepository, "put_intent", side_effect=AttestationStoreError("unconfirmed")):
      refused(self, self.plugin.activate_tenant(self.actor, request_id), 503, "unavailable")
    self.assertEqual(JobStateRepository(self.plugin).list_intents(), {})
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id))

  def test_a_replayed_activation_writes_a_queued_intent_again_confirmed_instead_of_skipping_it(self):
    draft_id = self.ready_without_admin(nodes=[SHARED_A])
    request_id = str(uuid4())
    ok(self, self.activate(draft_id, request_id))
    tenant_id = ok(self, self.plugin.activate_tenant(self.actor, request_id))["tenantId"]
    store = JobStateRepository(self.plugin)
    queued = store.list_intents()
    self.assertTrue(queued)
    with patch.object(JobStateRepository, "put_intent", autospec=True) as put:
      ok(self, self.plugin.activate_tenant(self.actor, request_id))
    self.assertEqual({store.intent_field(tenant_id, call.args[2]) for call in put.call_args_list}, set(queued))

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
    self.assertEqual(body["signer"], [{key: signer[key] for key in ("fingerprint", "subject")}
                                      for signer in document_signer(self.documents, contract)])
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
    self.assertEqual(self.body(tenant_id, "%s:c_2:activated:2" % tenant_id)["payload"]["version"], 2)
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


  def test_a_signed_document_whose_envelope_cannot_be_read_when_the_request_queues_gets_no_intent_until_a_replay_can(self):
    tenant_id = self.plain_tenant()
    ref = self.upload_document(tenant_id, "agreement", "Letter", signed_variant("letter"))
    created = ok(self, self.engagement(tenant_id, document_refs=[ref]))
    store = JobStateRepository(self.plugin)
    for field in store.list_intents():
      store.owner.chainstore_hset(hkey=store.intent_hkey(), key=field, value=None)
    envelope = self.documents.envelopes.pop(ref)
    self.assertFalse(self.plugin._record_agreement_intents(tenant_id))
    self.plugin._drain_agreement_intents()
    key = "%s:ed_1:activated:1" % created["engagementId"]
    self.assertNotIn(key, self.keys(tenant_id))  # no intent, not anchored as unsigned
    self.assertIn("attestation_reconcile_failed", [event for event, _ in self.events])
    self.documents.envelopes[ref] = envelope
    self.assertTrue(self.plugin._record_agreement_intents(tenant_id))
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

  def test_a_stop_all_halts_the_jobs_before_its_intent_is_replicated(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    order = []
    def replicate(store, *args, **kwargs):
      order.append("intent")
    with patch.object(JobStateRepository, "put_intent", replicate), \
         patch(PLUGIN + ".serve_stop_all", lambda owner, data: order.append("halt") or data):
      ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
    self.assertEqual(order[0], "halt")
    self.assertIn("intent", order)

  def test_a_stop_all_answers_and_halts_the_jobs_while_a_reconcile_blocks_and_the_loop_anchors_its_suspend_later(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    release, served = threading.Event(), []
    real = self.plugin._drain_agreement_intents
    blocking = lambda *args, **kwargs: release.wait(10) and real(*args, **kwargs)
    with patch.object(self.plugin, "_drain_agreement_intents", side_effect=blocking), \
         patch(PLUGIN + ".serve_stop_all", lambda owner, data: served.append(data) or data):
      started = time.monotonic()
      ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
      self.assertLess(time.monotonic() - started, 5)
    release.set()
    self.assertEqual((len(served), self.anchored(tenant_id, swept=False)), (1, base))  # the row was written, nothing anchored yet
    with patch(PLUGIN + ".AGREEMENT_RECONCILE_SECONDS", 0):
      self.plugin._maybe_drain_agreement_intents()  # the process loop's tick
      self.plugin._agreement_reconcile_thread.join(10)
    self.assertEqual(self.delta(tenant_id, base, swept=False), [(SUSPENDED, ENGAGEMENT, engagement_id)])

  def handler_calls(self):
    """Each handler that queues an anchor intent: a setup that builds its own tenant and returns the call to make."""
    def lifecycle(name):
      def setup():
        tenant_id, engagement_id, _ = self.tenant_with_engagement()
        return lambda: getattr(self.plugin, name)(self.actor, tenant_id, engagement_id, "why")
      return setup
    def stop_all():
      tenant_id, engagement_id, _ = self.tenant_with_engagement()
      def call():
        with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
          return self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt")
      return call
    def activate_tenant():
      draft_id = self.ready_without_admin(nodes=[SHARED_A])
      request_id = str(uuid4())
      ok(self, self.activate(draft_id, request_id))
      return lambda: self.plugin.activate_tenant(self.actor, request_id)
    def activate_contract():
      tenant_id, old_id = self.scenario()
      second = self.ready_contract(tenant_id, [SHARED_C])
      self.copy(tenant_id, old_id, second)
      return lambda: self.activate_contract(tenant_id, second)
    def activate_engagement_draft():
      draft_id = self.ready_child(self.plain_tenant())
      return lambda: self.plugin.activate_engagement_draft(self.actor, draft_id)
    def create_engagement():
      tenant_id = self.plain_tenant()
      return lambda: self.engagement(tenant_id)
    def supporting(withdraw):
      def setup():
        tenant_id, engagement_id, _ = self.tenant_with_engagement()
        request_id = str(uuid4())
        document_id = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]["documentId"]
        if withdraw:
          return lambda: self.withdraw(tenant_id, engagement_id, document_id)
        return lambda: self.add(tenant_id, engagement_id, PNG_A, request_id=request_id)  # a replay
      return setup
    return {"activate_tenant": activate_tenant, "activate_tenant_contract": activate_contract,
            "activate_engagement_draft": activate_engagement_draft, "create_engagement": create_engagement,
            "revoke_engagement": lifecycle("revoke_engagement"), "suspend_engagement": lifecycle("suspend_engagement"),
            "resume_engagement": lifecycle("resume_engagement"), "stop_engagement_jobs": stop_all,
            "add_supporting_document": supporting(False), "withdraw_supporting_document": supporting(True)}

  def test_no_request_handler_waits_on_a_reconcile_or_an_anchor_write(self):
    release = threading.Event()
    blocking = lambda *args, **kwargs: release.wait(10)
    handlers = self.handler_calls()
    try:
      for name, setup in handlers.items():
        with self.subTest(handler=name):
          call = setup()
          with patch.object(self.plugin, "_drain_agreement_intents", side_effect=blocking), \
               patch(PLUGIN + ".anchor_event", side_effect=blocking):
            started = time.monotonic()
            ok(self, call())
            self.assertLess(time.monotonic() - started, 5)
    finally:
      release.set()

  def test_every_handler_that_queues_an_intent_answers_503_and_replays_when_the_write_is_not_confirmed(self):
    for name, setup in self.handler_calls().items():
      with self.subTest(handler=name):
        call = setup()
        with patch.object(JobStateRepository, "put_intent", side_effect=AttestationStoreError("unconfirmed")):
          refused(self, call(), 503, "unavailable")
        self.assertNotEqual(call().get("status_code"), 503)  # the retry replays and queues

  def test_a_suspend_then_revoke_of_one_engagement_anchors_once_while_a_slow_drain_blocks_on_an_anchor(self):
    tenant_id = self.plain_tenant()
    first = ok(self, self.engagement_with(tenant_id, ("other", "Scope letter", PNG_A)))["engagementId"]
    second = ok(self, self.engagement(tenant_id))["engagementId"]  # nothing of either is anchored yet
    release, started, real_anchor = threading.Event(), threading.Event(), anchor_event
    def anchor(*args, **kwargs):
      if not started.is_set():  # only the first anchor, the slow pass's, waits
        started.set()
        release.wait(10)
      return real_anchor(*args, **kwargs)
    slow = threading.Thread(target=self.plugin._drain_agreement_intents)
    try:
      with patch(PLUGIN + ".anchor_event", anchor):
        slow.start()
        self.assertTrue(started.wait(10))  # the slow drain is inside its first anchor
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, second, "pause"))
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, second, "done"))
      self.plugin._drain_agreement_intents()  # the next tick, while the slow pass is still anchoring
      release.set()
      slow.join(10)
      self.assertFalse(slow.is_alive())
    finally:
      release.set()
    anchors = self.anchored(tenant_id)
    self.assertEqual([anchors.count((event, ENGAGEMENT, second)) for event in (SUSPENDED, REVOKED)], [1, 1])
    self.assertEqual(len(anchors), len(self.keys(tenant_id)))  # one outbox row per event, none twice

  def test_a_revoke_while_suspended_still_anchors_the_suspend_it_overwrites(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    base = self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))  # overwrites the row's suspend
    self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id), (REVOKED, ENGAGEMENT, engagement_id)]))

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
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      self.plugin._drain_agreement_intents()  # the process loop's pass during the outage
    self.assertEqual(self.anchored(tenant_id, swept=False), base)
    ok(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
    self.assertEqual(self.delta(tenant_id, base), sorted([(SUSPENDED, ENGAGEMENT, engagement_id),
                                                          (RESUMED, ENGAGEMENT, engagement_id)]))

  def test_a_resume_goes_ahead_while_the_suspend_is_unanchored_and_both_anchor_later_with_their_original_time(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      ok(self, self.plugin.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
    row = self.repo.get("engagement", tenant_id, engagement_id)
    self.assertFalse(row["suspended"])
    self.assertEqual([(step["event"], step["by"]) for step in row["suspension_log"]],
                     [("suspended", self.actor["account_id"]), ("resumed", self.actor["account_id"])])
    stamps = [step["at"] for step in row["suspension_log"]]
    time.sleep(1.1)  # the outage ends later than the transitions
    self.plugin._drain_agreement_intents()
    for event, stamp in zip(("suspended", "resumed"), stamps):
      key = next(key for key in self.keys(tenant_id) if ":%s:" % event in key)
      self.assertEqual(self.body(tenant_id, key)["occurred_at"], stamp[:19] + "Z")

  def test_a_revoke_goes_ahead_during_the_outage_and_logs_the_key_of_the_suspend_it_could_not_anchor(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
    ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      self.plugin._drain_agreement_intents()
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_a_replacement_that_revokes_goes_ahead_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
    draft_id = ok(self, self.plugin.create_engagement_draft(
      self.actor, tenant_id, str(uuid4()), "Replacement", supersedes=engagement_id))["engagement_draft_id"]
    self.fill(draft_id)
    self.generate_pack(draft_id)
    ok(self, self.upload_pack(draft_id))
    ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id, revoke_superseded=True))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      self.plugin._drain_agreement_intents()
    self.assertFalse(self.repo.get("engagement", tenant_id, engagement_id)["active"])
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_a_stop_all_goes_ahead_during_the_outage_and_logs_the_suspend_key(self):
    tenant_id, engagement_id, _ = self.tenant_with_engagement()
    self.anchored(tenant_id)
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    suspended_at = self.repo.get("engagement", tenant_id, engagement_id)["suspended_at"]
    with patch(PLUGIN + ".serve_stop_all", lambda owner, data: data):
      ok(self, self.plugin.stop_engagement_jobs(self.actor, tenant_id, engagement_id, str(uuid4()), "halt"))
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      self.plugin._drain_agreement_intents()
    self.assertIn("%s:%s:suspended:%s" % (tenant_id, engagement_id, suspended_at),
                  [data.get("event_key") for event, data in self.events if event.startswith("attestation_anchor_")])

  def test_an_amendment_goes_ahead_during_the_outage_and_the_suspend_it_revokes_is_anchored_later(self):
    tenant_id, old_id, _ = self.tenant_with_engagement()
    second = self.ready_contract(tenant_id, [SHARED_C])
    self.copy(tenant_id, old_id, second)
    base = self.anchored(tenant_id)
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, old_id, "pause"))
      ok(self, self.activate_contract(tenant_id, second))
    self.assertFalse(self.repo.get("engagement", tenant_id, old_id)["active"])
    self.plugin._drain_agreement_intents()
    self.assertIn((SUSPENDED, ENGAGEMENT, old_id), self.delta(tenant_id, base))

  def test_an_anchor_failure_never_fails_the_transition_and_the_next_call_recovers_in_order(self):
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      tenant_id, engagement_id, activation = self.tenant_with_engagement()
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
      self.plugin._drain_agreement_intents()
    self.assertEqual(self.anchored(tenant_id, swept=False), [])
    self.assertIn("attestation_anchor_failed", [event for event, _ in self.events])
    self.assertNotIn("outage", json.dumps(self.events))  # the class name only
    self.plugin._drain_agreement_intents()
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
    first = ok(self, self.engagement(tenant_id, request_id=request_id, document_refs=refs))
    with patch(PLUGIN + ".anchor_event", crash_on_second), self.assertRaises(_Crash):
      self.plugin._drain_agreement_intents()
    self.assertEqual(len(self.delta(tenant_id, before, swept=False)), 1)  # the engagement row is committed, one of three anchors exists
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
      self.plugin._drain_agreement_intents()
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
    added = ok(self, self.add(tenant_id, engagement_id, PNG_A, request_id=request_id))["document"]
    with patch(PLUGIN + ".anchor_event", side_effect=RuntimeError("outage")):
      self.plugin._drain_agreement_intents()
    self.assertEqual(self.anchored(tenant_id, swept=False), base)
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
    self.plugin._drain_agreement_intents()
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
    self.plugin._drain_agreement_intents()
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
    self.plugin._drain_agreement_intents()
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
      self.plugin._drain_agreement_intents()
      view = ok(self, self.plugin.get_engagement(self.actor, tenant_id, engagement_id))["engagement"]
    self.assertEqual(self.anchored(tenant_id, swept=False), [])
    self.assertNotIn("attestation", view)


class TestAnchorIntents(_AnchorCase):
  """A request queues what it owes as intents owned by its node; only that node's process loop drains them."""

  def second_node(self):
    """Another node on the same CStore, R1FS and document store."""
    node = object.__new__(type(self.plugin))
    node.__dict__.update({key: value for key, value in self.plugin.__dict__.items()
                          if key not in ("_attest_unconfirmed", "_agreement_reconcile_thread", "_last_agreement_reconcile")})
    node.ee_addr = "0xai_node2"
    return node

  def test_a_tenant_deleted_before_the_pass_still_gets_its_anchors(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    self.assertEqual(self.anchored(tenant_id, swept=False), [])  # nothing drained yet: the request only queued
    self.repo.delete("tenant", tenant_id)
    self.plugin._drain_agreement_intents()
    self.assertIn(activation, self.keys(tenant_id))
    self.assertIn((ACTIVATED, CONTRACT, "c_1"), self.anchored(tenant_id, swept=False))

  def test_a_signed_contract_of_a_tenant_deleted_with_its_files_before_the_pass_is_anchored_with_its_signer(self):
    tenant_id = self.slots_tenant()
    contract = self.tenant_row(tenant_id)["contract"]
    signers = [{key: signer[key] for key in ("fingerprint", "subject")} for signer in document_signer(self.documents, contract)]
    self.assertTrue(signers)
    ok(self, self.plugin.delete_tenant(self.actor, tenant_id))  # the files go with the tenant
    self.assertIsNone(self.documents.get(contract["ref"]))
    self.plugin._drain_agreement_intents()
    self.assertEqual(self.body(tenant_id, "%s:c_1:activated:1" % tenant_id)["payload"]["signer"], signers)

  def test_an_event_whose_index_exists_without_its_row_is_written_whole_before_its_intent_goes(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    store = JobStateRepository(self.plugin)
    stale = {"hash": "ab" * 32, "cid": "QmStale", "node": self.plugin.ee_addr}
    store.put_attest(tenant_id, "ek:" + activation, stale)  # a node died after the index, before the row
    self.plugin._drain_agreement_intents()
    anchor = event_index(self.raw_outbox(tenant_id))[activation]
    self.assertNotEqual(anchor["hash"], stale["hash"])
    self.assertEqual(self.raw_outbox(tenant_id)[anchor["hash"]]["status"], "queued")
    self.assertEqual([value for value in store.list_intents().values() if value], [])

  def test_two_nodes_draining_one_request_write_each_anchor_once(self):
    node2 = self.second_node()
    tenant_id, engagement_id, activation = self.tenant_with_engagement()  # handled by node 1
    ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
    ok(self, node2.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))  # a replay on node 2
    ok(self, node2.resume_engagement(self.actor, tenant_id, engagement_id, "go"))
    node2._drain_agreement_intents()  # drains only its own: the resume
    self.assertEqual(self.anchored(tenant_id, swept=False), [])  # its predecessors wait for their owner
    self.plugin._drain_agreement_intents()
    node2._drain_agreement_intents()
    self.plugin._drain_agreement_intents()
    rows = self.raw_outbox(tenant_id)
    anchors = [row for key, row in rows.items() if not key.startswith("ek:")]
    self.assertEqual(len(anchors), len(event_index(rows)))  # one outbox row per event key, none twice
    owners = {row["event_type"]: row["node"] for row in anchors if row["subject_id"] == engagement_id}
    self.assertEqual(owners, {ACTIVATED: "0xai_node1", SUSPENDED: "0xai_node1", RESUMED: "0xai_node2"})
    self.assertEqual([value for value in JobStateRepository(self.plugin).list_intents().values() if value], [])

  def test_the_process_loop_tick_drains_the_intents_of_its_node(self):
    tenant_id, engagement_id, activation = self.tenant_with_engagement()
    self.assertEqual(self.anchored(tenant_id, swept=False), [])
    with patch(PLUGIN + ".AGREEMENT_RECONCILE_SECONDS", 0):
      self.run_process_tick()  # the real loop starts the drain; nothing here calls it
      self.plugin._agreement_reconcile_thread.join(10)
    self.assertIn(activation, event_index(self.raw_outbox(tenant_id)))

  def run_process_tick(self):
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
         patch(PLUGIN + ".halt_local_engagement_jobs", lambda owner: None), \
         patch(PLUGIN + ".BasePlugin.process", lambda owner: None, create=True):
      cls.process(self.plugin)
