"""RM-368: the backfill action anchors what was stored before anchoring was on. Real plugin endpoints, administration
service and CStore adapter on the in-memory store; no chain and no RPC."""
import sys
import threading
import time
import types
from contextlib import contextmanager
from datetime import datetime, timezone
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.attestation_v2 import backfill
from extensions.business.cybersec.red_mesh.attestation_v2.body import agreement_events
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import LATE_SECONDS, drain
from extensions.business.cybersec.red_mesh.attestation_v2.registry import wallet_balance
from extensions.business.cybersec.red_mesh.attestation_v2.sink import FakeAnchorSink
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.repositories.cstore import AttestationStoreError
from extensions.business.cybersec.red_mesh.services import data_maintenance, report_upload

from .contract_fixture import declare_nodes
from .test_agreement_anchors import PLUGIN, _AnchorCase
from .test_supporting_documents import PNG_A, PNG_B, PNG_C, b64
from .test_tenant_drafts import ok, refused

CUTOFF = "extensions.business.cybersec.red_mesh.attestation_v2.body.ATTEST_V2_CUTOFF"
KEY = "0x" + "11" * 32
WALLET = {"address": "0x" + "aa" * 20, "balanceWei": "1000000000000000000"}
SIGNED_SHA = "5a" * 32
RELAY = "/p2p/relay"


def before_anchoring():
  """No agreement item is new enough for the normal passes."""
  return patch(CUTOFF, datetime(2100, 1, 1, tzinfo=timezone.utc))


def iso(stamp):
  return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Chain(FakeAnchorSink):
  """The fake chain, every record confirmed at once and attested at `at`."""

  def __init__(self, at):
    super().__init__()
    self.at = at

  def confirm(self, hash_hex):
    return hash_hex in self.accepted

  def attested_at(self, hash_hex, registry=None):
    return self.at


class _BackfillCase(_AnchorCase):
  def setUp(self):
    super().setUp()
    wallet = patch(PLUGIN + ".wallet_balance", lambda cfg: WALLET)
    wallet.start()
    self.addCleanup(wallet.stop)

  def preview(self, actor=None, unreadable=()):
    data = ok(self, self.plugin.preview_attestation_backfill(actor or self.actor))
    self.assertEqual(data.pop("unreadable_tenants"), list(unreadable))
    return data

  def run_backfill(self, unreadable=()):
    data = ok(self, self.plugin.run_attestation_backfill(self.actor))
    self.assertEqual(data.pop("unreadable_tenants"), list(unreadable))
    return data

  def listed(self):
    return [event["eventKey"] for event in self.preview()["events"]]

  def all_rows(self):
    return {field: value for field, value in JobStateRepository(self.plugin).list_all_attest().items()
            if isinstance(value, dict) and "status" in value}

  def log(self, tenant_id):
    rows = ok(self, self.plugin.list_attestation_log(self.actor, tenant_id, limit=100))["rows"]
    return {row["eventKey"]: row for row in rows}

  @contextmanager
  def unconfirmed_writes(self):
    """Every CStore write lands on this node and its confirmation times out."""
    real = self.plugin.chainstore_hset
    self.plugin.chainstore_hset = lambda **kwargs: real(**kwargs) and False
    try:
      yield
    finally:
      self.plugin.chainstore_hset = real

  def certificate(self):
    """A certificate with no record of its upload, as one stored before certificates were anchored."""
    ok(self, self.plugin.update_account_profile(self.actor, None, {"qualifications": [{"name": "OSCP"}]}))
    profile = ok(self, self.plugin.upload_account_certificate(self.actor, None, "q1", "oscp.png", b64(PNG_C)))
    certificate = profile["qualifications"][0]["certificate"]
    for field in [field for field in self.all_rows_and_records() if field.startswith("deployment\x1f")]:
      JobStateRepository(self.plugin).delete_attest("deployment", field.split("\x1f", 1)[1])
    self.plugin.__dict__.pop("_attest_confirmed", None)
    return certificate

  def all_rows_and_records(self):
    return dict(JobStateRepository(self.plugin).list_all_attest())

  def signed_row(self, tenant_id, key="job-1:1:1", **extra):
    job_id, pass_nr, revision = key.split(":")
    row = {"job_id": job_id, "pass_nr": int(pass_nr), "revision": int(revision), "tenant_id": tenant_id,
           "sha256": SIGNED_SHA, "uploaded_at": "2026-12-20T10:00:00+00:00", "filename": "report.pdf",
           "signers": [{"fingerprint": "ab" * 32, "subject": "A Person"}], **extra}
    self.plugin.chainstore_hset(hkey=report_upload._hkeys(self.plugin)[1], key=key, value=row)
    return row


class TestPreviewAndRun(_BackfillCase):
  def test_items_stored_before_anchoring_existed_are_listed_once_in_order_and_the_run_anchors_them(self):
    with before_anchoring():
      tenant_id = self.slots_tenant()
      engagement_id = ok(self, self.engagement_with(tenant_id, ("other", "Scope", PNG_A)))["engagementId"]
      ok(self, self.add(tenant_id, engagement_id, PNG_B))
      ok(self, self.plugin.suspend_engagement(self.actor, tenant_id, engagement_id, "pause"))
      ok(self, self.plugin.revoke_engagement(self.actor, tenant_id, engagement_id, "done"))
      certificate = self.certificate()
      self.signed_row(tenant_id)
      self.plugin._anchor_all_agreements()
      self.assertEqual(self.all_rows(), {})
      stored, bodies = dict(self.store.data), dict(self.r1fs.bodies)

      data = self.preview()

      self.assertEqual((dict(self.store.data), dict(self.r1fs.bodies)), (stored, bodies))  # a preview writes nothing
      events = data["events"]
      keys = [event["eventKey"] for event in events]
      self.assertEqual((data["total"], data["wallet"]), (len(keys), WALLET))
      self.assertEqual(len(keys), len(set(keys)))
      self.assertEqual([event["occurredAt"] for event in events], sorted(event["occurredAt"] for event in events))
      self.assertEqual(self.listed(), keys)  # the order is stable
      self.assertEqual({(event["category"], event["kind"]) for event in events},
                       {("agreement", "activated"), ("agreement", "uploaded"), ("signed_report", "uploaded"),
                        ("qualification", "uploaded")})  # no suspend, revoke or scan event
      self.assertLessEqual({"%s:c_1:activated:1" % tenant_id, "%s:%s:activated:1" % (tenant_id, engagement_id),
                            "job-1:1:1", certificate["document_id"]}, set(keys))
      lines = {event["eventKey"]: event for event in events}
      self.assertEqual(lines["job-1:1:1"]["fileSha256"], SIGNED_SHA)
      self.assertEqual(lines[certificate["document_id"]]["fileSha256"], certificate["sha256"])

      self.assertEqual(self.run_backfill(), {"total": len(keys), "created": len(keys), "failed": 0, "running": False})

      rows = self.all_rows()
      self.assertEqual(sorted(field.split("\x1f", 1)[1] for field in rows), sorted(keys))
      for row in rows.values():
        body = self.r1fs.bodies[row["cid"]]
        self.assertIs(row["anchored_later"], True, row["event_key"])
        # an event without a file is attested by its body hash, the same from every writer: its body has no mark
        self.assertEqual(body["payload"].get("anchored_later"), True if row.get("content_sha256") else None)
        self.assertEqual(body["occurred_at"], lines[row["event_key"]]["occurredAt"])
        self.assertEqual(row.get("content_sha256"), lines[row["event_key"]].get("fileSha256"))
      self.assertEqual(self.preview()["events"], [])

  def test_items_stored_while_the_deployment_had_no_key_are_listed(self):
    self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
    tenant_id, engagement_id, activated = self.tenant_with_engagement()
    self.plugin.cfg_attestation = {"PRIVATE_KEY": KEY}

    self.assertLessEqual({"%s:c_1:activated:1" % tenant_id, activated}, set(self.listed()))

  def damage(self, kind, *ids, **fields):
    """Store the row with a wrong field; answers the call that puts it back."""
    row = self.repo.get(kind, *ids)
    hkey, key = self.repo._location(kind, ids)
    self.plugin.chainstore_hset(hkey=hkey, key=key, value={**row, **fields})
    return lambda: self.plugin.chainstore_hset(hkey=hkey, key=key, value=row)

  def test_a_tenant_with_an_unreadable_row_is_skipped_and_named_and_a_later_run_anchors_it(self):
    with before_anchoring():
      others = [self.plain_tenant(), self.plain_tenant()]
      tenant_id = self.plain_tenant()
      engagement_id = ok(self, self.engagement_with(tenant_id))["engagementId"]
      document_id = ok(self, self.add(tenant_id, engagement_id, PNG_B))["document"]["documentId"]
      for number, tenant in enumerate((tenant_id, *others)):
        self.signed_row(tenant, "job-%d:1:1" % number)
      whole = self.listed()
      rest = [event["eventKey"] for event in self.preview()["events"] if event["tenantId"] != tenant_id]
      self.assertLess(len(rest), len(whole))
      for kind, ids, fields in (("tenant", (tenant_id,), {"active": "yes"}),
                                ("tenant", (tenant_id,), {"contracts": "damaged"}),
                                ("supporting_document", (tenant_id, engagement_id, document_id), {"document_kind": 7}),
                                ("engagement", (tenant_id, engagement_id), {"engagement_hash": "0" * 64})):
        with self.subTest(kind=kind, fields=fields):
          repair = self.damage(kind, *ids, **fields)
          unreadable = [{"tenant_id": tenant_id, "record_kind": kind}]
          self.events.clear()
          data = self.preview(unreadable=unreadable)
          self.assertEqual(([event["eventKey"] for event in data["events"]], data["total"]), (rest, len(rest)))
          self.assertIn(("attestation_backfill_unreadable", {"unreadable_tenants": unreadable}), self.events)
          if kind != "engagement":
            repair()

      self.events.clear()
      self.assertEqual(self.run_backfill(unreadable=unreadable),
                       {"total": len(rest), "created": len(rest), "failed": 0, "running": False})

      self.assertIn(("attestation_backfill_unreadable", {"unreadable_tenants": unreadable}), self.events)
      self.assertEqual(self.outbox(tenant_id), {})
      repair()
      left = len(whole) - len(rest)
      self.assertEqual(self.run_backfill(), {"total": left, "created": left, "failed": 0, "running": False})
      self.assertEqual(self.listed(), [])

  def test_an_unreadable_account_profile_holds_back_only_the_certificates_of_its_account(self):
    with before_anchoring():
      self.plain_tenant()
      key = self.certificate()["document_id"]
      rest = [listed for listed in self.listed() if listed != key]
      repair = self.damage("account_profile", self.actor["account_id"], qualifications="damaged")
      unreadable = [{"tenant_id": None, "record_kind": "account_profile"}]

      self.assertEqual([event["eventKey"] for event in self.preview(unreadable=unreadable)["events"]], rest)

      repair()
      self.assertIn(key, self.listed())

  def two_tenants(self):
    """Two tenants with one signed report each; `(damaged one, event keys of the other)`."""
    tenant_id, other = self.plain_tenant(), self.plain_tenant()
    self.signed_row(tenant_id, "job-1:1:1")
    self.signed_row(other, "job-2:1:1")
    return tenant_id, [event["eventKey"] for event in self.preview()["events"] if event["tenantId"] == other]

  def test_a_damaged_signed_report_row_holds_back_its_tenant_only_and_is_named(self):
    hkey = report_upload._hkeys(self.plugin)[1]
    with before_anchoring():
      tenant_id, rest = self.two_tenants()
      whole = self.listed()
      good = self.store.data[(hkey, "job-1:1:1")]
      for fields in ({"signers": ["x"]}, {"signers": 7}, {"sha256": ["x"]}, {"sha256": "x"}, {"sha256": None},
                     {"uploaded_at": "invalid"}, {"uploaded_at": None}):
        with self.subTest(fields=fields):
          self.store.data[(hkey, "job-1:1:1")] = {**good, **fields}
          unreadable = [{"tenant_id": tenant_id, "record_kind": "signed_report"}]
          self.assertEqual([event["eventKey"] for event in self.preview(unreadable=unreadable)["events"]], rest)
      for row in ({**good, "tenant_id": ["x"]}, "x", None):  # nobody can tell whose row this is
        with self.subTest(row=row):
          self.store.data[(hkey, "job-1:1:1")] = row
          unreadable = [{"tenant_id": None, "record_kind": "signed_report"}]
          self.assertEqual([event["eventKey"] for event in self.preview(unreadable=unreadable)["events"]],
                           [key for key in whole if key != "job-1:1:1"])
      left = len(whole) - 1
      self.assertEqual(self.run_backfill(unreadable=unreadable),
                       {"total": left, "created": left, "failed": 0, "running": False})
      self.store.data[(hkey, "job-1:1:1")] = good
      self.assertEqual(self.listed(), ["job-1:1:1"])

  def test_two_damaged_rows_of_one_kind_are_one_entry_of_the_tenant(self):
    with before_anchoring():
      tenant_id, rest = self.two_tenants()
      for key in ("job-1:1:1", "job-3:1:1"):
        self.signed_row(tenant_id, key, signers=["x"])
      data = self.preview(unreadable=[{"tenant_id": tenant_id, "record_kind": "signed_report"}])
      self.assertEqual([event["eventKey"] for event in data["events"]], rest)

  def after_the_plan(self, change):
    plan = backfill.plan

    def then_changed(*args):
      planned = plan(*args)
      change()
      return planned
    return patch.object(backfill, "plan", then_changed)

  def test_a_row_damaged_after_the_plan_holds_back_its_tenant_and_the_run_goes_on(self):
    for name, change in (
        ("signed report", lambda tenant_id: self.signed_row(tenant_id, "job-1:1:1", signers=["x"])),
        ("tenant", lambda tenant_id: self.damage("tenant", tenant_id, schemaVersion=2)),
        ("tenant gone", lambda tenant_id: self.store.data.pop(self.repo._location("tenant", (tenant_id,))))):
      with self.subTest(name), before_anchoring():
        self.store.data = {field: row for field, row in self.store.data.items() if field[0] == "deployment:auth"}
        declare_nodes(self.repo, *self.plugin.cfg_chainstore_peers)
        tenant_id, rest = self.two_tenants()
        with self.after_the_plan(lambda: change(tenant_id)):
          data = ok(self, self.plugin.run_attestation_backfill(self.actor))
        self.assertEqual(data["unreadable_tenants"], [{"tenant_id": tenant_id, "record_kind": "signed_report"}])
        self.assertEqual((data["failed"], "stoppedOnFailure" in data), (0, False))
        self.assertLessEqual(set(rest), {row["event_key"] for row in self.all_rows().values()})
        self.assertIn(("attestation_backfill_unreadable", {"unreadable_tenants": data["unreadable_tenants"]}), self.events)

  def test_a_tenant_deleted_while_the_plan_is_made_holds_back_only_itself(self):
    with before_anchoring():
      tenant_id, rest = self.two_tenants()
      hkey, key = self.repo._location("tenant", (tenant_id,))
      real = self.plugin.chainstore_hget
      with patch.object(self.plugin, "chainstore_hget", lambda **kwargs: None if kwargs["key"] == key else real(**kwargs)):
        data = self.preview(unreadable=[{"tenant_id": tenant_id, "record_kind": "tenant"}])
      self.assertEqual([event["eventKey"] for event in data["events"]], rest)

  def test_a_listed_row_that_reads_none_is_named_and_a_deleted_one_is_not(self):
    with before_anchoring():
      tenant_id, rest = self.two_tenants()
      engagement_id = ok(self, self.engagement_with(tenant_id))["engagementId"]
      document_id = ok(self, self.add(tenant_id, engagement_id, PNG_B))["document"]["documentId"]
      whole = self.listed()
      for kind, ids in (("tenant", (tenant_id,)), ("engagement", (tenant_id, engagement_id)),
                        ("supporting_document", (tenant_id, engagement_id, document_id))):
        with self.subTest(kind=kind):
          field = self.repo._location(kind, ids)
          row, self.store.data[field] = self.store.data[field], None
          data = self.preview(unreadable=[{"tenant_id": tenant_id, "record_kind": kind}])
          self.assertEqual([event["eventKey"] for event in data["events"]], rest)
          listed = [key for hkey, key in self.store.data if (hkey, key) != field]
          with patch.object(self.plugin, "chainstore_hkeys", lambda hkey: listed):  # deleted between listing and read
            self.preview()
          self.store.data[field] = row
      self.assertEqual(self.listed(), whole)

  def test_a_profile_that_reads_none_or_has_an_invalid_upload_date_holds_back_its_certificates_only(self):
    with before_anchoring():
      self.plain_tenant()
      key = self.certificate()["document_id"]
      rest = [listed for listed in self.listed() if listed != key]
      field = self.repo._location("account_profile", (self.actor["account_id"],))
      good = self.store.data[field]
      qualification = good["qualifications"][0]
      invalid = {**good, "qualifications": [
        {**qualification, "certificate": {**qualification["certificate"], "uploaded_at": "invalid"}}]}
      for row in (None, invalid):
        with self.subTest(row=row):
          self.store.data[field] = row
          data = self.preview(unreadable=[{"tenant_id": None, "record_kind": "account_profile"}])
          self.assertEqual([event["eventKey"] for event in data["events"]], rest)

  def test_a_store_that_answers_none_for_every_row_refuses_the_whole_list(self):
    with before_anchoring():
      self.tenant_with_engagement()
      hkey = self.repo._location("tenant", ("any",))[0]
      real_get, real_all = self.plugin.chainstore_hget, self.plugin.chainstore_hgetall
      with patch.object(self.plugin, "chainstore_hget", lambda **kwargs: None if kwargs["hkey"] == hkey else real_get(**kwargs)), \
           patch.object(self.plugin, "chainstore_hgetall", lambda **kwargs: {
             key: None if kwargs["hkey"] == hkey else row for key, row in real_all(**kwargs).items()}):
        for call in (self.plugin.preview_attestation_backfill, self.plugin.run_attestation_backfill):
          refused(self, call(self.actor), 503, "unavailable")

  def test_a_store_that_cannot_be_read_refuses_the_whole_list(self):
    with before_anchoring():
      self.tenant_with_engagement()
      self.certificate()
      real_get, real_all = self.plugin.chainstore_hget, self.plugin.chainstore_hgetall

      def failing(real, kind, skip):
        """`real` that raises once it is asked for a row of `kind`, after `skip` good answers."""
        calls = []

        def read(hkey, key=None):
          if key is None or str(key).startswith('["%s"' % kind):
            calls.append(key)
            if len(calls) > skip:
              raise OSError("store down")
          return real(hkey=hkey) if key is None else real(hkey=hkey, key=key)
        return read
      cases = {"tenant row": ("chainstore_hget", failing(real_get, "tenant", 0)),
               "profile row": ("chainstore_hget", failing(real_get, "account_profile", 0)),
               "engagement listing": ("chainstore_hgetall", failing(real_all, "", 2))}
      for name, (method, broken) in cases.items():
        with self.subTest(name), patch.object(self.plugin, method, broken):
          for call in (self.plugin.preview_attestation_backfill, self.plugin.run_attestation_backfill):
            refused(self, call(self.actor), 503, "unavailable")
      self.assertEqual(self.all_rows(), {})

  def test_a_second_run_on_another_node_creates_no_new_anchor(self):
    with before_anchoring():
      self.tenant_with_engagement()
      self.signed_row(self.plain_tenant())
      self.run_backfill()
      rows, bodies = self.all_rows(), dict(self.r1fs.bodies)
      self.plugin = self.other_node()

      self.assertEqual(self.run_backfill(), {"total": 0, "created": 0, "failed": 0, "running": False})

    self.assertEqual((self.all_rows(), self.r1fs.bodies), (rows, bodies))

  def test_what_is_already_anchored_by_its_file_hash_is_not_listed(self):
    tenant_id, _, _ = self.tenant_with_engagement()
    ok(self, self.plugin.update_account_profile(self.actor, None, {"qualifications": [{"name": "OSCP"}]}))
    ok(self, self.plugin.upload_account_certificate(self.actor, None, "q1", "oscp.png", b64(PNG_C)))
    row = self.signed_row(tenant_id)
    report_upload._anchor_row(self.plugin, row)

    self.assertEqual(self.preview()["events"], [])

  def test_an_activation_anchored_by_its_body_hash_gets_a_second_anchor_with_the_file_hash(self):
    tenant_id = self.plain_tenant()
    key = "%s:c_1:activated:1" % tenant_id
    row = self.outbox(tenant_id)[key]
    old = {**row, "hash": row["body_hash"], "status": "anchored", "sent_at": 1.0, "tx_hash": "0x" + "cd" * 32}
    del old["body_hash"]
    JobStateRepository(self.plugin).put_attest(tenant_id, key, old)

    data = self.preview()

    [line] = data["events"]
    self.assertEqual((line["eventKey"], line["secondAnchor"], line["fileSha256"]),
                     (key + ":file", True, row["content_sha256"]))
    self.assertEqual(data["transactions"], 1)
    self.run_backfill()
    rows = self.outbox(tenant_id)
    self.assertEqual(rows[key], old)  # never rewritten
    self.assertEqual(rows[key + ":file"]["hash"], row["content_sha256"])
    self.assertEqual(self.preview()["events"], [])
    self.assertEqual(self.log(tenant_id)[key + ":file"]["status"], "queued")
    JobStateRepository(self.plugin).put_attest(tenant_id, key + ":file", {**rows[key + ":file"], "content_sha256": "0" * 64})
    self.assertEqual(self.log(tenant_id)[key + ":file"]["status"], "mismatch")  # checked against the file held now

  def test_a_body_hash_row_never_sent_is_not_offered_a_second_anchor(self):
    tenant_id = self.plain_tenant()
    key = "%s:c_1:activated:1" % tenant_id
    row = self.outbox(tenant_id)[key]
    waiting = {**row, "hash": row["body_hash"]}  # the drain swaps in the file hash when it sends it
    del waiting["body_hash"]
    JobStateRepository(self.plugin).put_attest(tenant_id, key, waiting)

    self.assertEqual(self.preview()["events"], [])

  def test_identical_files_need_one_transaction(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.signed_row(tenant_id, "job-1:1:1")
      self.signed_row(tenant_id, "job-2:1:1")
      data = self.preview()

    self.assertEqual(data["transactions"], data["total"] - 1)

  def test_a_backfilled_signed_report_has_the_body_of_the_normal_anchor_plus_the_mark(self):
    tenant_id = self.plain_tenant()
    report_upload._anchor_row(self.plugin, self.signed_row(tenant_id, "job-1:1:1"))
    self.signed_row(tenant_id, "job-1:1:2")
    self.run_backfill()

    rows = self.outbox(tenant_id)
    normal, later = (self.r1fs.bodies[rows[key]["cid"]]["payload"] for key in ("job-1:1:1", "job-1:1:2"))
    self.assertEqual(later, {**normal, "anchored_later": True})
    self.assertEqual(rows["job-1:1:2"]["display"], {"pass": 1, "revision": 2})

  def test_a_tenant_being_deleted_is_not_listed(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.signed_row(tenant_id)
      self.repo.put("tenant", tenant_id, record={**self.tenant_row(tenant_id), "deleting": {}})

      self.assertEqual(self.preview()["events"], [])

  def test_rows_are_sent_oldest_first_and_a_failed_send_holds_the_ones_after_it(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      for job, day in (("job-3", "22"), ("job-1", "20"), ("job-2", "21")):
        self.signed_row(tenant_id, "%s:1:1" % job, uploaded_at="2026-12-%sT10:00:00+00:00" % day,
                        sha256=job[-1] * 64)
      keys = self.listed()
      self.run_backfill()
    rows = self.outbox(tenant_id)
    hashes = [rows[key]["hash"] for key in keys]
    stored = dict(self.store.data)
    for field in sorted(stored, reverse=True):  # the listing comes in no useful order
      self.store.data.pop(field)
    self.store.data.update({field: stored[field] for field in sorted(stored, reverse=True)})

    class Flaky(FakeAnchorSink):
      tried, down = [], hashes[1]

      def send(self, hash_hex, *codes):
        self.tried.append(hash_hex)
        if hash_hex == self.down:
          raise ConnectionError("rpc")
        return super().send(hash_hex, *codes)

    sink = Flaky()
    drain(self.plugin, sink)
    drain(self.plugin, sink)  # the failed row waits for its retry: nothing overtakes it
    self.assertEqual(sink.tried, hashes[:2])
    self.assertEqual([self.outbox(tenant_id)[key]["status"] for key in keys[2:]], ["queued"] * len(keys[2:]))

    sink.down = None
    with patch.object(time, "time", lambda: 4_000_000_000):
      drain(self.plugin, sink)
    self.assertEqual(sink.tried, [hashes[0], hashes[1]] + hashes[1:])

  def test_a_write_that_fails_stops_the_run_and_the_next_run_finishes(self):
    with before_anchoring():
      tenant_id = self.slots_tenant()
      keys = self.listed()
      real, failed = backfill.anchor_event, keys[1]

      def failing(owner, **kwargs):
        if kwargs["event_key"] == failed:
          raise AttestationStoreError("unconfirmed")
        return real(owner, **kwargs)

      with patch.object(backfill, "anchor_event", failing):
        self.assertEqual(self.run_backfill(), {"total": len(keys), "created": 1, "failed": 1, "running": False,
                                               "stoppedOnFailure": True})
      self.assertEqual(self.listed(), keys[1:])  # nothing after the failed event was written
      self.assertEqual(self.run_backfill(), {"total": len(keys) - 1, "created": len(keys) - 1, "failed": 0,
                                             "running": False})

  def test_a_signed_report_that_cannot_be_read_holds_back_its_tenant(self):
    real, hkey = self.plugin.chainstore_hget, report_upload._hkeys(self.plugin)[1]

    def unreadable(**kwargs):
      return None if kwargs["hkey"] == hkey else real(**kwargs)

    for purged in (False, True):
      with self.subTest(purged=purged), before_anchoring():
        tenant_id = self.plain_tenant()
        self.run_backfill()  # the tenant's own events
        jobs = ["job-%s%s:1:1" % (int(purged), number) for number in (1, 2)]
        for day, key in enumerate(jobs, 20):
          self.signed_row(tenant_id, key, uploaded_at="2026-12-%sT10:00:00+00:00" % day)
        self.assertEqual(self.listed(), jobs)

        with patch.object(self.plugin, "chainstore_hget", unreadable):
          self.assertEqual(self.run_backfill(unreadable=[{"tenant_id": tenant_id, "record_kind": "signed_report"}]),
                           {"total": 2, "created": 0, "failed": 0, "running": False})
        if purged:
          del self.store.data[(hkey, jobs[0])]  # as ChainStore: a deleted field is not listed any more
        left = jobs[1:] if purged else jobs
        self.assertEqual(self.listed(), left)
        self.assertEqual(self.run_backfill(), {"total": len(left), "created": len(left), "failed": 0,
                                               "running": False})

  def test_a_signed_report_purged_since_the_plan_is_passed_over_and_the_next_one_is_anchored(self):
    hkey = report_upload._hkeys(self.plugin)[1]
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.run_backfill()  # the tenant's own events
      jobs = ["job-%s:1:1" % number for number in (1, 2)]
      for day, key in enumerate(jobs, 20):
        self.signed_row(tenant_id, key, uploaded_at="2026-12-%sT10:00:00+00:00" % day)
      plan = backfill.plan

      def then_purged(*args):
        planned = plan(*args)
        del self.store.data[(hkey, jobs[0])]  # as ChainStore: a deleted field is not listed any more
        return planned

      with patch.object(backfill, "plan", then_purged):
        self.assertEqual(self.run_backfill(), {"total": 2, "created": 1, "failed": 0, "running": False})
      self.assertNotIn(jobs[0], {row["event_key"] for row in self.all_rows().values()})
      self.assertEqual(self.listed(), [])

  def test_a_signed_report_replaced_since_the_plan_is_anchored_with_the_hash_of_the_stored_file(self):
    key, stored = "job-1:1:1", "6b" * 32
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.run_backfill()  # the tenant's own events
      self.signed_row(tenant_id, key)
      plan = backfill.plan

      def then_replaced(*args):
        planned = plan(*args)
        self.signed_row(tenant_id, key, sha256=stored)  # another node filed its own upload as the same revision
        return planned

      with patch.object(backfill, "plan", then_replaced):
        self.assertEqual(self.run_backfill(), {"total": 1, "created": 1, "failed": 0, "running": False})
      row = self.outbox(tenant_id)[key]
      self.assertEqual((row["hash"], row["content_sha256"]), (stored, stored))
      self.assertEqual(self.r1fs.bodies[row["cid"]]["payload"]["file_sha256"], stored)

  def test_a_signed_report_replaced_while_its_body_is_stored_is_left_for_the_next_run(self):
    key, stored = "job-1:1:1", "6b" * 32
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.run_backfill()  # the tenant's own events
      self.signed_row(tenant_id, key)
      add, bodies = self.r1fs.add_json, set(self.r1fs.bodies)
      self.r1fs.delete_file = lambda cid, **kwargs: self.r1fs.bodies.pop(cid, None) is not None

      def then_replaced(*args, **kwargs):
        cid = add(*args, **kwargs)
        self.signed_row(tenant_id, key, sha256=stored)
        return cid

      with patch.object(self.r1fs, "add_json", then_replaced):
        self.assertEqual(self.run_backfill(), {"total": 1, "created": 0, "failed": 0, "running": False})
      self.assertNotIn(key, self.outbox(tenant_id))
      self.assertEqual(set(self.r1fs.bodies), bodies)  # the body of the old file is not left behind
      self.run_backfill()
      self.assertEqual(self.outbox(tenant_id)[key]["content_sha256"], stored)

  def file_events(self, count):
    """`count` tenants stored before anchoring, one signed contract each; `[(event key, file reference)]` as listed."""
    refs = {}
    for _ in range(count):
      tenant_id = self.plain_tenant()
      refs["%s:c_1:activated:1" % tenant_id] = self.tenant_row(tenant_id)["contract"]["ref"]
    keys = self.listed()
    self.assertEqual(sorted(keys), sorted(refs))
    return [(key, refs[key]) for key in keys]

  def test_an_event_whose_signed_file_cannot_be_read_is_skipped_and_anchored_once_the_file_is_back(self):
    with before_anchoring():
      events = self.file_events(5)
      lost = [events[0], events[2], events[4]]
      envelopes = {ref: self.documents.envelopes.pop(ref) for _, ref in lost}

      self.assertEqual(self.run_backfill(), {"total": 5, "created": 2, "failed": 0, "skipped": 3, "running": False})
      self.assertEqual(self.listed(), [key for key, _ in lost])
      self.assertEqual({row["event_key"] for row in self.all_rows().values()}, {events[1][0], events[3][0]})

      self.documents.envelopes.update(envelopes)
      self.assertEqual(self.run_backfill(), {"total": 3, "created": 3, "failed": 0, "running": False})
      self.assertEqual(self.listed(), [])

  @contextmanager
  def swarm(self, answer):
    """`ipfs swarm peers` answers `answer` (raised when an exception) on a node whose relay is `RELAY`."""
    self.plugin.r1fs.ipfs_relay = "/ip4/192.0.2.1/tcp/4001" + RELAY
    with patch.object(data_maintenance, "_ipfs", side_effect=[answer] * 5):
      yield

  def test_lost_files_in_a_row_are_all_skipped_while_the_storage_answers(self):
    with before_anchoring():
      events = self.file_events(5)
      for _, ref in events[:4]:
        del self.documents.envelopes[ref]

      with self.swarm("/ip4/192.0.2.9/tcp/4001/p2p/other\n/ip4/198.51.100.7/tcp/4001%s\n" % RELAY):
        self.assertEqual(self.run_backfill(), {"total": 5, "created": 1, "failed": 0, "skipped": 4, "running": False})
      self.assertEqual(self.listed(), [key for key, _ in events[:4]])

  def test_the_relay_link_is_asked_of_the_ipfs_repository_r1fs_uses(self):
    self.plugin.r1fs.ipfs_relay = "/ip4/192.0.2.1/tcp/4001" + RELAY
    self.plugin.r1fs.ipfs_home = "/data/custom-ipfs"
    with patch.object(data_maintenance, "_ipfs", return_value="/ip4/198.51.100.7/tcp/4001" + RELAY) as ipfs:
      self.assertTrue(backfill._storage_answers(self.plugin))
    ipfs.assert_called_once_with(["swarm", "peers"], "/data/custom-ipfs")

  def test_an_outage_of_the_document_storage_stops_the_run(self):
    with before_anchoring():
      keys = [key for key, _ in self.file_events(5)]
      outages = {"daemon down": data_maintenance.MaintenanceError(503, "file_unavailable"), "no peer": "",
                 "relay not linked": "/ip4/192.0.2.9/tcp/4001/p2p/other\n/ip4/192.0.2.9%s/p2p-circuit/p2p/x\n" % RELAY}
      for name, answer in outages.items():  # R1FS answers each file as missing
        with self.subTest(name), self.swarm(answer), patch.object(self.documents, "get", lambda ref: None):
          self.assertEqual(self.run_backfill(), {"total": 5, "created": 0, "failed": 1, "skipped": 2,
                                                 "running": False, "stoppedOnFailure": True})
      self.documents.fail = True  # an outage the store reports
      self.assertEqual(self.run_backfill(), {"total": 5, "created": 0, "failed": 1, "running": False,
                                             "stoppedOnFailure": True})
      self.assertEqual((self.all_rows(), self.listed()), ({}, keys))

  def test_events_that_name_one_lost_file_count_as_one_file(self):
    with before_anchoring():
      count = 3  # as many as make the run check the storage, which has no relay to answer here
      events = self.file_events(count + 1)
      shared = events[0][1]
      for key, _ in events[1:count]:
        tenant_id = key.split(":", 1)[0]
        row = self.tenant_row(tenant_id)
        self.repo.put("tenant", tenant_id, record={**row, "contract": {**row["contract"], "ref": shared}})
      del self.documents.envelopes[shared]

      self.assertEqual(self.run_backfill(), {"total": count + 1, "created": 1, "failed": 0, "skipped": count,
                                             "running": False})

  def test_a_run_past_the_request_deadline_answers_running_and_refuses_another(self):
    release = threading.Event()
    with before_anchoring():
      self.plain_tenant()
      with patch.object(backfill, "anchor_event", lambda owner, **kwargs: release.wait(5) and None), \
           patch(PLUGIN + ".AGREEMENT_ANCHOR_REQUEST_SECONDS", 0.05):
        try:
          self.assertIs(self.run_backfill()["running"], True)
          refused(self, self.plugin.run_attestation_backfill(self.actor), 409, "backfill_running")
          for actor in ({"account_id": "pentester"}, None):  # not told that a run is active
            self.assertIn(self.plugin.run_attestation_backfill(actor)["status_code"], (403, 404))
        finally:
          release.set()
          self.plugin._attest_backfill_thread.join(5)


  def test_a_write_that_landed_unconfirmed_stays_listed_with_its_transaction_until_a_run_confirms_it(self):
    with before_anchoring():
      tenant_id = self.slots_tenant()
      self.signed_row(tenant_id)
      before = self.preview()
      with self.unconfirmed_writes():
        self.assertEqual(self.run_backfill()["failed"], 1)
      self.assertEqual(len(self.outbox(tenant_id)), 1)  # the row landed on this node

      self.assertEqual(self.preview(), before)
      self.assertEqual(self.run_backfill(), {"total": before["total"], "created": before["total"], "failed": 0,
                                             "running": False})
      self.assertEqual(self.preview()["events"], [])

  def test_the_anchor_pass_confirms_an_unconfirmed_row_after_a_restart(self):
    with before_anchoring():
      tenant_id = self.slots_tenant()
      with self.unconfirmed_writes():
        self.run_backfill()
      self.plugin.__dict__.pop("_attest_backfill_unconfirmed")  # a restart
      self.plugin._anchor_all_agreements()

    confirmed = {key for tenant, key in self.plugin._attest_confirmed if tenant == tenant_id}
    self.assertLessEqual(set(self.outbox(tenant_id)), confirmed)

  def test_a_failed_row_with_the_same_file_does_not_hide_a_transaction(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      report_upload._anchor_row(self.plugin, self.signed_row(tenant_id, "job-1:1:1"))
      self.signed_row(tenant_id, "job-2:1:1")
      queued = self.preview()["transactions"]
      row = self.outbox(tenant_id)["job-1:1:1"]
      JobStateRepository(self.plugin).put_attest(tenant_id, "job-1:1:1", {**row, "status": "failed"})

      self.assertEqual(self.preview()["transactions"], queued + 1)

  def test_created_leaves_out_rows_another_writer_made_since_the_plan(self):
    with before_anchoring():
      self.slots_tenant()
      plan = backfill.plan(self.plugin, self.plugin._execution_service(), "deployment")
      self.run_backfill()
      counts = {"created": 0, "failed": 0}
      backfill.run(self.plugin, plan, counts)

    self.assertEqual(counts, {"created": 0, "failed": 0})

  def test_an_activation_without_a_file_has_one_hash_whichever_path_anchors_it(self):
    tenant_id = self.plain_tenant()
    engagement_id = ok(self, self.engagement(tenant_id))["engagementId"]
    key = "%s:%s:activated:1" % (tenant_id, engagement_id)
    normal = self.outbox(tenant_id)[key]
    self.assertNotIn("content_sha256", normal)
    JobStateRepository(self.plugin).delete_attest(tenant_id, key)

    self.run_backfill()

    self.assertEqual(self.outbox(tenant_id)[key]["hash"], normal["hash"])


class TestStoredAndAnchorDates(_BackfillCase):
  def test_the_log_shows_the_stored_date_the_chain_date_and_the_mark(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      self.signed_row(tenant_id)
      self.run_backfill()
      waiting = self.log(tenant_id)["job-1:1:1"]
      self.assertEqual((waiting["storedAt"], waiting["anchoredLater"]), ("2026-12-20T10:00:00Z", True))
      self.assertNotIn("anchoredAt", waiting)
      attested = 1_800_000_000

      drain(self.plugin, _Chain(attested))

      shown = self.log(tenant_id)["job-1:1:1"]
      self.assertEqual((shown["status"], shown["storedAt"], shown["anchoredAt"], shown["anchoredLater"]),
                       ("anchored", "2026-12-20T10:00:00Z", iso(attested), True))

  def test_a_normal_pass_marks_what_was_stored_over_a_day_before_and_leaves_its_body_alone(self):
    tenant_id, now = self.plain_tenant(), time.time()
    report_upload._anchor_row(self.plugin, self.signed_row(tenant_id, "job-1:1:1", uploaded_at=iso(now - LATE_SECONDS - 60)))
    report_upload._anchor_row(self.plugin, self.signed_row(tenant_id, "job-2:1:1", uploaded_at=iso(now - 60)))

    log = self.log(tenant_id)
    self.assertIs(log["job-1:1:1"]["anchoredLater"], True)
    self.assertNotIn("anchoredLater", log["job-2:1:1"])
    self.assertNotIn("anchored_later", self.r1fs.bodies[self.outbox(tenant_id)["job-1:1:1"]["cid"]]["payload"])

  def test_a_row_written_at_once_but_attested_over_a_day_later_is_marked(self):
    tenant_id, now = self.plain_tenant(), int(time.time())
    report_upload._anchor_row(self.plugin, self.signed_row(tenant_id, uploaded_at=iso(now)))

    drain(self.plugin, _Chain(now + LATE_SECONDS + 1))

    self.assertIs(self.log(tenant_id)["job-1:1:1"]["anchoredLater"], True)

  def test_an_activation_is_stored_when_it_was_committed_not_when_its_draft_was_saved(self):
    saved, committed = "2026-12-20T10:00:00+00:00", "2026-12-24T10:00:00+00:00"
    ref = {"sha256": SIGNED_SHA}
    contract = {"id": "c_1", "at": saved, "committed_at": committed, "version": 1, "nodes": [], "node_ips": {},
                "contract": ref, "slots": {"data_handling": ref}}
    draft_file = {"owner_id": "c_1", "document_id": "sd_1", "ref": ref, "kind": "other", "on_draft": True,
                  "uploaded_at": saved, "withdrawn": None}
    events = agreement_events({"tenantId": "t", "contracts": [contract], "engagements": [], "supporting": [draft_file]})

    self.assertEqual([(event["at"], event["stored_at"]) for event in events], [(saved, committed)] * 3)


class TestWhoAndWhen(_BackfillCase):
  def test_only_a_deployment_wide_super_tenant_admin_previews_and_runs(self):
    with before_anchoring():
      tenant_id = self.plain_tenant()
      for actor in (self.member(tenant_id), {"account_id": "pentester"}, None):
        for endpoint in (self.plugin.preview_attestation_backfill, self.plugin.run_attestation_backfill):
          with self.subTest(actor=actor, endpoint=endpoint.__name__):
            reply = endpoint(actor)
            self.assertIn(reply["status_code"], (403, 404))
            self.assertNotIn("data", reply)
    self.assertEqual(self.all_rows(), {})

  def test_both_are_refused_where_attestation_is_off(self):
    with before_anchoring():
      self.plain_tenant()
      self.plugin.cfg_attestation = {"PRIVATE_KEY": ""}
      for endpoint in (self.plugin.preview_attestation_backfill, self.plugin.run_attestation_backfill):
        refused(self, endpoint(self.actor), 409, "attestation_disabled")
    self.assertEqual(self.all_rows(), {})

  def test_a_wallet_that_cannot_be_read_leaves_the_preview_without_a_balance(self):
    def down(cfg):
      raise OSError("https://rpc.example/secret-key")

    with patch(PLUGIN + ".wallet_balance", down):
      self.assertIsNone(self.preview()["wallet"])


def test_the_wallet_balance_is_wei_as_text_and_none_without_an_rpc():
  from eth_account import Account
  address = Account.from_key(KEY).address
  assert wallet_balance({"PRIVATE_KEY": KEY, "CHAIN_ID": 1}) == {"address": address, "balanceWei": None}

  class Web3:
    HTTPProvider = staticmethod(lambda url, request_kwargs: url)

    def __init__(self, provider):
      self.eth = types.SimpleNamespace(get_balance=lambda wallet: 10 ** 19)

  with patch.dict(sys.modules, {"web3": types.SimpleNamespace(Web3=Web3)}):
    assert wallet_balance({"PRIVATE_KEY": KEY, "RPC_URL": "http://rpc"}) == {
      "address": address, "balanceWei": str(10 ** 19)}
