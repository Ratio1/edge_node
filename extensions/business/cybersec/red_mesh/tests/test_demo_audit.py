"""RM-308 phase 2: the Demo audit trail. Two chains of their own (`sample`, `session`), the Demo pins, the anchoring
switch and the daily cap. The chain is the fake `w3` of the RM-291 tests: no call reaches an RPC and no transaction is
sent. Keys are public test keys."""
import json
import tempfile
import unittest
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from eth_account import Account

from extensions.business.cybersec.red_mesh.services import demo_audit as da
from extensions.business.cybersec.red_mesh.services import engagement_anchor as ea
from extensions.business.cybersec.red_mesh.services import audit_chain_verify as av
from extensions.business.cybersec.red_mesh.services.audit_export import EXPORT_CALLS_PER_MINUTE, FORMAT, MAX_EXPORT_ENTRIES, VERSION, check_export, export_chain
from extensions.business.cybersec.red_mesh.services.config import get_demo_audit_config
from extensions.business.cybersec.red_mesh.services.redmesh_registry import audit_chain_id_hash
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import new_body
from extensions.business.cybersec.red_mesh.tenancy.audit_checkpoints import checkpoint_ids
from extensions.business.cybersec.red_mesh.tenancy.audit_verify import verify_entries

from .test_audit_checkpoint import (
  MS0, NAMESPACE, CheckpointCase, PluginCase, T0, append)
from .test_engagement_anchor import chain_host
from .test_redmesh_registry import KEY, KEY_ADDRESS, REGISTRY, to_checksum_address

DEMO_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
DEMO_ADDRESS = Account.from_key(DEMO_KEY).address
DEMO_REGISTRY = to_checksum_address("0x" + "dd" * 20)
DEMO_TENANT = "tn_00000000-0000-4000-8000-0000000000de"
OTHER_DEMO_TENANT = "tn_00000000-0000-4000-8000-de0000000001"
LIVE_TENANT = "tn_11111111-1111-4111-8111-111111111111"


def demo_config(**audit):
  return {
    "ATTESTATION": {"ENABLED": True, "PRIVATE_KEY": DEMO_KEY, "NETWORK": "testnet"},
    "AUDIT": {"ENABLED": True, "ANCHORING": True, "REGISTRY_ADDRESS": DEMO_REGISTRY, "DAILY_ANCHOR_CAP": 24, **audit},
  }


def attributes(**fields):
  class Host:
    pass
  host = Host()
  for name, value in fields.items():
    setattr(host, name, value)
  return host


class TestConfig(unittest.TestCase):
  def config(self, demo=None, live_key=KEY):
    return get_demo_audit_config(attributes(cfg_demo=demo, cfg_attestation={"PRIVATE_KEY": live_key}))

  def test_the_block_is_off_by_default(self):
    config = self.config()
    self.assertEqual((config["STATE"], config["ACTIVE"], config["ANCHOR_READY"]), ("disabled", False, False))

  def test_a_valid_block_is_active_and_ready(self):
    config = self.config(demo_config())
    self.assertEqual((config["STATE"], config["ACTIVE"], config["ANCHOR_STATE"], config["ANCHOR_READY"]),
                     ("ok", True, "ok", True))

  def test_a_demo_network_that_is_not_a_testnet_is_refused_not_replaced(self):
    demo = demo_config()
    demo["ATTESTATION"]["NETWORK"] = "mainnet"
    config = self.config(demo)
    self.assertEqual((config["STATE"], config["ACTIVE"], config["ANCHOR_READY"]), ("demo_network_refused", False, False))

  def test_the_live_wallet_is_refused_even_with_another_prefix_and_case(self):
    demo = demo_config()
    demo["ATTESTATION"]["PRIVATE_KEY"] = KEY[2:].upper()
    config = self.config(demo)
    self.assertEqual((config["STATE"], config["ACTIVE"]), ("demo_wallet_shared", False))

  def test_anchoring_needs_a_wallet_and_a_registry_and_the_switch(self):
    no_wallet = demo_config()
    no_wallet["ATTESTATION"]["PRIVATE_KEY"] = ""
    self.assertEqual(self.config(no_wallet)["ANCHOR_STATE"], "demo_wallet_missing")
    self.assertEqual(self.config(demo_config(REGISTRY_ADDRESS=""))["ANCHOR_STATE"], "registry_address_missing")
    self.assertEqual(self.config(demo_config(REGISTRY_ADDRESS="0x123"))["ANCHOR_STATE"], "registry_address_invalid")
    config = self.config(demo_config(ANCHORING=False))
    self.assertEqual((config["ACTIVE"], config["ANCHOR_READY"]), (True, False))


def isolate_seed(case):
  """Point `da.SEED_PATH` at a per-test temp path (no file yet, so no sample) instead of the shipped `seed_v1.json`."""
  directory = tempfile.TemporaryDirectory()
  case.addCleanup(directory.cleanup)
  case.path = Path(directory.name) / "seed_v1.json"
  patcher = patch.object(da, "SEED_PATH", case.path)
  patcher.start()
  case.addCleanup(patcher.stop)


class DemoCase(CheckpointCase):
  """The Demo chains over the memory CStore and the fake chain; the Demo registry and wallet are the Demo ones."""

  def setUp(self):
    super().setUp()
    isolate_seed(self)
    self.host.cfg_demo = demo_config()
    self.host._stream_id = NAMESPACE
    self.host.cfg_attestation["AUDIT_CHECKPOINT_ENTRIES"] = 10
    self.chain.attestor = DEMO_ADDRESS
    self.chain.event_registry = DEMO_REGISTRY
    self.view = da.chain_view(self.host)
    self.view._attestation_web3 = self.host._attestation_web3  # the fake chain in place of an RPC
    self.session_store, self.session = da._session(self.host)
    self.clock = 1000.0
    self.host.time = lambda: self.clock

  def append(self, count, tenant=DEMO_TENANT, audit=None, start_ms=MS0, **kwargs):
    audit = audit or self.session
    last = audit._head()[0]
    for index in range(count):
      seq = last + index + 1
      audit.append(new_body(
        tenant_id=tenant, actor={"account_id": "demo-admin", "role": "tenant_admin", "source": "console"},
        action="settings_changed", object_kind="tenant", object_id=tenant, occurred_at=start_ms + seq * 1000, **kwargs))

  def sweep(self):
    self.clock += 1000.0  # past ANCHOR_SWEEP_SECONDS
    return da.sweep_demo_audit(self.host)

  def rows(self):
    return list(self.session_store.list_audit_checkpoints(self.session.namespace)[0].values())

  def call(self, **fields):
    return {"tenant_id": DEMO_TENANT, "actor": {"account_id": "demo-admin", "role": "tenant_admin"},
            "action": "settings_changed", "object": {"kind": "tenant", "id": DEMO_TENANT},
            "request_id": str(uuid.uuid4()), "payload": {"name": "Acme"}, **fields}


class TestAppend(DemoCase):
  def test_an_entry_is_appended_to_the_session_chain_with_its_source(self):
    answer = da.demo_audit_append(self.host, **self.call())
    self.assertTrue(answer["success"], answer)
    self.assertEqual((answer["data"]["seq"], answer["data"]["source"], answer["data"]["replayed"]), (1, "session", False))
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertEqual([(e["source"], e["seq"], e["actor"]["source"], e["anchor"]) for e in listed],
                     [("session", 1, "console", None)])
    self.assertEqual(self.session.namespace, "demo:" + NAMESPACE)

  def test_a_tenant_outside_the_demo_range_is_refused_and_nothing_is_written(self):
    for tenant in (LIVE_TENANT, None, "", 7):
      answer = da.demo_audit_append(self.host, **self.call(tenant_id=tenant))
      self.assertEqual((answer["status_code"], answer["error"]), (400, "demo_tenant_required"), tenant)
    self.assertEqual(self.session._head()[0], 0)

  def test_the_demo_range_is_matched_case_insensitively(self):
    self.assertTrue(da.is_demo_tenant_id(DEMO_TENANT.upper()))
    self.assertTrue(da.is_demo_tenant_id(OTHER_DEMO_TENANT))
    self.assertFalse(da.is_demo_tenant_id("tn_00000000-0000-4000-8000-0000000000df"))

  def test_more_than_sixty_appends_in_a_minute_are_refused_until_the_minute_passes(self):
    for _ in range(da.APPENDS_PER_MINUTE):
      self.assertTrue(da.demo_audit_append(self.host, **self.call())["success"])
    refused = da.demo_audit_append(self.host, **self.call())
    self.assertEqual((refused["status_code"], refused["error"]), (429, "rate_limited"))
    self.assertEqual(self.session._head()[0], da.APPENDS_PER_MINUTE)
    self.clock += 61
    self.assertTrue(da.demo_audit_append(self.host, **self.call())["success"])

  def test_a_malformed_entry_is_refused(self):
    bad = [dict(action="Not An Action"), dict(request_id="not-a-uuid"), dict(request_id=None), dict(outcome="maybe"),
           dict(actor={"account_id": "a", "role": "r", "source": "api"}), dict(object={"kind": "tenant"}),
           dict(payload="text"), dict(actor=None)]
    for fields in bad:
      answer = da.demo_audit_append(self.host, **self.call(**fields))
      self.assertEqual((answer["status_code"], answer["error"]), (400, "invalid_request"), fields)
    self.assertEqual(self.session._head()[0], 0)

  def test_a_replayed_request_id_writes_nothing_and_another_body_under_it_is_refused(self):
    call = self.call()
    first = da.demo_audit_append(self.host, **call)["data"]
    again = da.demo_audit_append(self.host, **call)["data"]
    self.assertEqual((again["seq"], again["replayed"]), (first["seq"], True))
    self.assertEqual(self.session._head()[0], 1)
    other = da.demo_audit_append(self.host, **{**call, "action": "member_added"})
    self.assertEqual(other["status_code"], 404)


class TestDisabled(DemoCase):
  def test_every_endpoint_answers_409_when_the_block_is_off_and_status_says_so(self):
    self.host.cfg_demo = demo_config(ENABLED=False)
    for answer in (da.demo_audit_append(self.host, **self.call()), da.demo_audit_list(self.host, tenant_id=DEMO_TENANT),
                   da.demo_audit_verify(self.host, source="session")):
      self.assertEqual((answer["status_code"], answer["error"]), (409, "demo_audit_disabled"))
    status = da.demo_audit_status(self.host)["data"]
    self.assertEqual((status["enabled"], status["anchoring"], status["state"]), (False, False, "disabled"))
    self.assertNotIn(DEMO_KEY[2:], json.dumps(status))
    self.assertEqual(self.session._head()[0], 0)


class SampleCase(DemoCase):
  """A shipped sample made by the same cutter and sweep, on the sample chain id."""

  def setUp(self):
    super().setUp()
    self.sample_store = CstoreTenantAdministrationStore(self.host, da.SAMPLE_CHAIN_ID)
    self.sample_audit = CstoreAuditStore(self.host, da.SAMPLE_CHAIN_ID)
    self.append(10, audit=self.sample_audit, start_ms=MS0 - 10**9)

  def ship(self):
    for minutes in (0, 1):
      ea.sweep(self.view, self.sample_store, now=T0 + timedelta(minutes=minutes), audit=self.sample_audit)
    document = export_chain(self.view, self.sample_store, self.sample_audit)
    self.path.write_text(json.dumps(document))
    return document


class TestSample(SampleCase):
  def test_the_sample_entries_are_listed_with_source_and_the_anchors_of_the_shipped_checkpoint(self):
    document = self.ship()
    self.assertEqual(len(document["checkpoints"]), 1)
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertTrue(listed and all(entry["source"] == "sample" for entry in listed))
    self.assertEqual({entry["tenant_id"] for entry in listed}, {DEMO_TENANT})
    first = listed[0]
    self.assertEqual((first["anchor"]["status"], first["anchor"]["seq_to"]), ("verified", 10))
    self.assertRegex(first["anchor"]["tx_hash"], r"^0x[0-9a-f]{64}$")

  def test_the_sample_verifies_against_the_demo_pins(self):
    self.ship()
    result = da.demo_audit_verify(self.host, source="sample")
    self.assertTrue(result["success"], result)
    self.assertEqual((result["data"]["ok"], result["data"]["anchors"], result["data"]["source"]),
                     (True, "checked", "sample"))

  def test_the_sample_verifies_on_a_node_whose_demo_network_is_devnet(self):
    self.ship()
    self.host.cfg_demo["ATTESTATION"]["NETWORK"] = "devnet"  # also Base Sepolia; the rows say `testnet` either way
    self.assertEqual(self.view.bc.get_evm_network(), "testnet")
    self.assertTrue(da.demo_audit_verify(self.host, source="sample")["data"]["ok"])

  def test_a_sample_checkpoint_on_another_registry_is_not_verified_as_the_demo_one(self):
    document = self.ship()
    document["checkpoints"][0]["registry"] = REGISTRY  # the Live registry
    self.path.write_text(json.dumps(document))
    result = da.demo_audit_verify(self.host, source="sample")
    self.assertEqual((result["status_code"], result["error"]), (400, "export_invalid"))

  def test_a_missing_or_foreign_sample_is_not_listed_and_not_verified_and_session_still_is(self):
    answer = da.demo_audit_verify(self.host, source="sample")
    self.assertEqual((answer["status_code"], answer["error"]), (409, "sample_missing"))
    self.append(1)
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertEqual([entry["source"] for entry in listed], ["session"])
    document = self.ship()
    document["chain_id"] = "demo:other"
    self.path.write_text(json.dumps(document))
    self.assertEqual(da.demo_audit_verify(self.host, source="sample")["error"], "sample_invalid")

  def test_a_sample_entry_outside_the_demo_range_makes_the_file_invalid(self):
    self.append(1, tenant=LIVE_TENANT, audit=self.sample_audit)
    document = export_chain(self.view, self.sample_store, self.sample_audit)
    self.path.write_text(json.dumps(document))
    self.assertEqual(da.load_sample(), (None, "sample_invalid"))


class TestShippedSeed(DemoCase):
  """The `seed_v1.json` in the repo, read from its real path: it stays a valid sample. Its anchors name the real Base
  Sepolia registry and chain, which the fake chain here is not, so the pins are set to the file's own and the entries
  are walked without reading the chain."""

  def test_the_shipped_seed_loads_passes_check_export_and_its_entries_verify(self):
    shipped = Path(da.__file__).resolve().parent.parent / "demo_audit" / "seed_v1.json"
    with patch.object(da, "SEED_PATH", shipped):
      document, reason = da.load_sample()
    self.assertEqual((reason, document["chain_id"]), (None, da.SAMPLE_CHAIN_ID))
    row = document["checkpoints"][0]
    self.host.cfg_demo["AUDIT"]["REGISTRY_ADDRESS"] = row["registry"]
    self.view._attestation_expected_chain_id = lambda: row["chain_id_evm"]
    check_export(self.view, document)
    result = verify_entries(document["entries"], chain_id=document["chain_id"], mode="full",
                            checkpoints=document["checkpoints"], head=None)
    self.assertTrue(result["ok"], result)
    self.assertEqual(result["entries"], len(document["entries"]))


  def test_the_shipped_mock_tail_fills_every_demo_tenant_and_is_never_anchored(self):
    """RM-311: 30 to 100 entries per Demo tenant over the last 30 days, automated ones by a node, none past the anchored 40."""
    from collections import Counter
    from extensions.business.cybersec.red_mesh.tenancy.audit_checkpoints import entry_anchor
    shipped = Path(da.__file__).resolve().parent.parent / "demo_audit" / "seed_v1.json"
    with patch.object(da, "SEED_PATH", shipped):
      document, reason = da.load_sample()
    self.assertIsNone(reason)
    per_tenant = Counter(entry["tenant_id"] for entry in document["entries"])
    self.assertEqual(set(per_tenant), {DEMO_TENANT, "tn_00000000-0000-4000-8000-de0000000011", "tn_00000000-0000-4000-8000-de0000000012"})
    self.assertTrue(all(30 <= count <= 100 for count in per_tenant.values()), per_tenant)
    tail = [entry for entry in document["entries"] if entry["seq"] > 40]
    last = max(entry["occurred_at"] for entry in tail)
    for tenant in per_tenant:
      days = {(last - entry["occurred_at"]) // 86_400_000 for entry in tail if entry["tenant_id"] == tenant}
      self.assertTrue(max(days) >= 20 and min(days) <= 2, (tenant, sorted(days)))
    self.assertGreaterEqual(len({entry["action"] for entry in tail}), 10)
    nodes = [entry for entry in tail if entry["actor"]["role"] == "node"]
    self.assertTrue(nodes and all(entry["actor"]["source"] == "system" for entry in nodes))
    self.assertTrue(any(entry["actor"]["source"] == "console" for entry in tail))
    rows = sorted(document["checkpoints"], key=lambda row: row["seq_to"])
    self.assertEqual(max(row["seq_to"] for row in rows), 40)  # nothing of the tail is in a checkpoint
    self.assertTrue(all(entry_anchor(entry["seq"], rows) is None for entry in tail))
    self.assertTrue(all(entry_anchor(entry["seq"], rows) is not None for entry in document["entries"][:40]))
    result = verify_entries(document["entries"], chain_id=document["chain_id"], mode="full",
                            checkpoints=document["checkpoints"], head=None)
    self.assertTrue(result["ok"], result)  # the chain is intact; the tail is just not anchored

  def test_a_changed_anchor_in_the_shipped_seed_makes_the_sample_invalid(self):
    shipped = Path(da.__file__).resolve().parent.parent / "demo_audit" / "seed_v1.json"
    document = json.loads(shipped.read_text(encoding="utf-8"))
    copy = self.path
    with patch.object(da, "SHIPPED_SEED_PATH", copy):
      copy.write_bytes(shipped.read_bytes())
      self.assertIsNone(da.load_sample()[1])  # the same bytes hold the pin
      document["checkpoints"][0]["tx_hash"] = "0x" + "ab" * 32
      copy.write_text(json.dumps(document), encoding="utf-8")
      self.assertEqual(da.load_sample(), (None, "sample_invalid"))

  def test_the_demo_view_scans_from_the_live_deploy_block(self):
    self.host.cfg_attestation["REGISTRY_DEPLOY_BLOCK"] = 12345
    self.assertEqual(self.view.cfg_attestation["REGISTRY_DEPLOY_BLOCK"], 12345)


class TestList(SampleCase):
  def test_both_sources_merge_by_time_with_a_source_on_every_entry_and_never_another_tenants_entries(self):
    self.ship()
    self.append(3)
    self.append(2, tenant=OTHER_DEMO_TENANT)
    entries = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    sources = [entry["source"] for entry in entries]
    self.assertEqual(sources, sorted(sources, key=lambda source: source != "sample"))
    self.assertEqual(set(sources), {"sample", "session"})
    self.assertEqual({entry["tenant_id"] for entry in entries}, {DEMO_TENANT})
    self.assertEqual([entry["source"] for entry in da.demo_audit_list(self.host, tenant_id=DEMO_TENANT, source="session")["data"]["entries"]],
                     ["session"] * 3)

  def test_a_session_chain_longer_than_the_scan_cap_lists_its_newest_entries_and_still_verifies(self):
    self.append(12)
    with patch.object(da, "MAX_SESSION_SCAN", 5):
      listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT, source="session")["data"]["entries"]
    self.assertEqual([entry["seq"] for entry in listed], [8, 9, 10, 11, 12])  # the newest, never the oldest
    self.assertTrue(da.demo_audit_verify(self.host, source="session")["data"]["ok"])  # the chain itself is whole

  def test_a_sample_with_a_malformed_checkpoint_row_is_invalid_and_the_session_entries_still_list(self):
    document = self.ship()
    for rows in ([None], [{"seq_to": "ten"}], [[1]]):
      self.path.write_text(json.dumps({**document, "checkpoints": rows}))
      self.assertEqual(da.load_sample()[1], "sample_invalid", rows)
      self.append(1)
      listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
      self.assertTrue(listed and all(entry["source"] == "session" for entry in listed))

  def test_paging_walks_the_merged_list_once(self):
    self.ship()
    self.append(5)
    everything = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    seen, cursor = [], 0
    while cursor is not None:
      page = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT, cursor=cursor, limit=4)["data"]
      seen += page["entries"]
      cursor = page["next_cursor"]
    self.assertEqual(seen, everything)

  def test_a_bad_filter_or_a_live_tenant_is_refused(self):
    self.assertEqual(da.demo_audit_list(self.host, tenant_id=LIVE_TENANT)["error"], "demo_tenant_required")
    for fields in (dict(limit=0), dict(limit=501), dict(cursor=-1), dict(source="deployment"), dict(from_ms="1")):
      self.assertEqual(da.demo_audit_list(self.host, tenant_id=DEMO_TENANT, **fields)["error"], "invalid_request", fields)


class TestAnchoring(DemoCase):
  def test_anchoring_on_cuts_and_anchors_with_the_demo_wallet_on_the_demo_registry(self):
    self.append(10)
    self.assertTrue(self.sweep() is not None)
    self.sweep()
    rows = self.rows()
    self.assertEqual([(row["seq_to"], row["status"], row["chain_id"]) for row in rows], [(10, "verified", "demo:" + NAMESPACE)])
    self.assertEqual((rows[0]["registry"], rows[0]["attester"], rows[0]["network"]), (DEMO_REGISTRY, DEMO_ADDRESS, "testnet"))
    self.assertTrue(self.chain.estimates)
    self.assertEqual({tx["to"] for tx in self.chain.estimates}, {DEMO_REGISTRY})
    self.assertEqual({tx["from"] for tx in self.chain.estimates}, {DEMO_ADDRESS})
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertEqual([entry["anchor"]["status"] for entry in listed], ["verified"] * 10)

  def test_anchoring_off_cuts_and_sends_nothing_and_entries_read_not_anchored(self):
    self.host.cfg_demo = demo_config(ANCHORING=False)
    self.append(25)
    self.sweep()
    self.sweep()
    self.assertEqual((self.rows(), self.chain.estimates, self.chain.sent), ([], [], []))
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]
    self.assertEqual({entry["anchor"] for entry in listed["entries"]}, {None})
    self.assertFalse(listed["anchoring"])
    status = da.demo_audit_status(self.host)["data"]
    self.assertEqual((status["enabled"], status["anchoring"], status["anchoring_state"]), (True, False, "off"))

  def test_turning_anchoring_off_keeps_the_anchor_of_entries_already_anchored(self):
    self.append(10)
    self.sweep()
    self.sweep()
    self.host.cfg_demo = demo_config(ANCHORING=False)
    self.append(1)
    listed = da.demo_audit_list(self.host, tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertEqual([entry["anchor"]["status"] if entry["anchor"] else None for entry in listed],
                     ["verified"] * 10 + [None])  # the cut range stays anchored; later entries read "Not anchored"
    self.assertEqual(len(self.rows()), 1)  # and nothing new was cut

  def test_the_daily_cap_stops_the_cutter_and_the_rest_wait(self):
    self.host.cfg_demo = demo_config(DAILY_ANCHOR_CAP=2)
    self.append(50)
    for _ in range(4):
      self.sweep()
    self.assertEqual([row["seq_to"] for row in self.rows()], [10, 20])
    status = da.demo_audit_status(self.host)["data"]
    self.assertEqual((status["anchors_today"], status["daily_cap"]), (2, 2))
    self.host.cfg_demo = demo_config(DAILY_ANCHOR_CAP=3)  # the cap raised: the next cut goes through
    self.sweep()
    self.assertEqual([row["seq_to"] for row in self.rows()], [10, 20, 30])

  def test_a_second_sweep_with_an_older_view_of_the_cap_does_not_pass_the_cap(self):
    # RM-308 Codex r1: sweep A counted its slots before sweep B cut; A then spent a slot B had taken.
    self.append(10)
    self.sweep()  # one cut today
    row = self.rows()[0]
    kept = {k: v for k, v in row.items() if k not in ("tx_hash", "nonce", "submitted_at", "block", *ea._RECORD_ENVELOPE)}
    cut = lambda store, seq: store.put(da.AUDIT_CHECKPOINT_KIND, *checkpoint_ids(self.session.namespace, seq),
                                       record={**kept, "status": "pending", "seq_from": seq - 9, "seq_to": seq})
    first = da._CappedStore(self.session_store, self.session.namespace, 3)
    second = da._CappedStore(self.session_store, self.session.namespace, 3)
    cut(first, 20)
    cut(second, 30)  # three cuts: the cap
    with self.assertRaises(da.TenantStoreError):
      cut(first, 40)

  def test_the_demo_checkpoint_row_warning_state_is_not_the_nodes(self):
    self.host._audit_checkpoint_rows_over = True  # the Live store is over its threshold
    self.session_store.list_audit_checkpoints(self.session.namespace)  # a Demo read, under the threshold
    self.assertTrue(self.host._audit_checkpoint_rows_over)

  def test_a_demo_checkpoint_is_cut_even_when_the_live_sweep_ran_just_before_it(self):
    # RM-308 review r1 C1: the Live sweep's throttle time must not reach the Demo view through the node.
    self.append(10)
    for _ in range(3):
      self.clock += 1000.0
      ea.sweep_if_due(self.host, self.store, audit=self.audit)  # the process loop runs the Live sweep first
      da.sweep_demo_audit(self.host)
    self.assertEqual([row["seq_to"] for row in self.rows()], [10])

  def test_the_demo_view_forwards_no_sweep_state_of_the_node(self):
    self.host._last_engagement_anchor_sweep = self.clock
    self.host._engagement_anchor_skip = "live reason"
    self.host._attestation_failure_code = "live_failure"
    for name in ("_last_engagement_anchor_sweep", "_engagement_anchor_skip", "_attestation_failure_code"):
      self.assertIsNone(getattr(self.view, name), name)

  def test_a_dropped_checkpoint_is_reset_after_the_cap_is_reached_and_a_new_cut_is_still_bounded(self):
    self.append(10)
    self.sweep()
    row = self.rows()[0]
    capped = da._CappedStore(self.session_store, self.session.namespace, 1)  # one cut today: the cap is reached
    kept = {k: v for k, v in row.items() if k not in ("tx_hash", "nonce", "submitted_at", "block", *ea._RECORD_ENVELOPE)}
    capped.put(da.AUDIT_CHECKPOINT_KIND, *checkpoint_ids(self.session.namespace, row["seq_to"]), record={**kept, "status": "pending", "reason": "dropped"})
    with self.assertRaises(da.TenantStoreError):
      capped.put(da.AUDIT_CHECKPOINT_KIND, *checkpoint_ids(self.session.namespace, 20), record={**kept, "status": "pending", "seq_from": 11, "seq_to": 20})

  def test_the_demo_sweep_never_touches_the_deployment_chain(self):
    append(self.audit, 10)
    self.append(10)
    self.sweep()
    self.sweep()
    live_rows = list(self.store.list_audit_checkpoints(NAMESPACE)[0].values())
    self.assertEqual(live_rows, [])
    self.assertEqual(self.audit._head()[0], 10)


class TestVerifyUsesTheDemoPins(DemoCase):
  def test_the_session_chain_is_verified_on_the_demo_registry_even_when_live_proof_is_off(self):
    self.append(10)
    self.sweep()
    self.sweep()
    self.host.cfg_attestation["PROOF"] = "disabled"  # the Live pins would read nothing; the Demo ones are used
    self.host.cfg_attestation["REGISTRY_ADDRESS"] = REGISTRY
    result = da.demo_audit_verify(self.host, source="session")
    self.assertTrue(result["success"], result)
    data = result["data"]
    self.assertEqual((data["ok"], data["anchors"], data["chain_id"], data["source"]),
                     (True, "checked", "demo:" + NAMESPACE, "session"))
    self.assertEqual(data["checkpoints"][0]["status"], "verified")

  def test_a_session_chain_past_the_entry_budget_is_partial_never_intact(self):
    self.append(12)
    self.sweep()
    self.sweep()
    self.assertEqual(da.demo_audit_verify(self.host, source="session")["data"]["status"], "ok")
    with patch.object(da, "DEMO_VERIFY_MAX_ENTRIES", 5):
      data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual((data["ok"], data["status"], data["break"]), (False, "partial", None))
    self.assertEqual(data["unwalked_ranges"], [{"seq_from": 6, "seq_to": 12, "reason": "walk_cap"}])
    self.assertEqual(data["checkpoints"][0]["status"], "not_checked")
    self.assertEqual(data["anchored_through"], 0)

  def test_a_session_walk_past_the_wall_clock_budget_is_partial_never_intact(self):
    self.append(12)
    self.sweep()
    self.sweep()
    ticks = iter(range(0, 1000))
    with patch.object(av, "_monotonic", lambda: next(ticks) * (da.DEMO_VERIFY_SECONDS / 4)):
      data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual((data["ok"], data["status"]), (False, "partial"))
    self.assertEqual(data["unwalked_ranges"][0]["reason"], "walk_cap")
    self.assertEqual(data["checkpoints"][0]["status"], "not_checked")

  def test_a_break_inside_the_walked_part_of_a_budgeted_session_walk_is_still_broken(self):
    self.append(12)
    key = (self.session.chain_key, f"{2:012d}")
    self.mem.fields[key] = {**self.mem.fields[key], "action": "member_added"}
    with patch.object(da, "DEMO_VERIFY_MAX_ENTRIES", 5):
      data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual(data["status"], "broken")

  def test_a_replica_gap_in_the_session_chain_is_incomplete_not_broken_and_never_mismatches_the_checkpoint(self):
    self.append(12)
    self.sweep()
    self.sweep()
    key = (self.session.chain_key, f"{4:012d}")
    # the Demo chain is one shared CStore hkey: a peer's write may be absent here
    stored = self.mem.fields.pop(key)
    data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual((data["ok"], data["break"], data["status"], data["first_missing_seq"]), (False, None, "replica_incomplete", 4))
    self.clock += 8 * 3600  # the slow re-read of the verified checkpoint
    self.sweep()
    self.assertEqual({row["status"] for row in self.rows()}, {"verified"})
    self.mem.fields[key] = stored
    data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual((data["ok"], data["break"]), (True, None))

  def test_with_no_demo_registry_the_hash_chain_is_checked_and_the_anchors_are_not(self):
    self.append(3)
    self.host.cfg_demo = demo_config(ANCHORING=False, REGISTRY_ADDRESS="")
    data = da.demo_audit_verify(self.host, source="session")["data"]
    self.assertEqual((data["ok"], data["anchors"]), (True, "not_checked"))

  def test_an_unknown_source_is_refused(self):
    self.assertEqual(da.demo_audit_verify(self.host, source="deployment")["error"], "invalid_request")


class TestEndpoints(PluginCase):
  """The plugin endpoints: the bearer, and the Live trail untouched by Demo traffic."""

  def setUp(self):
    super().setUp()
    isolate_seed(self)
    self.plugin.cfg_demo = demo_config()
    self.plugin.cfg_attestation = {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY}
    patcher = patch("extensions.business.cybersec.red_mesh.pentester_api_01.validate_backend_token",
                    side_effect=lambda token: None if token == "good" else {"success": False, "error": "forbidden", "status_code": 403})
    patcher.start()
    self.addCleanup(patcher.stop)

  def append_entry(self):
    return self.plugin.demo_audit_append(
      "good", tenant_id=DEMO_TENANT, actor={"account_id": "demo-admin", "role": "tenant_admin"}, action="settings_changed",
      object={"kind": "tenant", "id": DEMO_TENANT}, request_id=str(uuid.uuid4()), payload={})

  def test_a_wrong_token_is_denied_before_the_service_runs(self):
    with patch.object(da, "demo_audit_append") as service:
      for call in (lambda: self.plugin.demo_audit_append("bad"), lambda: self.plugin.demo_audit_list("bad"),
                   lambda: self.plugin.demo_audit_verify("bad"), lambda: self.plugin.demo_audit_status("bad")):
        self.assertEqual(call()["status_code"], 403)
      service.assert_not_called()
    self.assertEqual(self.plugin._audit_store().raw_head(), None)

  def test_a_demo_append_leaves_the_deployment_chain_alone_and_no_live_route_returns_it(self):
    self.audit.append(new_body(tenant_id="tenant-x", actor={"account_id": "alice", "role": "tenant_admin", "source": "api"},
                               action="settings_changed", object_kind="tenant", object_id="tenant-x", occurred_at=MS0))
    head = self.audit.raw_head()
    self.assertTrue(self.append_entry()["success"])
    self.assertEqual(self.audit.raw_head(), head)
    demo_chain = "demo:" + NAMESPACE
    self.assertEqual(self.plugin.verify_audit_chain(self.admin, chain_id=demo_chain)["status_code"], 404)
    self.assertEqual(self.plugin.export_audit_chain(self.admin, chain_id=demo_chain)["status_code"], 404)
    for caller in (self.alice, self.admin):  # a tenant member and the platform role
      answer = self.plugin.list_audit_events(caller, tenant_id=DEMO_TENANT)
      self.assertEqual((answer["success"], answer["error"], answer["status_code"]), (False, "not_found", 404))
    live = self.plugin.list_audit_events(self.admin)["data"]["entries"]
    self.assertEqual([entry["tenant_id"] for entry in live], ["tenant-x"])
    for caller in (self.alice, self.admin):  # verify and export refuse a Demo tenant id too, and export writes nothing
      for call in (self.plugin.verify_audit_chain, self.plugin.export_audit_chain):
        answer = call(caller, tenant_id=DEMO_TENANT)
        self.assertEqual((answer["success"], answer["error"], answer["status_code"]), (False, "not_found", 404))
    self.assertEqual(self.audit.raw_head(), head)

  def test_no_live_event_type_appends_a_demo_tenant_id_to_the_deployment_chain(self):
    # RM-308 Codex r1: the shared Live append refuses a Demo id for every event, not one emitter
    for event in ("report_exported", "scan_completed", "document_downloaded"):
      with self.assertRaises(da.AuditStoreError):
        self.plugin._log_audit_event(event, {"tenant_id": DEMO_TENANT}, required=True)
      self.assertIsNone(self.plugin._log_audit_event(event, {"tenant_id": DEMO_TENANT}, required=False))
    self.assertIsNone(self.audit.raw_head())

  def test_live_verify_answers_404_for_a_full_demo_document(self):
    # RM-308 Codex r1: the full-document branch authorizes with no tenant, so a Demo document got a 200
    body = new_body(tenant_id=DEMO_TENANT, actor={"account_id": "demo-admin", "role": "tenant_admin", "source": "console"},
                    action="settings_changed", object_kind="tenant", object_id=DEMO_TENANT, occurred_at=MS0)
    for document in ({"mode": "full", "chain_id": da.SAMPLE_CHAIN_ID, "entries": []},
                     {"mode": "full", "chain_id": "x", "entries": [body]},
                     {"mode": "full", "chain_id": "demo:" + NAMESPACE, "entries": []}):
      answer = self.plugin.verify_audit_chain(self.admin, export=document)
      self.assertEqual((answer["success"], answer["error"], answer["status_code"]), (False, "not_found", 404), document)

  def test_a_refused_demo_document_does_not_use_up_the_callers_rate_limit(self):
    # RM-308 Codex r2: the 404 came after `take_call`, so the seventh refusal was a 429
    document = {"mode": "full", "chain_id": da.SAMPLE_CHAIN_ID, "entries": []}
    for call in range(EXPORT_CALLS_PER_MINUTE + 2):
      answer = self.plugin.verify_audit_chain(self.admin, export=document)
      self.assertEqual((answer["error"], answer["status_code"]), ("not_found", 404), call)

  def test_an_exhausted_quota_is_answered_before_the_demo_scan_and_an_oversized_document_is_not_scanned(self):
    # RM-308 Codex r3: the cheap quota and size checks run before the Demo entries scan
    document = {"mode": "full", "chain_id": da.SAMPLE_CHAIN_ID, "entries": []}
    with patch.object(da, "is_demo_document", wraps=da.is_demo_document) as scan, \
         patch("extensions.business.cybersec.red_mesh.pentester_api_01.is_demo_document", scan):
      count = MAX_EXPORT_ENTRIES + 1  # well formed in every way but the entry count: refused as export_invalid
      big = {"format": FORMAT, "version": VERSION, "mode": "full", "chain_id": "x", "chain_id_hash": audit_chain_id_hash("x").hex(),
             "seq_from": 1, "seq_to": count, "head_seq": count, "exported_at": "2026-01-01T00:00:00+00:00",
             "entries": [{"seq": seq} for seq in range(1, count + 1)], "checkpoints": []}
      answer = self.plugin.verify_audit_chain(self.admin, export=big)
      self.assertEqual((answer["error"], answer["status_code"]), ("export_invalid", 400))
      self.assertEqual(scan.call_count, 0)
      with patch("extensions.business.cybersec.red_mesh.services.audit_export.MAX_EXPORT_BYTES", 100):  # too many and too big: size wins
        answer = self.plugin.verify_audit_chain(self.admin, export=big)
      self.assertEqual((answer["error"], answer["status_code"]), ("export_too_large", 413))
      self.assertEqual(scan.call_count, 0)
      for _ in range(EXPORT_CALLS_PER_MINUTE):
        self.plugin.verify_audit_chain(self.admin, export={"mode": "full", "chain_id": "x", "entries": []})
      scan.reset_mock()
      answer = self.plugin.verify_audit_chain(self.admin, export=document)
      self.assertEqual((answer["error"], answer["status_code"]), ("rate_limited", 429))
      self.assertEqual(scan.call_count, 0)

  def test_the_endpoints_answer_through_the_service(self):
    self.assertTrue(self.append_entry()["success"])
    listed = self.plugin.demo_audit_list("good", tenant_id=DEMO_TENANT)["data"]["entries"]
    self.assertEqual([entry["source"] for entry in listed], ["session"])
    self.assertTrue(self.plugin.demo_audit_status("good")["data"]["enabled"])


if __name__ == "__main__":
  unittest.main()
