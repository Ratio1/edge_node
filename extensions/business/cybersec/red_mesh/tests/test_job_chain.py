"""RM-313 Thin V2 WP-4 and WP-8: the job start and end entries, their node facts and masking, and the job's chain."""
from unittest.mock import patch

import pytest

from extensions.business.cybersec.red_mesh.services import audit_chainref, job_chain
from extensions.business.cybersec.red_mesh.services.audit_api import chain as chain_view
from extensions.business.cybersec.red_mesh.services.audit_export import check_export, export_chain, verify_export
from extensions.business.cybersec.red_mesh.tenancy import audit_verify
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import mask_node_facts, validate_entry
from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
from extensions.business.cybersec.red_mesh.tenancy.ports import AuditStoreError
from . import audit_reply_schema
from .test_audit_chainref import NAMESPACE
from .test_audit_trail import body, plugin_fixture
from .test_chain_service import ServiceNode

INFO = {"node-a": {"ip": "10.1.2.3"}, "node-b": {"ip": "192.168.7.9"}}


def specs(plugin, **extra):
  return {"job_id": "job-1", "launcher": plugin.ee_addr, "workers": {"node-b": {}, "node-a": {}, "node-c": {}},
          "execution_binding": {"namespace": NAMESPACE, "tenant_id": "tenant-x"}, "run_mode": "SINGLEPASS", **extra}


@pytest.fixture
def world():
  node = ServiceNode("node-a")
  plugin, Plugin = plugin_fixture(node)
  plugin.config_data = {"ATTESTATION": {}}  # recording off: the entries are written either way
  plugin._read_node_info = lambda: INFO
  accounts = {"alice": AccountView("alice", True, tenant_memberships=(TenantMembership("tenant_admin", "tenant-x"),)),
              "admin": AccountView("admin", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),))}

  class Service:
    pass
  service = Service()
  service.accounts = type("Accounts", (), {"get_account": lambda self, account: accounts.get(account)})()
  service.authorize_tenant_for_account = lambda account, tenant, operation: None
  with patch.object(Plugin, "_execution_service", return_value=service):
    yield node, plugin


def stored(node):
  return CstoreAuditStore(node, NAMESPACE).list()["entries"]


def test_the_launcher_writes_one_start_with_sorted_workers_and_full_and_obfuscated_ips_and_others_write_none(world):
  node, plugin = world
  entry = job_chain.write_started(plugin, specs(plugin))
  facts = entry["node_facts"]
  assert (entry["action"], facts["source"]) == ("test_started", "node_info")
  assert facts["launcher"] == {"node": "node-a", "ip": "10.1.2.3", "ip_obf": "0x0a03"}
  assert [(w["node"], w["ip"], w["ip_obf"]) for w in facts["workers"]] == [
    ("node-a", "10.1.2.3", "0x0a03"), ("node-b", "192.168.7.9", "0xc009"), ("node-c", None, "0x0000")]
  assert entry["test_mode"] == "singlepass" and entry["node_count"] == 3 and entry["object"] == {"kind": "job", "id": "job-1"}
  validate_entry({key: value for key, value in entry.items() if key != "_already_decided"}, NAMESPACE)
  other = specs(plugin, launcher="node-z")
  assert job_chain.write_started(plugin, other) is None and job_chain.write_ended(plugin, other, {}, 0, None) is None
  assert len(stored(node)) == 1
  again = job_chain.write_started(plugin, specs(plugin))  # a second write of the same entry finds the first
  assert again["entry_hash"] == entry["entry_hash"] and len(stored(node)) == 1


def test_start_and_end_name_one_source_and_a_changed_ip_shows_as_two_values(world):
  node, plugin = world
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}})
  start = job_chain.write_started(plugin, job)
  plugin._read_node_info = lambda: {"node-a": {"ip": "10.9.9.9"}}
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  end = job_chain.write_ended(plugin, job, job["workers"], 7.4, "QmReport")
  assert start["node_facts"]["source"] == end["node_facts"]["source"] == "node_info"
  assert start["node_facts"]["launcher"]["ip"] == "10.1.2.3" and end["node_facts"]["launcher"]["ip"] == "10.9.9.9"
  import hashlib
  assert end["report_sha256"] == hashlib.sha256(b"report-bytes").hexdigest() and end["score"] == 7 and end["job_pass"] == 1


def test_node_facts_are_refused_on_another_action_and_old_entries_still_validate_and_hash_the_same(world):
  node, plugin = world
  old = CstoreAuditStore(node, NAMESPACE).append(body())
  validate_entry(old, NAMESPACE)
  with pytest.raises(AuditStoreError):
    CstoreAuditStore(node, NAMESPACE).append({**body(), "node_facts": {"source": "node_info", "launcher": {"node": "n", "ip_obf": "0x0000"}, "workers": []}})
  with pytest.raises(AuditStoreError):
    CstoreAuditStore(node, NAMESPACE).append({**body(), "action": "test_started", "node_facts": {"source": "other", "launcher": {"node": "n", "ip_obf": "0x0000"}, "workers": []}})


def test_the_admin_reply_holds_the_full_ip_and_a_tenant_reader_gets_the_obfuscated_form_with_the_masked_flag(world):
  node, plugin = world
  job_chain.write_started(plugin, specs(plugin))
  admin = plugin.list_audit_events({"account_id": "admin"})["data"]["entries"][0]
  tenant = plugin.list_audit_events({"account_id": "alice"}, tenant_id="tenant-x")["data"]["entries"][0]
  assert admin["node_facts"]["launcher"]["ip"] == "10.1.2.3" and "node_facts_masked" not in admin
  assert tenant["node_facts_masked"] is True
  assert all("ip" not in fact and fact["ip_obf"] for fact in [tenant["node_facts"]["launcher"], *tenant["node_facts"]["workers"]])
  assert "10.1.2.3" not in repr(tenant) and "192.168.7.9" not in repr(tenant)
  assert stored(node)[0]["node_facts"]["launcher"]["ip"] == "10.1.2.3"  # the stored entry and its hash keep the full IP


def test_an_export_with_a_masked_entry_verifies_without_a_mismatch_and_lists_it_as_not_recomputed(world):
  node, plugin = world
  CstoreAuditStore(node, NAMESPACE).append(body())
  job_chain.write_started(plugin, specs(plugin))
  CstoreAuditStore(node, NAMESPACE).append(body())
  audit = CstoreAuditStore(node, NAMESPACE)
  store = CstoreTenantAdministrationStore(node, NAMESPACE)
  masked = export_chain(plugin, store, audit, tenant_id="tenant-x")
  assert masked["entries"][1]["node_facts_masked"] is True and "10.1.2.3" not in repr(masked)
  check_export(plugin, masked)
  result = audit_verify.verify_entries(masked["entries"], chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)
  assert result["break"] is None and result["status"] == "partial" and result["ok"] is False and result["not_recomputed"] == [2]  # a skipped entry is never a plain ok
  reply = verify_export(plugin, masked)  # the reply the API gives: the shared schema names not_recomputed and takes a partial without ranges
  assert reply["status"] == "partial" and reply["not_recomputed"] == [2] and audit_reply_schema.errors(reply) == []
  full = export_chain(plugin, store, audit, tenant_id="tenant-x", mask=False)
  assert "node_facts_masked" not in repr(full) and "not_recomputed" not in audit_verify.verify_entries(full["entries"], chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)
  tampered = [dict(item) for item in masked["entries"]]
  tampered[1]["entry_hash"] = "ab" * 32  # a changed hash still breaks the link of the entry after it
  assert audit_verify.verify_entries(tampered, chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)["break"] is not None


# --- WP-8: the launch gate, the chain of a job, verification and retry, against the fake chain ----------------------------------

from extensions.business.cybersec.red_mesh.services import chain_service
from eth_utils import to_checksum_address
from .test_chain_service import FakeChain, settle


@pytest.fixture
def recording(world):
  node, plugin = world
  plugin.config_data = node.config_data  # recording on
  plugin.time = lambda: 1000.0
  chain = FakeChain()
  svc = plugin._chain_service = chain_service.ChainService(plugin, client=chain)
  svc._pause = lambda seconds: chain.mine()  # the chain mines while the gate waits
  return plugin, chain, svc


def test_the_gate_lets_a_launch_go_on_at_a_mined_receipt_before_finality_and_sends_one_transaction(recording):
  plugin, chain, svc = recording
  refusal, request_seq = job_chain.gate_launch(plugin, specs(plugin))
  assert refusal is None and isinstance(request_seq, int)
  assert len(chain.sent) == 1 and chain.finalized < chain.block  # recorded on chain, not final
  entry = [e for e in stored(plugin) if e["action"] == "test_start_requested"][0]
  assert chain.sent[0][1] == [bytes.fromhex(entry["entry_hash"])]
  assert chain_service.status(plugin, f"audit_entry:{entry['entry_hash']}")["state"] == "sent"


@pytest.mark.parametrize("setup,reason", (("revert", "reverted"), ("silent", "timeout")))
def test_the_gate_refuses_a_launch_whose_start_request_reverts_or_never_mines(recording, setup, reason):
  plugin, chain, svc = recording
  if setup == "revert":
    chain.mined_status = 0
  else:
    chain.drop = True
    clock = iter(range(0, 10 ** 6, 60))
    svc._mono = lambda: next(clock)
  refusal, request_seq = job_chain.gate_launch(plugin, specs(plugin), timeout=120)
  assert (refusal["error"], refusal["reason"]) == ("attestation_failed", reason) and isinstance(request_seq, int)
  assert "https://" not in str(refusal)


def test_a_tick_during_the_gate_does_not_send_a_second_transaction(recording):
  plugin, chain, svc = recording
  svc._pause = lambda seconds: (svc.tick(1001.0), chain.mine())  # inside the first resend wait
  assert job_chain.gate_launch(plugin, specs(plugin))[0] is None
  assert len(chain.sent) == 1


@pytest.mark.parametrize("setup,reason", (("sender", "sender_mismatch"), ("chain_id", "chain_id_mismatch"), ("no_code", "no_code")))
def test_the_gate_refuses_with_the_start_up_check_code_and_sends_nothing(recording, setup, reason):
  """A wrong sender key, a configuration that names another chain, or a missing contract refuses the launch; no transaction goes out."""
  plugin, chain, svc = recording
  if setup == "sender":
    chain.sender = to_checksum_address("0x" + "33" * 20)
  elif setup == "chain_id":
    chain.chain_id = 1
  else:
    plugin.config_data["ATTESTATION"]["RECORD_LOG_ADDRESS"] = to_checksum_address("0x" + "44" * 20)
  refusal, request_seq = job_chain.gate_launch(plugin, specs(plugin), timeout=120)
  assert (refusal["error"], refusal["reason"]) == ("attestation_failed", reason) and isinstance(request_seq, int)
  assert chain.sent == [] and "https://" not in str(refusal)


def test_the_gate_with_no_chain_recording_refuses_nothing_because_the_launch_never_asks(world):
  node, plugin = world
  refusal, _ = job_chain.gate_launch(plugin, specs(plugin))
  assert refusal["reason"] == "not_configured"  # the launch only calls the gate when recording is on


def _two_entries(plugin, job):
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job_chain.write_started(plugin, job)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")
  return job


def test_a_v2_job_verifies_pending_then_ok_at_recorded_and_not_ok_for_a_changed_report_or_another_job(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  verify = lambda job_id="job-1", report=b"report-bytes": job_chain.verify_entries(plugin, job_id, job, report)
  assert {kind: r["ok"] for kind, r in verify().items()} == {"job_start": None, "test": None}  # stored: pending
  svc.tick(2000.0)
  assert {kind: r["ok"] for kind, r in verify().items()} == {"job_start": None, "test": None}  # sent: pending
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  assert {kind: r["ok"] for kind, r in verify().items()} == {"job_start": True, "test": True}
  assert verify(report=b"changed")["test"]["ok"] is False and verify(report=b"changed")["job_start"]["ok"] is True
  assert verify(job_id="job-2")["job_start"]["checks"]["names_this_job"] is False
  assert verify()["job_start"]["chain"]["state"] == "recorded"


def test_the_job_chain_view_gives_state_template_chain_id_and_a_failed_rows_reason_and_retry_queues_it_again(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  chain.mined_status = 0
  svc.tick(2000.0)
  chain.mine()
  svc.tick(2100.0)
  view = job_chain.chain_view(plugin, job)
  assert view["end"]["state"] == "failed" and view["end"]["reason"] == "reverted" and view["start"]["state"] == "failed"
  assert view["end"]["explorer_tx_url"] == "https://explorer.example/tx/{tx}" and view["end"]["chain_id"] == 84532
  assert job_chain.end_status(plugin, job) == "failed"
  chain.mined_status = 1
  assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (True, None)
  assert job_chain.chain_view(plugin, job)["end"]["state"] == "stored"
  assert len([e for e in stored(plugin) if e["action"] == "test_ended"]) == 1  # one entry per job, however often retried


def test_verify_attestation_of_a_v2_job_answers_from_its_entries_and_a_v1_job_is_untouched(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  job["chain_entries"] = {"test_started": job["chain_entries"]["test_started"], "test_ended": job["chain_entries"]["test_ended"]}
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["ok"] is None and set(report["attestations"]) == {"job_start", "test"} and report["linkage"] == {"ok": True, "by": "job_id"}
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  assert PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)["ok"] is True
  v1 = {key: value for key, value in job.items() if key != "chain_entries"}
  assert PentesterApi01Plugin.verify_attestation(plugin, "job-1", v1) == {"job_id": "job-1", "ok": None, "attestations": {}}


def test_the_refusal_record_of_the_gate_names_its_request_seq_and_no_other_action_may(world):
  node, plugin = world
  refused = plugin._log_audit_event("scan_launched_failed", {"job_id": "job-1", "tenant_id": "tenant-x", "actor": "system", "outcome": "failed",
                                                              "reason": "timeout", "entry_facts": {"request_seq": 4}})
  assert refused["request_seq"] == 4
  with pytest.raises(Exception):
    plugin._log_audit_event("scan_launched", {"job_id": "job-2", "tenant_id": "tenant-x", "actor": "system", "entry_facts": {"request_seq": 4}}, required=True)


def test_an_engagement_reply_carries_the_chain_of_its_created_and_revoked_entries_in_camel_case(recording):
  plugin, chain, svc = recording
  for action in ("engagement_created", "engagement_revoked"):
    plugin._log_audit_event(action, {"tenant_id": "tenant-x", "engagement_id": "en_1", "engagement_hash": "e" * 64, "actor": "system"})
  settle(svc, chain, 2000.0)
  reply = job_chain.attach_engagement_chain(
    plugin, "tenant-x", {"success": True, "data": {"engagement": {"engagementId": "en_1"}}}, "en_1")
  created = reply["data"]["engagement"]["chain"]["created"]
  assert set(created) == {"state", "entryHash", "txHash", "explorerTxUrl", "chainId"} and created["state"] in ("sent", "recorded")
  assert created["chainId"] == 84532 and set(reply["data"]["engagement"]["chain"]) == {"created", "revoked"}
  listed = job_chain.attach_engagement_chain(plugin, "tenant-x", {"success": True, "data": {"engagements": [{"engagementId": "en_2"}]}})
  assert "chain" not in listed["data"]["engagements"][0]  # an engagement with no entries shows none
  assert job_chain.attach_engagement_chain(plugin, "tenant-x", {"success": False}) == {"success": False}


# --- WP-5: the audit reads and the chain ------------------------------------------------------------------------------------------

def _listed(plugin, account="admin", tenant=None):
  return plugin.list_audit_events({"account_id": account}, tenant_id=tenant)["data"]


def test_an_engagement_that_is_not_among_the_first_500_entries_of_its_action_still_gets_its_chain(recording):
  plugin, chain, svc = recording
  store = CstoreAuditStore(plugin, NAMESPACE)
  original, pages = store.list, []

  def small_pages(**kwargs):
    pages.append(kwargs.get("cursor"))
    return original(**{**kwargs, "limit": 3})

  for index in range(7):  # older engagements of the tenant, then the one asked for
    plugin._log_audit_event("engagement_created", {"tenant_id": "tenant-x", "engagement_id": f"en_{index}", "engagement_hash": "e" * 64, "actor": "system"})
  settle(svc, chain, 2000.0)
  with patch.object(CstoreAuditStore, "list", lambda self, **kwargs: small_pages(**kwargs)):
    chains = job_chain.engagement_chains(plugin, "tenant-x")
  assert set(chains) == {f"en_{index}" for index in range(7)} and len(pages) > 2  # pages were followed to the end


def test_the_list_carries_each_entrys_chain_the_chain_status_and_what_needs_attention_and_a_tenant_sees_delayed_only(recording):
  plugin, chain, svc = recording
  job_chain.write_started(plugin, specs(plugin, workers={"node-a": {}}))
  job_chain.write_entry(plugin, "test_ended", specs(plugin), {"job_pass": 1}, tenant_id="tenant-x")
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)
  page = _listed(plugin)
  assert [entry["chain"]["state"] for entry in page["entries"]] == ["recorded", "recorded"]
  first = page["entries"][0]["chain"]
  assert set(first) == {"state", "in_trail", "tx_hash", "block", "chain_time", "node", "chain_id"} and first["chain_id"] == 84532 and first["in_trail"] is True
  assert page["chain_status"] == {"configured": True, "delayed": False, "chain_id": 84532,
                                  "explorer_tx_url": "https://explorer.example/tx/{tx}", "chainref_start": 1}
  assert page["attention"] == []
  svc._note("insufficient_funds", 1500.0)
  admin_status = _listed(plugin)["chain_status"]
  assert admin_status["delayed"] is True and admin_status["detail"] == {"reason": "insufficient_funds", "node": "node-a", "time": 1500000, "funds": "empty"}
  tenant_status = _listed(plugin, "alice", "tenant-x")["chain_status"]
  assert tenant_status["delayed"] is True and "detail" not in tenant_status
  assert plugin.get_audit_chain_status({"account_id": "alice"}, tenant_id="tenant-x")["data"]["chain_status"] == tenant_status
  assert plugin.get_audit_chain_status({"account_id": "alice"})["status_code"] == 404


def test_the_attention_list_names_a_failed_row_a_missing_row_and_an_entry_that_left_the_trail(recording):
  plugin, chain, svc = recording
  chain.mined_status = 0
  job_chain.write_started(plugin, specs(plugin))
  svc.tick(2000.0)
  chain.mine()
  svc.tick(2100.0)
  recording_config = plugin.config_data
  plugin.config_data = {"ATTESTATION": {}}  # recording off: the next entry gets no row
  other = job_chain.write_entry(plugin, "test_ended", specs(plugin, job_id="job-2"), {"job_pass": 1}, tenant_id="tenant-x")
  plugin.config_data = recording_config
  gone = CstoreAuditStore(plugin, NAMESPACE).raw_entry(other["seq"])
  page = _listed(plugin)
  reasons = {item["seq"]: item["reason"] for item in page["attention"]}
  assert reasons == {1: "failed", other["seq"]: "no_chain_record"} and gone is not None
  assert all(set(item) == {"seq", "tenant_id", "reason", "action", "entry_hash"} for item in page["attention"])  # E9: the hash names the entry
  # an entry the trail check found replaced is in the split list, on no page: the admin sees it, its tenant sees it, another tenant does not
  refs = audit_chainref.ChainRefs(plugin, NAMESPACE)
  for seq, tenant in ((70, "tenant-x"), (71, "tenant-y")):
    refs.add_split({"seq": seq, "entry_hash": f"{seq:064x}", "tenant_id": tenant, "action": "settings_changed"})
  replaced = lambda items: {(item["seq"], item["tenant_id"], item["action"]) for item in items if item["reason"] == "not_in_trail"}
  assert replaced(_listed(plugin)["attention"]) == {(70, "tenant-x", "settings_changed"), (71, "tenant-y", "settings_changed")}
  assert replaced(_listed(plugin, "alice", "tenant-x")["attention"]) == {(70, "tenant-x", "settings_changed")}
  refs.add_split({"seq": 70, "entry_hash": "ab" * 32, "tenant_id": "tenant-x", "action": "settings_changed"})  # a second loser of the same seq, tenant and action
  twins = [item for item in _listed(plugin)["attention"] if item["reason"] == "not_in_trail" and item["seq"] == 70]
  assert sorted(item["entry_hash"] for item in twins) == sorted([f"{70:064x}", "ab" * 32])  # two items, told apart by their hash


def test_the_entry_detail_checks_the_chain_and_answers_hash_mismatch_unavailable_and_not_found(recording):
  plugin, chain, svc = recording
  entry = job_chain.write_started(plugin, specs(plugin, workers={"node-a": {}}))
  detail = lambda account="admin", tenant=None, seq=entry["seq"]: plugin.get_audit_entry(seq, {"account_id": account}, tenant_id=tenant)
  assert detail()["data"]["chain_check"] == "not_found" and detail()["data"]["chain"]["state"] == "stored"
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)
  confirmed = detail()["data"]
  assert (confirmed["chain_check"], confirmed["entry_hash"], confirmed["chain"]["state"]) == ("confirmed", entry["entry_hash"], "recorded")
  assert confirmed["node_facts"]["launcher"]["ip"] == "10.1.2.3"
  tenant_view = detail("alice", "tenant-x")["data"]
  assert tenant_view["node_facts_masked"] is True and "ip" not in tenant_view["node_facts"]["launcher"] and tenant_view["checked_by"] == "node"
  chain.down = True
  assert detail()["data"]["chain_check"] == "unavailable"
  chain.down = False
  store = CstoreAuditStore(plugin, NAMESPACE)
  plugin.chainstore_hset(hkey=store.chain_key, key=f"{entry['seq']:012d}", value={**store.raw_entry(entry["seq"]), "node_count": 9})
  assert detail()["data"]["chain_check"] == "hash_mismatch"
  assert detail(seq=99)["status_code"] == 404 and detail(seq=0)["status_code"] == 400 and detail("alice", "tenant-y")["status_code"] == 404
  assert detail("alice")["status_code"] == 404  # a tenant reader names its tenant


@pytest.mark.parametrize("path", ["stored_row_fails_its_own_check", "validation_fails_after_the_read", "chain_check_says_hash_mismatch"])
def test_a_row_that_fails_validation_shows_another_tenant_nothing_derived_from_it(recording, path):
  plugin, chain, svc = recording
  corrupt = path == "stored_row_fails_its_own_check"
  entry = job_chain.write_entry(plugin, "test_ended", specs(plugin), {"job_pass": 1}, tenant_id="tenant-y" if corrupt else "tenant-x")  # tenant A = tenant-y
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)  # the row has a transaction, block and node
  store = CstoreAuditStore(plugin, NAMESPACE)
  if corrupt:
    plugin.chainstore_hset(hkey=store.chain_key, key=f"{entry['seq']:012d}", value={**store.raw_entry(entry["seq"]), "tenant_id": "tenant-x"})  # A's body and hash under B's id
  ask = lambda: plugin.get_audit_entry(entry["seq"], {"account_id": "alice"}, tenant_id="tenant-x")["data"]
  if path == "validation_fails_after_the_read":
    with patch.object(chain_view, "validate_entry", side_effect=ValueError("bad")):
      reply = ask()
  elif path == "chain_check_says_hash_mismatch":
    with patch.object(chain_view.chain_service, "check", return_value=("hash_mismatch", None)):
      reply = ask()
  else:
    reply = ask()
  assert reply == {"seq": entry["seq"], "chain_check": "hash_mismatch"}


def test_the_export_reply_carries_each_rows_chain_state_and_masked_flag_beside_an_unchanged_document(recording):
  plugin, chain, svc = recording
  job_chain.write_started(plugin, specs(plugin, workers={"node-a": {}}))
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)
  tenant = plugin.export_audit_chain({"account_id": "alice"}, tenant_id="tenant-x")
  assert tenant["chain"] == {"1": {"state": "recorded", "in_trail": True, "tx_hash": tenant["chain"]["1"]["tx_hash"], "masked": True}}
  assert "chain" not in tenant["data"]["entries"][0] and tenant["data"]["entries"][0]["node_facts_masked"] is True
  full = plugin.export_audit_chain({"account_id": "admin"})
  assert "masked" not in full["chain"]["1"] and full["chain"]["1"]["state"] == "recorded"


def test_a_job_with_a_real_v1_start_record_and_a_v2_end_verifies_each_side_by_its_own_way_and_links_by_job_id(recording):
  """Recording turned on while a job ran: its V1 `jobStarted` stays a V1 record, its end is the `test_ended` entry."""
  plugin, chain, svc = recording
  plugin.config_data["ATTESTATION"]["REGISTRY_ADDRESS"] = "0x" + "55" * 20
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  start = {"tx_hash": "0xv1start", "commitments": {"executionIdHash": "0x" + "11" * 32},
           "commitment_plaintext": {"job_id": "job-1", "execution_salt": "0x" + "22" * 32}}
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}, redmesh_job_start_attestation=start)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")
  assert set(job["chain_entries"]) == {"test_ended"}  # no V2 start
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": start, "redmesh_test_attestation": None}, None)
  plugin._attestation_web3 = lambda: object()
  plugin._v2_report_bytes = lambda record: b"report-bytes"
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  with patch("extensions.business.cybersec.red_mesh.services.redmesh_registry.verify_attestation_record",
             return_value={"ok": True, "checks": {}}) as v1_check:
    pending = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
    settle(svc, chain, 2100.0)
    settle(svc, chain, 2200.0)
    final = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert v1_check.call_args.args[1] == "job_start" and v1_check.call_count == 2
  assert pending["ok"] is None and final["ok"] is True
  assert final["linkage"] == {"ok": True, "by": "job_id"}
  assert final["attestations"]["job_start"] == {"ok": True, "checks": {}} and final["attestations"]["test"]["source"] == "chain_entries"


def test_with_recording_off_the_trail_entries_exist_and_a_v1_record_is_still_judged_by_its_v1_proof(world):
  """Both switch states write the start and end entries. With recording off they have no chain row, so verification uses the V1 records."""
  node, plugin = world  # recording off
  plugin.config_data["ATTESTATION"]["REGISTRY_ADDRESS"] = "0x" + "55" * 20
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  start = {"tx_hash": "0xv1start", "commitments": {"executionIdHash": "0x" + "11" * 32}, "commitment_plaintext": {"job_id": "job-1"}}
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}, redmesh_job_start_attestation=start)
  assert job_chain.write_started(plugin, job) is not None and job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport") is not None
  assert [e["action"] for e in stored(node)] == ["test_started", "test_ended"] and set(job["chain_entries"]) == {"test_started", "test_ended"}
  assert job_chain.is_v2(plugin, job) is False  # the chain write of a retry is V1
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": start, "redmesh_test_attestation": None}, None)
  plugin._attestation_web3 = lambda: object()
  plugin._v2_report_bytes = lambda record: b"report-bytes"
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  with patch("extensions.business.cybersec.red_mesh.services.redmesh_registry.verify_attestation_record",
             return_value={"ok": True, "checks": {}}):
    report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["attestations"]["job_start"] == {"ok": True, "checks": {}} and report["ok"] is not False


def test_i7_an_end_below_its_start_in_the_trail_does_not_link_and_the_aggregate_is_never_ok(recording):
  plugin, chain, svc = recording
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}})
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")  # the end entry gets the lower seq
  job_chain.write_started(plugin, job)
  pointers = job["chain_entries"]
  assert pointers["test_ended"]["seq"] < pointers["test_started"]["seq"]
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert {kind: r["ok"] for kind, r in report["attestations"].items()} == {"job_start": True, "test": True}
  assert report["linkage"]["ok"] is False and report["ok"] is False


def test_c3_the_v2_retry_queues_every_failed_row_of_the_job_start_or_end_and_says_so_when_one_cannot_be_queued(recording, monkeypatch):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  chain.mined_status = 0
  svc.tick(2000.0)
  chain.mine()
  svc.tick(2100.0)
  assert set(job_chain.failed_sides(plugin, job)) == {"test_started", "test_ended"}
  chain.mined_status = 1
  assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (True, None)
  assert job_chain.failed_sides(plugin, job) == {} and job_chain.chain_view(plugin, job)["start"]["state"] == "stored"
  monkeypatch.setattr(job_chain.chain_service, "requeue", lambda owner, ref: None)
  chain.mined_status = 0
  svc.tick(2200.0)
  chain.mine()
  svc.tick(2300.0)
  assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (False, "submit_failed")


def test_the_job_chain_view_carries_chain_time_once_a_row_has_it_and_the_engagement_chain_is_unchanged(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  assert "chain_time" not in job_chain.chain_view(plugin, job)["end"]
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  view = job_chain.chain_view(plugin, job)
  assert isinstance(view["start"]["chain_time"], int) and isinstance(view["end"]["chain_time"], int)
  assert "chain_time" not in job_chain.chain_side(plugin, job["chain_entries"]["test_ended"])


def test_c4_the_masked_flag_added_to_an_altered_entry_or_to_one_with_no_node_facts_is_recomputed_and_breaks(world):
  node, plugin = world
  CstoreAuditStore(node, NAMESPACE).append(body())
  job_chain.write_started(plugin, specs(plugin))
  CstoreAuditStore(node, NAMESPACE).append(body())
  audit = CstoreAuditStore(node, NAMESPACE)
  store = CstoreTenantAdministrationStore(node, NAMESPACE)
  masked = export_chain(plugin, store, audit, tenant_id="tenant-x")
  for index in (0, 2):  # an ordinary entry (no node facts), altered, with the flag added and its hashes kept
    forged = [dict(item) for item in masked["entries"]]
    forged[index] = {**forged[index], "node_facts_masked": True, "actor": {**forged[index]["actor"], "account_id": "mallory"}}
    result = audit_verify.verify_entries(forged, chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)
    assert result["ok"] is False and result["break"] is not None
  facts = dict(masked["entries"][1]["node_facts"])
  launcher = {**facts["launcher"], "ip": "10.9.9.9"}  # a flagged entry that still shows an IP is not masked either
  forged = [dict(item) for item in masked["entries"]]
  forged[1] = {**forged[1], "node_facts": {**facts, "launcher": launcher}}
  result = audit_verify.verify_entries(forged, chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)
  assert result["ok"] is False and result["break"] is not None


def test_i8_a_model_test_launch_the_gate_refuses_writes_the_same_refusal_entry_as_the_network_launch():
  from unittest.mock import MagicMock, patch
  from . import test_model_testing as model_fixtures
  owner = model_fixtures._owner(cfg_model_testing={"ENABLED": True})
  owner._log_audit_event = MagicMock()
  with patch.object(audit_chainref, "recording_on", return_value=True), \
       patch.object(job_chain, "gate_launch", return_value=(job_chain._refusal("timeout"), 9)):
    refusal = model_fixtures.launch_model_test(owner, **model_fixtures._valid_launch_kwargs(), blockchain_attestation_enabled=True,
                                               execution_context=model_fixtures._context())
  assert (refusal["error"], refusal["reason"]) == ("attestation_failed", "timeout")
  action, details = owner._log_audit_event.call_args.args
  assert action == "scan_launched_failed" and owner._log_audit_event.call_args.kwargs == {"required": False}
  assert details["outcome"] == "failed" and details["reason"] == "timeout" and details["entry_facts"] == {"request_seq": 9}
  assert details["job_id"] and "tenant_id" in details


def test_d3_verifying_an_active_job_with_a_start_and_no_end_answers_pending_and_does_not_raise(recording):
  plugin, chain, svc = recording
  job = specs(plugin)
  job_chain.write_started(plugin, job)
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)  # the start is recorded
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert set(report["attestations"]) == {"job_start"} and report["attestations"]["job_start"]["ok"] is True
  assert report["ok"] is None  # the end is still to come: never ok


def test_d4_a_retry_whose_end_entry_cannot_be_queued_is_not_a_success(recording):
  plugin, chain, svc = recording
  job = specs(plugin)
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job_chain.write_started(plugin, job)
  with patch.object(chain_service, "enqueue", return_value={"state": "unqueued", "ref": None}):
    assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (False, "submit_failed")


def test_e2_an_end_entry_that_could_not_be_queued_is_not_returned_as_written_and_the_retry_queues_it(recording):
  plugin, chain, svc = recording
  job = specs(plugin)
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job_chain.write_started(plugin, job)
  with patch.object(audit_chainref.ChainRefs, "put", side_effect=AuditStoreError("write not confirmed")):  # the intent hook and the enqueue both fail
    assert job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport") is None  # the finalizers then save the job as failed
  assert job["chain_entries"]["test_ended"] and job_chain.failed_sides(plugin, job) == {}  # the entry is in the trail, with no row to retry
  assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (True, None)
  assert job_chain.chain_side(plugin, job["chain_entries"]["test_ended"])["state"] == "stored"


def test_e8_a_recorded_end_with_no_start_entry_does_not_verify_ok_because_it_does_not_link(recording):
  plugin, chain, svc = recording
  job = specs(plugin)
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")  # the start append failed: no start entry
  job["workers"] = {"node-a": {"report_cid": "QmReport"}}
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert set(report["attestations"]) == {"test"} and report["linkage"]["ok"] is False
  assert report["ok"] is False


@pytest.mark.parametrize("archived, ok, matches", [("QmAgg", True, True), ("QmOther", False, False)])
def test_e7_a_multi_worker_job_is_checked_against_the_archived_aggregate_of_the_end_entrys_pass(recording, archived, ok, matches):
  plugin, chain, svc = recording
  job = specs(plugin, workers={"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, job_cid="QmArchive")
  files = {"QmAgg": b"aggregate", "QmOther": b"other-bytes", "QmW1": b"w1", "QmW2": b"w2"}
  plugin._attestation_report_bytes = lambda cid, data=None: files[cid]
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  plugin._get_artifact_repository = lambda: type("Repo", (), {"get_json": lambda self, cid: {"job_id": "job-1", "passes": [
    {"pass_nr": 1, "aggregated_report_cid": archived}]}})()
  job_chain.write_started(plugin, job)
  assert job_chain.write_ended(plugin, job, job["workers"], 3, "QmAgg") is not None  # the end entry commits to the aggregate it was given
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["attestations"]["test"]["report_bytes_checked"] is True
  assert report["attestations"]["test"]["checks"]["report_matches"] is matches and report["ok"] is ok


def test_a_readable_archive_without_the_end_entrys_pass_does_not_verify_ok(recording):
  plugin, chain, svc = recording
  job = specs(plugin, workers={"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, job_cid="QmArchive")
  files = {"QmAgg": b"aggregate", "QmW1": b"w1", "QmW2": b"w2"}
  plugin._attestation_report_bytes = lambda cid, data=None: files[cid]
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  plugin._get_artifact_repository = lambda: type("Repo", (), {"get_json": lambda self, cid: {"job_id": "job-1", "passes": [
    {"pass_nr": 2, "aggregated_report_cid": "QmAgg"}]}})()  # the entry names pass 1; the archive holds only pass 2
  job_chain.write_started(plugin, job)
  assert job_chain.write_ended(plugin, job, job["workers"], 3, "QmAgg") is not None
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["ok"] is False and report["attestations"]["test"]["checks"]["report_matches"] is False


@pytest.mark.parametrize("case, expected", [
  ("pass_without_aggregate_cid", False), ("aggregate_cid_not_a_string", False),  # readable archive that lacks the data: checked and wrong
  ("archive_read_error", None), ("report_unreadable", None), ("no_archive_many_workers", None)])  # cannot read now: pending
def test_report_check_passes_only_when_report_bytes_were_loaded_and_compared(recording, case, expected):
  plugin, chain, svc = recording
  job = specs(plugin, workers={"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, job_cid=None if case == "no_archive_many_workers" else "QmArchive")
  written = []
  def read(cid, data=None):
    if cid == "QmAgg" and case == "report_unreadable" and written:  # readable while the end entry is written, gone at verify
      raise ValueError("cannot be read")
    return {"QmAgg": b"aggregate", "QmW1": b"w1", "QmW2": b"w2"}[cid]
  plugin._attestation_report_bytes = read
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  def get_json(self, cid):
    if case == "archive_read_error":
      raise OSError("R1FS down")
    return {"job_id": "job-1", "passes": [{"pass_nr": 1, **({} if case == "pass_without_aggregate_cid" else {"aggregated_report_cid": 5 if case == "aggregate_cid_not_a_string" else "QmAgg"})}]}
  plugin._get_artifact_repository = lambda: type("Repo", (), {"get_json": get_json})()
  job_chain.write_started(plugin, job)
  assert job_chain.write_ended(plugin, job, job["workers"], 3, "QmAgg") is not None
  written.append(True)
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["attestations"]["test"]["ok"] is expected and report["ok"] is not True
  assert report["attestations"]["test"]["report_bytes_checked"] is (expected is False)  # a missing pass compares placeholder bytes: always wrong


def _real_archive(kind, worker_result_cid="QmW1"):
  """An archive built by the real archive classes, as the finalizers build it, plus the CID its end entry hashes."""
  from extensions.business.cybersec.red_mesh.model_testing.artifacts import ModelTestArchive
  from extensions.business.cybersec.red_mesh.models import JobArchive
  common = {"job_id": "job-1", "job_config": {}, "timeline": [], "duration": 0, "date_created": 0, "date_completed": 0}
  if kind == "model_test":
    ui = {"scan_type": "model_test", "risk_score": 0, "finding_count": 0, **({"worker_result_cid": worker_result_cid} if worker_result_cid else {})}
    return ModelTestArchive(job_type="model_test", model_test_results={}, model_test_summary={}, model_test_node_selection={}, ui_aggregate=ui,
                            **common).to_dict(), worker_result_cid
  passes = [{"pass_nr": 1, "date_started": 1, "date_completed": 2, "risk_score": 1, "aggregated_report_cid": "QmAgg", "worker_reports": {}, "findings": []}]
  return JobArchive.from_dict({**common, "archive_version": 1, "ui_aggregate": {}, "passes": passes}).to_dict(), "QmAgg"


@pytest.mark.parametrize("kind, workers, cid_missing, expected", [
  ("model_test", {"node-a": {"report_cid": "QmW1"}}, False, True),
  ("model_test", {"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, False, True),
  ("scan", {"node-a": {"report_cid": "QmW1"}}, False, True),
  ("scan", {"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, False, True),
  ("model_test", {"node-a": {"report_cid": "QmW1"}, "node-b": {"report_cid": "QmW2"}}, True, False)])  # no worker report CID in the archive
def test_a_finalized_job_built_with_the_real_archive_classes_verifies_per_kind(recording, kind, workers, cid_missing, expected):
  plugin, chain, svc = recording
  archive, hashed = _real_archive(kind, None if cid_missing else "QmW1")
  job = specs(plugin, workers=workers, job_cid="QmArchive", job_type="model_test" if kind == "model_test" else "network")
  files = {"QmAgg": b"aggregate", "QmW1": b"w1", "QmW2": b"w2"}
  plugin._attestation_report_bytes = lambda cid, data=None: files[cid]
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": None, "redmesh_test_attestation": None}, None)
  plugin._get_artifact_repository = lambda: type("Repo", (), {"get_json": lambda self, cid: archive})()
  job_chain.write_started(plugin, job)
  assert job_chain.write_ended(plugin, job, job["workers"], 0, hashed or "QmW1") is not None
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["attestations"]["test"]["ok"] is expected
  assert report["attestations"]["test"]["report_bytes_checked"] is True


def test_d8_a_masked_shaped_row_read_from_the_store_is_malformed_for_the_live_verifier_and_fine_in_an_export(world):
  node, plugin = world
  CstoreAuditStore(node, NAMESPACE).append(body())
  job_chain.write_started(plugin, specs(plugin))
  CstoreAuditStore(node, NAMESPACE).append(body())
  audit = CstoreAuditStore(node, NAMESPACE)
  masked = export_chain(plugin, CstoreTenantAdministrationStore(node, NAMESPACE), audit, tenant_id="tenant-x")
  live = audit_verify.verify_entries(masked["entries"], chain_id=NAMESPACE, mode="tenant", top=3)  # what the stored chain verifier calls
  assert live["ok"] is False and live["break"] is not None and "not_recomputed" not in live
  exported = audit_verify.verify_entries(masked["entries"], chain_id=NAMESPACE, mode="tenant", top=3, allow_masked=True)
  assert exported["break"] is None and exported["not_recomputed"] == [2]


def test_c_a_retry_queues_the_saved_end_entry_and_never_appends_a_second_one(recording):
  plugin, chain, svc = recording
  job = specs(plugin)
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job_chain.write_started(plugin, job)
  with patch.object(audit_chainref.ChainRefs, "put", side_effect=AuditStoreError("write not confirmed")):
    assert job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport") is None
  pointer = dict(job["chain_entries"]["test_ended"])
  stub = {key: value for key, value in job.items() if key != "workers"}  # the archived stub holds no workers: a rebuilt entry would differ
  head = plugin._audit_store().head()
  assert job_chain.retry_end(plugin, stub, 3, "QmReport", {}) == (True, None)
  assert plugin._audit_store().head() == head  # no second entry
  assert job_chain.chain_side(plugin, pointer)["state"] == "stored"


def test_f5_4_a_row_keeps_the_chain_it_was_sent_on_and_a_changed_chain_gives_no_explorer_link(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  svc.tick(2000.0)
  view = job_chain.chain_view(plugin, job)
  assert view["end"]["chain_id"] == 84532 and view["end"]["explorer_tx_url"]  # sent on the configured chain
  plugin.config_data["ATTESTATION"]["CHAIN_ID"] = 8453  # the owner moves to another chain
  moved = job_chain.chain_view(plugin, job)["end"]
  assert moved["chain_id"] == 84532 and moved["tx_hash"] and "explorer_tx_url" not in moved  # the old row keeps its own id, and no link
  entry = plugin.get_audit_entry(job["chain_entries"]["test_ended"]["seq"], {"account_id": "admin"})["data"]
  assert entry["chain"]["chain_id"] == 84532
  refs = svc.refs
  row = refs.get(f"audit_entry:{job['chain_entries']['test_ended']['entry_hash']}")
  refs.put(f"audit_entry:{job['chain_entries']['test_ended']['entry_hash']}", {key: value for key, value in row.items() if key != "chain_id"})
  old = job_chain.chain_view(plugin, job)["end"]
  assert "chain_id" not in old and "explorer_tx_url" not in old  # a row with no stored chain id gets no link


def test_f5_3_with_recording_off_a_valid_v1_start_and_an_audit_only_end_entry_still_verifies_ok(world):
  node, plugin = world  # recording off
  plugin.config_data["ATTESTATION"]["REGISTRY_ADDRESS"] = "0x" + "55" * 20
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  start = {"tx_hash": "0xv1start", "commitments": {"executionIdHash": "0x" + "11" * 32}, "commitment_plaintext": {"job_id": "job-1"}}
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}, redmesh_job_start_attestation=start)
  job_chain.write_started(plugin, job)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")  # the V1 end submit failed: only the audit pointer exists
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": start, "redmesh_test_attestation": None}, None)
  plugin._attestation_web3 = lambda: object()
  plugin._v2_report_bytes = lambda record: b"report-bytes"
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  with patch("extensions.business.cybersec.red_mesh.services.redmesh_registry.verify_attestation_record", return_value={"ok": True, "checks": {}}):
    report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["ok"] is True and set(report["attestations"]) == {"job_start"}


def test_codex6_a_pointer_that_expects_a_row_is_pending_when_the_row_cannot_be_read_never_ok_from_the_v1_start_alone(world):
  node, plugin = world
  plugin.config_data["ATTESTATION"]["REGISTRY_ADDRESS"] = "0x" + "55" * 20
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  start = {"tx_hash": "0xv1start", "commitments": {"executionIdHash": "0x" + "11" * 32}, "commitment_plaintext": {"job_id": "job-1"}}
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}, redmesh_job_start_attestation=start)
  job_chain.write_started(plugin, job)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")
  assert job["chain_entries"]["test_ended"]["audit_only"] is True  # written with recording off
  del job["chain_entries"]["test_ended"]["audit_only"]  # a V2 end: its row is expected, and the read of it returns nothing
  plugin._attestation_job_records = lambda job_id, record: ({"redmesh_job_start_attestation": start, "redmesh_test_attestation": None}, None)
  plugin._attestation_web3 = lambda: object()
  plugin._v2_report_bytes = lambda record: b"report-bytes"
  from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
  with patch("extensions.business.cybersec.red_mesh.services.redmesh_registry.verify_attestation_record", return_value={"ok": True, "checks": {}}):
    report = PentesterApi01Plugin.verify_attestation(plugin, "job-1", job)
  assert report["ok"] is None and report["attestations"]["test"]["reason"] == "pending"


def test_codex7_a_retry_that_queues_an_audit_only_end_drops_the_mark_so_verify_expects_the_row(world):
  node, plugin = world  # the end is written with recording off: its pointer says `audit_only`
  plugin._resolve_attestation_report_cid = lambda workers, preferred_cid=None: preferred_cid
  plugin._attestation_report_bytes = lambda cid, data=None: b"report-bytes"
  job = specs(plugin, workers={"node-a": {"report_cid": "QmReport"}})
  job_chain.write_started(plugin, job)
  job_chain.write_ended(plugin, job, job["workers"], 3, "QmReport")
  assert job["chain_entries"]["test_ended"]["audit_only"] is True
  stub = {key: value for key, value in job.items() if key != "workers"}
  plugin.config_data = node.config_data  # recording on later
  plugin.time = lambda: 1000.0
  plugin._chain_service = chain_service.ChainService(plugin, client=FakeChain())
  assert job_chain.retry_end(plugin, stub, 3, "QmReport", {}) == (True, None)
  assert "audit_only" not in stub["chain_entries"]["test_ended"]  # the retry queued its row: no V1-only reading any more
  assert job_chain.chain_side(plugin, stub["chain_entries"]["test_ended"])["state"] == "stored"


def test_codex9_a_recorded_side_whose_row_says_it_left_the_trail_never_verifies_ok_from_a_lagging_replica(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  svc.tick(2000.0)
  settle(svc, chain, 2100.0)
  settle(svc, chain, 2200.0)
  verify = lambda: job_chain.verify_entries(plugin, "job-1", job, b"report-bytes")
  assert {kind: r["ok"] for kind, r in verify().items()} == {"job_start": True, "test": True}
  refs = audit_chainref.ChainRefs(plugin, NAMESPACE)
  for name in ("test_started", "test_ended"):  # the sweep found the slot taken by another entry; the old slot still reads the old entry
    field = audit_chainref.row_field(audit_chainref.EVENT_TYPE, job["chain_entries"][name]["entry_hash"])
    refs.put(field, {**refs.get(field), "in_trail": False})
  assert {kind: (r["ok"], r.get("reason")) for kind, r in verify().items()} == {"job_start": (False, "not_in_trail"), "test": (False, "not_in_trail")}


def test_codex10_the_job_chain_view_carries_in_trail_as_the_row_has_it_and_omits_it_when_the_row_has_none(recording):
  plugin, chain, svc = recording
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  refs = audit_chainref.ChainRefs(plugin, NAMESPACE)
  field = lambda name: audit_chainref.row_field(audit_chainref.EVENT_TYPE, job["chain_entries"][name]["entry_hash"])
  refs.put(field("test_started"), {key: value for key, value in refs.get(field("test_started")).items() if key != "in_trail"})
  refs.put(field("test_ended"), {**refs.get(field("test_ended")), "in_trail": True})
  view = job_chain.chain_view(plugin, job)
  assert "in_trail" not in view["start"] and view["end"]["in_trail"] is True
  refs.put(field("test_ended"), {**refs.get(field("test_ended")), "in_trail": False})
  assert job_chain.chain_view(plugin, job)["end"]["in_trail"] is False
