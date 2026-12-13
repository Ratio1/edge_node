"""RM-313 Thin V2 WP-9: the chain gets hashes of audit entries and nothing else (R-1 option C).

Dynamic guards read what a node really sends (calldata, events) in a run through the fake chain; the static guard reads the source for
every place that can send a transaction or name an old registry function."""
import ast
import os

import pytest
from eth_abi import decode

from extensions.business.cybersec.red_mesh.services import chain_service, redmesh_registry as registry
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
from . import test_engagement_anchor as anchors
from .test_chain_service import CONTRACT, RECORDED_TOPIC, FakeChain, settle
from .test_audit_chainref import NAMESPACE
from .test_job_chain import INFO, recording, specs, stored, world, _two_entries  # noqa: F401  (fixtures)

RED_MESH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELECTOR = registry.keccak(b"record(bytes32[])")[:4]


class RawChain(FakeChain):
  """The fake chain, keeping the fields of every broadcast transaction."""

  def __init__(self, *args, **kwargs):
    super().__init__(*args, **kwargs)
    self.raw = []

  def rpc_eth_sendRawTransaction(self, raw_hex):
    import rlp
    raw = bytes.fromhex(raw_hex[2:])
    if raw[0] == 2:  # EIP-1559: chain id, nonce, tip, max fee, gas, to, value, data
      fields = rlp.decode(raw[1:])
      to, value, data = fields[5], fields[6], fields[7]
    else:
      fields = rlp.decode(raw)
      to, value, data = fields[3], fields[4], fields[5]
    self.raw.append({"to": "0x" + to.hex(), "value": int.from_bytes(value, "big"), "data": data})
    return super().rpc_eth_sendRawTransaction(raw_hex)


@pytest.fixture
def run(world):  # noqa: F811
  node, plugin = world
  plugin.config_data = node.config_data
  plugin.time = lambda: 1000.0
  chain = RawChain()
  svc = plugin._chain_service = chain_service.ChainService(plugin, client=chain)
  svc._pause = lambda seconds: chain.mine()
  return plugin, chain, svc


def _full_run(plugin, chain, svc):
  """The run of plan WP-9: launch gate, a test with start and end, an engagement created and revoked, 45 audit appends, a checkpoint and
  anchor sweep, a failed end and its retry, and a requeue. Returns the hashes of every entry written."""
  assert job_gate_ok(plugin)
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  for action in ("engagement_created", "engagement_revoked"):
    plugin._log_audit_event(action, {"tenant_id": "tenant-x", "engagement_id": "en_1", "engagement_hash": "e" * 64, "actor": "system"})
  for index in range(45):
    plugin._log_audit_event("settings_changed", {"tenant_id": "tenant-x", "actor": f"alice-{index}"})
  from extensions.business.cybersec.red_mesh.services import engagement_anchor
  engagement_anchor.sweep(plugin, CstoreTenantAdministrationStore(plugin, NAMESPACE), audit=plugin._audit_store())  # the checkpoint cut and the anchors
  chain.mined_status = 0  # the next transactions revert: the end row fails
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)
  end = (job["chain_entries"]["test_ended"])
  failed = [e for e in stored(plugin) if chain_service.status(plugin, f"audit_entry:{e['entry_hash']}").get("state") == "failed"]
  chain.mined_status = 1
  from extensions.business.cybersec.red_mesh.services import job_chain
  assert job_chain.retry_end(plugin, job, 3, "QmReport", job["workers"]) == (True, None)  # retry: the failed row is queued again
  for entry in failed:
    chain_service.requeue(plugin, f"audit_entry:{entry['entry_hash']}")  # and a requeue
  for now in (2200.0, 2300.0, 2400.0, 2500.0):
    settle(svc, chain, now)
  assert end and failed, "the run had no failed row to retry"
  return {bytes.fromhex(entry["entry_hash"]) for entry in stored(plugin)}


@pytest.mark.parametrize("base_fee", (None, 10 ** 9))
def test_every_transaction_a_job_run_sends_is_a_record_call_of_written_entry_hashes_and_nothing_else(run, base_fee):
  plugin, chain, svc = run
  chain.base_fee = base_fee  # a legacy transaction and an EIP-1559 one
  written = _full_run(plugin, chain, svc)
  assert chain.raw, "the run sent nothing"
  for tx in chain.raw:
    assert tx["to"].lower() == CONTRACT.lower() and tx["value"] == 0
    data = tx["data"]
    assert data[:4] == SELECTOR
    hashes = decode(["bytes32[]"], data[4:])[0]
    assert len(data) == 4 + 32 + 32 + 32 * len(hashes) and set(hashes) <= written
  assert {log["topics"][0] for log in chain.logs} == {RECORDED_TOPIC}  # the one event the node reads or the contract emits
  assert len(written) >= 3 + 2 + 45  # request, start and end; engagement created and revoked; the appends


def job_gate_ok(plugin):
  from extensions.business.cybersec.red_mesh.services import job_chain
  return job_chain.gate_launch(plugin, specs(plugin))[0] is None


def test_nothing_that_leaves_the_node_names_a_tenant_a_job_an_address_or_an_ip(run):
  plugin, chain, svc = run
  job_gate_ok(plugin)
  _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  settle(svc, chain, 2000.0)
  sent = b"".join(tx["data"] for tx in chain.raw)
  for private in (b"tenant-x", b"job-1", b"node-a", b"10.1.2.3", b"192.168.7.9", b"QmReport"):
    assert private not in sent


def _sources():
  for folder, dirs, files in os.walk(RED_MESH):
    dirs[:] = [d for d in dirs if d not in ("tests", "__pycache__")]
    for name in files:
      if name.endswith(".py"):
        path = os.path.join(folder, name)
        yield os.path.relpath(path, RED_MESH), open(path, encoding="utf-8").read()


# Where a transaction can be signed or sent, as (file, function) pairs. `chain_service` is the only live sender of new activity; the others
# stay with the reason named: the Demo chain (its own wallet and registry), the V1 sender and its helpers (the recording-off paths), and the
# anchor sweep (it sends nothing while chain recording is on, see `test_the_anchor_sweep_sends_nothing...`).
SENDERS = {("services/chain_service.py", "_broadcast"), ("services/chain_service.py", "_gate_wait"),
           ("services/redmesh_registry.py", "_broadcast"), ("mixins/attestation.py", "_send"),
           ("services/demo_attestation.py", "_run_demo_submit"),
           ("services/engagement_anchor.py", "_submit"), ("services/engagement_anchor.py", "prepare")}
SEND_CALLS = {"send_registry_call", "sign_registry_call", "send_raw_transaction", "submit_attestation"}
# The V1 sends of a job's start and end. Each caller must sit under the recording switch (`recording_on` / `is_v2`).
V1_JOB_SENDS = {"_submit_redmesh_job_start_attestation", "_submit_redmesh_test_attestation"}
V1_CALLERS = {("model_testing/launch.py", "launch_model_test"), ("pentester_api_01.py", "_finalize_model_test_job"),
              ("pentester_api_01.py", "retry_job_attestation"), ("services/finalization.py", "maybe_finalize_pass"),
              ("services/launch_api.py", "announce_launch")}
OLD_FUNCTIONS = ("anchorTenant", "anchorApproval", "anchorDocument", "recordWalletSignature")


def _call_sites():
  """`[(file, enclosing function, called name, source of the function)]` for every call, by AST."""
  sites = []

  def visit(tree, path, source, function, text):
    for node in ast.iter_child_nodes(tree):
      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        visit(node, path, source, node, ast.get_source_segment(source, node))  # the source of a function is cut once, not per call
        continue
      if isinstance(node, ast.ClassDef):
        visit(node, path, source, function, text)
        continue
      for sub in ast.walk(node):
        name = None
        if isinstance(sub, ast.Call):
          name = sub.func.attr if isinstance(sub.func, ast.Attribute) else getattr(sub.func, "id", None)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):  # `getattr(owner, "_submit_...")` names it too
          name = sub.value
        if name:
          sites.append((path, function.name if function is not None else "<module>", name, text))

  for path, source in _sources():
    visit(ast.parse(source), path, source, None, "")
  return sites


def test_only_the_named_functions_can_send_a_transaction_and_no_other_file_names_an_old_registry_function():
  callers = {(path, function) for path, function, name, _ in _call_sites() if name in SEND_CALLS}
  naming = {path for path, source in _sources() if any(function in source for function in OLD_FUNCTIONS) and path != "services/redmesh_registry_abi.py"}
  assert callers <= SENDERS, sorted(callers - SENDERS)
  assert naming == set(), sorted(naming)


def test_the_v1_job_sends_are_called_from_the_named_functions_only_and_each_of_them_checks_the_recording_switch():
  sites = [(path, function, text) for path, function, name, text in _call_sites() if name in V1_JOB_SENDS]
  assert {(path, function) for path, function, _ in sites} == V1_CALLERS
  for path, function, text in sites:
    assert "recording_on(" in text or "is_v2(" in text, f"{path}:{function} sends V1 with no check of the recording switch"


class _OnChainAnchors(anchors.AnchorCase):
  def setUp(self):
    super().setUp()
    self.record = {"CHAIN_ID": 84532, "RECORD_LOG_ADDRESS": "0x" + "22" * 20}


class TestTheAnchorSweepWithChainRecording(_OnChainAnchors):
  def test_the_anchor_sweep_sends_nothing_with_chain_recording_on_and_still_reads_an_anchor_made_before(self):
    self.sweep()  # recording off: V1 as before, the engagement is anchored
    assert self.dto()["anchor"]["status"] == "submitted" and len(self.chain.sent) == 1
    self.host.cfg_attestation.update(self.record)  # recording on
    self.sweep(minutes=2)
    assert self.dto()["anchor"]["status"] == "verified"  # an old anchor is still read and judged
    assert len(self.chain.sent) == 1

  def test_a_new_engagement_is_never_anchored_with_chain_recording_on(self):
    self.host.cfg_attestation.update(self.record)
    self.sweep()
    self.sweep(minutes=5)
    assert self.chain.sent == [] and self.dto()["anchor"] == {"status": "pending"}
    assert get_attestation_config(self.host)["AUDIT_CHECKPOINTS"] is False  # the checkpoint cutter stops by the same switch (`cut_due`)


def test_a_launch_that_needs_proof_is_accepted_with_the_anchor_sweep_never_run(run):
  """No launch check reads the engagement anchor state: the sweep may be off, or broken, and the gate still lets the launch go on."""
  plugin, chain, svc = run
  with pytest.MonkeyPatch.context() as patch:
    patch.setattr("extensions.business.cybersec.red_mesh.services.engagement_anchor.sweep", lambda *a, **k: 1 / 0)
    assert job_gate_ok(plugin)


def test_with_recording_on_no_v1_job_send_is_made_by_a_launch_a_finalization_or_a_retry(run):
  """The runtime side of the static guard: a whole run with recording on never calls the V1 start or end sender."""
  plugin, chain, svc = run
  calls = []
  for name in V1_JOB_SENDS:
    setattr(plugin, name, lambda *args, _name=name, **kwargs: calls.append(_name))
  _full_run(plugin, chain, svc)
  assert calls == []


def test_no_log_line_of_a_failing_record_tick_holds_a_node_address_or_an_ip(run):
  import re
  plugin, chain, svc = run
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  plugin._log_audit_event("settings_changed", {"tenant_id": "tenant-x", "actor": "alice"})  # written before the capture: the audit writer's own lines are not the chain's
  lines = []
  plugin.P = lambda text, **kwargs: lines.append(str(text))
  svc.tick(2000.0)  # sent
  chain.mine()
  chain.poisoned.update(tx_hash for tx_hash, _ in chain.pending.values())  # a lookup that raises costs the row, not the tick
  chain.pending.clear()
  svc.tick(2100.0)
  chain.poisoned.clear()
  chain.down = True  # an outage
  svc.tick(2500.0)
  chain.down, chain.mined_status = False, 0  # a reverted transaction
  settle(svc, chain, 3000.0)
  settle(svc, chain, 3100.0)
  assert lines, "the failing ticks logged nothing"
  text = "\n".join(lines)
  assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text)  # no IPv4
  for private in ("node-a", "node-b", "10.1.2.3", "192.168.7.9", "tenant-x", "job-1", "QmReport"):
    assert private not in text
  del job
