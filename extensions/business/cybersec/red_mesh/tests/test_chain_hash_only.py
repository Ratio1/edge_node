"""RM-313 Thin V2 WP-9: the chain gets hashes of audit entries and nothing else (R-1 option C).

Dynamic guards read what a node really sends (calldata, events) in a run through the fake chain; the static guard reads the source for
every place that can send a transaction or name an old registry function."""
import ast
import os

import pytest
from eth_abi import decode

from extensions.business.cybersec.red_mesh.services import chain_service, redmesh_registry as registry
from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
from . import test_engagement_anchor as anchors
from .test_chain_service import CONTRACT, RECORDED_TOPIC, FakeChain, settle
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
    fields = rlp.decode(bytes.fromhex(raw_hex[2:]))
    self.raw.append({"to": "0x" + fields[3].hex(), "value": int.from_bytes(fields[4], "big"), "data": fields[5]})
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


def test_every_transaction_a_job_run_sends_is_a_record_call_of_written_entry_hashes_and_nothing_else(run):
  plugin, chain, svc = run
  assert job_gate_ok(plugin)
  job = _two_entries(plugin, specs(plugin, workers={"node-a": {"report_cid": "QmReport"}}))
  settle(svc, chain, 2000.0)
  settle(svc, chain, 2100.0)
  written = {bytes.fromhex(entry["entry_hash"]) for entry in stored(plugin)}
  assert chain.raw, "the run sent nothing"
  for tx in chain.raw:
    assert tx["to"].lower() == CONTRACT.lower() and tx["value"] == 0
    data = tx["data"]
    assert data[:4] == SELECTOR
    hashes = decode(["bytes32[]"], data[4:])[0]
    assert len(data) == 4 + 32 + 32 + 32 * len(hashes) and set(hashes) <= written
  assert {log["topics"][0] for log in chain.logs} == {RECORDED_TOPIC}  # the one event the node reads or the contract emits
  assert len(written) == 3  # the request, the start and the end entry are all there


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


# Where a transaction can be signed or sent. `chain_service.py` is the only live sender of new activity; the others are named with the
# reason they stay: the Demo chain (its own wallet and registry), the V1 helpers they build on, the V1 end retry of a job on a node with
# chain recording off, and the anchor sweep (it sends nothing while chain recording is on, see `test_the_anchor_sweep_sends_nothing...`).
SENDERS = {"services/chain_service.py", "services/redmesh_registry.py", "services/demo_attestation.py", "services/demo_audit.py",
           "mixins/attestation.py", "services/engagement_anchor.py"}
SEND_CALLS = {"send_registry_call", "sign_registry_call", "send_raw_transaction", "submit_attestation"}
OLD_FUNCTIONS = ("anchorTenant", "anchorApproval", "anchorDocument", "recordWalletSignature")


def test_only_the_named_files_can_send_a_transaction_and_no_other_file_names_an_old_registry_function():
  callers, naming = set(), set()
  for path, source in _sources():
    for node in ast.walk(ast.parse(source)):
      if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        if name in SEND_CALLS:
          callers.add(path)
    if any(function in source for function in OLD_FUNCTIONS) and path != "services/redmesh_registry_abi.py":
      naming.add(path)
  assert callers <= SENDERS, sorted(callers - SENDERS)
  assert naming == set(), sorted(naming)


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
