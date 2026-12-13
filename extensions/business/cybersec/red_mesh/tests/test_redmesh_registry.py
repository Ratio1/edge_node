"""RM-295 phase 2: edge-node wiring to the per-deployment RedMesh registry. The chain is a fake `w3`;
no call reaches a real RPC and none reaches the shared Ratio1 registry. Keys are public test keys."""
import hashlib
import os
import tempfile
import unittest
from hashlib import sha256
from types import MethodType, SimpleNamespace
from unittest.mock import MagicMock

from eth_abi import decode, encode
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data
from eth_utils import keccak, to_checksum_address
from web3 import Web3

from extensions.business.cybersec.red_mesh.mixins.attestation import _AttestationMixin
from extensions.business.cybersec.red_mesh.services import redmesh_registry as rr
from extensions.business.cybersec.red_mesh.services.config import get_attestation_config

# Public Hardhat account #0: a throwaway key that holds nothing anywhere real.
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
KEY_ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
REGISTRY = to_checksum_address("0x" + "ab" * 20)
SHARED_REGISTRY = to_checksum_address("0x" + "cd" * 20)
NODE_ETH = to_checksum_address("0x" + "2b" * 20)
WORKER_ETH = {"0xnodea": "0x" + "ee" * 20, "0xnodeb": NODE_ETH.lower()}
TENANT = "tn_550e8400-e29b-41d4-a716-446655440000"
ENGAGEMENT = "ab" * 32
BINDING = {"tenant_id": TENANT, "engagement_hash": ENGAGEMENT}
JOB_SPECS = {"target": "10.1.2.3", "run_mode": "SINGLEPASS", "execution_binding": BINDING}
REPORT_BYTES = b'{"job_id":"jobid123","open_ports":[443]}'


FETCHED = []  # every path `fetch_report` handed out


def fetch_report(cid, local_folder=None, **_kwargs):
  """What `r1fs.get_file` does: a fresh decrypted copy of the stored report on disk, in `local_folder`."""
  handle, path = tempfile.mkstemp(prefix="rm295-report-", dir=local_folder)
  os.write(handle, REPORT_BYTES)
  os.close(handle)
  FETCHED.append(path)
  return path


class Revert(Exception):
  """What web3 raises for a reverting estimate: the custom error's data in the message."""


def fake_block_hash(number):
  """The hash a fake block has until a test reorgs it."""
  return hashlib.sha256(b"block" + int(number).to_bytes(8, "big")).digest()


class FakeEth:
  def __init__(self, chain_id=84532):
    self.chain_id = chain_id
    self.code = b"\x60\x80"
    self.balance = 10**18
    self.gas_price = 10**9
    self.estimates = []          # every tx dict handed to estimate_gas
    self.sent = []
    self.nonce_blocks = []
    self.estimate_error = None   # an exception to raise from estimate_gas
    self.send_errors = []        # exceptions to raise from the next send_raw_transaction calls
    self.nonce = 7
    self.receipts = {}
    self.logs = []
    self.anchored_at = 0
    self.block_number = 100
    self.status = 1
    self.receipt_errors = []     # exceptions to raise from the next wait_for_transaction_receipt calls
    self.receipt_logs = None     # logs of every receipt; None = the event of the last estimated call
    self.lying_rpc = False       # True: get_logs ignores its filters, as a faulty or hostile RPC might
    self.pruned_below = 0        # get_block of an older block fails, as on a pruned public RPC
    self.reorged = {}            # block number -> the hash the canonical chain now has there (a receipt keeps the old one)

  def get_code(self, address):
    return self.code

  def get_transaction_count(self, address, block):
    self.nonce_blocks.append(block)
    return self.nonce

  def estimate_gas(self, tx):
    self.estimates.append(dict(tx))
    if self.estimate_error is not None:
      raise self.estimate_error
    return 200_000

  def get_balance(self, address):
    return self.balance

  def send_raw_transaction(self, raw):
    if self.send_errors:
      error = self.send_errors.pop(0)
      self.nonce += 1
      raise error
    self.sent.append(raw)
    return bytes([0xe0 + len(self.sent)]) * 32  # one hash per send

  def wait_for_transaction_receipt(self, tx_hash, timeout=None):
    if self.receipt_errors:
      raise self.receipt_errors.pop(0)
    if self.receipt_logs is not None:
      return {"status": self.status, "logs": self.receipt_logs}
    name, args = decoded_call(self.estimates[-1])  # a mined call emits its event, from the registry
    event_name = rr.EVENT_NAMES[name]
    message = {field: args[index] for index, (field, _) in enumerate(rr.TYPE_FIELDS[event_name])}
    return {"status": self.status, "logs": [event_log(event_name, message, tx_hash=bytes(tx_hash))]}

  def get_transaction_receipt(self, tx_hash):
    return self.receipts[tx_hash]

  def call(self, tx):
    data = bytes.fromhex(tx["data"][2:])
    if data[:4] == keccak(b"anchoredAt(bytes32)")[:4]:
      return encode(["uint64"], [self.anchored_at])
    if data[:4] == keccak(b"attestors(address)")[:4]:
      if self.attestors is None:
        from web3.exceptions import BadFunctionCallOutput
        raise BadFunctionCallOutput("Could not transact with/call contract function")  # the registry has no such view
      return encode(["bool"], [self.attestors.get(decode(["address"], data[4:])[0].lower(), False)])
    if data[:4] == keccak(b"nodes(address)")[:4]:
      return encode(["bool"], [self.nodes.get(decode(["address"], data[4:])[0].lower(), False)])
    raise AssertionError("unexpected call")

  nodes = {}
  attestors = {}  # lowercase address -> the registry's attestor role

  def get_block(self, number):
    if number < self.pruned_below:
      raise Exception("pruned history unavailable")
    return {"timestamp": 1000 + number, "hash": self.block_hash(number)}

  def block_hash(self, number):
    return self.reorged.get(number) or fake_block_hash(number)

  def get_logs(self, query):
    """The logs a node would return: the address, the block and every given topic are filters."""
    if self.lying_rpc:
      return self.logs
    topics = [bytes.fromhex(t[2:]) if isinstance(t, str) else t for t in query.get("topics", [])]
    return [log for log in self.logs
            if log["address"].lower() == str(query["address"]).lower()
            and query["fromBlock"] <= log.get("blockNumber", 50) <= query["toBlock"]
            and all(want is None or have == want for have, want in zip(log["topics"], topics))]


class FakeW3:
  def __init__(self, **kwargs):
    self.eth = FakeEth(**kwargs)


def revert_with(name, *types_values):
  entry = next(e for e in rr.REGISTRY_ABI if e["type"] == "error" and e["name"] == name)
  signature = f"{name}({','.join(i['type'] for i in entry['inputs'])})"
  types = [i["type"] for i in entry["inputs"]]
  data = keccak(signature.encode())[:4] + encode(types, [v for v in types_values])
  return Revert(f"execution reverted: custom error 0x{data.hex()}")


def event_log(event_name, message, *, address=REGISTRY, node=KEY_ADDRESS, tx_hash=bytes.fromhex("ee" * 32)):
  entry = next(e for e in rr.REGISTRY_ABI if e["type"] == "event" and e["name"] == event_name)
  plain = [i for i in entry["inputs"] if not i["indexed"]]
  extra = {"node": node, "attestor": KEY_ADDRESS, "occurredAt": 1234}
  data = encode([i["type"] for i in plain], [{**message, **extra}[i["name"]] for i in plain])
  return {"address": address, "transactionHash": tx_hash, "data": data,
          "topics": [rr.event_topic(event_name), message["tenantIdHash"], message["executionIdHash"]]}


def make_host(attestation=None, w3=None):
  class Host(_AttestationMixin):
    REDMESH_ATTESTATION_DOMAIN = "0x" + "11" * 32
    REDMESH_ATTESTATION_NETWORK = "base-sepolia"

    def __init__(self):
      self.cfg_attestation = attestation if attestation is not None else {
        "PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 2}
      self.w3 = w3 if w3 is not None else FakeW3()
      self.logs = []
      # The SDK's real shape: the shared registry address is read through `_get_web3_vars(network)` only,
      # there is no top-level `attestation_registry_address` (a `spec` list makes any other attribute fail).
      self.bc = MagicMock(spec=["eth_address", "get_evm_network", "node_addr_to_eth_addr", "eth_hash_message",
                                "_get_web3_vars", "submit_attestation"])
      self.bc.eth_address = NODE_ETH
      self.bc.get_evm_network.return_value = "testnet"
      self.bc.node_addr_to_eth_addr.side_effect = lambda addr: WORKER_ETH[addr]
      self.bc.eth_hash_message.return_value = "0x" + "22" * 32
      self.bc._get_web3_vars.return_value = SimpleNamespace(attestation_registry_address=SHARED_REGISTRY)
      self.r1fs = MagicMock()
      self.r1fs.get_file.side_effect = fetch_report  # the stored report file
      self.artifacts = {}          # cid -> JSON, for archived jobs
      # The job store holds the record of the job under test, as it does while a job finalizes or retries.
      self.job_records = {"jobid123": {"job_id": "jobid123", **JOB_SPECS}}

    def P(self, message, *_args, **_kwargs):
      self.logs.append(message)

    def _get_artifact_repository(self):
      return MagicMock(get_json=lambda cid: self.artifacts.get(cid))

    def _get_job_state_repository(self):
      def put_job(job_id, value):
        self.job_records[job_id] = value
        return value
      return MagicMock(get_job=lambda job_id: self.job_records.get(job_id), put_job=put_job)

    def _write_job_record(self, job_id, job_specs, expected_revision=None, context="", reject_stale=False):
      """The guarded write of the plugin, as far as these tests need: a missing record or a moved revision
      is refused under `reject_stale`, and a write bumps the revision."""
      current = self.job_records.get(job_id)
      if reject_stale and (not isinstance(current, dict)
                           or current.get("job_revision", 0) != job_specs.get("job_revision", 0)):
        return None
      persisted = {**job_specs, "job_revision": (current or {}).get("job_revision", 0) + 1}
      self.job_records[job_id] = persisted
      return persisted

    def _attestation_web3(self, timeout=30, retries=True):
      return self.w3

  return Host()


def start(host, job_specs=None):
  return host._submit_redmesh_job_start_attestation("jobid123", job_specs or dict(JOB_SPECS), dict.fromkeys(WORKER_ETH, {}))


def decoded_call(tx):
  """(function selector, decoded arguments) of an estimated registry call."""
  data = bytes.fromhex(tx["data"][2:])
  names = {keccak(f"{e['name']}({','.join(i['type'] for i in e['inputs'])})".encode())[:4]: e
           for e in rr.REGISTRY_ABI if e["type"] == "function"}
  entry = names[data[:4]]
  return entry["name"], decode([i["type"] for i in entry["inputs"]], data[4:])


class TestAttestationConfig(unittest.TestCase):
  def _config(self, **block):
    owner = MagicMock()
    owner.cfg_attestation = block
    return get_attestation_config(owner)

  def test_address_must_be_a_checksummed_address(self):
    self.assertEqual(self._config(REGISTRY_ADDRESS=REGISTRY)["REGISTRY_ADDRESS_STATE"], "ok")
    self.assertEqual(self._config(REGISTRY_ADDRESS=REGISTRY.lower())["REGISTRY_ADDRESS_STATE"], "invalid")
    bad_case = REGISTRY[:-1] + ("a" if REGISTRY[-1] != "a" else "B")
    self.assertEqual(self._config(REGISTRY_ADDRESS=bad_case)["REGISTRY_ADDRESS_STATE"], "invalid")
    self.assertEqual(self._config(REGISTRY_ADDRESS="0x123")["REGISTRY_ADDRESS"], "")
    self.assertEqual(self._config()["REGISTRY_ADDRESS_STATE"], "missing")

  def test_deploy_block_is_a_non_negative_int_defaulting_to_zero(self):
    self.assertEqual(self._config()["REGISTRY_DEPLOY_BLOCK"], 0)
    self.assertEqual(self._config(REGISTRY_DEPLOY_BLOCK=68714778)["REGISTRY_DEPLOY_BLOCK"], 68714778)
    for bad in (-1, "x", None, 1.5, True):
      self.assertEqual(self._config(REGISTRY_DEPLOY_BLOCK=bad)["REGISTRY_DEPLOY_BLOCK"], 0, bad)

  def test_proof_enum_and_the_legacy_enabled_false(self):
    self.assertEqual(self._config()["PROOF"], "enabled")
    self.assertEqual(self._config(PROOF=" Disabled ")["ENABLED"], False)
    legacy = self._config(ENABLED=False)
    self.assertEqual((legacy["PROOF"], legacy["ENABLED"], legacy["LEGACY_ENABLED_FALSE"]), ("disabled", False, True))
    explicit = self._config(ENABLED=False, PROOF="disabled")
    self.assertFalse(explicit["LEGACY_ENABLED_FALSE"])  # already the new form: no deprecation warning
    unknown = self._config(PROOF="maybe")
    self.assertEqual((unknown["PROOF"], unknown["PROOF_INVALID"]), ("enabled", True))


class TestStatusAndStartupCheck(unittest.TestCase):
  def test_proof_disabled_is_a_quiet_opt_out(self):
    host = make_host({"PROOF": "disabled", "PRIVATE_KEY": KEY})
    status = host.get_attestation_status()
    self.assertEqual((status["state"], status["reason"]), ("disabled", "on-chain proof disabled"))
    self.assertIsNone(start(host))
    self.assertEqual(host.w3.eth.estimates, [])
    self.assertFalse([m for m in host.logs if "deprecated" in m])

  def test_missing_or_invalid_address_disables_with_a_reason_and_blocks_nothing(self):
    for address, code in (("", "registry_address_missing"), ("0xnope", "registry_address_invalid")):
      host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": address})
      host._attestation_web3 = MagicMock(side_effect=AssertionError("no chain access without an address"))
      self.assertEqual(host.get_attestation_status()["code"], code)
      self.assertIsNone(start(host))
      self.assertIsNone(host._submit_redmesh_test_attestation("jobid123", dict(JOB_SPECS), {"a": {}}, 5, report_cid="Qm"))

  def test_the_startup_check_needs_code_at_the_address_on_the_nodes_chain(self):
    host = make_host()
    self.assertEqual(host.get_attestation_status()["state"], "enabled")
    wrong_chain = make_host(w3=FakeW3(chain_id=1))
    self.assertEqual(wrong_chain.get_attestation_status()["code"], "registry_check_failed")
    self.assertIn("chain_id_mismatch", wrong_chain.get_attestation_status()["reason"])
    no_code = make_host()
    no_code.w3.eth.code = b""
    self.assertIn("registry_has_no_code", no_code.get_attestation_status()["reason"])
    self.assertIsNone(start(no_code))
    self.assertEqual(no_code.w3.eth.estimates, [])  # nothing is sent to an address without a contract

  def test_an_rpc_failure_disables_proof_with_its_reason_and_is_retried_not_cached(self):
    host = make_host()
    host.w3.eth.get_code = MagicMock(side_effect=[ConnectionError("down"), b"\x60"])
    down = host.get_attestation_status()
    self.assertEqual((down["state"], down["code"]), ("disabled", "rpc_unavailable"))
    self.assertIn("ConnectionError", down["reason"])
    self.assertEqual(host.get_attestation_status()["state"], "enabled")


class TestUnsubmittedReason(unittest.TestCase):
  def test_a_missing_address_reads_as_attestation_disabled_to_the_failure_reason(self):
    from extensions.business.cybersec.red_mesh.services.finalization import attestation_unsubmitted_reason
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": ""})
    host._attestation_get_tenant_private_key = lambda: KEY
    self.assertEqual(attestation_unsubmitted_reason(host), "attestation_disabled")
    self.assertEqual(attestation_unsubmitted_reason(make_host()), "submit_failed")


class TestJobStartAndTestAttestations(unittest.TestCase):
  def test_job_start_calls_jobStarted_on_the_configured_registry_with_a_valid_node_signature(self):
    host = make_host()
    result = start(host)
    self.assertTrue(result["tx_hash"].startswith("0x"))
    tx = host.w3.eth.estimates[0]
    self.assertEqual(tx["to"], REGISTRY)
    name, args = decoded_call(tx)
    self.assertEqual(name, "jobStarted")
    execution, tenant, operation, workers, mode, count, engagement, node_hash, signature = args
    self.assertEqual((mode, count, operation), (0, 2, bytes(32)))
    self.assertEqual(tenant, rr.tenant_id_hash(TENANT))
    self.assertEqual(engagement, bytes.fromhex(ENGAGEMENT))
    self.assertEqual(node_hash, rr.node_address_hash(NODE_ETH))  # the node's own EVM address, no salt
    self.assertEqual(workers, rr.worker_set_hash(WORKER_ETH.values()))
    digest = rr.eip712_digest(84532, REGISTRY, "JobStarted", dict(zip(
      [n for n, _ in rr.TYPE_FIELDS["JobStarted"]], args[:-1])))
    signer = Account.recover_message(encode_defunct(primitive=keccak(rr.NODE_SIGNATURE_DOMAIN + digest)),
                                     signature=signature)
    self.assertEqual(signer, KEY_ADDRESS)  # signed by ATTESTATION.PRIVATE_KEY, not the node key

  def test_nothing_reaches_the_shared_registry(self):
    host = make_host()
    start(host)
    host._submit_redmesh_test_attestation("jobid123", dict(JOB_SPECS), {"a": {}}, 5, report_cid="QmReport")
    host.bc.submit_attestation.assert_not_called()
    self.assertTrue(host.w3.eth.estimates)
    self.assertEqual({tx["to"] for tx in host.w3.eth.estimates}, {REGISTRY})
    self.assertNotIn(SHARED_REGISTRY, {tx["to"] for tx in host.w3.eth.estimates})

  def test_the_record_keeps_chain_registry_version_hashes_and_the_plaintext(self):
    host = make_host()
    result = start(host)
    self.assertEqual((result["chain_id"], result["registry_address"], result["contract_version"], result["function"]),
                     (84532, REGISTRY, rr.CONTRACT_VERSION, "jobStarted"))
    self.assertEqual(result["node_address_hash"], "0x" + rr.node_address_hash(NODE_ETH).hex())
    plaintext = result["commitment_plaintext"]
    self.assertEqual((plaintext["tenant_id"], plaintext["job_id"]), (TENANT, "jobid123"))
    self.assertEqual(len(bytes.fromhex(plaintext["execution_salt"][2:])), 32)
    public = rr.public_attestation(result)
    self.assertNotIn("commitment_plaintext", public)
    self.assertNotIn(plaintext["execution_salt"], str(public))
    self.assertEqual(public["network"], "base-sepolia")

  def test_the_end_attestation_calls_testCompleted_for_the_same_execution_as_the_start(self):
    host = make_host()
    started = start(host)
    specs = {**JOB_SPECS, "redmesh_job_start_attestation": started}
    ended = host._submit_redmesh_test_attestation("jobid123", specs, {"a": {}}, 42, report_cid="QmReport")
    name, args = decoded_call(host.w3.eth.estimates[-1])
    self.assertEqual(name, "testCompleted")
    self.assertEqual(ended["commitments"]["executionIdHash"], started["commitments"]["executionIdHash"])
    self.assertEqual(ended["function"], "testCompleted")
    plaintext = ended["commitment_plaintext"]
    self.assertEqual(args[2], rr.report_commitment(sha256(REPORT_BYTES).digest(), bytes.fromhex(plaintext["report_salt"][2:])))
    self.assertEqual(plaintext["report_sha256"], "0x" + sha256(REPORT_BYTES).hexdigest())
    self.assertEqual(args[3], rr.score_commitment(42, bytes.fromhex(plaintext["score_salt"][2:])))

  def test_a_job_with_no_report_is_not_attested(self):
    host = make_host()
    for kwargs in ({"report_cid": None}, {"report_cid": ""}, {"report_cid": None, "report_bytes": b""}):
      with self.assertRaises(ValueError):
        host._submit_redmesh_test_attestation("jobid123", dict(JOB_SPECS), {"a": {}}, 0, **kwargs)
    host.r1fs.get_file.side_effect = FileNotFoundError("gone")
    with self.assertRaises(ValueError):
      host._submit_redmesh_test_attestation("jobid123", dict(JOB_SPECS), {"a": {}}, 0, report_cid="QmGone")
    self.assertEqual(host.w3.eth.estimates, [])

  def test_an_end_attestation_without_a_start_record_still_attests(self):
    host = make_host()
    ended = host._submit_redmesh_test_attestation("jobid123", dict(JOB_SPECS), {"a": {}}, 0, report_cid="QmReport")
    self.assertTrue(ended["tx_hash"])

  def test_a_job_without_a_tenant_is_not_attested(self):
    host = make_host()
    with self.assertRaises(ValueError):
      start(host, {"target": "10.1.2.3"})
    self.assertEqual(host.w3.eth.estimates, [])

  def test_the_deprecated_enabled_false_logs_a_warning_and_submits_nothing(self):
    host = make_host({"ENABLED": False, "PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY})
    self.assertIsNone(start(host))
    self.assertTrue([m for m in host.logs if "deprecated" in m])


class TestSubmitPath(unittest.TestCase):
  def test_a_pruned_rpc_reconciles_a_readable_anchor_and_fails_typed_when_the_anchor_block_is_pruned(self):
    host, specs, message = self._anchored()
    host.w3.eth.logs = [event_log("JobStarted", message)]
    host.w3.eth.pruned_below = 40  # the anchor is in block 50
    for deploy_block in (45, 0):  # unreadable blocks before the anchor do not stop the search
      host.cfg_attestation = {**host.cfg_attestation, "REGISTRY_DEPLOY_BLOCK": deploy_block}
      self.assertEqual(self._resubmit(host, specs)["tx_hash"], "0x" + "ee" * 32, deploy_block)
    host.w3.eth.pruned_below = 50
    host.cfg_attestation = {**host.cfg_attestation, "REGISTRY_DEPLOY_BLOCK": 49}
    self.assertEqual(self._resubmit(host, specs)["tx_hash"], "0x" + "ee" * 32)  # deploy block pruned, anchor readable
    host.w3.eth.pruned_below = 51  # the anchor block itself is no longer served
    self.assertIsNone(self._resubmit(host, specs))
    self.assertEqual(host.w3.eth.sent, [])
    self.assertEqual(host._attestation_failure_code, "reconcile_rpc_error")
    with self.assertRaises(rr.RegistryError) as raised:
      rr.find_anchor_event(host.w3, REGISTRY, "jobStarted", message["tenantIdHash"], message["executionIdHash"], message)
    self.assertEqual(raised.exception.name, "reconcile_rpc_error")

  def test_a_deploy_block_above_the_anchor_or_the_head_is_a_typed_misconfiguration(self):
    host, specs, message = self._anchored()
    host.w3.eth.logs = [event_log("JobStarted", message)]  # the anchor is in block 50
    for deploy_block in (51, 101):  # above the anchor block; above the chain head (100)
      host.cfg_attestation = {**host.cfg_attestation, "REGISTRY_DEPLOY_BLOCK": deploy_block}
      self.assertIsNone(self._resubmit(host, specs))
      self.assertEqual(host._attestation_failure_code, "reconcile_deploy_block_too_high")
    self.assertEqual(host.w3.eth.sent, [])

  def test_a_malformed_log_from_the_rpc_is_a_typed_reconcile_error(self):
    host, specs, message = self._anchored()
    log = dict(event_log("JobStarted", message))
    del log["topics"]
    host.w3.eth.logs = [log]
    host.w3.eth.lying_rpc = True  # the RPC returns the log unfiltered, so the reconcile reads it
    self.assertIsNone(self._resubmit(host, specs))
    self.assertEqual(host._attestation_failure_code, "reconcile_rpc_error")
    self.assertEqual(host.w3.eth.sent, [])

  def test_a_deploy_block_below_the_rpc_history_still_reconciles_a_readable_anchor(self):
    host, specs, message = self._anchored()
    host.w3.eth.logs = [event_log("JobStarted", message)]  # the anchor is in block 50
    host.w3.eth.pruned_below = 40  # the deploy block itself is no longer served
    host.cfg_attestation = {**host.cfg_attestation, "REGISTRY_DEPLOY_BLOCK": 35}
    self.assertEqual(self._resubmit(host, specs)["tx_hash"], "0x" + "ee" * 32)
    self.assertEqual(host.w3.eth.sent, [])

  def test_a_malformed_foreign_log_does_not_hide_a_valid_anchor_in_the_same_response(self):
    host, specs, message = self._anchored()
    foreign = dict(event_log("JobStarted", message, address=SHARED_REGISTRY))
    del foreign["topics"]
    host.w3.eth.logs = [foreign, event_log("JobStarted", message)]
    host.w3.eth.lying_rpc = True
    self.assertEqual(self._resubmit(host, specs)["tx_hash"], "0x" + "ee" * 32)
    self.assertEqual(host.w3.eth.sent, [])

  def test_a_malformed_same_key_log_does_not_hide_a_valid_mismatching_anchor(self):
    for malformed_first in (True, False):
      host, specs, message = self._anchored(workerSetHash=bytes([1]) * 32)
      broken = dict(event_log("JobStarted", message))
      del broken["data"]
      valid = event_log("JobStarted", message, tx_hash=bytes.fromhex("dd" * 32))
      host.w3.eth.logs = [broken, valid] if malformed_first else [valid, broken]
      self.assertIsNone(self._resubmit(host, specs))
      self.assertEqual(specs["redmesh_attestation_conflict"]["tx_hash"], "0x" + "dd" * 32)  # the evidence is kept
      self.assertEqual(host.w3.eth.sent, [])

  def test_a_matching_log_without_data_is_a_typed_reconcile_error(self):
    host, specs, message = self._anchored()
    log = dict(event_log("JobStarted", message))
    del log["data"]
    host.w3.eth.logs = [log]
    self.assertIsNone(self._resubmit(host, specs))
    self.assertEqual(host._attestation_failure_code, "reconcile_rpc_error")
    self.assertEqual(host.w3.eth.sent, [])

  def test_the_nonce_is_pending_and_nonce_too_low_is_retried_with_a_fresh_one(self):
    host = make_host()
    host.w3.eth.send_errors = [Exception("nonce too low: next nonce 8")]
    start(host)
    self.assertEqual(host.w3.eth.nonce_blocks, ["pending", "pending"])
    self.assertEqual([tx["nonce"] for tx in host.w3.eth.estimates], [7, 8])
    self.assertEqual(len(host.w3.eth.sent), 1)

  def _anchored(self, **event_overrides):
    """A host whose start is already anchored; the event on chain differs from ours by `event_overrides`."""
    host = make_host()
    host.w3.eth.estimate_error = revert_with("AlreadyAnchored", bytes(32))
    host.w3.eth.anchored_at = 1050
    first = start(make_host())  # the commitments a first submit put on chain
    specs = {**JOB_SPECS, "redmesh_job_start_attestation": first}
    message = {**{k: bytes.fromhex(v[2:]) for k, v in first["commitments"].items()}, "testMode": 0, "nodeCount": 2}
    return host, specs, {**message, **event_overrides}

  def _resubmit(self, host, specs):
    return host._submit_redmesh_job_start_attestation("jobid123", specs, dict.fromkeys(WORKER_ETH, {}))

  def test_already_anchored_with_our_commitments_is_reconciled_without_sending(self):
    host, specs, message = self._anchored()
    host.w3.eth.logs = [event_log("JobStarted", message)]
    again = self._resubmit(host, specs)
    self.assertTrue(again["already_anchored"])
    self.assertEqual(again["tx_hash"], "0x" + "ee" * 32)
    self.assertEqual(host.w3.eth.sent, [])

  def test_an_anchored_event_with_other_commitments_mode_or_count_is_a_failure_with_evidence(self):
    for override in ({"workerSetHash": bytes([1]) * 32}, {"testMode": 1}, {"nodeCount": 3}):
      host, specs, message = self._anchored(**override)
      host.w3.eth.logs = [event_log("JobStarted", message, tx_hash=bytes.fromhex("dd" * 32))]
      self.assertIsNone(self._resubmit(host, specs), override)
      conflict = specs["redmesh_attestation_conflict"]  # the event is kept apart from the (absent) attestation
      self.assertEqual((conflict["function"], conflict["tx_hash"]), ("jobStarted", "0x" + "dd" * 32))
      from extensions.business.cybersec.red_mesh.services.finalization import attestation_unsubmitted_reason
      self.assertEqual(attestation_unsubmitted_reason(host, specs), "anchor_mismatch")

  def test_an_event_from_another_emitter_or_with_other_topics_is_never_reconciled(self):
    host, specs, message = self._anchored()
    host.w3.eth.lying_rpc = True  # the node's own filtering is not relied on
    host.w3.eth.logs = [event_log("JobStarted", message, address=SHARED_REGISTRY)]  # not the configured registry
    self.assertIsNone(self._resubmit(host, specs))
    self.assertNotIn("redmesh_attestation_conflict", specs)  # no qualifying event: nothing to keep
    host.w3.eth.lying_rpc = False
    self.assertIsNone(self._resubmit(host, specs))  # and the honest filter finds nothing either
    host, specs, message = self._anchored()
    host.w3.eth.lying_rpc = True
    other_identity = {**message, "executionIdHash": bytes([5]) * 32}
    host.w3.eth.logs = [event_log("JobStarted", other_identity)]
    self.assertIsNone(self._resubmit(host, specs))
    self.assertNotIn("redmesh_attestation_conflict", specs)  # another execution's event is not evidence of ours

  def test_another_revert_is_decoded_and_the_submit_fails_after_its_retries(self):
    host = make_host()
    host.w3.eth.estimate_error = revert_with("NotAttestor", KEY_ADDRESS)
    self.assertIsNone(start(host))
    self.assertEqual(len(host.w3.eth.estimates), 2)  # RETRIES = 2
    decoded = rr.decode_revert(host.w3.eth.estimate_error)
    self.assertEqual((decoded.name, decoded.error_args), ("NotAttestor", (KEY_ADDRESS.lower(),)))

  def test_a_balance_that_cannot_pay_the_gas_is_refused_before_sending(self):
    host = make_host()
    host.w3.eth.balance = 1
    self.assertIsNone(start(host))
    self.assertEqual(host.w3.eth.sent, [])


class TestVerification(unittest.TestCase):
  def _attested(self):
    host = make_host()
    started = start(host)
    ended = host._submit_redmesh_test_attestation(
      "jobid123", {**JOB_SPECS, "redmesh_job_start_attestation": started}, {"a": {}}, 42, report_cid="QmReport")
    return host, started, ended

  def _chain(self, host, kind, record, **overrides):
    hashes = {**{k: bytes.fromhex(v[2:]) for k, v in record["commitments"].items()}, **overrides}
    plain = record["commitment_plaintext"]
    message = {**hashes, "testMode": plain["test_mode"], "nodeCount": plain["node_count"]}
    name = "JobStarted" if kind == "job_start" else "TestCompleted"
    host.w3.eth.receipts[record["tx_hash"]] = {"logs": [event_log(name, message)]}
    host.w3.eth.nodes = {KEY_ADDRESS.lower(): True}

  def test_a_stored_attestation_verifies_and_a_changed_preimage_fails(self):
    host, started, ended = self._attested()
    self._chain(host, "job_start", started)
    self._chain(host, "test", ended)
    job = {"redmesh_job_start_attestation": started, "redmesh_test_attestation": ended}
    report = host.verify_attestation("jobid123", job)
    self.assertEqual((report["ok"], set(report["attestations"])), (True, {"job_start", "test"}))

    ended["commitment_plaintext"]["report_sha256"] = "0x" + sha256(b"another report").hexdigest()
    tampered = host.verify_attestation("jobid123", job)
    self.assertFalse(tampered["ok"])
    self.assertFalse(tampered["attestations"]["test"]["checks"]["preimage_matches_stored_hashes"])
    self.assertTrue(tampered["attestations"]["job_start"]["ok"])

  def test_an_event_from_another_contract_or_an_unlisted_node_is_rejected(self):
    host, started, _ = self._attested()
    self._chain(host, "job_start", started)
    host.w3.eth.nodes = {}
    self.assertFalse(host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})["ok"])

    self._chain(host, "job_start", started)
    receipt = host.w3.eth.receipts[started["tx_hash"]]
    receipt["logs"][0]["address"] = SHARED_REGISTRY
    checks = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})["attestations"]["job_start"]["checks"]
    self.assertFalse(checks["event_found_on_registry"])

  def test_an_event_whose_hashes_differ_from_the_recomputed_ones_fails(self):
    host, started, _ = self._attested()
    self._chain(host, "job_start", started, workerSetHash=bytes([9]) * 32)
    checks = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})["attestations"]["job_start"]["checks"]
    self.assertFalse(checks["event_workerSetHash"])

  def test_the_address_pin_follows_the_configured_registry(self):
    host, started, _ = self._attested()
    self._chain(host, "job_start", started)
    host.cfg_attestation["REGISTRY_ADDRESS"] = to_checksum_address("0x" + "3c" * 20)
    checks = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})["attestations"]["job_start"]["checks"]
    self.assertFalse(checks["registry_is_configured_registry"])

  def test_an_old_shared_registry_record_is_skipped_not_failed(self):
    host = make_host()
    report = host.verify_attestation("old", {"redmesh_job_start_attestation": {"tx_hash": "0x1", "network": "base-sepolia"}})
    self.assertEqual((report["ok"], report["attestations"]), (None, {}))


class TestCrossLanguageVector(unittest.TestCase):
  """The jobStarted vector pinned in redmesh-attestation-sc (README and test/crossLanguageVector.ts)."""
  VERIFYING_CONTRACT = "0x1111111111111111111111111111111111111111"
  DIGEST = "0x36afa1a5bcef4699d1799c423749c209ae5525da82f4ed7dd75056669b9c685e"
  NODE_HASH = "0xa32ce12a200b6a62df102a8f3899d88c5235b33d6736ce73b810f2a17f74ee06"
  SIGNATURE = ("0x95a7378163fec949abfe7c6f0073639b6483aa55a478e27ce03988d0177df2012cbc0e10a62bf55932a19c84e18d381e"
               "46d64cdbdc32a814d2f2da4c057aaeca1b")

  def test_digest_node_hash_and_signature_equal_the_contract_vector(self):
    node_hash = rr.node_address_hash("0x2222222222222222222222222222222222222222")
    self.assertEqual("0x" + node_hash.hex(), "0x3e008cb9fa34b1eff22a9793636f8aea6faa402843837766f3a6d3dc019b0a84")
    message = {"executionIdHash": keccak(b"vector.execution"), "tenantIdHash": keccak(b"vector.tenant"),
               "operationDigest": keccak(b"vector.operation"), "workerSetHash": keccak(b"vector.workers"),
               "testMode": 0, "nodeCount": 1, "engagementHash": keccak(b"vector.engagement"),
               "nodeAddressHash": node_hash}
    digest = rr.eip712_digest(84532, self.VERIFYING_CONTRACT, "JobStarted", message)
    self.assertEqual("0x" + digest.hex(), self.DIGEST)
    # An independent encoder agrees on the digest.
    typed = encode_typed_data(full_message={
      "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                 {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                "JobStarted": [{"name": n, "type": t} for n, t in rr.TYPE_FIELDS["JobStarted"]]},
      "primaryType": "JobStarted",
      "domain": {"name": "RedMeshRegistry", "version": "1", "chainId": 84532, "verifyingContract": self.VERIFYING_CONTRACT},
      "message": message})
    self.assertEqual(keccak(b"\x19" + typed.version + typed.header + typed.body), digest)
    self.assertEqual("0x" + keccak(rr.NODE_SIGNATURE_DOMAIN + digest).hex(), self.NODE_HASH)
    self.assertEqual("0x" + rr.node_signature(KEY, digest).hex(), self.SIGNATURE)  # signed with a config key


class TestCommitmentFormulas(unittest.TestCase):
  def test_the_documented_constructions(self):
    salt = bytes([0x12]) * 32
    self.assertEqual(rr.tenant_id_hash(TENANT).hex(),
                     "79561a6dc8f9b9c81ab19b22854d0e8e5d60a88e92d3c85be183475b96c6ba80")  # README vector
    self.assertEqual(rr.execution_id_hash("jobid123", salt),
                     keccak(encode(["string", "bytes32", "bytes32"], ["redmesh.execution/1", salt, keccak(b"jobid123")])))
    self.assertEqual(rr.worker_set_hash([]), bytes(32))
    self.assertEqual(rr.CONTRACT_VERSION, "abbe0fd")

  def test_the_worker_set_hash_is_the_library_hash_of_the_sorted_address_array(self):
    """The README's own definition: `eth_hash_message(["address[]"])`, here web3's `solidity_keccak`."""
    low, high = to_checksum_address("0x" + "aa" * 20), to_checksum_address("0x" + "bb" * 20)
    expected = Web3.solidity_keccak(["address[]"], [[low, high]])
    self.assertEqual(rr.worker_set_hash([high.upper().replace("0X", "0x"), low.lower(), high.lower()]), expected)
    self.assertEqual(expected.hex(), "954d47c62c658330584768e7cc0742a4b80ebe26baf5eb5f94795db969818388")

  def test_the_report_commitment_is_over_the_sha256_of_the_exact_report_bytes(self):
    """Vector computed once with hashlib and eth_abi, outside this code: the digest, then the commitment."""
    report = b'{"job_id":"vector","open_ports":[80,443]}'
    digest = rr.report_sha256(report)
    self.assertEqual(digest.hex(), "5a34f0d78398cc4179315542b7e99e42b2f1868f98afb5f6cd83adf219a8fc1e")
    self.assertEqual(rr.report_commitment(digest, bytes([0x34]) * 32).hex(),
                     "9bd78e893ae544c9454af071df8626a075fdc1a2009c920513265d6b610ba348")
    with self.assertRaises(ValueError):
      rr.report_sha256(b"")  # a commitment to no report binds nothing

  def test_the_testCompleted_calldata_is_what_web3_encodes_for_the_vendored_abi(self):
    message = [bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32, bytes([4]) * 32, 1, 3, bytes([5]) * 32, b"\x99" * 65]
    contract = Web3().eth.contract(abi=rr.REGISTRY_ABI)
    encode_abi = getattr(contract, "encode_abi", None) or contract.encodeABI
    try:
      expected = encode_abi("testCompleted", args=message)
    except TypeError:
      expected = encode_abi(abi_element_identifier="testCompleted", args=message)
    self.assertEqual("0x" + rr.encode_call("testCompleted", message).hex(), expected)
    self.assertEqual(expected[:10], "0x" + keccak(
      b"testCompleted(bytes32,bytes32,bytes32,bytes32,uint8,uint32,bytes32,bytes)")[:4].hex())  # the README signature

  def test_the_testCompleted_calldata_equals_the_one_ethers_encodes_from_the_compiled_contract(self):
    """Recorded once from hardhat's compiled `RedMeshRegistry` artifact with ethers v6
    (`Interface.encodeFunctionData`), not from the vendored ABI: a field-order change in the vendored ABI fails here."""
    message = [bytes([n]) * 32 for n in (1, 2, 3, 4)] + [1, 3, bytes([5]) * 32, b"\x99" * 65]
    expected = (
      "0xd3e91a830101010101010101010101010101010101010101010101010101010101010101020202"
      "02020202020202020202020202020202020202020202020202020202020303030303030303030303"
      "03030303030303030303030303030303030303030304040404040404040404040404040404040404"
      "04040404040404040404040404000000000000000000000000000000000000000000000000000000"
      "00000000010000000000000000000000000000000000000000000000000000000000000003050505"
      "05050505050505050505050505050505050505050505050505050505050000000000000000000000"
      "00000000000000000000000000000000000000010000000000000000000000000000000000000000"
      "00000000000000000000000041999999999999999999999999999999999999999999999999999999"
      "99999999999999999999999999999999999999999999999999999999999999999999999999990000"
      "0000000000000000000000000000000000000000000000000000000000"
    )
    self.assertEqual("0x" + rr.encode_call("testCompleted", message).hex(), expected)


def end(host, specs=None, **kwargs):
  return host._submit_redmesh_test_attestation(
    "jobid123", specs if specs is not None else dict(JOB_SPECS), {"a": {}}, kwargs.pop("score", 42),
    report_cid=kwargs.pop("report_cid", "QmReport"), **kwargs)


class TestSaltsAreReusedByEveryRetry(unittest.TestCase):
  def test_a_receipt_timeout_then_a_retry_commits_to_the_same_hashes(self):
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 1})
    host.w3.eth.receipt_errors = [TimeoutError("no receipt")]
    self.assertIsNone(end(host))  # the transaction may have been mined; the first attempt's outcome is unknown
    again = end(host, dict(host.job_records["jobid123"]))  # a retry reads the record, as the endpoint does
    first, second = host.w3.eth.estimates
    self.assertEqual(first["data"], second["data"])  # the same call data, so the same commitments and signature
    self.assertEqual(again["commitments"]["reportCommitment"][:2], "0x")
    self.assertEqual(again["commitment_plaintext"]["report_salt"],
                     end(host, dict(host.job_records["jobid123"]))["commitment_plaintext"]["report_salt"])

  def test_the_start_and_the_re_run_of_a_start_commit_to_the_same_hashes(self):
    host = make_host()
    self.assertEqual(start(host)["commitments"], start(host, dict(host.job_records["jobid123"]))["commitments"])
    other_key = make_host({"PRIVATE_KEY": "0x" + "11" * 32, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 2})
    self.assertNotEqual(start(host, dict(host.job_records["jobid123"]))["commitments"]["executionIdHash"],
                        start(other_key)["commitments"]["executionIdHash"])

  def test_a_retry_from_the_finalized_stub_anchors_the_execution_the_start_named(self):
    """The retry endpoint passes the archive's start attestation; its (here not key-derived) salt is the one used."""
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    host = make_host()
    started = start(host)
    foreign_salt = bytes([0x77]) * 32  # a start whose salt the end attestation could not derive
    started["commitment_plaintext"]["execution_salt"] = "0x" + foreign_salt.hex()
    started["commitments"]["executionIdHash"] = "0x" + rr.execution_id_hash("jobid123", foreign_salt).hex()
    plugin = MagicMock()
    plugin.r1fs.get_json.return_value = {
      "job_id": "stub", "passes": [{"risk_score": 5, "aggregated_report_cid": "QmReport", "worker_reports": {}}],
      "start_attestation": started}
    score, report_cid, metas, ips, start_attestation = PentesterApi01Plugin._attestation_retry_inputs(
      plugin, {"job_id": "stub", "job_cid": "QmArchive", "worker_count": 1})
    stub = {**JOB_SPECS, "redmesh_job_start_attestation": start_attestation}
    ended = host._submit_redmesh_test_attestation("jobid123", stub, metas, score, ips, report_cid)
    self.assertEqual(ended["commitments"]["executionIdHash"], started["commitments"]["executionIdHash"])
    name, args = decoded_call(host.w3.eth.estimates[-1])
    self.assertEqual((name, args[0]), ("testCompleted", rr.execution_id_hash("jobid123", foreign_salt)))

  def test_a_start_attestation_without_a_readable_salt_is_never_replaced_by_a_new_execution(self):
    host = make_host()
    started = start(host)
    started["commitment_plaintext"].pop("execution_salt")
    with self.assertRaises(ValueError):
      end(host, {**JOB_SPECS, "redmesh_job_start_attestation": started})
    self.assertEqual(len(host.w3.eth.estimates), 1)  # only the start was ever estimated


class TestReceiptAndRegistryChecks(unittest.TestCase):
  def test_the_shared_registry_address_is_refused_as_the_configured_registry(self):
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": SHARED_REGISTRY, "RETRIES": 2})
    status = host.get_attestation_status()
    self.assertEqual((status["state"], status["code"]), ("disabled", "registry_address_shared"))
    host.bc._get_web3_vars.assert_called_with("base-sepolia")  # read through the SDK, for the attestation network
    self.assertIsNone(start(host))
    self.assertEqual(host.w3.eth.estimates, [])

  def test_a_failing_sdk_lookup_does_not_disable_the_proof(self):
    host = make_host()
    host.bc._get_web3_vars.side_effect = RuntimeError("no network data")
    self.assertEqual(host.get_attestation_status()["state"], "enabled")  # the receipt-event check still applies

  def test_a_mined_receipt_without_the_registrys_event_is_not_an_anchor(self):
    for logs in ([], [event_log("JobStarted", {k: bytes(32) for k in (
        "executionIdHash", "tenantIdHash", "operationDigest", "workerSetHash", "engagementHash", "nodeAddressHash")}
        | {"testMode": 0, "nodeCount": 2})], "foreign"):
      host = make_host()
      if logs == "foreign":  # the right event from another contract
        original = host.w3.eth.wait_for_transaction_receipt

        def foreign(tx_hash, timeout=None, original=original):
          receipt = original(tx_hash, timeout)
          return {**receipt, "logs": [{**log, "address": SHARED_REGISTRY} for log in receipt["logs"]]}
        host.w3.eth.wait_for_transaction_receipt = foreign
      else:
        host.w3.eth.receipt_logs = logs  # nothing, or an event whose fields are not our call's
      self.assertIsNone(start(host), logs)

  def test_the_send_checks_the_chain_and_the_code_on_its_own_connection(self):
    host = make_host()
    self.assertEqual(host.get_attestation_status()["state"], "enabled")  # the startup check passed, and is cached
    host.w3 = FakeW3(chain_id=1)  # the RPC the send uses is not the one that was checked
    self.assertIsNone(start(host))
    self.assertEqual((host.w3.eth.estimates, host.w3.eth.sent), ([], []))


class TestVerifyingAJobWhereverItsRecordsAre(unittest.TestCase):
  def _finished(self, stub=None):
    host = make_host()
    started = start(host)
    ended = host._submit_redmesh_test_attestation(
      "jobid123", {**JOB_SPECS, "redmesh_job_start_attestation": started}, {"a": {}}, 42, report_cid="QmReport")
    for kind, record in (("job_start", started), ("test", ended)):
      TestVerification._chain(None, host, kind, record)
    return host, started, ended

  def test_a_finalized_job_verifies_both_proofs_from_its_archive(self):
    host, started, ended = self._finished()
    host.artifacts["QmArchive"] = {"job_id": "jobid123", "start_attestation": started,
                                   "passes": [{"pass_nr": 1, "redmesh_test_attestation": ended}]}
    host.job_records["jobid123"] = {"job_id": "jobid123", "job_status": "FINALIZED", "job_cid": "QmArchive"}  # the stub
    report = host.verify_attestation("jobid123")
    self.assertEqual((report["ok"], set(report["attestations"])), (True, {"job_start", "test"}))
    self.assertTrue(report["linkage"]["ok"])

  def test_a_running_job_verifies_its_start_and_its_pass_reports_end_attestation(self):
    host, started, ended = self._finished()
    host.artifacts["QmPass1"] = {"pass_nr": 1, "redmesh_test_attestation": ended}
    host.job_records["jobid123"] = {"job_id": "jobid123", "redmesh_job_start_attestation": started,
                                    "pass_reports": [{"pass_nr": 1, "report_cid": "QmPass1"}]}
    self.assertEqual(set(host.verify_attestation("jobid123")["attestations"]), {"job_start", "test"})

  def test_no_pinned_registry_is_unpinned_not_trusted(self):
    host, started, _ = self._finished()
    host.cfg_attestation["REGISTRY_ADDRESS"] = ""
    report = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})
    self.assertEqual((report["ok"], report["reason"]), (False, "unpinned"))

  def test_a_record_for_another_chain_than_the_rpcs_fails(self):
    host, started, _ = self._finished()
    host.w3.eth.chain_id = 1
    checks = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started})["attestations"]["job_start"]["checks"]
    self.assertFalse(checks["chain_id_is_rpc_chain"])

  def test_the_two_events_must_name_the_same_execution_and_a_start_worker(self):
    host, started, ended = self._finished()
    job = {"redmesh_job_start_attestation": started, "redmesh_test_attestation": ended}
    self.assertTrue(host.verify_attestation("jobid123", job)["linkage"]["ok"])
    other = {**ended, "commitments": {**ended["commitments"], "executionIdHash": "0x" + "99" * 32}}
    linkage = host.verify_attestation("jobid123", {**job, "redmesh_test_attestation": other})["linkage"]
    self.assertFalse(linkage["checks"]["same_execution"])
    stranger = {**ended, "commitment_plaintext": {**ended["commitment_plaintext"], "node_eth_address": "0x" + "01" * 20}}
    linkage = host.verify_attestation("jobid123", {**job, "redmesh_test_attestation": stranger})["linkage"]
    self.assertFalse(linkage["checks"]["end_node_in_start_worker_set"])

  def test_the_report_bytes_must_hash_to_the_stored_digest(self):
    host, started, ended = self._finished()
    job = {"redmesh_job_start_attestation": started, "redmesh_test_attestation": ended}
    checks = host.verify_attestation("jobid123", job)["attestations"]["test"]["checks"]
    self.assertTrue(checks["report_bytes_match_digest"])
    def other_file(cid, **_kwargs):  # another file under the same CID
      handle, path = tempfile.mkstemp(prefix="rm295-other-")
      os.write(handle, b"not the report")
      os.close(handle)
      return path
    host.r1fs.get_file.side_effect = other_file
    checks = host.verify_attestation("jobid123", job)["attestations"]["test"]["checks"]
    self.assertFalse(checks["report_bytes_match_digest"])


class TestStatusSurfacesAnInvalidProof(unittest.TestCase):
  def test_a_typo_in_proof_is_logged_and_shown_in_the_status(self):
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "PROOF": "disable"})
    status = host.get_attestation_status()
    self.assertTrue(status["proof_invalid"])
    self.assertEqual(status["state"], "enabled")  # the default is used, and the status says so
    start(host)
    self.assertTrue([m for m in host.logs if "PROOF" in m])


class TestInputsAreStoredBeforeTheSend(unittest.TestCase):
  """The preimage, salts and commitments of a call are on the job record before its first send, and every
  retry, re-run and restart reads them back instead of deriving them again."""

  def _host_with_a_record(self, **cfg):
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 1, **cfg})
    host.job_records["jobid123"] = {"job_id": "jobid123", **JOB_SPECS}
    return host

  def test_the_inputs_are_stored_before_the_first_send_and_survive_a_key_rotation_after_a_mined_send(self):
    host = self._host_with_a_record()
    seen_at_estimate = []
    estimate = host.w3.eth.estimate_gas
    host.w3.eth.estimate_gas = lambda tx: (seen_at_estimate.append(dict(host.job_records["jobid123"])), estimate(tx))[1]
    host.w3.eth.receipt_errors = [TimeoutError("no receipt")]  # mined, but the node never saw the receipt
    self.assertIsNone(end(host, dict(host.job_records["jobid123"])))
    stored = host.job_records["jobid123"]["redmesh_attestation_inputs"]["testCompleted"]
    self.assertEqual(seen_at_estimate[0]["redmesh_attestation_inputs"]["testCompleted"], stored)  # before the send
    self.assertEqual(set(stored), {"commitments", "commitment_plaintext"})
    self.assertTrue(stored["commitment_plaintext"]["report_salt"])

    # The chain holds the first call; the deployment key is rotated; the process restarted (a fresh specs dict).
    name, args = decoded_call(host.w3.eth.estimates[0])
    message = {field: args[i] for i, (field, _) in enumerate(rr.TYPE_FIELDS["TestCompleted"])}
    host.w3.eth.logs = [event_log("TestCompleted", message)]
    host.w3.eth.anchored_at = 1050
    host.w3.eth.estimate_error = revert_with("AlreadyAnchored", bytes(32))
    host.cfg_attestation["PRIVATE_KEY"] = "0x" + "11" * 32
    specs = dict(host.job_records["jobid123"])
    again = end(host, specs, score=7, report_cid="QmChanged")  # other inputs now; the stored ones win
    self.assertTrue(again["already_anchored"])
    self.assertNotIn("redmesh_attestation_conflict", specs)  # no anchor_mismatch
    self.assertEqual(again["commitments"], stored["commitments"])
    self.assertEqual(again["commitment_plaintext"]["report_salt"], stored["commitment_plaintext"]["report_salt"])

  def test_a_rerun_of_the_start_reads_its_stored_inputs_after_a_key_rotation(self):
    host = self._host_with_a_record()
    specs = dict(host.job_records["jobid123"])
    first = start(host, specs)
    host.cfg_attestation["PRIVATE_KEY"] = "0x" + "11" * 32
    self.assertEqual(start(host, dict(host.job_records["jobid123"]))["commitments"], first["commitments"])
    self.assertEqual(specs["redmesh_attestation_inputs"]["jobStarted"]["commitments"], first["commitments"])

  def test_stored_inputs_that_miss_a_signed_field_are_refused_not_re_derived(self):
    host = self._host_with_a_record()
    specs = {**JOB_SPECS, "redmesh_attestation_inputs": {"jobStarted": {
      "commitments": {"executionIdHash": "0x" + "11" * 32}, "commitment_plaintext": {"job_id": "jobid123"}}}}
    with self.assertRaises(ValueError):
      start(host, specs)
    self.assertEqual(host.w3.eth.estimates, [])

  def test_a_failed_store_means_nothing_is_sent(self):
    host = self._host_with_a_record()
    host._write_job_record = MagicMock(side_effect=OSError("store down"))
    with self.assertRaises(OSError):
      end(host, dict(host.job_records["jobid123"]))
    self.assertEqual(host.w3.eth.estimates, [])

  def test_a_revision_bump_between_the_read_and_the_write_aborts_the_send(self):
    host = self._host_with_a_record()
    repo = host._get_job_state_repository()
    read = repo.get_job

    def get_then_a_lifecycle_write_lands(job_id):
      record = dict(read(job_id))
      host.job_records[job_id] = {**host.job_records[job_id], "job_revision": 9}  # another writer, after our read
      return record

    repo.get_job = get_then_a_lifecycle_write_lands
    host._get_job_state_repository = lambda: repo
    with self.assertRaises(ValueError):
      end(host, dict(host.job_records["jobid123"]))
    self.assertEqual(host.w3.eth.estimates, [])
    self.assertNotIn("redmesh_attestation_inputs", host.job_records["jobid123"])  # the other writer's record is intact

  def test_a_terminal_job_the_guard_returns_unwritten_means_nothing_is_stored_or_sent(self):
    host = self._host_with_a_record()
    host.job_records["jobid123"]["job_status"] = "FINALIZED"
    # The plugin's guard returns the current row, unwritten, for a terminal job whose write differs.
    host._write_job_record = lambda job_id, value, **kwargs: host.job_records[job_id]
    specs = dict(host.job_records["jobid123"])
    revision = specs.get("job_revision", 0)
    with self.assertRaises(ValueError):
      end(host, specs)
    self.assertEqual(host.w3.eth.estimates, [])
    self.assertNotIn("redmesh_attestation_inputs", specs)  # the caller's snapshot is left as it was
    self.assertEqual(specs.get("job_revision", 0), revision)
    self.assertNotIn("redmesh_attestation_inputs", host.job_records["jobid123"])

  def test_a_record_that_cannot_be_read_refuses_the_end_send(self):
    host = self._host_with_a_record()
    specs = dict(host.job_records["jobid123"])
    host.job_records.clear()
    with self.assertRaises(ValueError):
      end(host, specs)
    self.assertEqual(host.w3.eth.estimates, [])

  def test_a_stale_caller_never_overwrites_inputs_another_attempt_stored(self):
    host = self._host_with_a_record()
    stale = dict(host.job_records["jobid123"])  # read before the first attempt stored anything
    first = end(host, dict(host.job_records["jobid123"]))
    stored = dict(host.job_records["jobid123"]["redmesh_attestation_inputs"]["testCompleted"])
    sent = len(host.w3.eth.estimates)
    with self.assertRaises(ValueError):
      end(host, stale, score=7, report_cid="QmChanged")
    self.assertEqual(host.job_records["jobid123"]["redmesh_attestation_inputs"]["testCompleted"], stored)
    self.assertEqual(stored["commitments"], first["commitments"])
    self.assertEqual(len(host.w3.eth.estimates), sent)

  def test_the_salt_depends_on_the_key_bytes_not_on_how_the_key_is_spelled(self):
    bare = KEY[2:]
    self.assertEqual(rr.derive_salt(KEY, "report", "jobid123"), rr.derive_salt(bare, "report", "jobid123"))
    self.assertEqual(rr.derive_salt(KEY, "report", "jobid123"), rr.derive_salt(" " + bare.upper() + " ", "report", "jobid123"))
    self.assertNotEqual(rr.derive_salt(KEY, "report", "jobid123"), rr.derive_salt(KEY, "score", "jobid123"))
    with self.assertRaises(ValueError):
      rr.derive_salt("0x1234", "report", "jobid123")
    # The key is not the HMAC key of the salt: a subkey is.
    import hmac
    plain = hmac.new(bytes.fromhex(bare), b"redmesh.salt/1|report|jobid123", sha256).digest()
    self.assertNotEqual(rr.derive_salt(KEY, "report", "jobid123"), plain)


class TestReportBytesLeaveNothingOnDisk(unittest.TestCase):
  def test_the_report_is_read_unpinned_without_logs_and_the_downloaded_file_is_removed(self):
    host = make_host()
    FETCHED.clear()
    self.assertTrue(end(host)["tx_hash"])
    self.assertEqual(host.r1fs.get_file.call_count, 1)
    kwargs = host.r1fs.get_file.call_args.kwargs
    self.assertEqual((kwargs["pin"], kwargs["show_logs"]), (False, False))
    self.assertEqual(os.path.dirname(FETCHED[0]), kwargs["local_folder"])  # a private directory of its own
    self.assertEqual(len(FETCHED), 1)
    self.assertFalse(os.path.exists(FETCHED[0]))

  def test_the_file_is_removed_after_a_verify_read_too(self):
    host = TestVerifyingAJobWhereverItsRecordsAre()._finished()[0]
    FETCHED.clear()
    job = {"redmesh_job_start_attestation": start(host, dict(host.job_records["jobid123"])),
           "redmesh_test_attestation": end(host, dict(host.job_records["jobid123"]))}
    host.verify_attestation("jobid123", job)
    self.assertTrue(FETCHED)
    self.assertFalse([path for path in FETCHED if os.path.exists(path)])


class TestAFailedReportReadLeavesNothingBehind(unittest.TestCase):
  """The download target is a private directory that is removed whole, whichever step fails."""

  def _run(self, get_file):
    host = make_host()
    folders = []

    def recording(cid, local_folder=None, **kwargs):
      folders.append(local_folder)
      return get_file(cid, local_folder=local_folder, **kwargs)

    host.r1fs.get_file.side_effect = recording
    with self.assertRaises(ValueError):
      host._attestation_report_bytes("QmReport")
    self.assertEqual(len(folders), 1)
    self.assertFalse(os.path.exists(folders[0]))
    return host, folders[0]

  def test_a_download_failure(self):
    def download_fails(cid, local_folder=None, **_kwargs):
      open(os.path.join(local_folder, "partial.bin"), "wb").write(b"half a plaintext report")
      raise TimeoutError("ipfs get timed out")
    self._run(download_fails)

  def test_a_decryption_failure_that_wrote_bytes_and_returned_no_path(self):
    def bad_tag(cid, local_folder=None, **_kwargs):
      open(os.path.join(local_folder, "decrypted.bin"), "wb").write(REPORT_BYTES)
      return None  # the SDK logs the authentication failure and returns nothing
    self._run(bad_tag)

  def test_a_read_failure(self):
    self._run(lambda cid, local_folder=None, **_kwargs: os.path.join(local_folder, "missing.bin"))

  def test_an_undeletable_directory_is_logged_by_type_and_never_swallowed_silently(self):
    host = make_host()
    from unittest.mock import patch
    with patch("tempfile.TemporaryDirectory.cleanup", side_effect=PermissionError("/tmp/secret-path denied")):
      host._attestation_report_bytes("QmReport")
    logged = " ".join(host.logs)
    self.assertIn("PermissionError", logged)
    self.assertNotIn("secret-path", logged)


class TestVerifyFailsClosed(unittest.TestCase):
  def _finished(self):
    host, started, ended = TestVerifyingAJobWhereverItsRecordsAre()._finished()
    return host, started, ended

  def test_a_stub_pointing_at_another_jobs_valid_archive_fails(self):
    host, started, ended = self._finished()
    host.artifacts["QmForeign"] = {"job_id": "jobid123", "start_attestation": started,
                                   "passes": [{"redmesh_test_attestation": ended}]}
    host.job_records["otherid1"] = {"job_id": "otherid1", "job_cid": "QmForeign"}
    report = host.verify_attestation("otherid1")
    self.assertEqual((report["ok"], report["reason"]), (False, "archive_job_mismatch"))
    host.job_records["otherid2"] = {"job_id": "jobid123", "job_cid": "QmForeign"}  # the stub names another job
    self.assertEqual(host.verify_attestation("otherid2")["reason"], "job_record_mismatch")

  def test_proofs_committed_to_another_job_fail_even_under_an_archive_that_names_the_requested_one(self):
    host, started, ended = self._finished()
    host.artifacts["QmDisguised"] = {"job_id": "otherid1", "start_attestation": started,
                                     "passes": [{"redmesh_test_attestation": ended}]}
    host.job_records["otherid1"] = {"job_id": "otherid1", "job_cid": "QmDisguised"}
    report = host.verify_attestation("otherid1")
    self.assertFalse(report["ok"])
    for kind in ("job_start", "test"):
      self.assertFalse(report["attestations"][kind]["checks"]["plaintext_is_requested_job"], kind)

  def test_a_record_with_commitments_and_no_preimage_fails_it_is_not_no_attestation(self):
    host, started, ended = self._finished()
    bare = {key: value for key, value in ended.items() if key != "commitment_plaintext"}
    report = host.verify_attestation("jobid123", {"redmesh_job_start_attestation": started, "redmesh_test_attestation": bare})
    self.assertEqual((report["ok"], report["reason"]), (False, "preimage_missing"))
    self.assertEqual(report["attestations"]["test"]["reason"], "preimage_missing")
    self.assertTrue(report["attestations"]["job_start"]["ok"])
    # A record of the old shared registry has neither commitments nor preimage: still no attestation.
    self.assertIsNone(host.verify_attestation("old", {"redmesh_test_attestation": {"tx_hash": "0x1"}})["ok"])

  def test_a_report_file_that_is_gone_is_recorded_as_not_checked(self):
    host, started, ended = self._finished()
    job = {"redmesh_job_start_attestation": started, "redmesh_test_attestation": ended}
    self.assertTrue(host.verify_attestation("jobid123", job)["attestations"]["test"]["report_bytes_checked"])
    host.r1fs.get_file.side_effect = FileNotFoundError("gone")
    report = host.verify_attestation("jobid123", job)
    self.assertTrue(report["ok"])  # the stored digest still recomputes the commitment
    self.assertIs(report["attestations"]["test"]["report_bytes_checked"], False)


class TestTheUnsubmittedReasonComesFromTheAttempt(unittest.TestCase):
  def test_an_rpc_failure_during_the_send_with_a_warm_registry_cache_is_rpc_unavailable(self):
    from extensions.business.cybersec.red_mesh.services.finalization import attestation_unsubmitted_reason
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 1})
    self.assertEqual(host.get_attestation_status()["state"], "enabled")  # the startup check is cached
    host._attestation_web3 = MagicMock(side_effect=ConnectionError("down"))  # then the RPC goes away
    host.job_records["jobid123"] = {"job_id": "jobid123", **JOB_SPECS}
    specs = dict(host.job_records["jobid123"])
    self.assertIsNone(end(host, specs))
    self.assertEqual(attestation_unsubmitted_reason(host, specs), "rpc_unavailable")

  def test_a_failure_that_is_not_the_rpc_stays_submit_failed(self):
    from extensions.business.cybersec.red_mesh.services.finalization import attestation_unsubmitted_reason
    host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 1})
    host.get_attestation_status()  # warm the startup check
    host._attestation_web3 = MagicMock(side_effect=ValueError("bad"))
    host.job_records["jobid123"] = {"job_id": "jobid123", **JOB_SPECS}
    specs = dict(host.job_records["jobid123"])
    self.assertIsNone(end(host, specs))
    self.assertEqual(attestation_unsubmitted_reason(host, specs), "submit_failed")


class TestVerifyReadErrorsFailClosed(unittest.TestCase):
  def test_an_archive_read_that_raises_is_archive_unavailable(self):
    host = TestVerifyFailsClosed()._finished()[0]
    host.job_records["jobid123"] = {"job_id": "jobid123", "job_cid": "QmArchive"}
    host._get_artifact_repository = lambda: MagicMock(get_json=MagicMock(side_effect=RuntimeError("R1FS stopped")))
    report = host.verify_attestation("jobid123")
    self.assertEqual((report["ok"], report["reason"]), (False, "archive_unavailable"))

  def test_a_scratch_directory_that_cannot_be_created_is_a_read_failure_not_a_crash(self):
    from unittest.mock import patch
    host, started, ended = TestVerifyFailsClosed()._finished()
    with patch("tempfile.TemporaryDirectory", side_effect=OSError("no space left")):
      with self.assertRaises(ValueError):
        host._attestation_report_bytes("QmReport")
      job = {"redmesh_job_start_attestation": started, "redmesh_test_attestation": ended}
      report = host.verify_attestation("jobid123", job)
    self.assertIs(report["attestations"]["test"]["report_bytes_checked"], False)


class TestVerifyClassifiesWhatIsMissingBeforeTouchingTheChain(unittest.TestCase):
  def _bare_end(self):
    host, started, ended = TestVerifyFailsClosed()._finished()
    return {key: value for key, value in ended.items() if key != "commitment_plaintext"}

  def test_a_missing_preimage_is_classified_with_no_registry_configured(self):
    bare = self._bare_end()
    host = make_host({"PRIVATE_KEY": KEY})
    report = host.verify_attestation("jobid123", {"redmesh_test_attestation": bare})
    self.assertEqual((report["ok"], report["reason"]), (False, "preimage_missing"))

  def test_a_missing_preimage_is_classified_with_a_broken_rpc_configuration(self):
    bare = self._bare_end()
    host = make_host()
    host._attestation_web3 = MagicMock(side_effect=RuntimeError("no RPC configured"))
    report = host.verify_attestation("jobid123", {"redmesh_test_attestation": bare})
    self.assertEqual((report["ok"], report["reason"]), (False, "preimage_missing"))
    host._attestation_web3.assert_not_called()  # nothing to recompute, so no connection is made

  def test_an_archive_the_stub_names_but_cannot_be_read_fails_closed(self):
    host, started, ended = TestVerifyFailsClosed()._finished()
    host.job_records["jobid123"] = {"job_id": "jobid123", "job_cid": "QmGone"}  # no such archive
    report = host.verify_attestation("jobid123")
    self.assertEqual((report["ok"], report["reason"]), (False, "archive_unavailable"))
    # A retried end proof held by the stub is not vouched for on its own either.
    host.job_records["jobid123"]["redmesh_test_attestation"] = ended
    report = host.verify_attestation("jobid123")
    self.assertEqual((report["ok"], report["reason"]), (False, "archive_unavailable"))


class TestModelTestArchiveKeepsTheProofs(unittest.TestCase):
  def test_a_finalized_model_test_job_verifies_with_both_proofs_and_keeps_the_conflict_evidence(self):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    from .test_model_testing import _bind_job_store, binding_payload
    host, started, ended = TestVerifyingAJobWhereverItsRecordsAre()._finished()
    conflict = {"function": "jobStarted", "tx_hash": "0x" + "dd" * 32, "event": {}}
    binding = binding_payload()
    plugin = MagicMock()
    plugin.ee_addr, plugin.ee_id = "launcher-node", "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "base-sepolia"
    plugin.time.return_value = 200.0
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    plugin.r1fs.get_json.side_effect = [
      {"job_type": "model_test", "blockchain_attestation_enabled": True, "execution_binding": binding},
      {"job_id": "jobid123"}]
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=ended)
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    job_specs = {
      "job_id": "jobid123", "job_status": "RUNNING", "job_type": "model_test", "scan_type": "model_test",
      "run_mode": "SINGLEPASS", "target": "Unit Provider / unit-model", "task_name": "CBRN smoke",
      "launcher": "launcher-node", "launcher_alias": "Launcher", "date_created": 100.0, "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}}, "timeline": [], "blockchain_attestation_enabled": True,
      "execution_binding": binding, "redmesh_job_start_attestation": started, "redmesh_attestation_conflict": conflict}
    _bind_job_store(plugin, job_specs)
    self.assertTrue(PentesterApi01Plugin._finalize_model_test_job(
      plugin, "jobid123", job_specs,
      {"status": "finished", "model_test_results": {"overall_status": "passed", "cases": []},
       "model_test_summary": {"overall_status": "passed"}}, "QmWorkerResult"))
    archive = plugin.r1fs.add_json.call_args.args[0]
    self.assertEqual(archive["start_attestation"], started)
    self.assertEqual(plugin._write_job_record.call_args.args[1]["redmesh_attestation_conflict"], conflict)
    host.artifacts["QmArchiveCID"] = archive
    host.job_records["jobid123"] = {"job_id": "jobid123", "job_cid": "QmArchiveCID"}
    report = host.verify_attestation("jobid123")
    self.assertEqual((report["ok"], set(report["attestations"])), (True, {"job_start", "test"}))


class TestModelTestFinalizationLogsTypeOnly(unittest.TestCase):
  def test_a_raising_end_attestation_does_not_log_the_report_cid(self):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    from .test_model_testing import _bind_job_store, binding_payload
    binding = binding_payload()
    plugin = MagicMock()
    plugin.ee_addr, plugin.ee_id = "launcher-node", "Launcher"
    plugin.REDMESH_ATTESTATION_NETWORK = "base-sepolia"
    plugin.time.return_value = 200.0
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    plugin.r1fs.get_json.side_effect = [
      {"job_type": "model_test", "blockchain_attestation_enabled": True, "execution_binding": binding},
      {"job_id": "jobid123"}]
    plugin._submit_redmesh_test_attestation = MagicMock(side_effect=ValueError("the report QmSECRETCID cannot be read"))
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    job_specs = {
      "job_id": "jobid123", "job_status": "RUNNING", "job_type": "model_test", "scan_type": "model_test",
      "run_mode": "SINGLEPASS", "target": "Unit Provider / unit-model", "task_name": "CBRN smoke",
      "launcher": "launcher-node", "launcher_alias": "Launcher", "date_created": 100.0, "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}}, "timeline": [], "blockchain_attestation_enabled": True,
      "execution_binding": binding}
    _bind_job_store(plugin, job_specs)
    PentesterApi01Plugin._finalize_model_test_job(
      plugin, "jobid123", job_specs,
      {"status": "finished", "model_test_results": {"overall_status": "passed", "cases": []},
       "model_test_summary": {"overall_status": "passed"}}, "QmWorkerResult")
    logged = " ".join(str(call.args) for call in plugin.P.call_args_list)
    self.assertIn("ValueError", logged)
    self.assertNotIn("QmSECRETCID", logged)


class TestAnRpcErrorAtFinalizationIsRetryableNotPermanent(unittest.TestCase):
  def test_a_model_test_job_finalized_while_the_rpc_is_down_has_a_failed_attestation(self):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    from .test_attestation_outward import bind_attestation
    from .test_model_testing import _bind_job_store, binding_payload
    down = FakeW3()
    down.eth.get_code = MagicMock(side_effect=ConnectionError("down"))
    binding = binding_payload()
    plugin = MagicMock()
    plugin.ee_addr, plugin.ee_id = "launcher-node", "Launcher"
    plugin.time.return_value = 200.0
    plugin.r1fs.add_json.return_value = "QmArchiveCID"
    plugin.r1fs.get_json.side_effect = [
      {"job_type": "model_test", "blockchain_attestation_enabled": True, "execution_binding": binding},
      {"job_id": "jobid123"}]
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    bind_attestation(plugin, {"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 1}, down)
    plugin._submit_redmesh_test_attestation = MethodType(_AttestationMixin._submit_redmesh_test_attestation, plugin)
    job_specs = {
      "job_id": "jobid123", "job_status": "RUNNING", "job_type": "model_test", "scan_type": "model_test",
      "run_mode": "SINGLEPASS", "target": "Unit Provider / unit-model", "task_name": "CBRN smoke",
      "launcher": "launcher-node", "launcher_alias": "Launcher", "date_created": 100.0, "job_config_cid": "QmConfigCID",
      "workers": {"launcher-node": {"finished": True}}, "timeline": [], "blockchain_attestation_enabled": True,
      "execution_binding": binding}
    _bind_job_store(plugin, job_specs)
    PentesterApi01Plugin._finalize_model_test_job(
      plugin, "jobid123", job_specs,
      {"status": "finished", "model_test_results": {"overall_status": "passed", "cases": []},
       "model_test_summary": {"overall_status": "passed"}}, "QmWorkerResult")
    written = plugin._write_job_record.call_args.args[1]
    self.assertEqual((written["attestation_status"], written["attestation_failure_reason"]),
                     ("failed", "rpc_unavailable"))
    self.assertEqual(written["job_status"], "FINALIZED")
