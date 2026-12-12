"""RM-308 phase 4: the Demo audit seed tool. No test reaches a real RPC or sends a transaction: the chain is a fake
`w3` and the registry helpers that would send are patched at the module boundary. The key is a public test key."""
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from eth_utils import to_checksum_address

from extensions.business.cybersec.red_mesh.services import audit_export
from extensions.business.cybersec.red_mesh.services import redmesh_registry as rr
from extensions.business.cybersec.red_mesh.tenancy.audit import validate_entry

from tools.demo_audit_seed import mock_tail, seed

# Public Hardhat account #0: holds nothing anywhere real.
KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
KEY_ADDRESS = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
REGISTRY = to_checksum_address("0x" + "ab" * 20)
RPC = "https://rpc.invalid.example/never-called"
REAL_SEND = rr.send_registry_call  # setUp patches the module attribute


class FakeEth:
  def __init__(self, chain_id=84532, gas=100_000, price=10**9):
    self.chain_id, self.gas, self.price = chain_id, gas, price
    self.sent, self.receipts, self.status = [], {}, 1

  gas_price = property(lambda self: self.price)

  def get_code(self, address):
    return b"\x60\x80"

  def estimate_gas(self, tx):
    return self.gas

  def get_transaction_receipt(self, tx_hash):
    return self.receipts[tx_hash]


def fake_send(eth):
  def send(w3, key, registry_address, function_name, args, **kwargs):
    tx_hash = "0x" + hashlib.sha256(bytes(args[3]) + bytes(args[1].to_bytes(8, "big"))).hexdigest()
    eth.sent.append((function_name, args[1], args[2]))
    eth.receipts[tx_hash] = {"status": eth.status, "blockNumber": 5000 + len(eth.sent),
                             "gasUsed": 60_000, "effectiveGasPrice": eth.price}
    return tx_hash
  return send


class SeedCase(unittest.TestCase):
  def setUp(self):
    self.dir = tempfile.TemporaryDirectory()
    self.addCleanup(self.dir.cleanup)
    self.key_file = Path(self.dir.name) / "attestor.env"
    self.key_file.write_text(f"ATTESTOR_ADDRESS={KEY_ADDRESS}\nATTESTOR_PRIVATE_KEY={KEY}\n")
    self.out = Path(self.dir.name) / "seed_v1.json"
    self.eth = FakeEth()
    self.events = []
    self.listed = {"attestors": True, "nodes": True}
    self.patches = [
      patch.object(seed, "_connect", lambda url: SimpleNamespace(eth=self.eth)),
      patch.object(seed.registry, "send_registry_call", fake_send(self.eth)),
      patch.object(seed.registry, "audit_checkpoint_events", lambda *a, **k: (list(self.events), True)),
      patch.object(seed.registry, "_call", lambda w3, addr, name, args: (self.listed[name],)),
      patch.object(seed, "_balance", lambda w3, address: 10**17),
    ]
    for item in self.patches:
      item.start()
      self.addCleanup(item.stop)

  def run_cli(self, *args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
      code = seed.main(list(args))
    return code, out.getvalue(), err.getvalue()

  def send_args(self, *extra):
    return ["--send", "--key-file", str(self.key_file), "--rpc-url", RPC, "--registry", REGISTRY,
            "--deploy-block", "1", "--out", str(self.out), *extra]

  def owner(self):
    owner = MagicMock()
    owner.bc.get_evm_network.return_value = seed.NETWORK_LABEL
    owner._attestation_expected_chain_id.return_value = seed.BASE_SEPOLIA_CHAIN_ID
    owner.cfg_attestation = {"REGISTRY_ADDRESS": REGISTRY}
    return owner


class TestBuild(unittest.TestCase):
  def test_the_scripted_chain_is_deterministic_valid_and_in_the_demo_range(self):
    first, second = seed.build_entries(), seed.build_entries()
    self.assertEqual(json.dumps(first), json.dumps(second))
    self.assertEqual(len(first), 40)
    previous = None
    for number, entry in enumerate(first, 1):
      validate_entry(entry, seed.CHAIN_ID)
      self.assertEqual((entry["seq"], entry["prev_hash"]), (number, previous))
      self.assertTrue(seed.is_demo_tenant(entry["tenant_id"]), entry["tenant_id"])
      previous = entry["entry_hash"]
    self.assertEqual({"allowed", "refused", "failed"}, {entry["outcome"] for entry in first})
    times = [entry["occurred_at"] for entry in first]
    self.assertEqual(times, sorted(times))

  def test_checkpoints_cover_the_chain_in_ranges_of_at_most_ten_and_root_at_the_last_entry(self):
    entries = seed.build_entries()
    rows = seed.cut_checkpoints(entries)
    self.assertEqual([(row["seq_from"], row["seq_to"]) for row in rows], [(1, 10), (11, 20), (21, 30), (31, 40)])
    for row in rows:
      self.assertEqual(row["root_hash"], entries[row["seq_to"] - 1]["entry_hash"])


class TestDryRun(SeedCase):
  def test_dry_run_prints_the_plan_twice_identically_and_reads_no_key_and_no_chain(self):
    with patch.object(seed, "_connect", side_effect=AssertionError("no RPC in a dry run")), \
         patch.object(seed, "read_key", side_effect=AssertionError("no key in a dry run")):
      one, two = self.run_cli("--dry-run"), self.run_cli("--dry-run")
    self.assertEqual(one, two)
    code, out, _ = one
    self.assertEqual(code, 0)
    self.assertIn("entries: 40", out)
    self.assertIn("checkpoints: 4", out)
    self.assertIn("estimate:", out)
    self.assertIn("eth cap: 0.0005", out)
    self.assertFalse(self.out.exists())

  def test_dry_run_is_the_default_and_a_dry_run_over_the_cap_says_so(self):
    code, out, _ = self.run_cli("--eth-cap", "0.0000001")
    self.assertEqual(code, 0)
    self.assertIn("over the cap", out)


class TestSend(SeedCase):
  def test_send_anchors_every_checkpoint_and_writes_an_export_that_passes_check_export(self):
    code, out, err = self.run_cli(*self.send_args())
    self.assertEqual(code, 0, err)
    self.assertEqual([(name, lo, hi) for name, lo, hi in self.eth.sent],
                     [("anchorAuditCheckpoint", 1, 10), ("anchorAuditCheckpoint", 11, 20),
                      ("anchorAuditCheckpoint", 21, 30), ("anchorAuditCheckpoint", 31, 40)])
    document = json.loads(self.out.read_text())
    audit_export.check_export(self.owner(), document)  # raises ExportRefused when not valid
    self.assertEqual(document["chain_id"], seed.CHAIN_ID)
    self.assertEqual(len(document["checkpoints"]), 4)
    for row in document["checkpoints"]:
      self.assertRegex(row["tx_hash"], r"0x[a-f0-9]{64}")
      self.assertIsInstance(row["block"], int)
      self.assertEqual(row["chain_id_evm"], 84532)
      self.assertEqual(row["attester"], KEY_ADDRESS)
    self.assertNotIn(KEY, out + err + self.out.read_text())

  def test_the_signed_arguments_are_the_checkpoint_the_registry_expects(self):
    captured = []
    real = seed.registry.audit_checkpoint_args
    with patch.object(seed.registry, "audit_checkpoint_args", lambda *a: captured.append(a) or real(*a)):
      self.run_cli(*self.send_args())
    key, chain_id, registry_address, message = captured[0]
    self.assertEqual((chain_id, registry_address), (84532, REGISTRY))
    self.assertEqual(message["chainIdHash"], rr.audit_chain_id_hash(seed.CHAIN_ID))
    self.assertEqual((message["seqFrom"], message["seqTo"]), (1, 10))

  def test_a_chain_id_other_than_base_sepolia_is_refused_before_anything_is_sent(self):
    self.eth.chain_id = 8453
    code, _, err = self.run_cli(*self.send_args())
    self.assertNotEqual(code, 0)
    self.assertIn("84532", err)
    self.assertEqual(self.eth.sent, [])
    self.assertFalse(self.out.exists())

  def test_a_plan_over_the_eth_cap_is_refused_before_anything_is_sent(self):
    code, _, err = self.run_cli(*self.send_args("--eth-cap", "0.0000001"))
    self.assertNotEqual(code, 0)
    self.assertIn("cap", err)
    self.assertEqual(self.eth.sent, [])

  def test_spend_that_would_pass_the_cap_mid_run_stops_the_run_and_writes_nothing(self):
    # plan: 4 * (1.2 * 100_000 gas * 1 gwei) = 4.8e-4 ETH fits the cap; the chain then charges 4e-4 ETH a send
    self.eth.gas = 100_000
    real = fake_send(self.eth)

    def costly(*args, **kwargs):
      tx_hash = real(*args, **kwargs)
      self.eth.receipts[tx_hash]["gasUsed"] = 400_000  # the chain charged far above the estimate
      return tx_hash

    with patch.object(seed.registry, "send_registry_call", costly):
      code, _, err = self.run_cli(*self.send_args("--eth-cap", "0.0006"))
    self.assertNotEqual(code, 0)
    self.assertIn("cap", err)
    self.assertLess(len(self.eth.sent), 4)
    self.assertFalse(self.out.exists())

  def test_the_cap_is_checked_against_the_gas_that_is_signed_not_an_earlier_read(self):
    # the price is 1 gwei for two reads, then jumps: whatever is signed must fit the cap with the price it carries
    from eth_account import Account
    reads, signed = {"n": 0}, []

    class Rising(FakeEth):
      @property
      def gas_price(self):
        reads["n"] += 1
        return 10**9 if reads["n"] <= 2 else 10**12

    rising = Rising()
    rising.get_transaction_count = lambda address, block: 0
    rising.get_balance = lambda address: 10**18
    rising.call = lambda tx: (0).to_bytes(32, "big")  # the L1 data fee oracle: nothing
    rising.send_raw_transaction = lambda raw: (_ for _ in ()).throw(RuntimeError("stop"))
    real_sign = Account.sign_transaction
    with patch.object(seed, "_connect", lambda url: SimpleNamespace(eth=rising)), \
         patch.object(seed.registry, "send_registry_call", REAL_SEND), \
         patch.object(Account, "sign_transaction", lambda tx, key: signed.append(dict(tx)) or real_sign(tx, key)):
      self.run_cli(*self.send_args())
    self.assertTrue(signed)
    for tx in signed:
      self.assertLessEqual(tx["gas"] * tx["gasPrice"], seed._wei(seed.DEFAULT_ETH_CAP))

  def _real_sender_eth(self, l1_fee):
    """A fake chain the real sender runs against; `l1_fee` is what the GasPriceOracle answers (or raises)."""
    eth = FakeEth()
    eth.get_transaction_count = lambda address, block: 0
    eth.get_balance = lambda address: 10**18
    eth.sent_raw = []
    eth.send_raw_transaction = lambda raw: eth.sent_raw.append(raw) or b"\x01" * 32
    eth.oracle_calls = []

    def call(tx):
      eth.oracle_calls.append(tx)
      if isinstance(l1_fee, Exception):
        raise l1_fee
      return int(l1_fee).to_bytes(32, "big")

    eth.call = call
    return eth

  def _send_real(self, eth, cap_wei):
    call = seed.registry.audit_checkpoint_args(KEY, 84532, REGISTRY, {
      "chainIdHash": b"\x01" * 32, "seqFrom": 1, "seqTo": 2, "rootHash": b"\x02" * 32})
    return REAL_SEND(SimpleNamespace(eth=eth), KEY, REGISTRY, seed.FUNCTION, call, chain_id=84532, max_cost_wei=cap_wei)

  def test_the_l1_data_fee_of_the_signed_transaction_counts_against_the_cap(self):
    # L2 worst case: 120_000 gas * 1 gwei = 1.2e14 wei; 2x headroom (2.4e14) fits the 3e14 cap alone.
    # An L1 fee of 1e14 (+25% margin) makes it 4.9e14: only the L1 fee pushes it over.
    eth = self._real_sender_eth(10**14)
    with self.assertRaises(rr.RegistryError) as raised:
      self._send_real(eth, 3 * 10**14)
    self.assertEqual(raised.exception.name, "over_cost_cap")
    self.assertEqual(eth.sent_raw, [])
    self.assertEqual(eth.oracle_calls[0]["to"], rr.L1_GAS_PRICE_ORACLE)

  def test_a_small_l1_data_fee_within_the_cap_is_sent(self):
    eth = self._real_sender_eth(10**10)
    eth.wait_for_transaction_receipt = lambda h, timeout: {"status": 1}
    with patch.object(rr, "receipt_event", lambda *a: {}):
      self._send_real(eth, 3 * 10**14)
    self.assertEqual(len(eth.sent_raw), 1)

  def test_an_l1_fee_oracle_that_fails_refuses_the_send(self):
    eth = self._real_sender_eth(RuntimeError("no oracle"))
    with self.assertRaises(rr.RegistryError) as raised:
      self._send_real(eth, 2 * 10**14)
    self.assertEqual(raised.exception.name, "l1_fee_unavailable")
    self.assertEqual(eth.sent_raw, [])

  def test_a_quote_that_fits_the_budget_exactly_but_lacks_2x_headroom_refuses(self):
    # RM-308 Codex r3: L2 worst case 1.2e14 + L1 1e10 (+25%): fits 2e14 once, but not twice
    eth = self._real_sender_eth(10**10)
    with self.assertRaises(rr.RegistryError) as raised:
      self._send_real(eth, 2 * 10**14)
    self.assertEqual(raised.exception.name, "over_cost_cap")
    self.assertEqual(eth.sent_raw, [])

  def test_a_receipt_without_l1_fee_counts_the_quoted_l1_fee_and_warns(self):
    # RM-308 Codex r3: fail closed. Each send quotes an L1 fee of 1e14 (+25%); the receipts carry no l1Fee.
    def quoting(w3, key, registry_address, function_name, args, **kwargs):
      kwargs["quote"]["l1_fee"] = 125 * 10**12  # what `_prepare` would have put there
      return fake_send(self.eth)(w3, key, registry_address, function_name, args, **kwargs)

    with patch.object(seed.registry, "send_registry_call", quoting):
      code, _, err = self.run_cli(*self.send_args("--eth-cap", "0.0005"))
    # 6e13 L2 + 1.25e14 quoted L1 = 1.85e14 per send: the third pushes the spend over 5e14
    self.assertNotEqual(code, 0)
    self.assertIn("no l1Fee", err)
    self.assertIn("cap", err)
    self.assertFalse(self.out.exists())

  def test_a_stop_after_some_sends_reports_how_many_were_sent_and_spent(self):
    # RM-308 Codex r3: the second send's oracle fails; the first was mined
    real = fake_send(self.eth)
    calls = []

    def second_fails(*args, **kwargs):
      calls.append(1)
      if len(calls) == 2:
        raise rr.RegistryError("l1_fee_unavailable", "oracle down")
      return real(*args, **kwargs)

    with patch.object(seed.registry, "send_registry_call", second_fails):
      code, _, err = self.run_cli(*self.send_args())
    self.assertNotEqual(code, 0)
    self.assertIn("1 sent", err)
    self.assertNotIn("nothing sent", err)

  def test_the_l1_fee_in_a_receipt_counts_toward_the_spend(self):
    # each send: 60_000 gas * 1 gwei = 6e13 wei; four (2.4e14) fit the 5e14 cap; with 8e13 of L1 fee each (5.6e14) they pass it
    real = fake_send(self.eth)

    def with_l1(*args, **kwargs):
      tx_hash = real(*args, **kwargs)
      self.eth.receipts[tx_hash]["l1Fee"] = hex(8 * 10**13)  # RPCs return the quantity as hex
      return tx_hash

    with patch.object(seed.registry, "send_registry_call", with_l1):
      code, _, err = self.run_cli(*self.send_args("--eth-cap", "0.0005"))
    self.assertNotEqual(code, 0)
    self.assertIn("passed the cap", err)
    self.assertRegex(err, r"\d+ sent, [\d.e+-]+ ETH spent so far")
    self.assertFalse(self.out.exists())

  def test_the_signing_chain_id_is_pinned_to_base_sepolia(self):
    captured = []
    real = fake_send(self.eth)

    def spy(*args, **kwargs):
      captured.append(kwargs.get("chain_id"))
      return real(*args, **kwargs)

    with patch.object(seed.registry, "send_registry_call", spy):
      self.run_cli(*self.send_args())
    self.assertEqual(set(captured), {84532})

  def test_a_chain_id_that_changes_after_the_check_is_refused_by_the_sender(self):
    self.eth.chain_id = 8453
    with self.assertRaises(rr.RegistryError):
      REAL_SEND(SimpleNamespace(eth=self.eth), KEY, REGISTRY, seed.FUNCTION, [], chain_id=84532)

  def test_a_failure_that_is_not_a_seed_refusal_prints_one_clean_line_and_exits_nonzero(self):
    def reverted(*args, **kwargs):
      raise seed.registry.RegistryError("reverted " + KEY)  # even a message that carried key material is never echoed

    with patch.object(seed.registry, "send_registry_call", reverted):
      code, out, err = self.run_cli(*self.send_args())
    self.assertEqual(code, 1)
    self.assertEqual(err.strip(), "failed: RegistryError (nothing written; a rerun skips what is anchored)")
    self.assertNotIn(KEY, out + err)
    self.assertNotIn("Traceback", out + err)
    self.assertFalse(self.out.exists())

  def test_a_checkpoint_already_anchored_is_skipped_and_its_transaction_reused(self):
    entries = seed.build_entries()
    rows = seed.cut_checkpoints(entries)
    tx_hash = "0x" + "11" * 32
    self.events.append({"seq_from": 1, "seq_to": 10, "root_hash": "0x" + rows[0]["root_hash"],
                        "attestor": KEY_ADDRESS, "tx_hash": tx_hash, "block": 4321})
    self.eth.receipts[tx_hash] = {"status": 1, "blockNumber": 4321, "gasUsed": 1, "effectiveGasPrice": 1}
    code, _, err = self.run_cli(*self.send_args())
    self.assertEqual(code, 0, err)
    self.assertEqual([lo for _, lo, _ in self.eth.sent], [11, 21, 31])
    first = json.loads(self.out.read_text())["checkpoints"][0]
    self.assertEqual((first["tx_hash"], first["block"]), (tx_hash, 4321))

  def test_an_anchor_with_another_root_for_the_same_end_is_refused(self):
    self.events.append({"seq_from": 1, "seq_to": 10, "root_hash": "0x" + "22" * 32, "attestor": KEY_ADDRESS,
                        "tx_hash": "0x" + "33" * 32, "block": 1})
    code, _, err = self.run_cli(*self.send_args())
    self.assertNotEqual(code, 0)
    self.assertIn("different root", err)
    self.assertEqual(self.eth.sent, [])

  def test_a_transaction_without_a_successful_receipt_writes_no_file(self):
    self.eth.status = 0
    code, _, err = self.run_cli(*self.send_args())
    self.assertNotEqual(code, 0)
    self.assertIn("receipt", err)
    self.assertFalse(self.out.exists())

  def test_a_wallet_that_is_not_listed_as_attestor_and_node_is_refused_before_a_send(self):
    for name in ("attestors", "nodes"):
      self.listed = {"attestors": True, "nodes": True, name: False}
      code, _, err = self.run_cli(*self.send_args())
      self.assertNotEqual(code, 0)
      self.assertIn(name[:-1], err)
    self.assertEqual(self.eth.sent, [])

  def test_send_needs_a_key_file_a_registry_and_an_rpc_url(self):
    code, _, err = self.run_cli("--send", "--registry", REGISTRY, "--rpc-url", RPC)
    self.assertNotEqual(code, 0)
    self.assertIn("--key-file", err)


class TestMockTail(unittest.TestCase):
  def test_the_shipped_sample_is_what_the_generator_writes_and_the_tail_has_no_checkpoint(self):
    shipped = json.loads(seed.DEFAULT_OUT.read_text())
    self.assertEqual(mock_tail.extend(shipped), shipped)  # deterministic: a rerun changes nothing
    self.assertEqual(max(row["seq_to"] for row in shipped["checkpoints"]), mock_tail.ANCHORED)
    self.assertGreater(shipped["head_seq"], mock_tail.ANCHORED)
    self.assertEqual(shipped["seq_to"], shipped["head_seq"])


class TestDemoRange(unittest.TestCase):
  def test_only_the_demo_tenant_and_its_prefix_are_demo(self):
    self.assertTrue(seed.is_demo_tenant("tn_00000000-0000-4000-8000-0000000000de"))
    self.assertTrue(seed.is_demo_tenant("tn_00000000-0000-4000-8000-de0000000002"))
    self.assertFalse(seed.is_demo_tenant("tn_550e8400-e29b-41d4-a716-446655440000"))


class TestKey(unittest.TestCase):
  def test_the_key_comes_from_a_named_variable_or_a_bare_file_and_a_bad_file_never_echoes_content(self):
    with tempfile.TemporaryDirectory() as directory:
      env, bare, bad = (Path(directory) / name for name in ("a.env", "b.key", "c.env"))
      env.write_text(f"OTHER=1\nATTESTOR_PRIVATE_KEY={KEY}\n")
      bare.write_text(KEY + "\n")
      bad.write_text("ATTESTOR_PRIVATE_KEY=not-a-key-SECRETMARK\n")
      self.assertEqual(seed.read_key(env), KEY)
      self.assertEqual(seed.read_key(bare), KEY)
      with self.assertRaises(seed.SeedError) as caught:
        seed.read_key(bad)
      self.assertNotIn("SECRETMARK", str(caught.exception))


if __name__ == "__main__":
  unittest.main()
