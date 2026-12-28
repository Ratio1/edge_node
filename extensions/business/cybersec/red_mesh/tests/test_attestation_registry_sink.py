"""RM-345: the registry sink (Ratio1 `attestation-sc`), its catalog mapping, start check and sender lease."""
import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.attestation_v2 import codes
from extensions.business.cybersec.red_mesh.attestation_v2.registry import (
  ATTESTED_TOPIC, CONFIRM_BLOCK, LOG_WINDOW, SIGNATURE_DOMAIN, RegistrySink, check_registry, contract_kind,
)
from extensions.business.cybersec.red_mesh.attestation_v2 import sender
from extensions.business.cybersec.red_mesh.attestation_v2.sender import LEASE_SECONDS, drain_once, hold_lease
from extensions.business.cybersec.red_mesh.attestation_v2.sink import (
  SinkDuplicate, SinkReverted, SinkTransientError, SinkUnmapped,
)

REGISTRY = "0x1111111111111111111111111111111111111111"
ATTESTOR = "0x" + "aa" * 20
HASH = "bba2d36669004a3ef16764b0dfe370dfc0c22263976dfd3d896370b3fa39be0d"


def kind(category, event_type, item_type):
  return contract_kind(codes.CATEGORY[category], codes.EVENT_TYPE[event_type], codes.ITEM_TYPE[item_type])


class RevertError(Exception):
  """What web3 raises for a custom error: the revert data carries the selector."""

  def __init__(self, data):
    super().__init__("execution reverted https://rpc.example/secret-key", data)
    self.data = data


class FakeCall:
  def __init__(self, chain, value=None, args=()):
    self.chain, self.value, self.args = chain, value, args

  def call(self, block_identifier="latest"):
    self.chain.reads.append(block_identifier)
    return self.value(block_identifier) if callable(self.value) else self.value

  def estimate_gas(self, tx):
    if self.chain.estimate_error:
      raise self.chain.estimate_error
    return 150_000

  def build_transaction(self, tx):
    return {**tx, "args": self.args}


class FakeChain:
  """The registry, the factory and the RPC of one chain; `attested` maps a hash to (block -> attestedAt)."""

  def __init__(self, chain_id=84532, attestor=ATTESTOR, registry_id=b"\x01" * 32):
    self.chain_id, self.attestor, self.registry_id = chain_id, attestor, registry_id
    self.attested, self.reads, self.sent, self.nonce_blocks = {}, [], [], []
    self.estimate_error, self.send_error, self.pending = None, None, 7
    self.head, self.logs, self.log_queries = 50_000, [], []  # five blocks a second, as Base Sepolia
    self.code = set()  # addresses of other contracts this chain holds
    outer = self

    class Functions:
      def getAttestation(self, record):
        at = lambda block: outer.attested.get(record.hex(), {}).get(block, 0)
        return FakeCall(outer, lambda block: (record, at(block), 0, 0, "0x" + "00" * 20))

      def attest(self, *args):
        return FakeCall(outer, args=args)

      def attestor(self):
        return FakeCall(outer, outer.attestor)

      def idOf(self, registry):
        return FakeCall(outer, outer.registry_id)

    class Contract:
      functions = Functions()

    class Eth:
      @property
      def chain_id(self):
        return outer.chain_id

      def contract(self, address, abi):
        return Contract()

      def get_transaction_count(self, address, block):
        outer.nonce_blocks.append(block)
        return outer.pending

      def send_raw_transaction(self, raw):
        if outer.send_error:
          raise outer.send_error
        outer.sent.append(raw)
        return bytes.fromhex("cd" * 32)

      def get_block(self, number):
        number = outer.head if number == "latest" else number
        return {"number": number, "timestamp": 1_797_000_000 + number // 5}

      def get_code(self, address):
        return b"\x60" if address in outer.code else b""

      def get_logs(self, query):
        outer.log_queries.append(query)
        return [{"transactionHash": tx} for block, topics, tx in outer.logs
                if topics == query["topics"] and query["fromBlock"] <= block <= query["toBlock"]]

    self.eth = Eth()


class FakeAccount:
  address = ATTESTOR

  def sign_transaction(self, tx):
    return type("Signed", (), {"raw_transaction": tx})()


class TestCatalogMapping(unittest.TestCase):
  def test_every_event_with_a_catalog_pair_maps_to_the_registered_codes(self):
    self.assertEqual(kind("scan", "launched", "blackbox"), (4, 1))
    self.assertEqual(kind("scan", "stopped", "greybox"), (5, 2))
    self.assertEqual(kind("scan", "completed", "blackbox"), (6, 1))
    self.assertEqual(kind("agreement", "activated", "engagement"), (1, 2))
    self.assertEqual(kind("agreement", "uploaded", "third_party_consent"), (1, 6))
    self.assertEqual(kind("agreement", "activated", "other"), (1, 255))
    self.assertEqual(kind("signed_report", "uploaded", "assessment_report"), (2, 1))
    self.assertEqual(kind("qualification", "uploaded", "qualification_certificate"), (3, 1))

  def test_events_the_catalog_lacks_have_no_kind(self):
    for args in (("agreement", "revoked", "contract"), ("agreement", "suspended", "engagement"),
                 ("agreement", "resumed", "contract"), ("agreement", "withdrawn", "other"),
                 ("scan", "launched", "cra_scan"),
                 ("agreement", "activated", "blackbox")):
      self.assertIsNone(kind(*args), args)


class TestRegistrySink(unittest.TestCase):
  def setUp(self):
    self.chain = FakeChain()
    self.signed = []
    self.sink = RegistrySink(self.chain, REGISTRY, 84532, FakeAccount(), self.sign)

  def sign(self, types, values):
    self.signed.append((types, values))
    return "0x" + "ee" * 65

  def send(self, item="blackbox"):
    return self.sink.send(HASH, codes.CATEGORY["scan"], codes.EVENT_TYPE["launched"], codes.ITEM_TYPE[item])

  def test_a_send_signs_the_contract_message_and_uses_the_pending_nonce(self):
    tx_hash = self.send(item="greybox")
    self.assertEqual(tx_hash, "0x" + "cd" * 32)
    tx = self.chain.sent[0]
    self.assertEqual((tx["nonce"], tx["chainId"], tx["from"]), (7, 84532, ATTESTOR))
    self.assertEqual(self.chain.nonce_blocks, ["pending"])
    self.assertEqual(tx["args"], (4, 2, bytes.fromhex(HASH), bytes.fromhex("ee" * 65)))
    self.assertEqual(self.signed, [(["bytes32", "uint256", "address", "uint8", "uint8", "bytes32"],
                                    [SIGNATURE_DOMAIN, 84532, REGISTRY, 4, 2, "0x" + HASH])])

  def test_back_to_back_sends_take_the_next_nonce_and_a_refused_nonce_rereads_the_rpc(self):
    other = "11" * 32
    self.send()
    self.sink.send(other, codes.CATEGORY["scan"], codes.EVENT_TYPE["launched"], codes.ITEM_TYPE["blackbox"])
    self.assertEqual([tx["nonce"] for tx in self.chain.sent], [7, 8])  # the RPC still answers 7: no pending pool
    self.chain.send_error = ValueError({"code": -32000, "message": "nonce too low: next nonce 9, tx nonce 9"})
    with self.assertRaises(SinkTransientError):
      self.sink.send("22" * 32, codes.CATEGORY["scan"], codes.EVENT_TYPE["launched"], codes.ITEM_TYPE["blackbox"])
    self.chain.send_error, self.chain.pending = None, 10
    self.sink.send("33" * 32, codes.CATEGORY["scan"], codes.EVENT_TYPE["launched"], codes.ITEM_TYPE["blackbox"])
    self.assertEqual(self.chain.sent[-1]["nonce"], 10)
    with patch("extensions.business.cybersec.red_mesh.attestation_v2.registry.time.time", return_value=10 ** 12):
      self.sink.send("44" * 32, codes.CATEGORY["scan"], codes.EVENT_TYPE["launched"], codes.ITEM_TYPE["blackbox"])
    self.assertEqual(self.chain.sent[-1]["nonce"], 10)  # a local nonce older than LOCAL_NONCE_SECONDS yields to the RPC

  def test_the_chain_time_of_a_record_is_read_from_the_named_registry(self):
    older, address = FakeChain(), "0x" + "22" * 20
    older.attested[HASH] = {"latest": 123}
    contracts = {address: older.eth.contract(address, None)}
    self.chain.eth.contract = lambda address, abi: contracts[address]
    self.assertEqual((self.sink.attested_at(HASH, registry=address), self.sink.attested_at(HASH)), (123, 0))

  def test_a_not_attestor_revert_marks_the_sink_stale(self):
    self.chain.estimate_error = RevertError("0x6ae28ec9" + "00" * 32)
    with self.assertRaises(SinkTransientError):
      self.send()
    self.assertEqual(self.sink.stale, "NotAttestor")

  def test_the_signed_message_matches_the_contract_test_vector(self):
    try:
      from web3 import Web3
    except ImportError:
      raise unittest.SkipTest("web3 not installed")
    self.sink = RegistrySink(self.chain, REGISTRY, 84532, FakeAccount(), self.sign)
    self.send()  # scan launched blackbox = contract (4, 1), the vector's kind
    types, values = self.signed[0]
    self.assertEqual(Web3.solidity_keccak(types, values).hex().removeprefix("0x"),
                     "479985932e1e3edc469c6baed6c62c2cf4f218bd437cbbb940c3875dce48e550")

  def test_a_hash_already_on_chain_is_a_duplicate_and_is_not_sent_again(self):
    self.chain.attested[HASH] = {"latest": 1797804653}
    with self.assertRaises(SinkDuplicate):
      self.send()
    self.assertEqual(self.chain.sent, [])

  def test_reverts_map_to_duplicate_terminal_or_retry_and_never_carry_the_message(self):
    cases = {"0x00b83ed4" + HASH: SinkDuplicate, "0xd356b417": SinkReverted, "0xf645eedf": SinkReverted,
             "0x6ae28ec9" + "00" * 32: SinkTransientError, "0x0808a249": SinkTransientError, None: SinkTransientError}
    for data, expected in cases.items():
      self.chain.estimate_error = RevertError(data)
      with self.assertRaises(expected) as caught:
        self.send()
      self.assertNotIn("secret-key", str(caught.exception))
    self.assertEqual(self.chain.sent, [])

  def test_an_event_without_a_catalog_pair_is_refused_before_any_chain_call(self):
    with self.assertRaises(SinkUnmapped):
      self.sink.send(HASH, 4, 10, 12)  # a retired report review row: no code table or catalog entry names it
    self.assertEqual((self.chain.reads, self.chain.sent, self.signed), ([], [], []))

  def test_the_tx_of_an_attested_hash_is_found_in_one_log_query_around_its_block(self):
    block = 31_234
    self.chain.attested[HASH] = {"latest": 1_797_000_000 + block // 5}
    self.chain.logs.append((block, [ATTESTED_TOPIC, "0x" + HASH], bytes.fromhex("ab" * 32)))
    self.assertEqual(self.sink.find_tx(HASH), "0x" + "ab" * 32)
    [query] = self.chain.log_queries
    self.assertLessEqual(query["toBlock"] - query["fromBlock"], 2 * LOG_WINDOW)
    self.assertIsNone(self.sink.find_tx("00" * 32))  # never attested: no log query at all
    self.assertEqual(len(self.chain.log_queries), 1)

  def test_the_tx_of_another_registry_is_looked_up_in_its_log_and_is_none_where_it_has_no_code(self):
    other = "0x" + "12" * 20
    self.chain.attested[HASH] = {"latest": 1_797_000_000}
    self.assertIsNone(self.sink.find_tx(HASH, registry=other))  # the fake has no contract there
    self.assertEqual(self.chain.log_queries, [])
    self.chain.code.add(other)
    self.sink.find_tx(HASH, registry=other)
    self.assertEqual([query["address"] for query in self.chain.log_queries], [other])

  def test_confirm_counts_only_an_attestation_in_a_safe_block(self):
    self.chain.attested[HASH] = {"latest": 1797804653}
    self.assertFalse(self.sink.confirm(HASH))
    self.chain.attested[HASH][CONFIRM_BLOCK] = 1797804653
    self.assertTrue(self.sink.confirm(HASH))
    self.assertEqual(self.chain.reads[-1], "safe")


class TestRegistryCheck(unittest.TestCase):
  def test_the_start_check_names_each_mismatch(self):
    self.assertIsNone(check_registry(FakeChain(), REGISTRY, 84532, ATTESTOR.upper().replace("0X", "0x")))
    self.assertIn("chain id", check_registry(FakeChain(chain_id=8453), REGISTRY, 84532, ATTESTOR))
    self.assertIn("attestor", check_registry(FakeChain(attestor="0x" + "bb" * 20), REGISTRY, 84532, ATTESTOR))
    self.assertIn("factory", check_registry(FakeChain(registry_id=b"\x00" * 32), REGISTRY, 84532, ATTESTOR,
                                            factory_address="0x" + "fa" * 20))


class LeaseOwner:
  def __init__(self, store, addr):
    self.cfg_instance_id, self.ee_addr, self.store = "jobs", addr, store

  def chainstore_hset(self, hkey, key, value, **kwargs):
    self.store[(hkey, key)] = value
    return True

  def chainstore_hget(self, hkey, key, **kwargs):
    return self.store.get((hkey, key))

  def chainstore_hgetall(self, hkey, **kwargs):
    return {key: value for (h, key), value in self.store.items() if h == hkey}

  def P(self, text, **kwargs):
    self.logs = getattr(self, "logs", []) + [text]


class TestSenderLease(unittest.TestCase):
  def test_one_node_sends_until_its_lease_lapses(self):
    store = {}
    first, second = LeaseOwner(store, "node-a"), LeaseOwner(store, "node-b")
    self.assertTrue(hold_lease(first, now=100))
    self.assertFalse(hold_lease(second, now=100 + LEASE_SECONDS - 1))
    self.assertTrue(hold_lease(first, now=100 + LEASE_SECONDS - 1))  # the holder renews
    self.assertTrue(hold_lease(second, now=100 + 2 * LEASE_SECONDS))  # lapsed: taken over
    self.assertFalse(hold_lease(first, now=100 + 2 * LEASE_SECONDS))

  def test_a_drain_stops_once_another_node_took_the_lease(self):
    store = {}
    owner, other = LeaseOwner(store, "node-a"), LeaseOwner(store, "node-b")
    sink = type("Sink", (), {"stale": None})()
    with patch.object(sender.time, "time", return_value=1000):
      keep_going = sender._still_sender(owner, sink)
      self.assertTrue(hold_lease(owner, now=1000))
    self.assertTrue(hold_lease(other, now=1000 + LEASE_SECONDS + 1))
    with patch.object(sender.time, "time", return_value=1000 + LEASE_SECONDS / 4 - 1):
      self.assertTrue(keep_going())  # renewed less than a quarter lease ago
    with patch.object(sender.time, "time", return_value=1000 + LEASE_SECONDS / 2):
      self.assertFalse(keep_going())

  def test_a_stale_sink_stops_the_drain_and_is_dropped_for_a_fresh_registry_check(self):
    owner = LeaseOwner({}, "node-a")
    owner.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32, "REGISTRY_ADDRESS": REGISTRY, "CHAIN_ID": 84532}
    sink = type("Sink", (), {"stale": "NotAttestor"})()
    sender._state(owner).update(sink=sink, sink_next=10 ** 12)
    self.assertEqual(drain_once(owner), [])
    self.assertIsNone(sender._state(owner)["sink"])
    self.assertEqual(sender._state(owner)["sink_next"], 0.0)
    self.assertTrue(any("NotAttestor" in line for line in owner.logs))

  def test_a_deployment_without_a_registry_sends_nothing_and_takes_no_lease(self):
    owner = LeaseOwner({}, "node-a")
    owner.cfg_attestation = {"PRIVATE_KEY": "0x" + "11" * 32}
    self.assertEqual(drain_once(owner), [])
    self.assertEqual(owner.store, {})


if __name__ == "__main__":
  unittest.main()
