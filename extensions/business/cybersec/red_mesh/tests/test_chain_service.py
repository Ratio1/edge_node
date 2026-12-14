"""RM-313 Thin V2 WP-3: the chain service and its audit recorder (design 5, 14, 15), against a fake chain. No network, no real key."""
import hashlib
import json
import os
import threading
from types import SimpleNamespace

import pytest
import rlp
from eth_abi import decode, encode
from eth_account import Account
from eth_utils import to_checksum_address

from extensions.business.cybersec.red_mesh.services import audit_chainref as chainref
from extensions.business.cybersec.red_mesh.services import chain_events, chain_service, engagement_anchor
from extensions.business.cybersec.red_mesh.services import redmesh_registry as registry
from extensions.business.cybersec.red_mesh.services.config import DEFAULT_ATTESTATION_CONFIG, get_attestation_config
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from .test_audit_chainref import NAMESPACE, Node, body

RED_MESH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "0x" + "0a" * 32
WALLET = Account.from_key(KEY).address
CONTRACT = to_checksum_address("0x" + "22" * 20)
ORACLE = registry.L1_GAS_PRICE_ORACLE.lower()
SECRET_URL = "https://rpc.secret-provider.example/v2/abc123token"
T0 = 1_700_000_000.0
RECORDED_TOPIC = "0x" + registry.event_topic("Recorded").hex()


class FakeChain:
  """A JSON-RPC client double (`request(method, params, timeout)`) for a chain with one AuditRecordLog and one sender wallet."""

  def __init__(self, chain_id=84532, sender=WALLET, balance=10 ** 18, finalized_tag=True):
    self.chain_id, self.sender, self.balance, self.finalized_tag = chain_id, sender, balance, finalized_tag
    self.calls, self.sent = [], []  # (method, timeout); (nonce, [hashes]) of every accepted broadcast
    self.confirmed, self.pending, self.receipts, self.records, self.logs = 0, {}, {}, {}, []
    self.block, self.finalized = 100, 100
    self.send_errors = []  # exceptions the next broadcasts raise, one each, before the transaction is looked at
    self.lose_answer = False  # accept the next transaction, then fail the answer (a timeout that loses the hash)
    self.lose_request = False  # fail the next broadcast with a timeout and never take the transaction
    self.drop = False  # accept broadcasts but never mine them
    self.mined_status = 1
    self.hidden_receipts = set()
    self.down = False
    self.base_fee = None  # a base fee in wei makes the chain an EIP-1559 one: the latest block carries it
    self.fees = {}  # nonce -> the fee of the pending transaction (per gas)
    self.poisoned = set()  # tx hashes whose receipt lookup raises (not an outage)
    self.l1_fee = None  # an OP-stack chain: the oracle has code and answers getL1Fee with this
    self.log_cap = None  # blocks an `eth_getLogs` call may span; a longer range is refused as `log_error` says
    self.log_error = "413"  # `413` (HTTP status), `rpc` (a JSON-RPC error) or `refuse` (every `eth_getLogs`, whatever the range)
    self.finalized_script = []  # block numbers the next `finalized` reads answer (a load-balanced provider), then `finalized` again
    self.stale_reads = 0  # the next reads of `recordedAt` at `finalized` answer 0 (a backend that is behind)
    self.lock = threading.Lock()  # the sends of two instance threads are taken one at a time
    self.nonce_barrier = None  # a `threading.Barrier`: the first pending-nonce read of each thread waits for the other

  def count(self, method):
    return len([name for name, _ in self.calls if name == method])

  def request(self, method, params, timeout):
    self.calls.append((method, timeout))
    if self.down:
      raise ConnectionError(SECRET_URL + " refused")
    return getattr(self, "rpc_" + method)(*params)

  def rpc_eth_chainId(self):
    return hex(self.chain_id)

  def rpc_eth_blockNumber(self):
    return hex(self.block)

  def rpc_eth_gasPrice(self):
    return hex(10 ** 9)

  def rpc_eth_getBalance(self, address, tag):
    return hex(self.balance)

  def rpc_eth_getCode(self, address, tag):
    return "0x6080" if address.lower() == CONTRACT.lower() or (self.l1_fee is not None and address.lower() == ORACLE) else "0x"

  def rpc_eth_getTransactionCount(self, address, tag):
    if self.nonce_barrier is not None and tag == "pending":
      count = hex(self.confirmed + len(self.pending))
      self.nonce_barrier.wait(timeout=10)  # both senders have read the same nonce before either one broadcasts
      return count
    return hex(self.confirmed + (len(self.pending) if tag == "pending" else 0))

  def rpc_eth_maxPriorityFeePerGas(self):
    return hex(10 ** 6)

  def rpc_eth_estimateGas(self, tx):
    return hex(60000)

  def rpc_eth_getBlockByNumber(self, tag, full):
    if tag == "finalized" and not self.finalized_tag:
      from extensions.business.cybersec.red_mesh.services.chain_service import RpcError
      raise RpcError(-32602, "invalid block tag")
    number = self.finalized if tag in ("finalized", "safe") else self.block
    if tag == "finalized" and self.finalized_script:
      number = self.finalized_script.pop(0)
    block = {"number": hex(number)}
    if self.base_fee is not None and tag == "latest":
      block["baseFeePerGas"] = hex(self.base_fee)
    return block

  def rpc_eth_call(self, tx, tag):
    data = bytes.fromhex(tx["data"][2:])
    assert tx["to"].lower() == CONTRACT.lower() or tx["to"].lower() == ORACLE, "the oracle is read only on a chain that has it"
    if tx["to"].lower() == ORACLE:
      assert self.l1_fee is not None
      return "0x" + encode(["uint256"], [self.l1_fee]).hex()
    if data[:4] == registry.keccak(b"sender()")[:4]:
      return "0x" + encode(["address"], [self.sender]).hex()
    assert data[:4] == registry.keccak(b"recordedAt(bytes32)")[:4]
    known = self.records.get(data[4:36])
    seen = known is not None and (known[0] <= self.finalized if tag in ("finalized", "safe") else known[0] <= self.block)
    if tag in ("finalized", "safe") and self.stale_reads:
      self.stale_reads -= 1
      seen = False
    return "0x" + encode(["uint64"], [known[1] if seen else 0]).hex()

  def rpc_eth_sendRawTransaction(self, raw_hex):
    with self.lock:
      return self._send_raw(raw_hex)

  def _send_raw(self, raw_hex):
    if self.send_errors:
      raise self.send_errors.pop(0)
    if self.lose_request:
      self.lose_request = False
      raise TimeoutError(SECRET_URL)
    raw = bytes.fromhex(raw_hex[2:])
    if raw[0] == 2:  # EIP-1559: [chainId, nonce, tip, maxFee, gas, to, value, data, ...]
      fields = rlp.decode(raw[1:])
      nonce, fee, data = int.from_bytes(fields[1], "big"), int.from_bytes(fields[3], "big"), fields[7]
    else:  # legacy: [nonce, gasPrice, gas, to, value, data, ...]
      fields = rlp.decode(raw)
      nonce, fee, data = int.from_bytes(fields[0], "big"), int.from_bytes(fields[1], "big"), fields[5]
    from extensions.business.cybersec.red_mesh.services.chain_service import RpcError
    if nonce < self.confirmed:
      raise RpcError(-32000, "nonce too low")
    if nonce in self.pending and fee * 100 < self.fees[nonce] * 110:  # a replacement pays at least 10 percent more
      raise RpcError(-32000, "replacement transaction underpriced")
    hashes = list(decode(["bytes32[]"], data[4:])[0])
    tx_hash = "0x" + registry.keccak(raw).hex()
    self.pending[nonce] = (tx_hash, hashes)
    self.fees[nonce] = fee
    self.sent.append((nonce, hashes))
    self.raws = getattr(self, "raws", []) + [raw]
    if self.lose_answer:
      self.lose_answer = False
      raise TimeoutError(SECRET_URL)
    return tx_hash

  def rpc_eth_getTransactionByHash(self, tx_hash):
    known = tx_hash in self.receipts or any(tx_hash == pending for pending, _ in self.pending.values())
    return {"hash": tx_hash} if known else None

  def rpc_eth_getTransactionReceipt(self, tx_hash):
    if tx_hash in self.poisoned:
      raise ValueError("a receipt the node cannot parse")
    return None if tx_hash in self.hidden_receipts else self.receipts.get(tx_hash)

  def rpc_eth_getLogs(self, query):
    from extensions.business.cybersec.red_mesh.services.chain_service import RpcError, RpcUnavailable
    span = int(query["toBlock"], 16) - int(query["fromBlock"], 16) + 1
    if self.log_cap is not None and (span > self.log_cap or self.log_error == "refuse"):
      if self.log_error == "rpc":
        raise RpcError(-32614, "eth_getLogs is limited to a 200 range")
      raise RpcUnavailable("status", 413)
    wanted = query["topics"][1].lower()
    return [log for log in self.logs if log["topics"][1].lower() == wanted
            and int(query["fromBlock"], 16) <= int(log["blockNumber"], 16) <= int(query["toBlock"], 16)]

  def mine(self):
    """One block with every pending transaction, in nonce order."""
    if self.drop:
      return
    self.block += 1
    for nonce in sorted(self.pending):
      tx_hash, hashes = self.pending[nonce]
      logs = []
      for item in hashes:
        if item not in self.records and self.mined_status == 1:
          self.records[item] = (self.block, int(T0 + self.block))
          logs.append({"address": CONTRACT, "topics": [RECORDED_TOPIC, "0x" + item.hex()], "blockNumber": hex(self.block),
                       "data": "0x" + encode(["uint64"], [int(T0 + self.block)]).hex(), "transactionHash": tx_hash})
      self.logs += logs
      self.receipts[tx_hash] = {"status": hex(self.mined_status), "blockNumber": hex(self.block), "logs": logs, "transactionHash": tx_hash}
    self.confirmed += len(self.pending)
    self.pending = {}

  def finalize(self):
    self.finalized = self.block


class ServiceNode(Node):
  _stream_id = NAMESPACE

  def __init__(self, address="node-a", fields=None, attestation=None):
    super().__init__(address, fields)
    self.config_data = {"ATTESTATION": {"CHAIN_ID": 84532, "RECORD_LOG_ADDRESS": CONTRACT, "PRIVATE_KEY": KEY,
                                        "EXPLORER_TX_URL": "https://explorer.example/tx/{tx}", **(attestation or {})}}
    self._audit_store = lambda: CstoreAuditStore(self, NAMESPACE)

  def _attestation_rpc_url(self):
    return SECRET_URL


@pytest.fixture(autouse=True)
def _fresh_log_range_memory():
  chain_events._LOG_RANGE.clear()
  yield
  chain_events._LOG_RANGE.clear()


def make(chain=None, **kwargs):
  node = ServiceNode(**kwargs)
  chain = chain or FakeChain()
  return node, chain, chain_service.ChainService(node, client=chain)


def add_entries(node, count, start=1000.0):
  """`count` stored audit entries with rows, created one second apart."""
  store, entries = CstoreAuditStore(node, NAMESPACE), []
  for index in range(count):
    node.now = start + index
    entry = store.append(body())
    assert chain_service.enqueue(node, "audit_entry", entry)["state"] == "stored"
    entries.append(entry)
  return entries


def state_of(node, entry):
  return chainref.ChainRefs(node, NAMESPACE).get(f"audit_entry:{entry['entry_hash']}")


def settle(svc, chain, now):
  """Mine, finalize and run one tick."""
  chain.mine()
  chain.finalize()
  return svc.tick(now)


def hashes_of(entries):
  return [bytes.fromhex(entry["entry_hash"]) for entry in entries]


def test_rows_go_out_in_chunks_of_the_descriptor_batch_oldest_first_one_transaction_per_tick():
  batch = chain_events.AUDIT_ENTRY.batch
  assert batch == chain_events.MAX_BATCH == 64  # F4: the contract maximum, set once in the descriptor
  node, chain, svc = make()
  entries = add_entries(node, batch * 2 + 5)
  for index in range(3):
    svc.tick(2000.0 + index)
  assert [hashes for _, hashes in chain.sent] == [hashes_of(entries[:batch]), hashes_of(entries[batch:batch * 2]), hashes_of(entries[batch * 2:])]
  assert {state_of(node, entry)["state"] for entry in entries} == {"sent"}
  assert chain.count("eth_sendRawTransaction") == 3


def test_a_row_is_sent_only_after_the_broadcast_and_recorded_only_after_the_finalized_read():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent" and state_of(node, entry)["tx_hash"]
  chain.mine()  # in a block, readable at `latest`, not yet at `finalized`
  svc.tick(2005.0)
  assert state_of(node, entry)["state"] == "sent" and state_of(node, entry)["chain_time"] is None
  chain.finalize()
  svc.tick(2010.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["chain_time"] == int(T0 + chain.block) and row["block"] == chain.block
  assert row["tx_hash"] == chain.receipts[row["tx_hash"]]["transactionHash"]
  assert row["recorded_seen_at"] == 2010.0


def test_a_mined_transaction_with_a_hidden_receipt_is_not_sent_again_and_settles_through_the_log_search():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  first = state_of(node, entry)["tx_hash"]
  chain.mine()
  chain.hidden_receipts.add(first)  # the RPC does not show the receipt, but the contract holds the hash at `latest`
  svc.tick(2121.0)  # past the first backoff: the hash is on chain, so nothing is sent again
  row = state_of(node, entry)
  assert row["resends"] == 0 and len(chain.sent) == 1 and row["state"] == "sent" and row["mined_block"] >= chain.block
  chain.finalize()
  svc.tick(2130.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["tx_hash"] == first and row["block"] == chain.records[bytes.fromhex(entry["entry_hash"])][0]


def test_a_dropped_transaction_is_replaced_and_the_row_settles_with_the_transaction_that_holds_the_event():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.drop = True
  svc.tick(2000.0)
  first = state_of(node, entry)["tx_hash"]
  chain.drop, chain.pending = False, {}  # the first transaction is lost from the pool: no receipt, nothing on chain
  svc.tick(2121.0)
  row = state_of(node, entry)
  assert row["resends"] == 1 and row["tx_hash"] != first and len(chain.sent) == 2
  settle(svc, chain, 2130.0)
  settle(svc, chain, 2135.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["tx_hash"] == chain.logs[0]["transactionHash"] and row["tx_hash"] != first
  assert row["block"] == chain.records[bytes.fromhex(entry["entry_hash"])][0]


def test_a_timeout_that_lost_the_tx_hash_still_settles_through_the_log_search():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.lose_answer = True
  svc.tick(2000.0)
  row = state_of(node, entry)
  assert row["state"] == "stored" and row["tx_hash"] is None and row["first_sent_block"] == 100
  assert svc.last_error["code"] == "rpc_unavailable"
  settle(svc, chain, 2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0])  # the timeout made the node wait before it asks the chain again
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["tx_hash"] == chain.logs[0]["transactionHash"]
  assert chain.count("eth_sendRawTransaction") == 1


def test_a_broadcast_whose_answer_was_lost_is_looked_up_and_not_sent_again_every_tick():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.lose_answer = True  # the node took the transaction, the answer was lost
  svc.tick(2000.0)
  row = state_of(node, entry)
  assert row["state"] == "stored" and row["signed_tx"].startswith("0x")
  svc.tick(2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0])  # the lookup finds it pending: sent with the signed hash, nothing signed again
  row = state_of(node, entry)
  assert row["state"] == "sent" and row["tx_hash"] == row["signed_tx"] and chain.count("eth_sendRawTransaction") == 1
  for index in range(3):
    svc.tick(2040.0 + index * 5)
  assert chain.count("eth_sendRawTransaction") == 1
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.lose_request = True  # the node never got it
  svc.tick(2000.0)
  svc._backoff_until = 0.0  # the wait below is the lookup wait, not the outage backoff
  svc.tick(2010.0)
  svc.tick(2020.0)
  assert chain.count("eth_sendRawTransaction") == 1 and state_of(node, entry)["state"] == "stored"  # waits before sending again
  svc.tick(2000.0 + chain_service.LOOKUP_WAIT_SECONDS)
  row = state_of(node, entry)
  assert chain.count("eth_sendRawTransaction") == 2 and row["state"] == "sent"
  assert len(chain.sent) == 1  # the first never reached the node: one transaction in all


def test_a_rpc_error_keeps_the_rows_and_sets_the_last_error_by_type_only():
  node, chain, svc = make()
  entries = add_entries(node, 2)
  svc.tick(2000.0)  # the start-up checks pass
  chain.down = True
  for index in range(2):  # a row needs its error at each tick, not only the first
    svc.tick(2010.0 + index)
  assert [state_of(node, entry)["state"] for entry in entries] == ["sent", "sent"]  # the two rows went out before the outage
  more = add_entries(node, 1, start=2020.0)
  svc.tick(2030.0)
  assert state_of(node, more[0])["state"] == "stored" and svc.last_error["code"] == "rpc_unavailable"
  health = svc.health()
  status = chainref.ChainRefs(node, NAMESPACE)
  stored = repr(node.fields)
  for text in (json.dumps(health), stored, " ".join(node.lines)):
    assert "secret-provider" not in text and "abc123token" not in text and KEY[2:] not in text
  assert any("rpc_unavailable" in line for line in node.lines) and "ConnectionError" not in json.dumps(health)
  assert status.owner.chainstore_hget(hkey=status.status_key, key="node-a")["code"] == "rpc_unavailable"


def test_the_wallet_without_funds_is_a_start_up_code_and_a_send_time_code():
  node, chain, svc = make(chain=FakeChain(balance=0))
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.health()["state"] == "insufficient_funds" and svc.health()["funds"] is False and chain.sent == []
  assert state_of(node, entry)["state"] == "stored"
  node2, chain2, svc2 = make(chain=FakeChain(balance=10 ** 9))  # funds at start, not enough for the gas
  entry2 = add_entries(node2, 1)[0]
  svc2.tick(2000.0)
  assert svc2.last_error["code"] == "insufficient_funds" and svc2.health()["state"] == "ok"
  assert state_of(node2, entry2)["state"] == "stored" and chain2.sent == []


def test_nonce_too_low_is_retried_at_the_next_tick_with_no_row_change():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.send_errors = [chain_service.RpcError(-32000, "nonce too low")]
  before = dict(state_of(node, entry))
  svc.tick(2000.0)
  after = state_of(node, entry)
  moved = ("first_sent_block", "confirmed")  # the broadcast mark, and the trail check that ran first
  assert {key: after[key] for key in before if key not in moved} == {key: before[key] for key in before if key not in moved}
  assert svc.last_error is None
  svc.tick(2005.0)
  assert state_of(node, entry)["state"] == "sent"


def test_a_reverted_receipt_parks_the_rows_failed_and_sets_reverted():
  node, chain, svc = make()
  entries = add_entries(node, 2)
  svc.tick(2000.0)
  chain.mined_status = 0
  chain.mine()
  svc.tick(2005.0)
  assert [state_of(node, entry)["state"] for entry in entries] == ["failed", "failed"]
  assert svc.last_error["code"] == "reverted" and svc.health()["last_error"]["code"] == "reverted"
  chain.mined_status = 1
  svc.tick(2010.0)
  assert chain.count("eth_sendRawTransaction") == 1  # a failed row is never sent again


def test_a_never_mined_transaction_is_resent_five_times_with_backoff_then_failed_and_never_again():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.drop = True
  svc.tick(2000.0)
  now, sends = 2000.0, [2000.0]
  for wait in chain_service.BACKOFF_SECONDS:
    svc.tick(now + wait - 1)
    assert chain.count("eth_sendRawTransaction") == len(sends)  # not yet
    now += wait
    svc.tick(now)
    sends.append(now)
    assert chain.count("eth_sendRawTransaction") == len(sends)
  assert state_of(node, entry)["resends"] == 5 and state_of(node, entry)["state"] == "sent"
  svc.tick(now + chain_service.BACKOFF_SECONDS[-1])
  assert state_of(node, entry)["state"] == "failed" and chain.count("eth_sendRawTransaction") == 6
  svc.tick(now + 10 ** 6)
  assert chain.count("eth_sendRawTransaction") == 6


def test_a_broadcast_that_raises_leaves_the_row_stored_and_already_known_counts_as_sent():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.send_errors = [chain_service.RpcError(-32000, "intrinsic gas too low")]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "stored" and svc.last_error["code"] == "rpc_unavailable"
  chain.send_errors = [chain_service.RpcError(-32000, "already known")]
  svc.tick(2005.0)  # an answer of the node is no outage: the next tick tries again
  row = state_of(node, entry)
  assert row["state"] == "sent" and row["tx_hash"].startswith("0x") and svc.last_error is None


def test_30_senders_with_nonce_collisions_send_once_per_tick_and_all_settle_within_5_ticks():
  fields, chain = {}, FakeChain()
  nodes = [ServiceNode(f"node-{index:02d}", fields) for index in range(30)]
  services = [chain_service.ChainService(node, client=chain) for node in nodes]
  entries = []
  for index, node in enumerate(nodes):
    entries.append(add_entries(node, 1, start=1000.0 + index)[0])
  chain.send_errors = [chain_service.RpcError(-32000, "nonce too low") for _ in range(30)]  # every node's first broadcast collides
  phases = {jitter for jitter in (chain_service.jitter_ms(node.ee_addr) for node in nodes)}
  assert len(phases) > 20 and all(0 <= phase < 5000 for phase in phases)
  assert chain_service.jitter_ms("node-07") == chain_service.jitter_ms("node-07")
  ticks = {node.ee_addr: [] for node in nodes}
  for second in range(0, 40):  # a fake clock in half-second steps, tick 5 s
    now = 2000.0 + second * 0.5
    for node, svc in zip(nodes, services):
      node.now = now
      before = chain.count("eth_sendRawTransaction")
      if svc.tick_if_due() is not None:
        ticks[node.ee_addr].append(now)
        assert chain.count("eth_sendRawTransaction") - before <= 1
    chain.mine()
    chain.finalize()
    if all(state_of(node, entry)["state"] == "recorded" for node, entry in zip(nodes, entries)):
      break
  assert all(state_of(node, entry)["state"] == "recorded" for node, entry in zip(nodes, entries))
  assert all(len(times) <= 5 for times in ticks.values())  # settled within 5 ticks of each node
  assert all(b - a >= 5.0 for times in ticks.values() for a, b in zip(times[1:], times[2:]))  # one tick per TICK_SECONDS at the node's phase (the first is at once)


def test_enqueue_is_one_row_per_content_hash_and_returns_at_once_with_the_chain_down():
  node, chain, svc = make()
  chain.down = True
  node.now = 1000.0
  entry = CstoreAuditStore(node, NAMESPACE).append(body())
  first = svc.enqueue("audit_entry", entry)
  second = svc.enqueue("audit_entry", entry)
  assert first == second == {"state": "stored", "ref": f"audit_entry:{entry['entry_hash']}"}
  assert chain.calls == []  # no RPC call: enqueue never touches the chain
  assert [key for store, key in node.fields if store.endswith(":chainref:" + NAMESPACE)] == [first["ref"]]
  node.chainstore_hset = lambda **_kwargs: (_ for _ in ()).throw(OSError("cstore down"))
  other = {**entry, "entry_hash": "a" * 64}
  assert chain_service.enqueue(node, "audit_entry", other) == {"state": "unqueued", "ref": None}  # never raises into the caller


def test_a_second_event_type_needs_one_descriptor_and_no_change_to_the_service():
  node, chain, svc = make()
  audit = chain_events.AUDIT_ENTRY
  dummy = chain_events.EventType(
    name="dummy_event", contract="RECORD_LOG_ADDRESS", function="record", batch=5,
    build=lambda payload: (hashlib.sha256(payload["id"].encode()).hexdigest(), {"payload": payload}),
    item=audit.item, batch_args=audit.batch_args, read_back=audit.read_back, find_event=audit.find_event)
  chain_events.register(dummy)
  try:
    node.now = 1000.0
    ref = chain_service.enqueue(node, "dummy_event", {"id": "one"})
    node.now = 1001.0
    assert svc.enqueue("dummy_event", {"id": "one"}) == {"state": "stored", "ref": ref["ref"]}
    svc.tick(2000.0)
    assert chain.sent[0][1] == [hashlib.sha256(b"one").digest()]
    settle(svc, chain, 2005.0)
    row = svc.status(ref["ref"])
    assert row["state"] == "recorded" and row["chain_time"]
    assert chainref.ChainRefs(node, NAMESPACE).open_fields() == []  # a type with no check of its own leaves the list when settled
  finally:
    chain_events.EVENTS.pop("dummy_event")


def test_every_rpc_call_has_a_timeout_and_status_and_health_hold_no_key_or_endpoint():
  node, chain, svc = make(attestation={"RPC_TIMEOUT_SECONDS": 7.0})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  settle(svc, chain, 2005.0)
  assert chain.calls and all(isinstance(timeout, float) and 1.0 <= timeout <= 7.0 for _, timeout in chain.calls)
  text = json.dumps([svc.status(f"audit_entry:{entry['entry_hash']}"), svc.health()])
  assert KEY[2:] not in text and "secret-provider" not in text and "http" not in text.replace("https://explorer.example/tx/{tx}", "")
  assert svc.health() == {"configured": True, "state": "ok", "chain_id": 84532, "contract": CONTRACT, "sender_ok": True,
                          "funds": True, "last_error": None, "finality_tag": "finalized",
                          "explorer_tx_url": "https://explorer.example/tx/{tx}"}


def test_the_configured_chain_id_is_checked_against_the_rpc_and_no_chain_id_is_refused():
  node, chain, svc = make(chain=FakeChain(chain_id=84532), attestation={"CHAIN_ID": 8453})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.health()["state"] == "chain_id_mismatch" and chain.sent == [] and state_of(node, entry)["state"] == "stored"
  assert chain.count("eth_sendRawTransaction") == 0
  for chain_id in (84532, 8453, 1234):  # whatever the configuration names, when the RPC says the same
    node, chain, svc = make(chain=FakeChain(chain_id=chain_id), attestation={"CHAIN_ID": chain_id})
    entry = add_entries(node, 1)[0]
    svc.tick(2000.0)
    assert state_of(node, entry)["state"] == "sent" and svc.health()["chain_id"] == chain_id


def test_the_start_up_checks_name_a_wrong_sender_a_missing_contract_and_an_unsupported_finality_tag():
  node, chain, svc = make(chain=FakeChain(sender=to_checksum_address("0x" + "33" * 20)))
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.health()["state"] == "sender_mismatch" and svc.health()["sender_ok"] is False and chain.sent == []
  node, chain, svc = make(attestation={"RECORD_LOG_ADDRESS": to_checksum_address("0x" + "44" * 20)})
  add_entries(node, 1)
  svc.tick(2000.0)
  assert svc.health()["state"] == "no_code" and chain.sent == []
  node, chain, svc = make(chain=FakeChain(finalized_tag=False))
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.health()["state"] == "finality_tag_unsupported" and chain.sent == []
  assert state_of(node, entry)["state"] == "stored"  # nothing is settled, and the service never downgrades the tag itself
  # a failed configuration check is tried again after 10 minutes, not at every tick
  calls = len(chain.calls)
  svc.tick(2005.0)
  assert len(chain.calls) == calls
  chain.finalized_tag = True
  svc.tick(2000.0 + chain_service.STARTUP_RECHECK_SECONDS)
  assert svc.health()["state"] == "ok" and state_of(node, entry)["state"] == "sent"


def test_the_fee_cap_refuses_an_expensive_transaction_and_zero_means_no_cap():
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 10 ** 12})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.last_error["code"] == "over_cost_cap" and chain.sent == [] and state_of(node, entry)["state"] == "stored"
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 10 ** 16})  # a cap on a chain with no L1 oracle: the oracle is not called
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent" and chain.count("eth_call") == 2  # `sender()`, and the read of `recordedAt` before the send
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 0})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent"


def test_the_switch_needs_chain_id_contract_and_key_and_ignores_the_v1_proof_state():
  node, chain, svc = make(attestation={"PROOF": "disabled", "REGISTRY_ADDRESS": ""})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent"
  for missing in ({"CHAIN_ID": 0}, {"RECORD_LOG_ADDRESS": ""}, {"PRIVATE_KEY": ""}):
    node, chain, svc = make(attestation=missing)
    entry = CstoreAuditStore(node, NAMESPACE).append(body())
    assert svc.enqueue("audit_entry", entry) == {"state": "off", "ref": None}
    assert svc.tick_if_due() is None and chain.calls == []  # no row, no sweep, no error
    assert svc.health()["state"] == "not_configured" and svc.health()["configured"] is False and svc.last_error is None
    assert chainref.chain_state(None, entry["seq"], chainref.ChainRefs(node, NAMESPACE).start(), False) == "not_recorded"
    assert not [key for store, key in node.fields if "chainref" in store]


def test_the_sweep_is_the_plugin_loop_hook_and_an_audit_write_reaches_the_chain_end_to_end():
  from .test_audit_trail import plugin_fixture
  node, chain, _ = make()
  plugin, _cls = plugin_fixture(node)
  plugin.config_data = node.config_data
  plugin.time = lambda: 2000.0
  plugin._chain_service = chain_service.ChainService(plugin, client=chain)
  entry = plugin._log_audit_event("settings_changed", {"tenant_id": "tenant-x", "actor": "alice"})
  assert chain_service.status(plugin, f"audit_entry:{entry['entry_hash']}")["state"] == "stored"
  assert chainref.ChainRefs(plugin, NAMESPACE).start() == 1  # the start mark is written after the append, outside the audit lock
  plugin.time = lambda: 2000.0 + chainref.READBACK_SECONDS  # the hash goes out once the trail check has seen the entry
  assert chain_service.tick_if_due(plugin)["sent"] == 1
  chain.mine()
  chain.finalize()
  plugin.time = lambda: 2020.0
  assert chain_service.tick_if_due(plugin)["settled"] == 1
  assert chain_service.status(plugin, f"audit_entry:{entry['entry_hash']}")["state"] == "recorded"
  chain_service.close(plugin)
  assert plugin._chain_service is None


def test_the_checkpoint_switch_defaults_off_with_recording_on_and_an_off_switch_cuts_no_checkpoint():
  assert get_attestation_config(ServiceNode())["AUDIT_CHECKPOINTS"] is False  # recording on: R-1 option C (owner 2026-12-13)
  assert get_attestation_config(SimpleNamespace())["AUDIT_CHECKPOINTS"] is True  # recording off: V1 as before
  assert get_attestation_config(ServiceNode(attestation={"AUDIT_CHECKPOINTS": True}))["AUDIT_CHECKPOINTS"] is True
  cut = []
  store = SimpleNamespace(list_audit_checkpoints=lambda namespace, recent: ({}, None),
                          list_all_engagements=lambda: ([], False), list_engagement_anchors=lambda kind: {})
  original = engagement_anchor.cut_due
  engagement_anchor.cut_due = lambda *args, **kwargs: cut.append(True)
  try:
    for owner, cuts in ((ServiceNode(), 0), (SimpleNamespace(P=lambda *a, **k: None), 1)):
      cut.clear()
      engagement_anchor.sweep(owner, store, audit=SimpleNamespace(namespace=NAMESPACE))
      assert len(cut) == cuts
  finally:
    engagement_anchor.cut_due = original


def test_the_config_keys_are_normalized_and_the_budgeted_client_is_still_the_anchor_sweeps():
  config = get_attestation_config(ServiceNode(attestation={"FINALITY_TAG": "SAFE", "CHAIN_ID": -5, "MAX_TX_COST_WEI": "x", "TICK_SECONDS": 0}))
  assert (config["FINALITY_TAG"], config["CHAIN_ID"], config["MAX_TX_COST_WEI"], config["TICK_SECONDS"]) == ("safe", 0, 10 ** 16, 5.0)  # a value that is no number is the default cap
  assert config["RECORDING"] is False  # a chain id of 0 is "not set"
  assert get_attestation_config(ServiceNode(attestation={"FINALITY_TAG": "fast"}))["FINALITY_TAG"] == "finalized"  # never a silent choice
  assert {"CHAIN_ID", "RPC_URL", "RECORD_LOG_ADDRESS", "RECORD_LOG_DEPLOY_BLOCK", "FINALITY_TAG", "EXPLORER_TX_URL", "MAX_TX_COST_WEI",
          "RPC_TIMEOUT_SECONDS", "TICK_SECONDS", "AUDIT_CHECKPOINTS"} <= DEFAULT_ATTESTATION_CONFIG.keys()
  assert engagement_anchor._BudgetedWeb3 is chain_service._BudgetedWeb3 and engagement_anchor.budget_check is chain_service.budget_check


def test_the_audit_record_log_abi_is_the_pinned_copy_of_the_contract_repository():
  path = os.path.join(RED_MESH, "abi", "AuditRecordLog.json")
  with open(path, "rb") as handle:
    raw = handle.read()
  assert hashlib.sha256(raw).hexdigest() == "b99efbf7330e9f7630d83cde38b8d280847edf9c4e60f29716f8999ab481299f"
  assert registry.RECORD_LOG_ABI == json.loads(raw)
  assert registry.event_topic("Recorded") == registry.keccak(b"Recorded(bytes32,uint64)")
  assert chain_events.MAX_BATCH == 64 and chain_events.AUDIT_ENTRY.batch <= chain_events.MAX_BATCH


# --- review fixes: settle bounds, fee cap, replacement, outage backoff, gate deadline, service lock ---------------------------------

def _send_one_row_per_tick(node, svc, count, start=1000.0, tick=2000.0):
  entries = []
  for index in range(count):
    entries += add_entries(node, 1, start=start + index)
    svc.tick(tick + index * 0.1)
  return entries


def test_rows_waiting_for_finality_cost_one_finalized_read_and_never_starve_the_send():
  node, chain, svc = make()
  entries = _send_one_row_per_tick(node, svc, 30)
  chain.mine()  # in a block, not final
  svc.tick(2010.0)  # the receipts are read once, the block numbers kept: 20 rows a tick
  svc.tick(2011.0)
  assert all(state_of(node, entry)["mined_block"] == chain.block for entry in entries)
  extra = add_entries(node, 1, start=2020.0)[0]
  chain.calls.clear()
  svc.tick(2030.0)
  assert state_of(node, extra)["state"] == "sent"  # the send had its turn
  assert chain.count("eth_getTransactionReceipt") == 0 and chain.count("eth_call") == 1  # nothing re-read per waiting row; the new row's pre-send read
  chain.finalize()
  for index in range(3):  # at most SETTLE_ROWS_PER_TICK rows are confirmed per tick, the rest follow
    chain.calls.clear()
    svc.tick(2040.0 + index)
    assert chain.count("eth_call") <= chain_service.SETTLE_ROWS_PER_TICK
  assert {state_of(node, entry)["state"] for entry in entries} == {"recorded"}


def test_the_receipt_lookups_of_one_tick_are_bounded_and_rotate_over_the_rows():
  node, chain, svc = make()
  chain.drop = True
  entries = _send_one_row_per_tick(node, svc, 45)
  chain.drop = False
  chain.mine()
  chain.calls.clear()
  svc.tick(2010.0)
  assert chain.count("eth_getTransactionReceipt") <= chain_service.SETTLE_ROWS_PER_TICK
  svc.tick(2011.0)
  svc.tick(2012.0)
  assert all(state_of(node, entry)["mined_block"] == chain.block for entry in entries)


def test_a_row_whose_lookup_raises_costs_that_row_only_and_the_send_still_runs():
  node, chain, svc = make()
  entries = _send_one_row_per_tick(node, svc, 3)
  chain.poisoned.add(state_of(node, entries[0])["tx_hash"])
  chain.mine()
  extra = add_entries(node, 1, start=2020.0)[0]
  svc.tick(2030.0)
  assert state_of(node, extra)["state"] == "sent"
  assert [state_of(node, entry).get("mined_block") for entry in entries[1:]] == [chain.block, chain.block]
  chain.finalize()
  svc.tick(2040.0)
  assert [state_of(node, entry)["state"] for entry in entries] == ["sent", "recorded", "recorded"]
  assert any("ValueError" in line for line in node.lines) and svc.last_error is None and svc._backoff_until == 0.0


def test_the_default_fee_cap_is_finite_and_zero_is_the_explicit_way_to_switch_it_off():
  assert get_attestation_config(ServiceNode())["MAX_TX_COST_WEI"] == 10 ** 16
  assert get_attestation_config(ServiceNode(attestation={"MAX_TX_COST_WEI": 0}))["MAX_TX_COST_WEI"] == 0
  node, chain, svc = make()  # a fee that is far above a normal call: the default cap refuses it
  chain.base_fee = 10 ** 13
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.last_error["code"] == "over_cost_cap" and chain.sent == []
  row = state_of(node, entry)
  assert row["state"] == "stored" and row["reason"] == "over_cost_cap"  # the row says why
  assert svc.health()["last_error"]["code"] == "over_cost_cap"
  chain.base_fee = 10 ** 9
  svc.tick(2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0])
  row = state_of(node, entry)
  assert row["state"] == "sent" and row["reason"] is None


def test_the_l1_data_fee_counts_in_the_cap_and_in_the_funds_check_where_the_chain_has_an_oracle():
  node, chain, svc = make(chain=FakeChain(balance=10 ** 15))
  chain.l1_fee = 10 ** 16  # an OP-stack chain: the data fee alone is over the default cap
  add_entries(node, 1)
  svc.tick(2000.0)
  assert svc.last_error["code"] == "over_cost_cap" and chain.sent == []
  node, chain, svc = make(chain=FakeChain(balance=10 ** 15), attestation={"MAX_TX_COST_WEI": 0})  # no cap: the funds check still adds the L1 fee
  chain.l1_fee = 10 ** 15
  add_entries(node, 1)
  svc.tick(2000.0)
  assert svc.last_error["code"] == "insufficient_funds" and chain.sent == []
  chain.l1_fee = 10 ** 12
  svc.tick(2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0])
  assert len(chain.sent) == 1


def test_a_chain_with_a_base_fee_gets_eip_1559_fields_and_one_without_gets_a_gas_price():
  node, chain, svc = make()
  chain.base_fee = 10 ** 9
  add_entries(node, 1)
  svc.tick(2000.0)
  assert chain.raws[0][0] == 2 and chain.fees[0] >= 2 * 10 ** 9  # type 2: the max fee is twice the base fee plus the tip
  node, chain, svc = make()
  add_entries(node, 1)
  svc.tick(2000.0)
  assert chain.raws[0][0] >= 0xC0 and chain.fees[0] == 10 ** 9  # a legacy transaction at the node's gas price


@pytest.mark.parametrize("base_fee", (None, 10 ** 9))
def test_a_stuck_transaction_is_replaced_at_its_nonce_with_a_higher_fee_and_never_queued_behind_itself(base_fee):
  node, chain, svc = make()
  chain.base_fee = base_fee
  entry = add_entries(node, 1)[0]
  chain.drop = True
  svc.tick(2000.0)
  first_fee = chain.fees[0]
  svc.tick(2000.0 + chain_service.BACKOFF_SECONDS[0] + 1)  # past the wait: the same call again, same nonce, higher fee
  assert [nonce for nonce, _ in chain.sent] == [0, 0] and chain.fees[0] * 100 >= first_fee * 110
  assert len(chain.pending) == 1 and state_of(node, entry)["resends"] == 1
  assert chain.pending[0][0] == state_of(node, entry)["tx_hash"]
  chain.drop = False
  settle(svc, chain, 2300.0)
  assert state_of(node, entry)["state"] == "recorded" and chain.sent[-1][1] == chain.sent[0][1]


def test_a_row_that_used_all_its_resends_is_read_again_and_a_later_mined_hash_becomes_recorded():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.drop = True
  svc.tick(2000.0)
  now = 2000.0
  for wait in chain_service.BACKOFF_SECONDS:
    now += wait
    svc.tick(now)
  now += chain_service.BACKOFF_SECONDS[-1]
  svc.tick(now)
  assert state_of(node, entry)["state"] == "failed" and state_of(node, entry)["reason"] == "resends_exhausted"
  chain.drop = False
  chain.mine()  # the last transaction mines after all
  chain.finalize()
  svc.tick(now + chainref.LATE_CHECK_SECONDS / 2)  # not yet: the late read is slow
  assert state_of(node, entry)["state"] == "failed"
  svc.tick(now + chainref.LATE_CHECK_SECONDS)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["reason"] is None and row["chain_time"]
  node2, chain2, svc2 = make()  # a row that is still not on chain after the window leaves the open list
  entry2 = add_entries(node2, 1)[0]
  chain2.drop = True
  svc2.tick(2000.0)
  now = 2000.0
  for wait in chain_service.BACKOFF_SECONDS + (chain_service.BACKOFF_SECONDS[-1],):
    now += wait
    svc2.tick(now)
  svc2.tick(now + chainref.LATE_CHECK_WINDOW_SECONDS + 1)
  assert chainref.ChainRefs(node2, NAMESPACE).open_fields() == []


def test_an_outage_makes_the_node_wait_30_to_300_seconds_and_recovery_needs_no_restart():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.down = True
  svc.tick(2000.0)
  calls = len(chain.calls)
  svc.tick(2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0] - 1)
  assert len(chain.calls) == calls  # backed off: no call goes out
  svc.tick(2000.0 + chain_service.OUTAGE_BACKOFF_SECONDS[0])
  assert len(chain.calls) > calls and svc._backoff_until == 2030.0 + chain_service.OUTAGE_BACKOFF_SECONDS[1]  # grows
  for index in range(8):
    svc.tick(svc._backoff_until)
  assert chain_service.OUTAGE_BACKOFF_SECONDS[-1] == 300.0 and chain_service.TICK_BUDGET_SECONDS <= 10.0
  chain.down = False
  svc.tick(svc._backoff_until)
  assert state_of(node, entry)["state"] == "sent" and svc._backoff_n == 0  # no restart: the next tick after the wait sends


def test_a_configuration_fixed_later_is_read_at_the_next_tick_not_after_ten_minutes():
  node, chain, svc = make(attestation={"CHAIN_ID": 8453})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert svc.health()["state"] == "chain_id_mismatch"
  node.config_data["ATTESTATION"]["CHAIN_ID"] = 84532  # the owner fixes the setting
  svc.tick(2005.0)
  assert svc.health()["state"] == "ok" and state_of(node, entry)["state"] == "sent"


def test_the_gate_holds_the_lock_to_sign_only_and_gate_calls_of_one_node_wait_side_by_side():
  node, chain, svc = make()
  first, second = add_entries(node, 2)
  seen = {}

  def pause(seconds):
    got = svc._lock.acquire(blocking=False)  # the lock is free while the gate waits for its receipt
    seen.setdefault("free", got)
    if got:
      svc._lock.release()
    if "second" not in seen:
      seen["second"] = svc.record_now("audit_entry", second, timeout=120)  # another gate call, in the middle of the first
    chain.mine()

  svc._pause = pause
  result = svc.record_now("audit_entry", first, timeout=120)
  assert result["ok"] is True and seen["free"] is True and seen["second"]["ok"] is True
  assert sorted(nonce for nonce, _ in chain.sent) == [0, 1]  # two calls, two transactions, one nonce each


def test_the_gate_has_one_deadline_and_sends_its_one_signed_transaction_again_never_at_a_second_nonce():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.drop = True
  clock = [0.0]
  svc._mono = lambda: clock[0]

  def pause(seconds):
    clock[0] += 5.0
    chain.pending.clear()  # the node forgets the transaction: the gate sends the same bytes again

  svc._pause = pause
  result = svc.record_now("audit_entry", entry, timeout=120)
  assert result["ok"] is False and result["reason"] == "timeout" and clock[0] <= 125.0
  assert {nonce for nonce, _ in chain.sent} == {0} and len(set(chain.raws)) == 1 and len(chain.raws) > 1
  assert state_of(node, entry)["state"] == "sent" and state_of(node, entry)["resends"] == 0


def test_two_threads_that_ask_for_the_service_at_once_get_one_service(monkeypatch):
  import threading
  import time
  node = ServiceNode()
  original = chain_service.ChainService.__init__

  def slow(self, *args, **kwargs):
    time.sleep(0.05)
    original(self, *args, **kwargs)

  monkeypatch.setattr(chain_service.ChainService, "__init__", slow)
  found = []
  threads = [threading.Thread(target=lambda: found.append(chain_service.service(node))) for _ in range(6)]
  for thread in threads:
    thread.start()
  for thread in threads:
    thread.join()
  assert len({id(item) for item in found}) == 1


# --- the live-check defects (RM-313): provider limits, finality that goes back, known hashes, config, nonce races -----------------

def _run_until_recorded(svcs, chain, nodes_entries, start=3000.0, step=5.0, rounds=60):
  """Tick every service, mine and finalize, until every entry is recorded or `rounds` ran; returns the number of rounds."""
  for index in range(rounds):
    for svc in svcs:
      svc.tick(start + index * step)
    chain.mine()
    chain.finalize()
    if all(state_of(node, entry)["state"] == "recorded" for node, entries in nodes_entries for entry in entries):
      return index + 1
  return rounds


@pytest.mark.parametrize("error", ["413", "rpc"])
def test_f1_a_provider_that_caps_the_log_range_still_lets_every_row_reach_recorded_with_no_log_scan(error):
  chain = FakeChain()
  chain.log_cap, chain.log_error = 200, error
  node, chain, svc = make(chain=chain)
  entries = add_entries(node, 3)
  svc.tick(2000.0)
  chain.block += 12000  # the head runs far past the row's first block
  settle(svc, chain, 2010.0)
  settle(svc, chain, 2015.0)
  rows = [state_of(node, entry) for entry in entries]
  assert [row["state"] for row in rows] == ["recorded"] * 3 and all(row["tx_hash"] and row["block"] for row in rows)
  assert chain.count("eth_getLogs") == 0 and svc.last_error is None  # the receipt holds the event: no scan


def test_f1_the_log_search_halves_the_range_on_a_range_error_remembers_the_size_and_is_bounded():
  chain = FakeChain()
  chain.log_cap = 200
  node, chain, svc = make(chain=chain)
  entries = add_entries(node, 2)
  svc.tick(2000.0)
  first = [state_of(node, entry)["tx_hash"] for entry in entries]
  chain.mine()
  chain.hidden_receipts.update(first)  # only a log search can name the transaction now
  chain.block += 1000
  chain.finalize()
  svc.tick(2121.0)  # past the first wait: the hash is on chain, so the row is bound to the head and not sent again
  svc.tick(2125.0)
  rows = [state_of(node, entry) for entry in entries]
  assert [row["state"] for row in rows] == ["recorded"] * 2 and {row["tx_hash"] for row in rows} == set(first)
  memory = chain_events._LOG_RANGE[CONTRACT.lower()]
  assert memory["size"] <= 200 and memory["size"] > 1  # halved from 5000 to the first size the provider accepts, and kept
  assert chain.count("eth_getLogs") <= 2 * chain_events.EVENT_MAX_CALLS


def test_f1_a_provider_that_refuses_logs_entirely_still_lets_rows_reach_recorded_and_is_not_asked_again():
  chain = FakeChain()
  chain.log_cap, chain.log_error = 1, "refuse"
  node, chain, svc = make(chain=chain)
  entries = add_entries(node, 2)
  svc.tick(2000.0)
  chain.mine()
  chain.hidden_receipts.update(state_of(node, entry)["tx_hash"] for entry in entries)
  chain.finalize()
  svc.tick(2121.0)
  svc.tick(2125.0)
  rows = [state_of(node, entry) for entry in entries]
  assert [row["state"] for row in rows] == ["recorded"] * 2 and all(row["tx_hash"] is None and row["chain_time"] for row in rows)  # no link, no guess
  calls = chain.count("eth_getLogs")
  assert 0 < calls <= 14 and chain_events._LOG_RANGE[CONTRACT.lower()]["refused_until"] > 0
  assert svc.last_error is None


def test_f2_a_finalized_number_that_goes_back_and_a_backend_that_is_behind_never_clear_the_block_or_send_again():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  chain.mine()
  chain.finalize()
  chain.stale_reads = 1  # the `recordedAt` read lands on a backend that is behind
  svc.tick(2005.0)
  row = state_of(node, entry)
  assert row["state"] == "sent" and row["mined_block"] == chain.block  # kept
  chain.finalized_script = [chain.block - 50]  # the next `finalized` read goes backward
  svc.tick(2010.0)
  assert state_of(node, entry)["state"] == "recorded" and len(chain.sent) == 1
  assert chain.count("eth_sendRawTransaction") == 1


def test_f2_the_highest_finalized_block_seen_is_kept_per_instance():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  chain.mine()
  chain.finalize()
  chain.stale_reads = 3
  svc.tick(2004.0)  # the first read sees the real number
  for index in range(3):
    chain.finalized_script = [chain.block - 40]  # every read after the first goes backward
    svc.tick(2005.0 + index)
    assert state_of(node, entry)["mined_block"] == chain.block
  assert svc._fin_high["finalized"] == chain.block
  svc.tick(2020.0)
  assert state_of(node, entry)["state"] == "recorded" and chain.count("eth_sendRawTransaction") == 1


def test_f2_a_normal_wait_for_finality_of_45_minutes_is_not_delayed_not_failed_and_never_sends_again():
  from extensions.business.cybersec.red_mesh.services.audit_api import chain as audit_chain
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  chain.mine()  # mined at once, final only after 45 minutes
  for minute in range(1, 46):
    svc.tick(2000.0 + minute * 60)
    row = state_of(node, entry)
    assert row["state"] == "sent" and row["resends"] == 0 and svc.last_error is None
    assert audit_chain.status_of(node, svc.refs, False)["delayed"] is False
  assert len(chain.sent) == 1 and chain_service.BACKOFF_SECONDS[0] <= 3 * 120  # the resend wait counts from the broadcast, never from finality
  chain.finalize()
  svc.tick(2000.0 + 46 * 60)
  assert state_of(node, entry)["state"] == "recorded" and len(chain.sent) == 1


def test_f3_a_hash_the_contract_holds_is_not_sent_again_and_settles_with_the_chain_time_and_no_transaction_link():
  node, chain, svc = make()
  entries = add_entries(node, 3)
  known = bytes.fromhex(entries[1]["entry_hash"])
  chain.block = 120
  chain.records[known] = (110, int(T0 + 110))  # recorded by an earlier row, long since final
  chain.finalized = 120
  svc.tick(2000.0)
  assert chain.sent == [(0, [bytes.fromhex(entries[0]["entry_hash"]), bytes.fromhex(entries[2]["entry_hash"])])]  # the known one is dropped
  row = state_of(node, entries[1])
  assert row["state"] == "sent" and row["tx_hash"] is None
  svc.tick(2005.0)
  row = state_of(node, entries[1])
  assert row["state"] == "recorded" and row["chain_time"] == int(T0 + 110) and row["tx_hash"] is None and row["block"] is None
  assert chain.count("eth_sendRawTransaction") == 1


def test_f3_a_chunk_that_is_all_known_sends_nothing_and_the_gate_answers_ok_with_no_transaction():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.records[bytes.fromhex(entry["entry_hash"])] = (90, int(T0 + 90))
  svc.tick(2000.0)
  svc.tick(2005.0)
  assert chain.count("eth_sendRawTransaction") == 0 and state_of(node, entry)["state"] == "recorded"
  node2, chain2, svc2 = make()
  node2.now = 3000.0
  gate_entry = CstoreAuditStore(node2, NAMESPACE).append(body())
  chain2.records[bytes.fromhex(gate_entry["entry_hash"])] = (90, int(T0 + 90))
  answer = svc2.record_now("audit_entry", gate_entry, timeout=5)
  assert answer["ok"] is True and answer["tx_hash"] is None and chain2.count("eth_sendRawTransaction") == 0


def test_f4_the_audit_entry_chunk_is_the_contract_maximum_and_one_descriptor_field():
  assert chain_events.AUDIT_ENTRY.batch == chain_events.AUDIT_BATCH == chain_events.MAX_BATCH == 64
  node, chain, svc = make()
  add_entries(node, 70)
  svc.tick(2000.0)
  assert len(chain.sent[0][1]) == 64


_GOOD_CHECKSUM = to_checksum_address("0x" + "ab" * 20)
_BAD_CHECKSUM = _GOOD_CHECKSUM.replace("A", "a", 1) if "A" in _GOOD_CHECKSUM else _GOOD_CHECKSUM.replace("a", "A", 1)
_BAD_CONFIG = [({"FINALITY_TAG": "fast"}, "invalid_finality_tag"), ({"RECORD_LOG_ADDRESS": "0xnotanaddress"}, "invalid_record_log_address"),
               ({"RECORD_LOG_ADDRESS": _BAD_CHECKSUM}, "invalid_record_log_address"),
               ({"CHAIN_ID": "abc"}, "invalid_chain_id"), ({"CHAIN_ID": -5}, "invalid_chain_id"), ({"CHAIN_ID": 1.5}, "invalid_chain_id"),
               ({"RPC_URL": "ftp://x"}, "invalid_rpc_url"), ({"RPC_URL": "not a url"}, "invalid_rpc_url"),
               ({"MAX_TX_COST_WEI": -1}, "invalid_max_tx_cost"), ({"MAX_TX_COST_WEI": "x"}, "invalid_max_tx_cost"),
               ({"RECORD_LOG_DEPLOY_BLOCK": -1}, "invalid_deploy_block"), ({"TICK_SECONDS": 0}, "invalid_tick_seconds"),
               ({"RPC_TIMEOUT_SECONDS": "x"}, "invalid_rpc_timeout"), ({"EXPLORER_TX_URL": "https://explorer.example/tx/"}, "invalid_explorer_url"),
               ({"EXPLORER_TX_URL": "http://explorer.example/tx/{tx}"}, "invalid_explorer_url")]


@pytest.mark.parametrize("bad, code", _BAD_CONFIG)
def test_f5_a_set_key_that_is_wrong_is_a_named_error_in_health_nothing_is_sent_and_it_clears_without_a_restart(bad, code):
  node, chain, svc = make(attestation=bad)
  node.now = 1000.0
  entry = CstoreAuditStore(node, NAMESPACE).append(body())
  recording = get_attestation_config(node)["RECORDING"]
  if recording:  # the others switch recording off (nothing is queued): the error is still named
    assert svc.enqueue("audit_entry", entry)["state"] == "stored"
  node.now = 2000.0
  svc.tick_if_due()
  assert svc.health()["state"] == code and svc.last_error["code"] == code and chain.calls == [] and chain.sent == []
  assert svc.record_now("audit_entry", entry, timeout=1).get("ok") is not True
  node.config_data["ATTESTATION"] = {"CHAIN_ID": 84532, "RECORD_LOG_ADDRESS": CONTRACT, "PRIVATE_KEY": KEY}  # corrected, no restart
  node.now = 2100.0
  svc._slot = None
  svc.tick_if_due()
  assert svc.health()["state"] == "ok" and svc.last_error is None and svc.health()["configured"] is True
  if not recording:
    entry = CstoreAuditStore(node, NAMESPACE).append(body())
    assert svc.enqueue("audit_entry", entry)["state"] == "stored"
    node.now, svc._slot = 2200.0, None
    svc.tick_if_due()
  assert chain.sent


def test_f5_a_lowercase_contract_address_is_accepted_and_normalized_and_an_empty_rpc_url_means_the_node_default():
  node, chain, svc = make(attestation={"RECORD_LOG_ADDRESS": CONTRACT.lower()})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert get_attestation_config(node)["RECORD_LOG_ADDRESS"] == CONTRACT and svc.health()["contract"] == CONTRACT
  assert svc.health()["state"] == "ok" and state_of(node, entry)["state"] == "sent"
  assert get_attestation_config(ServiceNode(attestation={"RPC_URL": "  "}))["CONFIG_ERRORS"] == []
  assert get_attestation_config(ServiceNode(attestation={"CHAIN_ID": "84532"}))["CHAIN_ID"] == 84532  # a number in text is a number


def test_f5_no_endpoint_at_all_is_a_named_error_not_a_failing_call():
  node = ServiceNode()
  node._attestation_rpc_url = lambda: ""
  svc = chain_service.ChainService(node)  # no client: the URL comes from the config or the node
  add_entries(node, 1)
  svc.tick(2000.0)
  assert svc.health()["state"] == "rpc_url_missing"


@pytest.mark.parametrize("answer", ["nonce too low", "replacement transaction underpriced", "already known"])
def test_f6_a_nonce_class_answer_never_leaves_a_row_stuck_or_sends_without_bound(answer):
  node, chain, svc = make()
  entries = add_entries(node, 3)
  chain.send_errors = [chain_service.RpcError(-32000, answer)]
  rounds = _run_until_recorded([svc], chain, [(node, entries)], rounds=80)
  assert rounds < 80 and all(state_of(node, entry)["state"] == "recorded" for entry in entries)
  assert chain.count("eth_sendRawTransaction") <= 3  # the refused one, its retry, and at most one replacement
  assert max(state_of(node, entry)["resends"] for entry in entries) <= 1


def test_f6_two_instances_with_one_key_that_sign_the_same_nonce_in_the_same_instant_all_end_recorded():
  fields, chain = {}, FakeChain()
  nodes = [ServiceNode(f"node-{index}", fields) for index in (1, 2)]
  svcs = [chain_service.ChainService(node, client=chain) for node in nodes]
  groups = [(node, add_entries(node, 3, start=1000.0 + 10 * index)) for index, node in enumerate(nodes)]
  chain.nonce_barrier = threading.Barrier(2)
  threads = [threading.Thread(target=svc.tick, args=(2000.0,)) for svc in svcs]
  for thread in threads:
    thread.start()
  for thread in threads:
    thread.join(timeout=30)
  chain.nonce_barrier = None
  assert len(chain.sent) == 1 and [nonce for nonce, _ in chain.sent] == [0]  # one signed nonce 0 first; the other was refused as underpriced
  loser = [(node, entries) for node, entries in groups if all(state_of(node, entry)["state"] == "stored" for entry in entries)]
  assert len(loser) == 1 and all(state_of(loser[0][0], entry)["signed_tx"] is None for entry in loser[0][1])  # refused: nothing kept as sent
  rounds = _run_until_recorded(svcs, chain, groups, start=2005.0)
  assert rounds < 60 and all(state_of(node, entry)["state"] == "recorded" for node, entries in groups for entry in entries)
  assert sorted(nonce for nonce, _ in chain.sent) == [0, 1] and chain.count("eth_sendRawTransaction") == 3  # the refusal, and one transaction per node


class _Clock:
  """A fake monotonic clock: the fake chain moves it by what each RPC call 'takes'."""

  def __init__(self):
    self.t = 0.0

  def monotonic(self):
    return self.t

  def sleep(self, seconds):
    self.t += seconds

  def time(self):
    return self.t


def _slow(monkeypatch, chain, cost):
  """Every RPC call of `chain` costs `cost(method)` seconds of the fake clock, which `chain_service` reads."""
  clock = _Clock()
  monkeypatch.setattr(chain_service, "time", clock)
  inner = chain.request

  def request(method, params, timeout):
    clock.t += cost(method)
    return inner(method, params, timeout)
  chain.request = request
  return clock


def test_c1_a_full_chunk_on_a_slow_rpc_still_sends_every_tick_and_the_next_tick_goes_on_with_the_rest(monkeypatch):
  node, chain, svc = make()
  entries = add_entries(node, 70)
  _slow(monkeypatch, chain, lambda method: 0.15)  # 64 pre-send reads alone would take 9.6 s of the 10 s tick: the unchecked rows go out as they are
  svc.tick(2000.0)
  assert len(chain.sent) == 1 and chain.sent[0][1] == hashes_of(entries[:64])
  svc.tick(2005.0)
  assert len(chain.sent) == 2 and chain.sent[1][1] == hashes_of(entries[64:])  # no tick starts the same chunk over


def test_c5_a_confirmed_hash_is_recorded_without_a_link_when_the_proof_search_runs_out_of_budget(monkeypatch):
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  first = state_of(node, entry)["tx_hash"]
  chain.mine()
  chain.hidden_receipts.add(first)
  svc.tick(2121.0)  # the contract holds the hash at `latest`: the row keeps the head as its block
  chain.finalize()
  _slow(monkeypatch, chain, lambda method: 20.0 if method == "eth_getTransactionReceipt" else 0.0)  # the receipt read spends the tick, the log search is refused
  svc.tick(2130.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["chain_time"] and row["tx_hash"] is None
  chain.calls.clear()
  svc.tick(2140.0)
  assert chain.count("eth_call") == 0  # nothing is scanned again


def test_c2_a_tick_between_the_open_field_and_the_row_does_not_orphan_the_row_and_an_old_empty_field_is_dropped():
  node, chain, svc = make()
  node.now = 1000.0
  entry = CstoreAuditStore(node, NAMESPACE).append(body())
  refs, field = svc.refs, f"audit_entry:{entry['entry_hash']}"
  refs.add_open(field, 1000.0)  # the append hook has written the open field, the row is not there yet
  svc.tick(1001.0)  # a tick in between
  assert refs.open_fields() == [field]  # not dropped inside the grace
  refs.put(field, refs.new_row("audit_entry", entry["entry_hash"], chainref.entry_row_fields(entry), 1000.0))  # then the crash: no enqueue
  restarted = chain_service.ChainService(node, client=chain)
  restarted.tick(1100.0)
  assert state_of(node, entry)["state"] == "sent" and len(chain.sent) == 1
  refs.add_open("audit_entry:" + "e" * 64, 1000.0)  # a field whose row never comes
  restarted.tick(1100.0 + chainref.GRACE_SECONDS)
  assert "audit_entry:" + "e" * 64 in refs.open_fields()  # one miss is not enough: it may be a failed read
  restarted.tick(1110.0 + chainref.GRACE_SECONDS)
  assert "audit_entry:" + "e" * 64 not in refs.open_fields()  # two misses in a row


def test_f5_2_a_mined_row_waiting_for_finality_keeps_its_open_marker_through_one_failed_row_read():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  field = f"audit_entry:{entry['entry_hash']}"
  svc.tick(1010.0)
  chain.mine()  # mined, not final
  real, misses = node.chainstore_hget, [1]

  def flaky(**kwargs):
    if kwargs.get("key") == field and kwargs.get("hkey") == svc.refs.rows_key and misses:
      misses.pop()
      return None  # one transient miss, long after the marker was written
    return real(**kwargs)
  node.chainstore_hget = flaky
  svc.tick(1000.0 + 2 * chainref.GRACE_SECONDS)
  assert field in svc.refs.open_fields()
  node.chainstore_hget = real
  chain.finalize()
  svc.tick(1000.0 + 3 * chainref.GRACE_SECONDS)
  assert state_of(node, entry)["state"] == "recorded"


def test_d1_a_tick_with_rows_to_send_broadcasts_even_when_every_rpc_call_takes_600_ms(monkeypatch):
  node, chain, svc = make()
  entries = add_entries(node, 64)
  _slow(monkeypatch, chain, lambda method: 0.6)  # the pre-send reads alone would spend the 10 s tick
  svc.tick(2000.0)
  assert len(chain.sent) == 1 and chain.sent[0][1][0] == bytes.fromhex(entries[0]["entry_hash"])
  assert state_of(node, entries[0])["state"] == "sent"


def test_d1_a_replacement_when_the_check_budget_ends_still_carries_every_hash_of_the_transaction_it_replaces(monkeypatch):
  node, chain, svc = make()
  entries = add_entries(node, 30)
  svc.tick(2000.0)
  assert len(chain.sent) == 1
  chain.drop = True  # nothing mines; the rows have no receipt: they are due again after the first backoff
  _slow(monkeypatch, chain, lambda method: 0.6)
  svc.tick(2000.0 + chain_service.BACKOFF_SECONDS[0] + 1)
  resent = [hashes for _, hashes in chain.sent[1:]]
  assert len(resent) == 1 and resent[0] == hashes_of(entries)  # E5: the same nonce replaces the whole transaction; the unchecked rows go out with the checked ones


def test_d2_a_failed_second_write_of_a_retry_does_not_lose_the_row_from_the_open_list():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  refs, field = svc.refs, f"audit_entry:{entry['entry_hash']}"
  row = refs.get(field)
  refs.apply(field, row, {"state": "failed", "reason": "reverted"}, True)  # a failed row has left the open list
  assert field not in refs.open_fields()
  real = chainref.ChainRefs.apply

  def crash_on_stored(self, f, r, updates, done):
    if updates and updates.get("state") == "stored":
      raise chainref.AuditStoreError("write not confirmed")  # the process dies between the two writes
    return real(self, f, r, updates, done)
  chainref.ChainRefs.apply = crash_on_stored
  try:
    with pytest.raises(chainref.AuditStoreError):
      svc.requeue(field)
  finally:
    chainref.ChainRefs.apply = real
  assert field in svc.refs.open_fields()  # the marker was written first: the sweep still finds the row
  assert svc.requeue(field)["state"] == "stored"


def test_e1_a_retry_during_a_tick_is_not_undone_by_the_tick_dropping_the_open_marker(monkeypatch):
  import dataclasses
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  refs, field = svc.refs, f"audit_entry:{entry['entry_hash']}"
  refs.apply(field, refs.get(field), {"state": "failed", "reason": "reverted", "confirmed": True}, False)  # failed, still listed: the tick will drop it
  original, results = chain_events.EVENTS["audit_entry"], []
  threads = []

  def check(env, row, now, immediate=False):
    out = original.check(env, row, now, immediate)  # the tick has read the failed row and decided it is final
    worker = threading.Thread(target=lambda: results.append(svc.requeue(field)))
    worker.start()  # the retry arrives while the tick works from that snapshot
    worker.join(0.3)
    threads.append(worker)
    return out
  monkeypatch.setitem(chain_events.EVENTS, "audit_entry", dataclasses.replace(original, check=check))
  svc.tick(2000.0)
  threads[0].join(10)
  assert results and results[0]["state"] == "stored"
  assert state_of(node, entry)["state"] == "stored" and field in refs.open_fields()  # the retry's marker stands: the row is sent later


def test_e3_a_batch_over_the_cost_cap_is_halved_until_it_fits_and_one_hash_over_the_cap_stays_refused():
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 3 * 10 ** 14})
  chain.rpc_eth_estimateGas = lambda tx: hex(20000 + 10000 * ((len(tx["data"]) - 2) // 2 - 68) // 32)  # the gas grows with the hashes
  entries = add_entries(node, 64)
  svc.tick(2000.0)
  assert len(chain.sent) == 1 and 0 < len(chain.sent[0][1]) < 64 and chain.sent[0][1] == hashes_of(entries[:len(chain.sent[0][1])])
  sent = len(chain.sent[0][1])
  svc.tick(2005.0)  # the rest follows, oldest first
  assert chain.sent[1][1] == hashes_of(entries[sent:sent + len(chain.sent[1][1])])
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 10 ** 9})
  add_entries(node, 4)
  svc.tick(2000.0)
  assert chain.sent == [] and svc.last_error["code"] == "over_cost_cap"  # not even one hash fits: the existing refusal


def test_e6_an_existing_hash_lookup_that_returns_after_the_launch_deadline_does_not_admit_the_launch():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.records[bytes.fromhex(entry["entry_hash"])] = (90, int(T0 + 90))  # the chain holds the hash already: the gate sends nothing
  clock = [0.0]
  svc._mono = lambda: clock[0]
  inner = chain.request

  def request(method, params, timeout):
    if method == "eth_call":
      clock[0] += 15.0  # the lookup answers after the 10 s deadline
    return inner(method, params, timeout)
  chain.request = request
  result = svc.record_now("audit_entry", entry, timeout=10)
  assert result["ok"] is False and result["reason"] == "timeout" and chain.sent == []


def test_d5_a_confirmed_hash_is_recorded_without_a_link_when_the_receipt_lookup_raises():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  first = state_of(node, entry)["tx_hash"]
  chain.mine()
  svc.tick(2005.0)  # the receipt is read: the row keeps its block
  chain.finalize()
  chain.poisoned.add(first)  # from now on the optional receipt lookup raises, whatever the contract says
  svc.tick(2010.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["chain_time"] and row["tx_hash"] is None


def test_d6_a_rejected_resend_leaves_the_nonce_and_fee_of_the_row_as_the_last_accepted_broadcast_set_them():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  before = state_of(node, entry)
  assert before["nonce"] == 0
  chain.drop = True
  chain.pending.clear()  # another node's transaction took nonce 0 and was mined: ours is gone and the next nonce is 1
  chain.confirmed = 1
  chain.send_errors = [chain_service.RpcError(-32000, "replacement transaction underpriced")]  # and another node takes 1 first
  svc.tick(2000.0 + chain_service.BACKOFF_SECONDS[0] + 1)
  after = state_of(node, entry)
  assert chain.count("eth_sendRawTransaction") == 2 and after["nonce"] == before["nonce"] and after["fee"] == before["fee"]


def test_d7_a_receipt_that_arrives_after_the_launch_deadline_does_not_admit_the_launch():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  clock = [0.0]
  svc._mono = lambda: clock[0]

  def pause(seconds):
    clock[0] += 15.0  # the wait overruns the 10 s deadline, and the transaction is mined meanwhile
    chain.mine()

  svc._pause = pause
  result = svc.record_now("audit_entry", entry, timeout=10)
  assert result["ok"] is False and result["reason"] == "timeout"
  assert state_of(node, entry)["state"] in ("sent", "stored")  # the background tick records the hash later


def test_c_a_halving_cut_short_by_the_send_budget_is_not_started_again_from_the_full_batch():
  node, chain, svc = make()
  add_entries(node, 64)
  tried, real = [], svc._broadcast

  def broadcast(w3, cfg, refs, rows, event, chunk, now, **kwargs):
    tried.append(len(chunk))
    if len(chunk) > 1:
      if len(tried) == 2:
        raise chain_service._BudgetSpent()  # the slow RPC used the budget after the first halving
      raise registry.RegistryError("over_cost_cap", "x")
    return real(w3, cfg, refs, rows, event, chunk, now, **kwargs)
  svc._broadcast = broadcast
  svc.tick(2000.0)
  first = list(tried)
  svc.tick(2005.0)
  assert first[:2] == [64, 32] and tried[len(first)] <= 32  # the next tick starts at the last refused size, not at 64


def test_i_a_failing_l1_fee_read_counts_as_zero_and_the_send_goes_on():
  node, chain, svc = make(chain=FakeChain(balance=10 ** 15))
  chain.l1_fee = 1  # unrelated bytecode at the oracle address: it has code, the getL1Fee call fails

  def broken(tx, tag):
    if tx["to"].lower() == ORACLE:
      raise chain_service.RpcError(-32000, "execution reverted")
    return FakeChain.rpc_eth_call(chain, tx, tag)
  chain.rpc_eth_call = broken
  add_entries(node, 1)
  svc.tick(2000.0)
  assert len(chain.sent) == 1 and svc.last_error is None


def test_codex6_a_sent_row_of_another_chain_is_left_alone_after_a_chain_switch():
  """The row's `chain_id` names the chain of its transaction hash: after the configured chain changes, the row is neither sent again nor
  stamped with the new chain id (which would pair the old hash with the new chain)."""
  node, chain, svc = make(chain=FakeChain(chain_id=84532), attestation={"CHAIN_ID": 84532})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  before = state_of(node, entry)
  assert before["state"] == "sent" and before["chain_id"] == 84532
  node.config_data["ATTESTATION"]["CHAIN_ID"] = 8453
  chain.chain_id = 8453
  chain.send_errors = [chain_service.RpcError(-32000, "nonce too low")]  # the resend path that kept the old hash
  sends = chain.count("eth_sendRawTransaction")
  svc.tick(2000.0 + 100000)
  after = state_of(node, entry)
  assert chain.count("eth_sendRawTransaction") == sends
  assert (after["chain_id"], after["tx_hash"], after["signed_tx"]) == (84532, before["tx_hash"], before["signed_tx"])
