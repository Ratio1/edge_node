"""RM-313 Thin V2 WP-3: the chain service and its audit recorder (design 5, 14, 15), against a fake chain. No network, no real key."""
import hashlib
import json
import os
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
    return "0x6080" if address.lower() == CONTRACT.lower() else "0x"

  def rpc_eth_getTransactionCount(self, address, tag):
    return hex(self.confirmed + len(self.pending))

  def rpc_eth_estimateGas(self, tx):
    return hex(60000)

  def rpc_eth_getBlockByNumber(self, tag, full):
    if tag == "finalized" and not self.finalized_tag:
      from extensions.business.cybersec.red_mesh.services.chain_service import RpcError
      raise RpcError(-32602, "invalid block tag")
    return {"number": hex(self.finalized if tag in ("finalized", "safe") else self.block)}

  def rpc_eth_call(self, tx, tag):
    data = bytes.fromhex(tx["data"][2:])
    assert tx["to"].lower() == CONTRACT.lower() or tx["to"].lower() == ORACLE, "the oracle is read only on a chain that has it"
    if data[:4] == registry.keccak(b"sender()")[:4]:
      return "0x" + encode(["address"], [self.sender]).hex()
    assert data[:4] == registry.keccak(b"recordedAt(bytes32)")[:4]
    known = self.records.get(data[4:36])
    seen = known is not None and (known[0] <= self.finalized if tag in ("finalized", "safe") else known[0] <= self.block)
    return "0x" + encode(["uint64"], [known[1] if seen else 0]).hex()

  def rpc_eth_sendRawTransaction(self, raw_hex):
    if self.send_errors:
      raise self.send_errors.pop(0)
    if self.lose_request:
      self.lose_request = False
      raise TimeoutError(SECRET_URL)
    raw = bytes.fromhex(raw_hex[2:])
    fields = rlp.decode(raw)
    nonce, data = int.from_bytes(fields[0], "big"), fields[5]
    from extensions.business.cybersec.red_mesh.services.chain_service import RpcError
    if nonce < self.confirmed:
      raise RpcError(-32000, "nonce too low")
    if nonce in self.pending:
      raise RpcError(-32000, "replacement transaction underpriced")
    hashes = list(decode(["bytes32[]"], data[4:])[0])
    tx_hash = "0x" + registry.keccak(raw).hex()
    self.pending[nonce] = (tx_hash, hashes)
    self.sent.append((nonce, hashes))
    if self.lose_answer:
      self.lose_answer = False
      raise TimeoutError(SECRET_URL)
    return tx_hash

  def rpc_eth_getTransactionByHash(self, tx_hash):
    known = tx_hash in self.receipts or any(tx_hash == pending for pending, _ in self.pending.values())
    return {"hash": tx_hash} if known else None

  def rpc_eth_getTransactionReceipt(self, tx_hash):
    return None if tx_hash in self.hidden_receipts else self.receipts.get(tx_hash)

  def rpc_eth_getLogs(self, query):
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


def test_45_rows_go_out_as_20_20_5_in_three_ticks_oldest_first():
  node, chain, svc = make()
  entries = add_entries(node, 45)
  for index in range(3):
    svc.tick(2000.0 + index)
  assert [hashes for _, hashes in chain.sent] == [hashes_of(entries[:20]), hashes_of(entries[20:40]), hashes_of(entries[40:])]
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


def test_a_resent_hash_whose_second_transaction_emitted_no_event_settles_with_the_first_transaction():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  first = state_of(node, entry)["tx_hash"]
  chain.mine()
  chain.hidden_receipts.add(first)  # the RPC does not show the first receipt
  svc.tick(2121.0)  # past the first backoff: sent again
  assert state_of(node, entry)["resends"] == 1 and state_of(node, entry)["tx_hash"] != first
  chain.mine()  # the second transaction mines with no event: the contract knows the hash
  chain.finalize()
  svc.tick(2130.0)
  row = state_of(node, entry)
  assert row["state"] == "recorded" and row["tx_hash"] == first and row["block"] == chain.records[bytes.fromhex(entry["entry_hash"])][0]


def test_a_timeout_that_lost_the_tx_hash_still_settles_through_the_log_search():
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.lose_answer = True
  svc.tick(2000.0)
  row = state_of(node, entry)
  assert row["state"] == "stored" and row["tx_hash"] is None and row["first_sent_block"] == 100
  assert svc.last_error["code"] == "rpc_unavailable"
  settle(svc, chain, 2005.0)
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
  svc.tick(2005.0)  # the lookup finds it pending: sent with the signed hash, nothing signed again
  row = state_of(node, entry)
  assert row["state"] == "sent" and row["tx_hash"] == row["signed_tx"] and chain.count("eth_sendRawTransaction") == 1
  for index in range(3):
    svc.tick(2010.0 + index * 5)
  assert chain.count("eth_sendRawTransaction") == 1
  node, chain, svc = make()
  entry = add_entries(node, 1)[0]
  chain.lose_request = True  # the node never got it
  svc.tick(2000.0)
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
  assert {key: after[key] for key in before if key != "first_sent_block"} == {key: before[key] for key in before if key != "first_sent_block"}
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
  svc.tick(2005.0)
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
  assert state_of(node, entry)["state"] == "sent" and chain.count("eth_call") == 1  # `sender()` only
  node, chain, svc = make(attestation={"MAX_TX_COST_WEI": 0})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent"


def test_the_switch_needs_chain_id_contract_and_key_and_ignores_the_v1_proof_state():
  node, chain, svc = make(attestation={"PROOF": "disabled", "REGISTRY_ADDRESS": ""})
  entry = add_entries(node, 1)[0]
  svc.tick(2000.0)
  assert state_of(node, entry)["state"] == "sent"
  for missing in ({"CHAIN_ID": 0}, {"RECORD_LOG_ADDRESS": ""}, {"PRIVATE_KEY": ""}, {"RECORD_LOG_ADDRESS": "0xnotanaddress"}):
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
  assert chain_service.tick_if_due(plugin)["sent"] == 1
  chain.mine()
  chain.finalize()
  plugin.time = lambda: 2010.0
  assert chain_service.tick_if_due(plugin)["settled"] == 1
  assert chain_service.status(plugin, f"audit_entry:{entry['entry_hash']}")["state"] == "recorded"
  chain_service.close(plugin)
  assert plugin._chain_service is None


def test_the_checkpoint_switch_defaults_off_with_recording_on_and_an_off_switch_cuts_no_checkpoint():
  assert get_attestation_config(ServiceNode())["AUDIT_CHECKPOINTS"] is False  # recording on: R-1 option B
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
  assert (config["FINALITY_TAG"], config["CHAIN_ID"], config["MAX_TX_COST_WEI"], config["TICK_SECONDS"]) == ("safe", 0, 0, 5.0)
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
