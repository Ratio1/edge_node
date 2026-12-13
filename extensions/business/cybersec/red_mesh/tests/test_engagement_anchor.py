"""RM-105 phase 2: the engagement anchor record and its sweep. The chain is a fake `w3`; no call reaches a real
RPC and no transaction is sent. Keys are public test keys."""
import copy
import json
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from eth_abi import encode

from extensions.business.cybersec.red_mesh.services import engagement_anchor as ea
from extensions.business.cybersec.red_mesh.services import redmesh_registry as rr
from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
from extensions.business.cybersec.red_mesh.tenancy.engagement_anchors import validate_anchor_state
from extensions.business.cybersec.red_mesh.tenancy.ports import TenantStoreError

from .conftest import mock_plugin_modules
from .test_redmesh_registry import KEY, KEY_ADDRESS, REGISTRY, FakeEth, decoded_call, fake_block_hash, make_host, revert_with
from .test_tenant_engagement_plugin import TestTenantEngagementPlugin
from .test_tenant_engagements import TestTenantEngagements

T0 = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
OTHER_ADDRESS = "0x" + "99" * 20


class TransactionNotFound(Exception):
  pass


class Chain(FakeEth):
  """A fake chain. A broadcast transaction is mined at once, unless `hold` keeps it in the pool or `drop` loses it;
  `mine_held` mines the pool in order. A registry call whose key is already anchored mines as a revert."""

  def __init__(self, **kwargs):
    super().__init__(**kwargs)
    self.mined = {}              # tx hash text -> receipt
    self.known = set()           # tx hash texts the node still knows (pool or mined)
    self.held = []               # (hash text, function name, args) in the pool
    self.anchored = {}           # anchor key bytes -> block
    self.next_block = 50
    self.finalized = 1000        # number of the `finalized` block; None = the RPC has no such tag
    self.finalized_error = None  # an exception for any other failure of the finalized read
    self.block_number = 1000
    self.attestor = KEY_ADDRESS  # what the event names as the attestor
    self.event_registry = REGISTRY
    self.wrong_digest = False
    self.hold = False            # the pool keeps a broadcast transaction
    self.drop = False            # the next broadcast is accepted and then forgotten by the node
    self.lose_response = False   # the next broadcast is accepted, but the call raises
    self.hide_receipts = False   # the node serves no receipt, whatever was mined
    self.hide_logs = False       # the node serves no logs
    self.down = False
    self.before_call = None      # called before every `eth_call`
    self.on_send = None          # called before every broadcast

  def __getattribute__(self, name):
    if name in ("chain_id", "block_number", "gas_price") and object.__getattribute__(self, "down"):
      raise ConnectionError("rpc down")
    return object.__getattribute__(self, name)

  def wait_for_transaction_receipt(self, tx_hash, timeout=None):
    raise AssertionError("the anchor sweep never waits for a receipt")

  def send_raw_transaction(self, raw):
    if self.on_send:
      self.on_send()
    super().send_raw_transaction(raw)  # raises for `send_errors`
    tx_hash = rr.keccak(bytes(raw))  # the hash the sweep computed from the same signed bytes
    self.nonce += 1
    text = "0x" + tx_hash.hex()
    name, args = decoded_call(self.estimates[-1])
    if self.drop:
      self.drop = False
    elif self.hold:
      self.known.add(text)
      self.held.append((text, name, args))
    else:
      self.known.add(text)
      self._mine(text, name, args)
    if self.lose_response:
      self.lose_response = False
      raise ConnectionError("the response was lost")
    return tx_hash

  def mine_held(self):
    held, self.held = self.held, []
    for text, name, args in held:
      self._mine(text, name, args)

  def mine_external(self):
    """Another node's transaction anchors the last estimated call; the receipt is under a hash we never sent."""
    name, args = decoded_call(self.estimates[-1])
    text = "0x" + "ab" * 32
    self.known.add(text)
    self._mine(text, name, args)
    return text

  def _mine(self, text, name, args):
    block, self.next_block = self.next_block, self.next_block + 1
    key = rr.anchor_key(name, args[0], args[1])
    ok = self.status == 1 and key not in self.anchored
    receipt = {"status": 1 if ok else 0, "blockNumber": block, "blockHash": self.block_hash(block), "logs": []}
    if ok:
      message = dict(zip(("tenantIdHash", "engagementIdHash", "engagementHash"), args))
      if self.wrong_digest:
        message["engagementHash"] = b"\x01" * 32
      log = engagement_log(rr.EVENT_NAMES[name], message, attestor=self.attestor, address=self.event_registry,
                           tx_hash=bytes.fromhex(text[2:]), block=block)
      receipt["logs"] = [log]
      self.logs.append(log)
      self.anchored[key] = block
    self.mined[text] = receipt

  def get_transaction_receipt(self, tx_hash):
    if self.hide_receipts or tx_hash not in self.mined:
      raise TransactionNotFound(tx_hash)
    return self.mined[tx_hash]

  def get_transaction(self, tx_hash):
    if tx_hash not in self.known:
      raise TransactionNotFound(tx_hash)
    return {"hash": tx_hash}

  def call(self, tx):
    if self.before_call:
      callback, self.before_call = self.before_call, None
      callback()
    data = bytes.fromhex(tx["data"][2:])
    if data[:4] == rr.keccak(b"anchoredAt(bytes32)")[:4]:
      block = self.anchored.get(data[4:36])
      return encode(["uint64"], [1000 + block if block is not None else 0])
    return super().call(tx)

  def get_logs(self, query):
    return [] if self.hide_logs else super().get_logs(query)

  def get_block(self, number):
    if number == "finalized":
      if self.finalized_error is not None:
        raise self.finalized_error
      if self.finalized is None:
        raise ValueError({"code": -32602, "message": "the RPC does not know the finalized tag"})
      return {"number": self.finalized}
    return super().get_block(number)


def engagement_log(event_name, message, *, attestor, address, tx_hash, block):
  entry = next(e for e in rr.REGISTRY_ABI if e["type"] == "event" and e["name"] == event_name)
  plain = [i for i in entry["inputs"] if not i["indexed"]]
  extra = {"attestor": attestor, "occurredAt": 1234}
  data = encode([i["type"] for i in plain], [{**message, **extra}[i["name"]] for i in plain])
  return {"address": address, "transactionHash": tx_hash, "data": data, "blockNumber": block, "blockHash": fake_block_hash(block),
          "topics": [rr.event_topic(event_name), message["tenantIdHash"], message["engagementIdHash"]]}


def chain_host(chain=None, **attestation):
  chain = chain or Chain()
  host = make_host({"PRIVATE_KEY": KEY, "REGISTRY_ADDRESS": REGISTRY, "RETRIES": 2, **attestation},
                   w3=SimpleNamespace(eth=chain))
  host.time = lambda: 1000.0
  return host, chain


class FixtureClock(datetime):
  """`datetime` whose `now()` is the day before `T0`: the instant the fixtures stamp rows with."""

  @classmethod
  def now(cls, tz=None):
    return T0 - timedelta(days=1)


class AnchorCase(unittest.TestCase):
  def setUp(self):
    self.fx = TestTenantEngagements("setUp")
    self.fx.setUp()
    # The sweep ranks a row never visited by its `created_at`: the test clock stamps it, never the real one.
    patcher = patch("extensions.business.cybersec.red_mesh.tenancy.administration.datetime", FixtureClock)
    patcher.start()
    self.addCleanup(patcher.stop)
    self.store = self.fx.store
    self.host, self.chain = chain_host()
    self.tenant = self.fx.tenant
    self.engagement = self.fx.create()["data"]
    self.eid = self.engagement["engagementId"]

  def sweep(self, minutes=0, host=None):
    return ea.sweep(host or self.host, self.store, now=T0 + timedelta(minutes=minutes))

  def anchor(self, kind="engagement_anchor"):
    return self.store.get(kind, self.tenant, self.eid)

  def unchanged(self, row, before):
    """The row is as it was, apart from the visit stamp."""
    stamp = lambda value: {k: v for k, v in value.items() if k != "checked_at"}
    self.assertEqual(stamp(row), stamp(before))

  def dto(self, eid=None):
    rows = self.fx.service.list_engagements(self.fx.actor, self.tenant)["data"]["engagements"]
    return next(row for row in rows if row["engagementId"] == (eid or self.eid))


class TestAnchorLifecycle(AnchorCase):
  def test_pending_then_submitted_then_verified_with_a_transaction_hash(self):
    self.assertEqual(self.dto()["anchor"], {"status": "pending"})
    self.sweep()
    submitted = self.dto()["anchor"]
    self.assertEqual(submitted["status"], "submitted")
    self.assertRegex(submitted["txHash"], r"^0x[a-f0-9]{64}$")
    self.assertNotIn("verifiedAt", submitted)
    function, args = decoded_call(self.chain.estimates[-1])
    self.assertEqual(function, "anchorEngagement")
    self.assertEqual(args[0], rr.tenant_id_hash(self.tenant))
    self.assertEqual(args[2], bytes.fromhex(self.engagement["engagementHash"]))
    row = self.anchor()
    self.assertEqual((row["nonce"], row["submitted_at"], row["attempts"]), (7, T0.isoformat(), 1))
    self.sweep(minutes=2)
    verified = self.dto()["anchor"]
    self.assertEqual((verified["status"], verified["txHash"]), ("verified", submitted["txHash"]))
    self.assertEqual(verified["verifiedAt"], (T0 + timedelta(minutes=2)).isoformat())
    self.assertEqual(len(self.chain.sent), 1)
    stored = self.anchor()
    self.assertEqual((stored["registry"], stored["attester"], stored["chain_id"], stored["block"]),
                     (REGISTRY, KEY_ADDRESS, 84532, 50))

  def test_the_sweep_never_waits_for_a_receipt_inline(self):
    self.chain.hold = True  # the pool keeps the transaction; a wait would raise in the fake
    self.sweep()
    self.assertEqual(self.anchor()["status"], "submitted")
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "submitted")  # no receipt yet: the row waits, nothing is sent again
    self.assertEqual(len(self.chain.sent), 1)
    self.chain.mine_held()
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_the_salt_row_then_the_submitted_row_are_written_before_the_broadcast(self):
    writes, seen = [], []
    real_put = self.store.put
    def put(kind, *ids, record):
      writes.append(record["status"])
      return real_put(kind, *ids, record=record)
    self.chain.on_send = lambda: seen.append((list(writes), copy.deepcopy(self.anchor())))
    with patch.object(self.store, "put", side_effect=put):
      self.sweep()
    self.assertEqual(len(seen), 1)
    before, row = seen[0]
    self.assertEqual(before, ["pending", "submitted"])
    self.assertEqual((row["status"], row["attempts"], row["salt"]), ("submitted", 1, self.anchor()["salt"]))
    self.assertEqual(row["tx_hash"], self.anchor()["tx_hash"])  # the hash computed from the signed bytes

  def test_the_dto_never_carries_the_salt_or_the_attester(self):
    self.sweep()
    text = repr(self.dto()["anchor"])
    self.assertNotIn(self.anchor()["salt"], text)
    self.assertNotIn(KEY_ADDRESS, text)

  def test_an_unreachable_chain_keeps_the_anchor_pending_until_it_is_back(self):
    self.chain.down = True
    self.sweep()
    self.assertIsNone(self.anchor())
    self.assertEqual(self.dto()["anchor"], {"status": "pending"})
    self.chain.down = False
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_a_broadcast_that_fails_leaves_a_submitted_row_that_is_not_retried_in_the_sweep(self):
    self.chain.send_errors = [ConnectionError("down")]
    self.sweep()
    row = self.anchor()
    self.assertEqual((row["status"], row["attempts"]), ("submitted", 1))
    self.assertEqual(self.chain.sent, [])
    self.assertEqual(len(self.chain.estimates), 1)  # one signature, one broadcast attempt
    self.sweep(minutes=10)
    self.assertEqual(self.anchor()["tx_hash"], row["tx_hash"])  # the node may still learn it
    self.sweep(minutes=31)  # the node never knew it: back to pending, then sent again
    self.assertEqual((self.anchor()["status"], self.anchor()["reason"]), ("pending", "dropped"))
    self.sweep(minutes=32)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.assertEqual(self.anchor()["salt"], row["salt"])
    self.sweep(minutes=33)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_an_accepted_broadcast_whose_response_is_lost_is_read_back_and_never_sent_twice(self):
    self.chain.lose_response = True
    self.sweep()
    self.assertEqual((self.anchor()["status"], len(self.chain.sent)), ("submitted", 1))
    self.sweep(minutes=1)
    self.assertEqual((self.anchor()["status"], len(self.chain.sent)), ("verified", 1))

  def test_a_rejected_transaction_is_failed_with_the_contract_error(self):
    self.chain.estimate_error = revert_with("NotAttestor", KEY_ADDRESS)
    self.sweep()
    self.assertEqual((self.anchor()["status"], self.anchor()["reason"]), ("failed", "NotAttestor"))
    self.assertEqual(self.dto()["anchor"]["status"], "failed")

  def test_a_mined_revert_is_failed_with_its_hash_when_the_key_is_not_anchored(self):
    self.chain.status = 0
    self.sweep()
    self.assertEqual(self.anchor()["status"], "submitted")
    self.sweep(minutes=1)
    failed = self.anchor()
    self.assertEqual((failed["status"], failed["reason"]), ("failed", "reverted"))
    self.assertRegex(failed["tx_hash"], r"^0x[a-f0-9]{64}$")

  def test_a_revert_in_a_block_that_is_not_final_is_never_persisted_as_failed(self):
    self.chain.status = 0
    self.chain.finalized = 49  # the revert sits in block 50: a reorg may still replace it
    self.sweep()
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.chain.finalized = 50
    self.sweep(minutes=3)
    failed = self.anchor()
    self.assertEqual((failed["status"], failed["reason"], failed.get("final")), ("failed", "reverted", True))

  def test_a_revert_in_a_block_a_reorg_replaced_is_not_failed_even_below_the_finalized_height(self):
    # Codex gate 5 r1 finding 2: the receipt is from fork A, block 50 of the finalized fork B has another hash: not final, never `failed`
    self.chain.status = 0
    self.sweep()
    self.chain.reorged[50] = b"\x07" * 32
    self.sweep(minutes=1)
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "submitted")
    del self.chain.reorged[50]  # the canonical block is the receipt's again
    self.sweep(minutes=3)
    failed = self.anchor()
    self.assertEqual((failed["status"], failed["reason"], failed["final"], bool(failed["block_hash"])), ("failed", "reverted", True, True))

  def test_a_failed_row_write_sends_nothing_and_the_next_sweep_sends_once(self):
    real_put = self.store.put
    def put(kind, *ids, record):
      if record["status"] == "submitted":
        raise TenantStoreError("write lost")
      return real_put(kind, *ids, record=record)
    with patch.object(self.store, "put", side_effect=put):
      self.sweep()
    self.assertEqual((self.anchor()["status"], len(self.chain.sent)), ("pending", 0))
    self.sweep(minutes=1)
    self.assertEqual((self.anchor()["status"], len(self.chain.sent)), ("submitted", 1))
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_the_batch_counts_attempts_not_successes(self):
    host, chain = chain_host(ANCHOR_BATCH=1)
    chain.estimate_error = ConnectionError("down")  # an attempt that sends nothing still uses the batch
    other = self.fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"]
    ea.sweep(host, self.store, now=T0)
    rows = [self.store.get("engagement_anchor", self.tenant, eid) for eid in (self.eid, other)]
    self.assertEqual(sum(row is not None for row in rows), 1)

  def test_a_stuck_row_never_starves_the_others(self):
    host, chain = chain_host(ANCHOR_BATCH=1)
    chain.hold = True  # every transaction stays in the pool: no row can progress past `submitted`
    others = [self.fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"] for _ in range(2)]
    for minute in range(3):
      ea.sweep(host, self.store, now=T0 + timedelta(minutes=minute))
    for eid in (self.eid, *others):
      self.assertEqual(self.store.get("engagement_anchor", self.tenant, eid)["status"], "submitted", eid)
    self.assertEqual(len(chain.sent), 3)

  def test_the_budget_clock_starts_before_the_readiness_calls(self):
    clock = [0.0]
    real = self.host._attestation_ready
    def slow(*args, **kwargs):
      clock[0] += 20  # the readiness RPCs took longer than the budget
      return real(*args, **kwargs)
    self.host._attestation_ready = slow
    with patch.object(ea, "_monotonic", side_effect=lambda: clock[0]):
      ea.sweep(self.host, self.store, now=T0)
    self.assertEqual((self.chain.sent, self.anchor()), ([], None))

  def test_a_listing_that_used_the_whole_budget_skips_the_readiness_probe(self):
    clock = [0.0]
    real_list = self.store.list_all_engagements
    def slow_list():
      clock[0] += 20
      return real_list()
    self.host._attestation_ready = MagicMock(side_effect=AssertionError("the probe ran past the budget"))
    with patch.object(self.store, "list_all_engagements", side_effect=slow_list), \
         patch.object(ea, "_monotonic", side_effect=lambda: clock[0]):
      ea.sweep(self.host, self.store, now=T0)
    self.host._attestation_ready.assert_not_called()

  def test_the_sweeps_web3_gets_the_rpc_timeout_setting(self):
    host, chain = chain_host(ANCHOR_RPC_TIMEOUT=4)
    host._attestation_web3 = MagicMock(return_value=host.w3)
    ea.sweep(host, self.store, now=T0)
    calls = host._attestation_web3.call_args_list
    self.assertTrue(calls)
    self.assertTrue(all(call.kwargs.get("timeout") == 4.0 for call in calls), calls)  # the readiness probe too
    self.assertTrue(all(call.kwargs.get("retries") is False for call in calls), calls)  # reads and broadcast alike
    self.assertEqual(get_attestation_config(host)["ANCHOR_RPC_TIMEOUT"], 4.0)
    for bad in (0, "x", None):
      host.cfg_attestation = {"ANCHOR_RPC_TIMEOUT": bad}
      self.assertEqual(get_attestation_config(host)["ANCHOR_RPC_TIMEOUT"], 10.0, bad)

  def test_the_sweep_stops_at_its_time_budget(self):
    host, chain = chain_host(ANCHOR_BUDGET_SECONDS=10)
    other = self.fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"]
    clock = [0.0]
    chain.on_send = lambda: clock.__setitem__(0, clock[0] + 11)  # the first row takes longer than the budget
    with patch.object(ea, "_monotonic", side_effect=lambda: clock[0]):
      ea.sweep(host, self.store, now=T0)
    self.assertEqual(len(chain.sent), 1)
    chain.on_send = None
    ea.sweep(host, self.store, now=T0 + timedelta(minutes=1))
    self.assertIsNotNone(self.store.get("engagement_anchor", self.tenant, other))

  def test_a_row_stops_before_its_next_rpc_when_the_budget_runs_out(self):
    host, chain = chain_host(ANCHOR_BUDGET_SECONDS=10)
    clock = [0.0]
    real = chain.estimate_gas
    def slow(tx):
      clock[0] += 20  # the estimate took longer than the whole budget
      return real(tx)
    chain.estimate_gas = slow
    with patch.object(ea, "_monotonic", side_effect=lambda: clock[0]):
      ea.sweep(host, self.store, now=T0)
    self.assertEqual((chain.sent, self.anchor()["status"]), ([], "pending"))  # nothing signed, nothing sent

  def test_the_slow_reread_counts_against_the_batch(self):
    host, chain = chain_host(ANCHOR_BATCH=1)
    second = self.fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"]
    for minute in (0, 1, 2, 3):
      ea.sweep(host, self.store, now=T0 + timedelta(minutes=minute))
    states = {eid: self.store.get("engagement_anchor", self.tenant, eid)["status"] for eid in (self.eid, second)}
    self.assertEqual(set(states.values()), {"verified"})
    due = T0 + timedelta(hours=7)
    ea.sweep(host, self.store, now=due)
    checked = [self.store.get("engagement_anchor", self.tenant, eid).get("checked_at") for eid in (self.eid, second)]
    self.assertEqual(sum(value == due.isoformat() for value in checked), 1)

  def test_proof_disabled_submits_nothing_and_the_skip_is_logged_once(self):
    host, chain = chain_host(PROOF="disabled")
    ea.sweep(host, self.store, now=T0)
    ea.sweep(host, self.store, now=T0 + timedelta(minutes=1))
    self.assertEqual((chain.sent, self.anchor()), ([], None))
    self.assertEqual(len([line for line in host.logs if "skipped" in line]), 1)


class TestFairness(AnchorCase):
  def test_a_row_whose_writes_always_fail_still_goes_to_the_back(self):
    host, chain = chain_host(ANCHOR_BATCH=1)
    other = self.fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"]
    real_put = self.store.put
    def put(kind, *ids, record):
      if ids[1] == self.eid:
        raise TenantStoreError("this row cannot be written")
      return real_put(kind, *ids, record=record)
    with patch.object(self.store, "put", side_effect=put):
      for minute in range(2):
        ea.sweep(host, self.store, now=T0 + timedelta(minutes=minute))
    self.assertIsNone(self.anchor())
    self.assertEqual(self.store.get("engagement_anchor", self.tenant, other)["status"], "submitted")

  def test_a_transient_error_on_a_verified_row_does_not_postpone_its_reread(self):
    self.sweep()
    self.sweep(minutes=1)
    verified = copy.deepcopy(self.anchor())
    self.assertEqual(verified["status"], "verified")
    working = self.chain.get_transaction_receipt
    self.chain.get_transaction_receipt = MagicMock(side_effect=ConnectionError("down"))
    due = 6 * 60 + 2
    self.sweep(minutes=due)
    self.assertEqual(self.anchor(), verified)  # the stored stamp did not move
    self.chain.get_transaction_receipt = working
    self.sweep(minutes=due + 1)  # the next sweep reads it again, not six hours later
    self.assertEqual(self.anchor()["checked_at"], (T0 + timedelta(minutes=due + 1)).isoformat())


class TestCreatedAtFollowsTheTestClock(AnchorCase):
  def test_a_fixture_engagement_is_stamped_by_the_test_clock_not_the_real_one(self):
    self.assertEqual(self.store.get("engagement", self.tenant, self.eid)["created_at"], (T0 - timedelta(days=1)).isoformat())


class TestBudgetFloor(unittest.TestCase):
  def test_a_budget_below_the_per_rpc_floor_falls_back_to_the_default(self):
    from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
    for value in (0.5, 1.0):
      host, _ = chain_host(ANCHOR_BUDGET_SECONDS=value)
      self.assertEqual(get_attestation_config(host)["ANCHOR_BUDGET_SECONDS"], 10.0)
    host, _ = chain_host(ANCHOR_BUDGET_SECONDS=2.0)
    self.assertEqual(get_attestation_config(host)["ANCHOR_BUDGET_SECONDS"], 2.0)


class TestSweepAtTheBudgetFloor(AnchorCase):
  def test_a_sweep_at_the_smallest_budget_makes_its_first_rpc(self):
    from extensions.business.cybersec.red_mesh.services.config import get_attestation_config
    for value in (0.1, 0.5, 1.0, 1.5, 2.0):  # the smallest budget the config accepts
      host, chain = chain_host(ANCHOR_BUDGET_SECONDS=value)
      if get_attestation_config(host)["ANCHOR_BUDGET_SECONDS"] == value:
        break
    ea.sweep(host, self.store, now=T0)
    self.assertEqual(len(chain.estimates), 1)  # the engagement was submitted: an RPC ran within the budget


class TestColdReadiness(AnchorCase):
  def test_the_cold_registry_check_runs_under_the_budget(self):
    host, chain = chain_host(ANCHOR_BUDGET_SECONDS=10)
    clock = iter([0.0] + [9.1] * 50)  # 0.9 s left once the sweep has started
    code = MagicMock(wraps=chain.get_code)
    chain.get_code = code
    with patch.object(ea, "_monotonic", side_effect=lambda: next(clock)):
      summary = ea.sweep(host, self.store, now=T0)
    self.assertEqual(summary, {"read": 0, "submitted": 0})
    code.assert_not_called()
    self.assertIsNone(self.anchor())


class TestFairnessAcrossKinds(AnchorCase):
  def test_an_engagement_that_failed_once_is_retried_before_a_later_checkpoint(self):
    from .test_audit_checkpoint import AuditChain, Memory, append
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
    host, chain = chain_host(ANCHOR_BATCH=1, AUDIT_CHECKPOINT_ENTRIES=10)
    audit = CstoreAuditStore(Memory(), self.store.namespace)
    chain.estimate_error = ConnectionError("down")  # the engagement is visited first and the call fails once
    append(audit, 10)
    ea.sweep(host, self.store, now=T0, audit=audit)
    self.assertEqual(self.anchor()["status"], "pending")
    chain.estimate_error = None
    for sweep in range(1, 4):
      append(audit, 10)  # a fresh checkpoint each sweep; with batch 1 each could take the only slot
      ea.sweep(host, self.store, now=T0 + timedelta(minutes=sweep), audit=audit)
    self.assertIn(self.anchor()["status"], ("submitted", "verified"))


class TestSlowLookup(AnchorCase):
  def test_an_event_lookup_cut_short_by_the_budget_resumes_over_later_sweeps(self):
    host, chain = chain_host(ANCHOR_BUDGET_SECONDS=10)
    chain.drop = True
    ea.sweep(host, self.store, now=T0)  # sent and forgotten by the node
    chain.mine_external()  # another transaction anchored the key at block 50 of 1000
    clock = [0.0]
    real, reads = chain.get_block, []
    def slow(number):
      if number != "finalized":
        clock[0] += 4  # every block read takes four seconds: three reads per sweep
        reads.append(number)
      return real(number)
    chain.get_block = slow
    stored = self.store.get("engagement_anchor", self.tenant, self.eid)
    sweeps = 0
    with patch.object(ea, "_monotonic", side_effect=lambda: clock[0]):
      while self.store.get("engagement_anchor", self.tenant, self.eid)["tx_hash"] == stored["tx_hash"] and sweeps < 10:
        clock[0] = 0.0
        ea.sweep(host, self.store, now=T0 + timedelta(minutes=31 + sweeps))
        sweeps += 1
    self.assertGreaterEqual(sweeps, 3)
    self.assertLess(sweeps, 10)
    self.assertEqual(self.anchor()["tx_hash"], "0x" + "ab" * 32)  # adopted
    self.assertLess(len(reads), 20)  # about one bisection, not one per sweep
    self.assertEqual(host.__dict__["_engagement_anchor_searches"], {})  # the saved range is gone once it is found

  def test_a_budget_that_ends_right_after_the_candidate_block_read_resumes_at_the_logs(self):
    self.chain.drop = True
    self.sweep()
    replacement = self.chain.mine_external()
    real_logs, reads = self.chain.get_logs, []
    cut = {"once": True}
    def logs(query):
      if cut.pop("once", False):
        raise ea._BudgetSpent()  # the budget ran out after the block was identified, before the logs
      return real_logs(query)
    real_block = self.chain.get_block
    def block(number):
      reads.append(number)
      return real_block(number)
    self.chain.get_logs, self.chain.get_block = logs, block
    self.sweep(minutes=31)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.assertNotEqual(self.anchor().get("tx_hash"), replacement)  # not adopted yet
    saved = next(iter(self.host.__dict__["_engagement_anchor_searches"].values()))
    self.assertEqual(saved["block"], 50)
    reads.clear()
    self.sweep(minutes=32)
    self.assertEqual(self.anchor()["tx_hash"], replacement)
    self.assertNotIn(50, reads)  # the candidate block was not read again
    self.assertEqual(self.host.__dict__["_engagement_anchor_searches"], {})

  def test_a_new_search_does_not_keep_the_candidate_block_of_an_older_one(self):
    self.chain.drop = True
    self.sweep()
    replacement = self.chain.mine_external()
    real_logs = self.chain.get_logs
    cut = {"once": True}
    def logs(query):
      if cut.pop("once", False):
        raise ea._BudgetSpent()
      return real_logs(query)
    self.chain.get_logs = logs
    self.sweep(minutes=31)  # the search stops with block 50 saved
    saved = next(iter(self.host.__dict__["_engagement_anchor_searches"].values()))
    saved.update(anchored=saved["anchored"] - 1, block=40)  # an older search, for a reorged anchor at block 40
    real_block, reads = self.chain.get_block, []
    def block(number):
      reads.append(number)
      if len(reads) > 1:
        raise ea._BudgetSpent()  # the new search is cut short after one read
      return real_block(number)
    self.chain.get_block = block
    self.sweep(minutes=32)
    self.assertNotIn("block", saved)  # the old candidate block does not survive into the new search
    self.chain.get_block = real_block
    self.sweep(minutes=33)
    self.assertEqual(self.anchor()["tx_hash"], replacement)

  def test_a_saved_range_is_cleared_when_the_key_reads_as_not_anchored(self):
    progress = {"anchored": 1050, "start": 0, "low": 10, "high": 90, "block": 50}
    found = rr.find_anchor_event(SimpleNamespace(eth=Chain()), REGISTRY, "anchorEngagement", b"s" * 32, b"i" * 32,
                                 {}, progress=progress)
    self.assertEqual((found, progress), (None, {}))

  def test_memory_of_rows_a_full_listing_no_longer_names_is_forgotten(self):
    gone = ("tn_gone", "en_gone")
    searches = self.host.__dict__.setdefault("_engagement_anchor_searches", {})
    visits = self.host.__dict__.setdefault("_engagement_anchor_visits", {})
    searches[("anchorEngagement", *gone)] = {"anchored": 1050, "start": 0, "low": 1, "high": 9}
    visits[("engagement_anchor", *gone)] = 99
    self.sweep()
    self.assertNotIn(("anchorEngagement", *gone), searches)
    self.assertNotIn(("engagement_anchor", *gone), visits)
    self.assertIn(("engagement_anchor", self.tenant, self.eid), visits)  # the live row's stays
    # A listing with an unreadable row is not a full one: nothing is forgotten.
    searches[("anchorEngagement", *gone)] = {"low": 1}
    with patch.object(self.store, "list_all_engagements", return_value=([], [("x",)])):
      self.sweep(minutes=1)
    self.assertIn(("anchorEngagement", *gone), searches)

  def test_the_saved_range_is_dropped_when_the_search_fails(self):
    progress = {}
    chain = Chain()
    chain.anchored[b"x" * 32] = 50
    with patch.object(rr, "_call", return_value=[1050]), patch.object(rr, "anchor_key", return_value=b"x" * 32), \
         self.assertRaises(rr.RegistryError):
      rr.find_anchor_event(SimpleNamespace(eth=chain), REGISTRY, "anchorEngagement", b"s" * 32, b"i" * 32, {},
                           from_block=2000, progress=progress)  # the start block is above the head
    self.assertEqual(progress, {})


class TestVisitKey(AnchorCase):
  def test_two_tenants_with_one_engagement_id_do_not_share_a_visit_stamp(self):
    chain = SimpleNamespace(visits={})
    for tenant in ("tn_a", "tn_b"):
      ea._Chain.visit(chain, ea.ANCHOR_KIND, {"tenant_id": tenant, "engagement_id": "en_same"})
    self.assertEqual(sorted(chain.visits.values()), [1, 2])
    self.assertEqual(len(chain.visits), 2)


class TestRejection(AnchorCase):
  def compete_during_estimate(self, hide_logs=False):
    """The estimate reverts `NotAttestor`, while a competing transaction anchors the same key."""
    chain = self.chain
    def estimate(tx):
      chain.estimates.append(dict(tx))
      chain.replacement = chain.mine_external()
      chain.hide_logs = hide_logs
      raise revert_with("NotAttestor", KEY_ADDRESS)
    chain.estimate_gas = estimate

  def test_a_rejection_for_a_key_anchored_meanwhile_is_adopted_not_failed(self):
    self.compete_during_estimate()
    self.sweep()
    row = self.anchor()
    self.assertEqual((row["status"], row["tx_hash"]), ("submitted", self.chain.replacement))
    self.assertNotIn("nonce", row)

  def test_a_rejection_for_a_key_anchored_meanwhile_without_a_readable_event_waits(self):
    self.compete_during_estimate(hide_logs=True)
    self.sweep()
    self.assertEqual((self.anchor()["status"], self.chain.sent), ("pending", []))

  def test_a_rejection_for_a_key_nobody_anchored_is_failed(self):
    self.chain.estimate_error = revert_with("NotAttestor", KEY_ADDRESS)
    self.sweep()
    self.assertEqual((self.anchor()["status"], self.anchor()["reason"]), ("failed", "NotAttestor"))


class TestMultiNode(AnchorCase):
  def raw(self):
    return {k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")}

  def as_pending(self, row):
    return {k: v for k, v in row.items() if k not in ("tx_hash", "nonce", "submitted_at")} | {
      "status": "pending", "attempts": 0}

  def test_a_row_another_node_already_submitted_is_not_sent_again(self):
    self.chain.estimate_error = ConnectionError("down")
    self.sweep()  # nothing is signed: leaves the pending row with its salt
    self.chain.estimate_error = None
    pending = self.raw()
    self.assertEqual(pending["status"], "pending")
    submitted = {**pending, "status": "submitted", "attempts": 1, "tx_hash": "0x" + "cd" * 32, "nonce": 3,
                 "submitted_at": T0.isoformat()}
    # Node B reads the registry (nothing mined yet); meanwhile node A's `submitted` row lands.
    self.chain.before_call = lambda: self.store.put("engagement_anchor", self.tenant, self.eid, record=submitted)
    self.sweep(minutes=1)
    self.assertEqual(self.chain.sent, [])
    self.assertEqual(self.anchor()["tx_hash"], "0x" + "cd" * 32)

  def test_a_stale_listing_never_downgrades_another_nodes_submitted_row(self):
    self.sweep()
    before = copy.deepcopy(self.anchor())
    self.assertEqual(before["status"], "submitted")
    with patch.object(self.store, "list_engagement_anchors", return_value={}):  # this node's snapshot has no row
      self.sweep(minutes=1)
    self.assertEqual(self.anchor(), before)
    self.assertEqual(len(self.chain.sent), 1)

  def test_two_sweepers_on_one_store_adopt_one_transaction_and_record_no_failure(self):
    self.chain.hold = True
    self.sweep()  # node A broadcasts and writes `submitted`
    first = self.raw()
    # Node B never saw A's write: its row is still pending when it reads the registry (nothing mined yet).
    self.store.put("engagement_anchor", self.tenant, self.eid, record=self.as_pending(first))
    self.sweep(minutes=1)
    self.assertEqual(len(self.chain.sent), 2)
    self.chain.hold = False
    self.chain.mine_held()  # the first mines; the second reverts because the key is anchored
    statuses = []
    for minute in (2, 3, 4):
      self.sweep(minutes=minute)
      statuses.append(self.anchor()["status"])
    self.assertNotIn("failed", statuses)
    self.assertEqual(statuses[-1], "verified")
    self.assertEqual(self.anchor()["tx_hash"], first["tx_hash"])
    self.assertNotIn("nonce", self.anchor())  # the adopted transaction's nonce was never read


class TestDroppedTransaction(AnchorCase):
  def test_a_lost_transaction_returns_the_row_to_pending_and_is_sent_again(self):
    self.chain.drop = True
    self.sweep()
    lost = self.anchor()
    self.assertEqual(lost["status"], "submitted")
    self.sweep(minutes=10)  # inside ANCHOR_DROP_SECONDS (1800): wait
    self.assertEqual(self.anchor()["tx_hash"], lost["tx_hash"])
    self.sweep(minutes=31)
    row = self.anchor()
    self.assertEqual((row["status"], row["attempts"], row["reason"]), ("pending", 2, "dropped"))
    self.assertNotIn("tx_hash", row)
    self.sweep(minutes=32)
    self.assertEqual((self.anchor()["status"], self.anchor()["attempts"]), ("submitted", 3))
    self.sweep(minutes=33)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_a_transaction_the_node_still_knows_is_not_given_up(self):
    self.chain.hold = True
    self.sweep()
    self.sweep(minutes=31)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.assertEqual(len(self.chain.sent), 1)

  def test_a_key_anchored_by_another_transaction_is_adopted(self):
    self.chain.drop = True
    self.sweep()
    replacement = self.chain.mine_external()
    self.sweep(minutes=31)
    row = self.anchor()
    self.assertEqual((row["status"], row["tx_hash"]), ("submitted", replacement))
    self.assertNotIn("nonce", row)  # our transaction's nonce is not the adopted one's
    self.sweep(minutes=32)
    self.assertEqual(self.anchor()["status"], "verified")
    self.assertEqual(len(self.chain.sent), 1)


  def test_an_event_with_no_receipt_is_kept_and_never_persisted_as_receipt_unavailable(self):
    # Codex gate 5 r1 finding 4: `receipt_unavailable` is no terminal state, whatever the finalized height says
    self.sweep()
    submitted = self.anchor()
    self.chain.hide_receipts = True  # the registry holds the event, the node serves no receipt
    self.sweep(minutes=31)
    self.assertEqual(self.anchor()["submitted_at"], submitted["submitted_at"])  # the drop clock is not reset
    self.assertEqual(self.anchor()["status"], "submitted")
    for finalized in (1000, 10):
      self.chain.finalized = finalized
      self.sweep(minutes=61 + finalized)
      self.assertEqual((self.anchor()["status"], self.anchor().get("reason")), ("submitted", None))
      self.assertEqual(self.anchor()["submitted_at"], submitted["submitted_at"])

  def test_an_anchored_key_without_a_readable_event_is_never_failed_or_resent(self):
    self.chain.drop = True
    self.sweep()
    self.chain.mine_external()
    self.chain.hide_logs = True
    self.sweep(minutes=31)
    row = self.anchor()
    self.assertEqual((row["status"], row["reason"]), ("submitted", "event_pending"))
    self.chain.hide_logs = False
    self.sweep(minutes=32)
    self.assertEqual(self.anchor()["status"], "submitted")
    self.assertNotIn("reason", self.anchor())
    self.assertEqual(len(self.chain.sent), 1)

  def test_a_new_anchor_for_a_key_with_no_readable_event_is_not_sent(self):
    self.chain.anchored[rr.anchor_key("anchorEngagement", rr.tenant_id_hash(self.tenant),
                                       rr.engagement_id_hash(self.eid, bytes.fromhex(
                                         self.derived_salt())))] = 50
    self.chain.hide_logs = True
    self.sweep()
    self.assertEqual((self.chain.sent, self.anchor()["status"]), ([], "pending"))

  def derived_salt(self):
    return rr.derive_salt(KEY, "engagement-id", f"{self.tenant}/{self.eid}").hex()


class TestReceiptReadBack(AnchorCase):
  def read_back(self, **chain_changes):
    for name, value in chain_changes.items():
      setattr(self.chain, name, value)
    self.sweep()
    self.sweep(minutes=1)
    return self.anchor()

  def test_a_receipt_from_the_wrong_attester_is_mismatched(self):
    row = self.read_back(attestor=OTHER_ADDRESS)
    self.assertEqual(row["status"], "mismatched")
    self.assertIn("attester", row["reason"])
    self.assertNotIn("verifiedAt", self.dto()["anchor"])

  def test_a_receipt_with_an_attester_other_than_the_recorded_one_is_mismatched(self):
    self.sweep()
    self.store.put("engagement_anchor", self.tenant, self.eid, record={
      **{k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")},
      "attester": OTHER_ADDRESS})
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "mismatched")
    self.assertIn("attester", self.anchor()["reason"])

  def test_a_receipt_from_another_registry_is_mismatched(self):
    row = self.read_back(event_registry="0x" + "cd" * 20)
    self.assertEqual(row["status"], "mismatched")
    self.assertIn("event", row["reason"])

  def test_a_receipt_with_another_digest_is_mismatched(self):
    row = self.read_back(wrong_digest=True)
    self.assertEqual(row["status"], "mismatched")
    self.assertIn("event", row["reason"])  # `receipt_event` finds no event that equals the committed values
    self.assertRegex(row["tx_hash"], r"^0x[a-f0-9]{64}$")

  def test_a_row_recorded_for_another_chain_is_mismatched(self):
    self.sweep()
    self.store.put("engagement_anchor", self.tenant, self.eid, record={
      **{k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")},
      "chain_id": 1})
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "mismatched")
    self.assertIn("chain", self.anchor()["reason"])

  def test_a_node_on_the_wrong_chain_judges_no_row(self):
    self.sweep()
    before = copy.deepcopy(self.anchor())
    fresh, chain = chain_host(chain=Chain(chain_id=1))  # a new node: no primed readiness cache
    ea.sweep(fresh, self.store, now=T0 + timedelta(minutes=1))
    self.assertEqual(self.anchor(), before)
    self.chain.chain_id = 1  # and a primed node whose RPC switched chains
    self.sweep(minutes=2)
    self.assertEqual(self.anchor(), before)

  def test_a_receipt_below_the_finalized_block_only_is_verified(self):
    self.chain.finalized = 49
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "submitted")  # block 50 is not finalized yet
    self.chain.finalized = 50
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_a_finalized_tag_the_rpc_does_not_know_is_never_terminal(self):
    # RM-308: no confirmations-depth fallback (Base Sepolia supports the tag); any error reading it leaves the row as it is
    self.chain.block_number = 5000
    self.sweep()
    before = copy.deepcopy(self.anchor())
    for error in (RuntimeError("internal error"), ValueError({"code": -32602, "message": "x"}), ValueError({"code": -32601, "message": "x"}),
                  type("BlockNotFound", (Exception,), {})("finalized")):
      self.chain.finalized_error = error
      self.sweep(minutes=1)
      self.unchanged(self.anchor(), before)
    self.chain.finalized_error = None
    self.sweep(minutes=2)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_every_verified_write_records_the_final_proof(self):
    self.sweep()
    self.sweep(minutes=1)
    first = self.anchor()
    self.assertEqual((first["status"], first["final"]), ("verified", True))
    self.assertEqual(first["block_hash"], self.chain.block_hash(first["block"]).hex())  # the canonical hash of the receipt's block, not any hash
    self.sweep(minutes=60 * 24)  # the slow re-read writes `verified` again
    again = self.anchor()
    self.assertEqual((again["status"], again["final"], again["block_hash"]), ("verified", True, first["block_hash"]))
    self.assertNotEqual(again["checked_at"], first["checked_at"])

  def test_a_stored_final_flag_must_be_a_boolean_with_a_hash_shaped_block_hash(self):
    self.sweep()
    self.sweep(minutes=1)
    row = {k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")}
    validate_anchor_state(row, "bad")
    for change in ({"final": "false"}, {"final": 1}, {"block_hash": 5}, {"block_hash": "0xabc"}):
      with self.assertRaises(ValueError, msg=str(change)):
        validate_anchor_state({**row, **change}, "bad")

  def test_a_verified_anchor_is_reread_slowly_and_a_lost_receipt_changes_nothing(self):
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "verified")
    self.chain.mined.clear()
    self.sweep(minutes=60)  # inside the six-hour re-read interval: not read
    self.assertEqual(self.anchor()["status"], "verified")
    self.sweep(minutes=6 * 60 + 2)
    self.assertEqual(self.anchor()["status"], "verified")  # `confirmation_lost` is never persisted: an unserved receipt is no final fact

  def test_a_verified_anchor_whose_receipt_is_still_indexing_is_left_unchanged(self):
    # Codex gate 3 r2 C6: an indexing node has not answered "no such transaction"; nothing is lost
    class TransactionIndexingInProgress(Exception):
      pass
    self.sweep()
    self.sweep(minutes=1)
    before = self.anchor()
    with patch.object(self.chain, "get_transaction_receipt", side_effect=TransactionIndexingInProgress("0x")):
      self.sweep(minutes=6 * 60 + 2)
    self.assertEqual(self.anchor(), before)

  def test_a_submitted_anchor_whose_receipt_is_still_indexing_keeps_its_status_and_transaction(self):
    # Codex gate 3 r3 I8: only the visit stamp (`checked_at`, the fairness rank) moves; nothing is decided
    class TransactionIndexingInProgress(Exception):
      pass
    self.sweep()
    before = self.anchor()
    self.assertEqual(before["status"], "submitted")
    with patch.object(self.chain, "get_transaction_receipt", side_effect=TransactionIndexingInProgress("0x")):
      self.sweep(minutes=1)
    keep = ("status", "tx_hash", "submitted_at", "block", "reason")
    self.assertEqual({key: self.anchor().get(key) for key in keep}, {key: before.get(key) for key in keep})

  def test_chain_lookup_is_a_tri_state_and_only_an_answer_of_no_is_a_mismatch(self):
    class TransactionNotFound(Exception):
      pass
    class TransactionIndexingInProgress(Exception):
      pass
    def reading(error):
      def read(tx_hash):
        if error:
          raise error("0x")
        return {"hash": tx_hash}
      return read
    self.assertEqual(ea.chain_lookup(reading(None), "0x1"), ("proven_match", {"hash": "0x1"}))
    self.assertEqual(ea.chain_lookup(reading(TransactionNotFound), "0x1"), ("proven_mismatch", None))
    self.assertEqual(ea.chain_lookup(reading(TransactionIndexingInProgress), "0x1"), ("unavailable", None))
    with self.assertRaises(TimeoutError):
      ea.chain_lookup(reading(TimeoutError), "0x1")  # an RPC error or timeout is the caller's to keep the row on

  def test_a_verified_anchor_that_no_longer_meets_finality_is_left_as_it_is(self):
    self.sweep()
    self.sweep(minutes=1)
    self.chain.finalized = 10
    self.sweep(minutes=6 * 60 + 2)
    self.assertEqual(self.anchor()["status"], "verified")
    self.chain.finalized = 1000
    self.chain.reorged[self.anchor()["block"]] = b"\x07" * 32  # finalized again, but on another fork: still not final
    self.sweep(minutes=12 * 60 + 4)
    self.assertEqual(self.anchor()["status"], "verified")

  def test_a_verified_anchor_whose_receipt_is_final_in_another_block_is_block_changed(self):
    self.sweep()
    self.sweep(minutes=1)
    self.store.put("engagement_anchor", self.tenant, self.eid, record={
      **{k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")}, "block": 7})
    self.sweep(minutes=6 * 60 + 2)
    row = self.anchor()
    self.assertEqual((row["status"], row["reason"], row["final"], bool(row["block_hash"])), ("mismatched", "block_changed", True, True))

  def test_a_verified_anchor_that_still_reads_true_stays_verified(self):
    self.sweep()
    self.sweep(minutes=1)
    self.sweep(minutes=6 * 60 + 2)
    self.assertEqual(self.anchor()["status"], "verified")
    self.assertEqual(self.anchor()["checked_at"], (T0 + timedelta(minutes=6 * 60 + 2)).isoformat())

  def test_an_rpc_error_while_reading_back_changes_nothing(self):
    self.sweep()
    before = copy.deepcopy(self.anchor())
    self.chain.get_transaction_receipt = MagicMock(side_effect=ConnectionError("down"))
    self.sweep(minutes=1)
    self.unchanged(self.anchor(), before)


class TestResubmit(AnchorCase):
  def failed(self):
    self.chain.estimate_error = revert_with("NotAttestor", KEY_ADDRESS)
    self.sweep()
    self.chain.estimate_error = None
    self.assertEqual(self.anchor()["status"], "failed")

  def test_only_a_full_portfolio_super_tenant_admin_resubmits_and_the_sweep_sends_again(self):
    self.failed()
    refused = self.fx.service.resubmit_engagement_anchor({"account_id": "initial"}, self.tenant, self.eid)
    self.assertEqual((refused["success"], refused["status_code"]), (False, 403))
    self.assertNotIn("resubmit_requested_at", self.anchor())
    done = self.fx.service.resubmit_engagement_anchor(self.fx.actor, self.tenant, self.eid)
    self.assertTrue(done["success"], done)
    self.assertEqual(self.anchor()["status"], "failed")  # the sweep sends, the request does not
    self.assertEqual(len(self.chain.sent), 0)
    self.sweep(minutes=1)
    row = self.anchor()
    self.assertEqual((row["status"], row["attempts"]), ("submitted", 1))
    self.assertNotIn("resubmit_requested_at", row)

  def test_a_mismatch_the_chain_cannot_repair_returns_to_mismatched_after_the_extra_sweep(self):
    self.chain.attestor = OTHER_ADDRESS
    self.sweep()
    self.sweep(minutes=1)
    self.assertEqual(self.anchor()["status"], "mismatched")
    self.assertTrue(self.fx.service.resubmit_engagement_anchor(self.fx.actor, self.tenant, self.eid)["success"])
    self.sweep(minutes=2)  # the registry read adopts the existing event: submitted, nothing is sent again
    self.assertEqual((self.anchor()["status"], len(self.chain.sent)), ("submitted", 1))
    self.sweep(minutes=3)  # the read-back finds the same wrong attester
    self.assertEqual(self.anchor()["status"], "mismatched")
    self.assertEqual(len(self.chain.sent), 1)

  def test_pending_submitted_and_verified_anchors_are_not_resubmittable(self):
    refused = self.fx.service.resubmit_engagement_anchor(self.fx.actor, self.tenant, self.eid)
    self.assertEqual((refused["status_code"], refused["error"]), (409, "anchor_not_resubmittable"))
    self.sweep()
    self.sweep(minutes=1)
    refused = self.fx.service.resubmit_engagement_anchor(self.fx.actor, self.tenant, self.eid)
    self.assertEqual((refused["status_code"], refused["error"]), (409, "anchor_not_resubmittable"))

  def test_an_anchor_value_that_is_not_text_is_refused_cleanly(self):
    for value in (["x"], {"a": 1}, 7, None):
      refused = self.fx.service.resubmit_engagement_anchor(self.fx.actor, self.tenant, self.eid, value)
      self.assertEqual((refused["status_code"], refused["error"]), (400, "invalid_request"), value)


class TestRevokeAnchor(AnchorCase):
  def test_revoke_then_anchor_submits_both_and_leaves_the_engagement_row_untouched(self):
    revoked = self.fx.service.revoke_engagement(self.fx.actor, self.tenant, self.eid, "no longer needed")
    self.assertTrue(revoked["success"], revoked)
    row_before = copy.deepcopy(self.store.get("engagement", self.tenant, self.eid))
    self.sweep()
    self.assertEqual(self.store.get("engagement", self.tenant, self.eid), row_before)
    self.assertFalse(self.store.get("engagement", self.tenant, self.eid)["active"])
    anchor, revoke = self.anchor(), self.anchor("engagement_revoke_anchor")
    self.assertEqual((anchor["status"], revoke["status"]), ("submitted", "submitted"))
    self.assertNotEqual(anchor["tx_hash"], revoke["tx_hash"])
    self.assertEqual([decoded_call(tx)[0] for tx in self.chain.estimates], ["anchorEngagement", "revokeEngagement"])
    self.assertEqual(decoded_call(self.chain.estimates[0])[1][1], decoded_call(self.chain.estimates[1])[1][1])  # one id hash
    self.sweep(minutes=1)
    view = self.dto()
    self.assertEqual((view["active"], view["anchor"]["status"], view["revokeAnchor"]["status"]),
                     (False, "verified", "verified"))
    self.assertNotEqual(view["anchor"]["txHash"], view["revokeAnchor"]["txHash"])

  def test_an_active_engagement_has_no_revoke_anchor_and_a_revoke_after_anchoring_is_anchored_next(self):
    self.sweep()
    self.assertNotIn("revokeAnchor", self.dto())
    self.assertIsNone(self.anchor("engagement_revoke_anchor"))
    self.fx.service.revoke_engagement(self.fx.actor, self.tenant, self.eid, "done")
    self.sweep(minutes=1)
    self.assertEqual(self.anchor("engagement_revoke_anchor")["status"], "submitted")
    self.assertEqual(self.anchor()["status"], "verified")  # the earlier anchor is read back, never undone


class TestNoCreationBlocking(unittest.TestCase):
  def test_the_plugins_create_path_makes_no_chain_call(self):
    TestTenantEngagementPlugin.setUpClass()
    case = TestTenantEngagementPlugin("setUp")
    case.setUp()
    explode = MagicMock(side_effect=AssertionError("the chain was touched"))
    case.plugin._attestation_web3 = explode
    case.plugin._attestation_ready = explode
    case.plugin.bc = MagicMock(side_effect=AssertionError("the chain was touched"))
    created = case.create()
    self.assertTrue(created["success"], created)
    self.assertEqual(created["data"]["anchor"], {"status": "pending"})
    explode.assert_not_called()

  def test_a_sweep_over_a_corrupt_engagement_row_still_anchors_the_others(self):
    fx = TestTenantEngagements("setUp")
    fx.setUp()
    good = fx.create()["data"]["engagementId"]
    other = fx.create(request_id=str(uuid.uuid4()))["data"]["engagementId"]
    for key, value in list(fx.owner.data.items()):
      if isinstance(value, dict) and value.get("engagement_id") == other:
        value["display_name"] = ""
    host, chain = chain_host()
    ea.sweep(host, fx.store, now=T0)
    self.assertIsNotNone(fx.store.get("engagement_anchor", fx.tenant, good))
    self.assertEqual(len(chain.sent), 1)


class TestSweepThrottle(AnchorCase):
  def test_the_sweep_runs_once_per_interval(self):
    clock = {"now": 1000.0}
    self.host.time = lambda: clock["now"]
    self.assertTrue(ea.sweep_if_due(self.host, self.store))
    self.assertFalse(ea.sweep_if_due(self.host, self.store))
    clock["now"] += 59
    self.assertFalse(ea.sweep_if_due(self.host, self.store))
    clock["now"] += 2
    self.assertTrue(ea.sweep_if_due(self.host, self.store))
    self.assertEqual(self.anchor()["status"], "verified")


class TestAnchorStore(AnchorCase):
  def raw(self):
    return {k: v for k, v in self.anchor().items() if k not in ("kind", "ids", "schemaVersion", "namespace")}

  def test_the_store_lists_each_kind_and_refuses_a_malformed_row(self):
    self.sweep()
    listed = self.store.list_engagement_anchors("engagement_anchor")
    self.assertEqual(list(listed), [(self.tenant, self.eid)])
    self.assertEqual(self.store.list_engagement_anchors("engagement_revoke_anchor"), {})
    with self.assertRaises(TenantStoreError):
      self.store.list_engagement_anchors("engagement")
    with self.assertRaises(TenantStoreError):
      self.store.put("engagement_anchor", self.tenant, self.eid, record={**self.raw(), "status": "anchored"})

  def test_the_validator_requires_what_each_state_stands_on(self):
    self.sweep()
    self.sweep(minutes=1)
    verified = self.raw()
    self.assertEqual(verified["status"], "verified")
    for missing in ("tx_hash", "block", "verified_at"):
      with self.assertRaises(TenantStoreError, msg=missing):
        self.store.put("engagement_anchor", self.tenant, self.eid,
                       record={k: v for k, v in verified.items() if k != missing})
    with self.assertRaises(TenantStoreError):  # a submitted row without its transaction
      self.store.put("engagement_anchor", self.tenant, self.eid,
                     record={k: v for k, v in verified.items() if k not in ("tx_hash", "block", "verified_at")}
                     | {"status": "submitted"})
    submitted = {k: v for k, v in verified.items() if k not in ("block", "verified_at")} | {"status": "submitted"}
    self.store.put("engagement_anchor", self.tenant, self.eid, record=submitted)
    with self.assertRaises(TenantStoreError):  # a submitted row names when it was sent
      self.store.put("engagement_anchor", self.tenant, self.eid,
                     record={k: v for k, v in submitted.items() if k != "submitted_at"})
    failed = {k: v for k, v in verified.items() if k not in ("block", "verified_at")} | {
      "status": "failed", "reason": "reverted", "resubmit_requested_at": T0.isoformat()}
    for who in (None, True, "", 7, "   ", " creator ", "Creator", "ab", "a b"):
      with self.assertRaises(TenantStoreError, msg=who):  # a set flag names who set it, as an account id
        self.store.put("engagement_anchor", self.tenant, self.eid, record={**failed, "resubmit_requested_by": who})
    with self.assertRaises(TenantStoreError):
      self.store.put("engagement_anchor", self.tenant, self.eid, record=failed)
    self.store.put("engagement_anchor", self.tenant, self.eid, record={**failed, "resubmit_requested_by": "creator"})

  def test_one_malformed_field_key_skips_only_its_row(self):
    self.sweep()
    hkey, _ = self.store._location("engagement_anchor", (self.tenant, self.eid))
    bad = json.dumps(["engagement_anchor", "deployment", self.tenant, " "], separators=(",", ":"))
    self.fx.owner.chainstore_hset(hkey=hkey, key=bad, value={"junk": True})
    self.assertEqual(list(self.store.list_engagement_anchors("engagement_anchor")), [(self.tenant, self.eid)])


class TestTenantDelete(AnchorCase):
  def test_deleting_a_tenant_removes_its_anchor_rows(self):
    self.fx.service.revoke_engagement(self.fx.actor, self.tenant, self.eid, "done")
    self.sweep()
    self.assertIsNotNone(self.anchor("engagement_revoke_anchor"))
    service = self.fx.service
    service._members = lambda *args, **kwargs: []  # the fixture's members are not what this test is about
    begun = service.begin_tenant_delete(self.fx.actor, self.tenant, mark=True)
    self.assertTrue(begun["success"], begun)
    refs = sorted({entry["ref"] for entry in begun["data"]["documentRefs"]})
    self.assertTrue(service.record_tenant_documents_deleted(self.fx.actor, self.tenant, refs)["success"])
    finished = service.finish_tenant_delete(self.fx.actor, self.tenant)
    self.assertTrue(finished["success"], finished)
    self.assertEqual(self.store.list_engagement_anchors("engagement_anchor"), {})
    self.assertEqual(self.store.list_engagement_anchors("engagement_revoke_anchor"), {})


class TestPluginTick(unittest.TestCase):
  def test_a_failing_sweep_never_stops_the_tick(self):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh import pentester_api_01 as plugin_module
    plugin = SimpleNamespace(P=MagicMock())
    with patch.object(plugin_module, "tenancy_namespace", return_value="deployment"), \
         patch.object(plugin_module, "sweep_engagement_anchors_if_due", side_effect=RuntimeError("boom")) as sweep:
      plugin_module.PentesterApi01Plugin._maybe_sweep_engagement_anchors(plugin)
    sweep.assert_called_once()
    self.assertIn("RuntimeError", plugin.P.call_args.args[0])
    with patch.object(plugin_module, "tenancy_namespace", return_value=None), \
         patch.object(plugin_module, "sweep_engagement_anchors_if_due") as sweep:
      plugin_module.PentesterApi01Plugin._maybe_sweep_engagement_anchors(plugin)
    sweep.assert_not_called()


class TestBroadcastClient(unittest.TestCase):
  def test_the_broadcast_client_posts_the_signed_bytes_once_when_the_server_fails(self):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from extensions.business.cybersec.red_mesh.mixins.attestation import _AttestationMixin
    posts = []

    class Handler(BaseHTTPRequestHandler):
      def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        posts.append(body["method"])
        self.send_response(500)
        self.end_headers()

      def log_message(self, *args):
        pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = SimpleNamespace(bc=SimpleNamespace(get_network_data=lambda: {
      "EE_DAUTH_RPC": f"http://127.0.0.1:{server.server_address[1]}"}))
    try:
      w3 = _AttestationMixin._attestation_web3(host, timeout=2, retries=False)
      with self.assertRaises(Exception):
        w3.eth.send_raw_transaction(b"\x01\x02")
    finally:
      server.shutdown()
    self.assertEqual(posts, ["eth_sendRawTransaction"])
