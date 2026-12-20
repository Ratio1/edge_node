"""RM-337 phase 1: anchor body, outbox and sink."""
import json
import threading
import time
import unittest
from datetime import datetime, timezone

from extensions.business.cybersec.red_mesh.attestation_v2 import (
  AttestationStoreError, anchor_event, drain, list_anchors, read_body,
)
from extensions.business.cybersec.red_mesh.attestation_v2.body import (
  build_body, canonical_bytes, hash_body, keccak256, link_hash,
)
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import attestation_dto, event_index
from extensions.business.cybersec.red_mesh.attestation_v2.sink import FakeAnchorSink, SinkTransientError


class FakeOwner:
  """CStore and R1FS shared by every owner built on the same `store`, so a restart keeps the data."""

  def __init__(self, store=None, addr="0xai_node1"):
    self.cfg_instance_id = "jobs"
    self.ee_addr = addr
    self.store = store if store is not None else {"cstore": {}, "r1fs": {}}
    self.confirm_writes = True
    self.store_unconfirmed = False  # a peer timeout: the local copy is written, the call reports False
    self.hset_raises = None
    self.r1fs = self
    self.chainstore_hset_calls = 0
    self.bc = type("BC", (), {"eth_address": "0x" + "ab" * 20})()

  def chainstore_hset(self, hkey, key, value, **kwargs):
    self.chainstore_hset_calls += 1
    if self.hset_raises and hkey in self.hset_raises:
      raise TimeoutError("cstore")
    if not self.confirm_writes and not self.store_unconfirmed:
      return False
    self.store["cstore"].setdefault(hkey, {})[key] = json.loads(json.dumps(value))
    return self.confirm_writes

  def chainstore_hget(self, hkey, key, **kwargs):
    return self.store["cstore"].get(hkey, {}).get(key)

  def chainstore_hgetall(self, hkey, **kwargs):
    return json.loads(json.dumps(self.store["cstore"].get(hkey, {})))  # a copy, as a CStore read is

  def add_json(self, payload, **kwargs):
    cid = f"cid{len(self.store['r1fs'])}"
    self.store["r1fs"][cid] = json.loads(json.dumps(payload, sort_keys=True))
    return cid

  def get_json(self, cid, **kwargs):
    return self.store["r1fs"].get(cid)


def event(owner, **overrides):
  args = dict(tenant_id="t1", subject_id="job-1", category="scan", event_type="launched",
              item_type="blackbox", payload={"run_mode": "single"})
  args.update(overrides)
  return anchor_event(owner, **args)


def rfc8785_module():
  try:
    import rfc8785
  except ImportError:
    raise unittest.SkipTest("rfc8785 not installed")
  return rfc8785


class RaisingSink(FakeAnchorSink):
  def __init__(self, send_exc=None, confirm_exc=None):
    super().__init__()
    self.send_exc, self.confirm_exc = send_exc, confirm_exc

  def send(self, *args):
    if self.send_exc:
      raise self.send_exc
    return super().send(*args)

  def confirm(self, hash_hex):
    if self.confirm_exc:
      raise self.confirm_exc
    return super().confirm(hash_hex)


class TestBodyHash(unittest.TestCase):
  def test_known_answer_vector_matches_rfc8785_and_keccak(self):
    body = build_body(category=3, event_type=7, item_type=9, tenant_id="t1", subject_id="job-1",
                      node="0xai_node1", payload={"z": 1, "a": ["é", "\n"], "n": None},
                      now=datetime(2026, 12, 19, 23, 49, 4, tzinfo=timezone.utc), salt="ab" * 32)
    expected = ('{"category":3,"domain":"redmesh.attest.v1","event_type":7,"item_type":9,"node":"0xai_node1",'
                '"occurred_at":"2026-12-19T23:49:04Z","payload":{"a":["é","\\n"],"n":null,"z":1},'
                f'"salt":"{"ab" * 32}","schema":1,"subject_id":"job-1","tenant_id":"t1"}}').encode("utf-8")
    self.assertEqual(canonical_bytes(body), expected)
    self.assertEqual(hash_body(expected), keccak256(b"redmesh.attest.v1:" + expected).hex())
    self.assertEqual(hash_body(expected), "bd762ddd8769bce9c78b685f7647ed8241d4b04ea0c8bd4fd207f81d062014b7")
    self.assertEqual(rfc8785_module().dumps(body), expected)

  def test_link_hash_known_answers(self):
    # sha256 of the sorted-key compact JSON, computed with `printf ... | sha256sum`, not with the helper
    self.assertEqual(link_hash("deployment", "cd_example", "q1"),
                     "c4d1e40184c81a34d500c408edb15f8606ab1d5819069a4fe19c52e5ba949eb8")
    self.assertEqual(link_hash("deployment", "cd_0123456789abcdef", "q1"),
                     "7626f0674024c0a0c82139c5e1038637f150cf42a56dc0d28453652784afd2a0")

  def test_keccak_of_empty_input(self):
    self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

  def test_key_order_and_escapes_match_rfc8785(self):
    payload = {"\uffff": 1, "\U00010000": 2, "b": 3, "\u0001": "\u0001\b\f\t", "a": "\u007f\u2028"}
    self.assertEqual(canonical_bytes(payload), rfc8785_module().dumps(payload))
    self.assertLess(canonical_bytes(payload).index("\U00010000".encode()), canonical_bytes(payload).index("\uffff".encode()))

  def test_integers_beyond_2_53_are_rejected(self):
    for value in (2 ** 53, 2 ** 60, -(2 ** 53)):
      with self.assertRaises(ValueError):
        canonical_bytes({"n": value})
    safe = {"n": 2 ** 53 - 1, "m": -(2 ** 53 - 1)}
    self.assertEqual(canonical_bytes(safe), rfc8785_module().dumps(safe))

  def test_float_is_rejected(self):
    with self.assertRaises(ValueError):
      canonical_bytes({"payload": {"x": 1.5}})


class TestOutbox(unittest.TestCase):
  def setUp(self):
    self.owner = FakeOwner()
    self.sink = FakeAnchorSink()

  def test_two_concurrent_callers_of_one_event_key_queue_one_anchor(self):
    real_add, gate = self.owner.add_json, threading.Barrier(2, timeout=0.5)
    def slow_add(payload, **kwargs):
      try:
        gate.wait()  # both callers would reach the write together without the per-key lock
      except threading.BrokenBarrierError:
        pass
      return real_add(payload, **kwargs)
    self.owner.add_json = slow_add
    results = []
    threads = [threading.Thread(target=lambda: results.append(event(self.owner, event_key="k1"))) for _ in range(2)]
    for thread in threads:
      thread.start()
    for thread in threads:
      thread.join(10)
    self.assertEqual(len(list_anchors(self.owner, "t1", "job-1")), 1)
    self.assertEqual(len({result["hash"] for result in results}), 1)

  def test_unconfirmed_hset_raises_and_nothing_is_queued(self):
    self.owner.confirm_writes = False
    with self.assertRaises(AttestationStoreError):
      event(self.owner)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1"), [])

  def test_missing_cid_raises(self):
    self.owner.add_json = lambda payload, **kwargs: None
    with self.assertRaises(AttestationStoreError):
      event(self.owner)
    self.assertEqual(self.owner.chainstore_hset_calls, 0)

  def test_two_tenants_with_one_subject_id_see_only_their_own(self):
    a = event(self.owner, tenant_id="t1")
    b = event(self.owner, tenant_id="t2")
    self.assertEqual([r["hash"] for r in list_anchors(self.owner, "t1", "job-1")], [a["hash"]])
    self.assertEqual([r["hash"] for r in list_anchors(self.owner, "t2", "job-1")], [b["hash"]])
    self.assertIsNone(read_body(self.owner, "t2", a["hash"]))

  def test_same_event_key_returns_the_same_anchor(self):
    first = event(self.owner, event_key="k1")
    again = event(self.owner, event_key="k1")
    self.assertEqual((first["cid"], first["hash"]), (again["cid"], again["hash"]))
    self.assertEqual(len(list_anchors(self.owner, "t1", "job-1")), 1)

  def test_fresh_events_get_fresh_salts(self):
    self.assertNotEqual(event(self.owner)["hash"], event(self.owner)["hash"])
    self.assertNotEqual(event(self.owner, event_key="a")["hash"], event(self.owner, event_key="b")["hash"])

  def test_read_back_bytes_equal_hashed_bytes(self):
    anchored = event(self.owner)
    self.assertEqual(hash_body(read_body(self.owner, "t1", anchored["hash"])), anchored["hash"])

  def test_queued_anchor_survives_restart_and_anchors_once(self):
    anchored = event(self.owner)
    restarted = FakeOwner(self.owner.store)
    drain(restarted, self.sink, ["t1"])
    self.assertEqual(list_anchors(restarted, "t1", "job-1")[0]["status"], "sent")  # tx hash alone is not anchored
    self.sink.mine()
    drain(FakeOwner(self.owner.store), self.sink, ["t1"])
    drain(FakeOwner(self.owner.store), self.sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "anchored")
    self.assertEqual(self.sink.sends, [anchored["hash"]])

  def test_crash_after_acceptance_replays_and_ends_anchored_once(self):
    anchored = event(self.owner)
    self.sink.send(anchored["hash"], 3, 7, 9)  # accepted, status never persisted
    drain(self.owner, self.sink, ["t1"])  # replay: duplicate, not confirmed yet
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")
    self.sink.mine()
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "anchored")
    self.assertEqual(self.sink.sends, [anchored["hash"]])

  def test_transient_error_stays_queued_then_retries(self):
    event(self.owner)
    self.sink.transient = 1
    drain(self.owner, self.sink, ["t1"])
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["attempts"]), ("queued", 1))
    self.assertTrue(row["last_error"])
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")

  def test_revert_is_terminal(self):
    event(self.owner)
    self.sink.revert = True
    drain(self.owner, self.sink, ["t1"])
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "failed")
    self.assertEqual(self.sink.sends, [])

  def test_row_of_another_node_is_not_drained(self):
    event(FakeOwner(self.owner.store, addr="0xai_other"))
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(self.sink.sends, [])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "queued")

  def test_an_index_entry_without_its_row_is_no_anchor_and_the_retry_writes_the_row_then_the_index(self):
    first = event(self.owner, event_key="k")
    rows = self.owner.store["cstore"]["jobs:attest:t:t1"]
    del rows[first["hash"]]  # an index written, its row not
    self.assertEqual((event_index(rows), attestation_dto(rows, "k")), ({}, None))
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(self.sink.sends, [])  # nothing to send for an event with no row
    again = event(self.owner, event_key="k")
    self.assertEqual(rows[rows["ek:k"]["hash"]]["hash"], again["hash"])
    self.assertEqual(len(list_anchors(self.owner, "t1", "job-1")), 1)

  def test_a_drain_does_not_rebuild_a_row_from_an_index_entry_marked_erased(self):
    first = event(self.owner, event_key="gone", account_id="acct-1")
    rows = self.owner.store["cstore"]["jobs:attest:t:t1"]
    del rows[first["hash"]]  # the row is erased; a crash kept the index entry
    rows["ek:gone"]["erased"] = True
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual((self.sink.sends, first["hash"] in rows), ([], False))

  def test_a_row_and_its_index_entry_keep_the_account_and_the_creation_time(self):
    anchored = event(self.owner, event_key="k", account_id="acct-1")
    rows = self.owner.store["cstore"]["jobs:attest:t:t1"]
    for stored in (rows[anchored["hash"]], rows["ek:k"]):
      self.assertEqual(stored["account_id"], "acct-1")
      self.assertIsInstance(stored["created_at"], int)

  def test_confirm_failure_keeps_tx_hash_and_other_tenants_advance(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    sink = RaisingSink(confirm_exc=TimeoutError("rpc https://x/KEY123"))
    drain(self.owner, sink, ["t1", "t2"])
    for tenant in ("t1", "t2"):
      row = list_anchors(self.owner, tenant, "job-1")[0]
      self.assertEqual(row["status"], "sent")
      self.assertTrue(row["tx_hash"])
      self.assertEqual(row["last_error"], "TimeoutError")
    self.assertEqual(len(sink.sends), 2)

  def test_plain_send_exception_does_not_abort_the_tick(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    sink = RaisingSink(send_exc=ValueError("secret KEY123"))
    drain(self.owner, sink, ["t1", "t2"])
    for tenant in ("t1", "t2"):
      row = list_anchors(self.owner, tenant, "job-1")[0]
      self.assertEqual((row["status"], row["attempts"], row["last_error"]), ("queued", 1, "ValueError"))
      self.assertNotIn("KEY123", json.dumps(row))
    sink.send_exc = None
    drain(self.owner, sink, ["t1", "t2"])
    self.assertEqual(len(sink.sends), 2)

  def test_progress_clears_last_error_and_keeps_failed_attempt_count(self):
    event(self.owner)
    self.sink.transient = 1
    drain(self.owner, self.sink, ["t1"])
    drain(self.owner, self.sink, ["t1"])
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["attempts"], row["last_error"]), ("sent", 1, None))

  def test_event_key_retry_with_other_args_returns_original_anchor(self):
    first = event(self.owner, event_key="k")
    again = event(self.owner, event_key="k", subject_id="job-2", category="review", event_type="stopped",
                  item_type="greybox")
    self.assertEqual(again["hash"], first["hash"])
    row = list_anchors(self.owner, "t1", "job-1")[0]
    body = json.loads(read_body(self.owner, "t1", row["hash"]))
    self.assertEqual((row["subject_id"], row["category"], row["event_type"], row["item_type"], row["node"]),
                     (body["subject_id"], body["category"], body["event_type"], body["item_type"], "0xai_node1"))
    self.assertEqual(list_anchors(self.owner, "t1", "job-2"), [])

  def test_event_key_index_is_not_an_anchor_key(self):
    event(self.owner, event_key="k")
    self.assertIsNone(read_body(self.owner, "t1", "ek:k"))
    self.assertIsNone(read_body(self.owner, "t1", "A" * 64))

  def test_body_swapped_in_r1fs_is_rejected(self):
    anchored = event(self.owner)
    self.owner.store["r1fs"][anchored["cid"]] = {"other": 1}
    with self.assertRaises(AttestationStoreError):
      read_body(self.owner, "t1", anchored["hash"])

  def test_invalid_tenant_writes_nothing_to_r1fs(self):
    for tenant in ("", None, "a\x1fb"):
      with self.assertRaises(ValueError):
        event(self.owner, tenant_id=tenant)
    self.assertEqual(self.owner.store["r1fs"], {})

  def test_body_node_is_the_evm_address_and_row_node_is_ee_addr(self):
    anchored = event(self.owner)
    body = json.loads(read_body(self.owner, "t1", anchored["hash"]))
    self.assertEqual(body["node"], "0x" + "ab" * 20)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["node"], "0xai_node1")

  def test_event_key_retry_after_unconfirmed_write_raises_until_confirmed(self):
    self.owner.confirm_writes = False
    with self.assertRaises(AttestationStoreError):
      event(self.owner, event_key="k")
    self.owner.confirm_writes = True
    self.owner.store["cstore"].setdefault("jobs:attest:t:t1", {})  # peer timeout: local copy only
    first = event(self.owner, event_key="k")
    self.owner.confirm_writes = False
    with self.assertRaises(AttestationStoreError):
      event(self.owner, event_key="k")
    self.owner.confirm_writes = True
    self.assertEqual(event(self.owner, event_key="k")["hash"], first["hash"])

  def test_retry_after_local_only_writes_rewrites_index_and_row_confirmed(self):
    self.owner.store_unconfirmed = True
    self.owner.confirm_writes = False
    with self.assertRaises(AttestationStoreError):
      event(self.owner, event_key="k")  # both fields now exist locally, unconfirmed
    self.owner.confirm_writes = True
    before = self.owner.chainstore_hset_calls
    event(self.owner, event_key="k")
    self.assertEqual(self.owner.chainstore_hset_calls - before, 4)  # tenant note, salt, row and index, each confirmed

  def test_the_row_is_written_before_the_index_that_names_it(self):
    order = []
    real = self.owner.chainstore_hset
    self.owner.chainstore_hset = lambda hkey, key, value, **kw: order.append(key[:3]) or real(hkey, key, value, **kw)
    first = event(self.owner, event_key="k")
    self.assertEqual(order[-2:], [first["hash"][:3], "ek:"])

  def test_a_crash_between_the_row_and_the_index_leaves_one_row_that_is_sent_once(self):
    real = self.owner.chainstore_hset
    def crash(hkey, key, value, **kw):
      if key == "ek:k":
        raise TimeoutError("cstore")
      return real(hkey, key, value, **kw)
    self.owner.chainstore_hset = crash
    with self.assertRaises(TimeoutError):
      event(self.owner, event_key="k")
    self.owner.chainstore_hset = real
    drain(self.owner, self.sink, ["t1"])  # the orphan row is already on its way
    again = event(self.owner, event_key="k")
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(len(list_anchors(self.owner, "t1", "job-1")), 1)
    self.assertEqual(self.sink.sends, [again["hash"]])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")  # not reset to queued

  def test_retry_of_a_sent_row_raises_when_the_rewrite_is_unconfirmed(self):
    first = event(self.owner, event_key="k")
    drain(self.owner, self.sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")
    real = self.owner.chainstore_hset
    self.owner.chainstore_hset = lambda hkey, key, value, **kw: key.startswith("ek:") and real(hkey, key, value)
    with self.assertRaises(AttestationStoreError):  # the index confirms, the sent row's rewrite does not
      event(self.owner, event_key="k")
    self.owner.chainstore_hset = real
    self.assertEqual(event(self.owner, event_key="k")["hash"], first["hash"])

  def test_retry_of_an_event_key_ignores_invalid_codes(self):
    first = event(self.owner, event_key="k")
    again = event(self.owner, event_key="k", category="unknown")
    self.assertEqual(again["hash"], first["hash"])
    with self.assertRaises(ValueError):
      event(self.owner, event_key="fresh", category="unknown")

  def test_store_error_on_one_row_does_not_abort_the_tick(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    self.owner.hset_raises = {"jobs:attest:t:t1"}
    drain(self.owner, self.sink, ["t1", "t2"])
    self.owner.hset_raises = None
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "queued")
    self.assertEqual(list_anchors(self.owner, "t2", "job-1")[0]["status"], "sent")

  def test_anchoring_clears_a_confirm_error(self):
    event(self.owner)
    sink = RaisingSink(confirm_exc=TimeoutError("rpc"))
    drain(self.owner, sink, ["t1"])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["last_error"], "TimeoutError")
    sink.confirm_exc = None
    sink.mine()
    drain(self.owner, sink, ["t1"])
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["last_error"]), ("anchored", None))


if __name__ == "__main__":
  unittest.main()
