"""RM-337 phase 1: anchor body, outbox and sink."""
import json
import time
import threading
import unittest

from extensions.business.cybersec.red_mesh.attestation_v2 import (
  AttestationStoreError, anchor_event, drain, list_anchors, read_body,
)
from extensions.business.cybersec.red_mesh.attestation_v2.body import (
  build_body, canonical_bytes, event_salt, hash_body, keccak256, link_hash,
)
from extensions.business.cybersec.red_mesh.attestation_v2.outbox import attestation_dto, erase_person, known_anchor
from extensions.business.cybersec.red_mesh.attestation_v2 import outbox
from extensions.business.cybersec.red_mesh.attestation_v2.sink import FakeAnchorSink, SinkTransientError, SinkUnmapped
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
from extensions.business.cybersec.red_mesh.services.data_maintenance import erasable

ROWS = "jobs:attest:rows"
KEY = "0x" + "11" * 32  # the deployment attestation key, the same on every node


class FakeOwner:
  """CStore and R1FS shared by every owner built on the same `store`, so a restart or a second node sees the data."""

  def __init__(self, store=None, addr="0xai_node1", key=KEY):
    self.cfg_instance_id = "jobs"
    self.cfg_attestation = {"PRIVATE_KEY": key}
    self.ee_addr = addr
    self.store = store if store is not None else {"cstore": {}, "r1fs": {}}
    self.confirm_writes = True
    self.store_unconfirmed = False  # a peer timeout: the local copy is written, the call reports False
    self.hset_raises = None  # field prefixes whose write times out
    self.r1fs = self
    self.chainstore_hset_calls = 0
    self.logs = []
    self.bc = type("BC", (), {"eth_address": "0x" + ("ab" if addr == "0xai_node1" else "cd") * 20})()

  def get_data_folder(self):
    return "/nonexistent"  # no checkpoint files

  def _get_instance_data_subfolder(self):
    return "node"

  def P(self, text, **kwargs):
    self.logs.append(text)

  def chainstore_hset(self, hkey, key, value, **kwargs):
    self.chainstore_hset_calls += 1
    if self.hset_raises and any(key.startswith(prefix) for prefix in self.hset_raises):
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

  def delete_file(self, cid, **kwargs):
    return self.store["r1fs"].pop(cid, None) is not None


def event(owner, **overrides):
  args = dict(tenant_id="t1", event_key="k", subject_id="job-1", category="scan", event_type="launched",
              item_type="blackbox", payload={"run_mode": "single"}, occurred_at="2026-12-20T10:00:00Z")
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
                      payload={"z": 1, "a": ["é", "\n"], "n": None}, occurred_at="2026-12-20T01:49:04+02:00",
                      salt="ab" * 32)
    expected = ('{"category":3,"domain":"redmesh.attest.v1","event_type":7,"item_type":9,'
                '"occurred_at":"2026-12-19T23:49:04Z","payload":{"a":["é","\\n"],"n":null,"z":1},'
                f'"salt":"{"ab" * 32}","schema":1,"subject_id":"job-1","tenant_id":"t1"}}').encode("utf-8")
    self.assertEqual(canonical_bytes(body), expected)
    self.assertEqual(hash_body(expected), keccak256(b"redmesh.attest.v1:" + expected).hex())
    self.assertEqual(hash_body(expected), "8b41154f3c9a332a7dd00a1fd5e7f65152e1db831852b4d3a29865ceb708abd0")
    self.assertEqual(rfc8785_module().dumps(body), expected)

  def test_event_salt_is_the_hmac_of_the_deployment_key_over_the_event(self):
    # computed with `printf 'redmesh.attest.v1:salt:t1\x1fk1' | openssl dgst -sha256 -hmac deployment-key`
    self.assertEqual(event_salt("deployment-key", "t1", "k1"),
                     "c002fcf8b47e9d382955906350e98b9884d051a2e2525cff938872d189c8db34")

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

  def rows(self):
    return self.owner.store["cstore"].get(ROWS, {})

  def end_retry_waits(self):
    for row in self.rows().values():
      if isinstance(row, dict) and "retry_at" in row:
        row["retry_at"] = 0

  def test_two_nodes_writing_one_event_at_once_leave_one_row_with_one_hash_and_one_body(self):
    node2 = FakeOwner(self.owner.store, addr="0xai_node2")
    started, done = threading.Event(), threading.Event()
    real_add = node2.add_json
    # node2 has read "no row" and is storing its body while the first node writes the whole anchor
    node2.add_json = lambda payload, **kwargs: (started.set(), done.wait(5), real_add(payload, **kwargs))[2]
    results = []
    thread = threading.Thread(target=lambda: results.append(event(node2)))
    thread.start()
    started.wait(5)
    results.append(event(self.owner))
    done.set()
    thread.join(10)
    self.assertEqual(len(self.rows()), 1)
    self.assertEqual(len({result["hash"] for result in results}), 1)
    row = next(iter(self.rows().values()))
    # the node that lost the race unpinned its own copy: the one body left is the one the row names
    self.assertEqual(list(self.owner.store["r1fs"]), [row["cid"]])
    self.assertEqual(results[0], results[1])

  def test_a_stale_copy_read_before_another_node_sent_the_row_never_overwrites_its_tx_hash(self):
    stale = event(self.owner)  # a copy read by a node that then restarted and has confirmed nothing
    drain(self.owner, self.sink)
    sent = dict(next(iter(self.rows().values())))
    self.assertTrue(sent["tx_hash"])
    self.assertEqual(known_anchor(FakeOwner(self.owner.store), "t1", "k", stale), sent)
    self.assertEqual(next(iter(self.rows().values())), sent)

  def test_a_cached_key_whose_stored_row_changed_is_released_only_after_a_confirmed_re_put(self):
    event(self.owner)  # confirmed here: the cache holds this value
    changed = {**next(iter(self.rows().values())), "attempts": 1}
    self.rows()[next(iter(self.rows()))] = changed  # another node's local-only write
    self.owner.confirm_writes = False
    self.assertIsNone(known_anchor(self.owner, "t1", "k", changed))

  def test_a_cold_cache_with_two_differing_reads_answers_none(self):
    row = event(self.owner)
    reader = FakeOwner(self.owner.store)
    reads = iter([{**row, "attempts": 1}, {**row, "attempts": 2}])
    reader.chainstore_hget = lambda hkey, key, **kwargs: next(reads)
    reader.confirm_writes = False
    self.assertIsNone(known_anchor(reader, "t1", "k", row))

  def test_a_sent_row_with_a_tx_hash_is_answered_without_a_write(self):
    event(self.owner)
    drain(self.owner, self.sink)
    sent = dict(next(iter(self.rows().values())))
    reader = FakeOwner(self.owner.store)
    self.assertEqual(known_anchor(reader, "t1", "k", sent), sent)
    self.assertEqual(reader.chainstore_hset_calls, 0)

  def test_a_failed_row_whose_re_put_is_not_confirmed_answers_none(self):
    self.owner.confirm_writes, self.owner.store_unconfirmed = False, True
    with self.assertRaises(AttestationStoreError):
      event(self.owner)  # an unconfirmed queued row
    self.sink.revert = True
    drain(self.owner, self.sink)  # the sink refuses: the failed row lands here only, the put answers False
    failed = next(iter(self.rows().values()))
    self.assertEqual(failed["status"], "failed")
    self.assertIsNone(known_anchor(self.owner, "t1", "k", failed))

  def test_a_row_erased_while_drain_sends_it_is_not_brought_back(self):
    event(self.owner, account_id="acc")
    owner = self.owner

    class ErasingSink(FakeAnchorSink):
      def send(self, *args):
        erase_person(owner, "t1", "acc")  # the purge lands between the listing and the step's write
        return super().send(*args)
    drain(self.owner, ErasingSink())
    self.assertEqual({key: value for key, value in self.rows().items() if value is not None}, {})
    self.assertEqual(self.owner.store["r1fs"], {})

  def test_a_node_finishing_an_event_another_node_crashed_on_writes_the_body_that_node_would_have(self):
    real_add = self.owner.add_json
    self.owner.add_json = lambda payload, **kwargs: (self.crashed.append(real_add(payload)), 1 / 0)
    self.crashed = []  # node 1 stored the body, then died before its row
    with self.assertRaises(ZeroDivisionError):
      event(self.owner)
    self.owner.add_json = real_add
    node2 = FakeOwner(self.owner.store, addr="0xai_node2")  # another node, later, with its own clock
    anchored = event(node2)
    self.assertEqual(json.loads(read_body(node2, "t1", "k")), self.owner.store["r1fs"][self.crashed[0]])
    self.owner.hset_raises = None
    self.assertEqual(event(self.owner)["hash"], anchored["hash"])
    drain(self.owner, self.sink)
    drain(node2, self.sink)
    self.assertEqual((len(self.rows()), self.sink.sends), (1, [anchored["hash"]]))

  def test_the_body_holds_no_writer_node_and_no_writer_clock(self):
    event(self.owner)
    body = json.loads(read_body(self.owner, "t1", "k"))
    self.assertNotIn("node", body)
    self.assertEqual(body["occurred_at"], "2026-12-20T10:00:00Z")
    self.assertNotIn("node", self.rows()["t1\x1fk"])

  def test_the_salt_comes_from_the_deployment_key_and_the_event(self):
    first = event(self.owner)
    self.assertEqual(json.loads(read_body(self.owner, "t1", "k"))["salt"], event_salt(KEY, "t1", "k"))
    self.assertNotEqual(event(self.owner, event_key="k2")["hash"], first["hash"])
    other = FakeOwner(key="0x" + "22" * 32)  # another deployment
    self.assertNotEqual(event(other)["hash"], first["hash"])

  def test_a_salt_secret_keys_the_salt_instead_of_the_attestation_key(self):
    owner = FakeOwner()
    owner.cfg_attestation["SALT_SECRET"] = "salt-secret"
    event(owner)
    self.assertEqual(json.loads(read_body(owner, "t1", "k"))["salt"], event_salt("salt-secret", "t1", "k"))

  def test_an_event_the_sink_has_no_kind_for_stays_queued_and_is_never_sent(self):
    event(self.owner, event_key="revoked", event_type="revoked", category="agreement", item_type="contract")
    launched = event(self.owner)

    class CatalogSink(FakeAnchorSink):
      def send(self, hash_hex, category, event_type, item_type):
        if category == 1:
          raise SinkUnmapped(hash_hex)
        return super().send(hash_hex, category, event_type, item_type)
    sink = CatalogSink()
    before = dict(self.rows()["t1\x1frevoked"])
    drain(self.owner, sink)
    drain(self.owner, sink)
    self.assertEqual(self.rows()["t1\x1frevoked"], before)  # queued, no attempt counted, no error
    self.assertEqual(sink.sends, [launched["hash"]])

  def test_a_sent_row_never_confirmed_is_queued_again_and_confirmed_without_a_second_send(self):
    anchored = event(self.owner)
    drain(self.owner, self.sink)
    drain(self.owner, self.sink)
    self.assertEqual(self.rows()["t1\x1fk"]["status"], "sent")  # not yet past REQUEUE_SECONDS
    stale = {**self.rows()["t1\x1fk"], "sent_at": self.rows()["t1\x1fk"]["sent_at"] - outbox.REQUEUE_SECONDS}
    self.owner.store["cstore"][ROWS]["t1\x1fk"] = stale
    first_tx = stale["tx_hash"]
    drain(self.owner, self.sink)
    row = self.rows()["t1\x1fk"]
    self.assertEqual((row["status"], row["tx_hash"], row["last_error"]), ("queued", first_tx, "Unconfirmed"))
    drain(self.owner, self.sink)  # the first send is still on its way: a duplicate, sent again by no one
    self.assertEqual(self.rows()["t1\x1fk"]["tx_hash"], first_tx)
    self.sink.mine()
    drain(self.owner, self.sink)
    self.assertEqual((self.rows()["t1\x1fk"]["status"], self.sink.sends), ("anchored", [anchored["hash"]]))

  def test_a_sent_row_at_the_chain_head_but_not_yet_safe_is_not_queued_again(self):
    event(self.owner)
    sink = FakeAnchorSink()
    sink.landed = lambda hash_hex: True
    drain(self.owner, sink)
    row = self.rows()["t1\x1fk"]
    self.owner.store["cstore"][ROWS]["t1\x1fk"] = {**row, "sent_at": row["sent_at"] - outbox.REQUEUE_SECONDS}
    drain(self.owner, sink)
    self.assertEqual(self.rows()["t1\x1fk"]["status"], "sent")

  def test_a_confirmed_row_whose_chain_time_is_unread_waits_for_it_and_is_never_queued_again(self):
    class OutOfStep(FakeAnchorSink):
      """`confirm` reads a server that holds the record; the time is then asked of one that does not have it yet."""
      time_read = staticmethod(lambda: 0)

      def attested_at(self, hash_hex, registry=None):
        return self.time_read()

    def refused():
      raise SinkTransientError("HTTPError")

    attested = int(time.time()) - 90 * 24 * 3600  # an earlier record of the same hash: far from this node's clock
    for index, unread in enumerate((lambda: 0, refused)):
      with self.subTest(index=index):
        key, sink = f"k{index}", OutOfStep()
        event(self.owner, event_key=key)
        drain(self.owner, sink)
        sink.mine()
        sink.time_read = unread
        drain(self.owner, sink)
        row = self.rows()[f"t1\x1f{key}"]
        self.assertEqual((row["status"], row.get("anchored_at")), ("sent", None))

        # past the requeue wait every read is answered by the server that is behind
        self.rows()[f"t1\x1f{key}"] = {**row, "sent_at": row["sent_at"] - outbox.REQUEUE_SECONDS}
        sink.confirm = sink.landed = lambda hash_hex: False
        drain(self.owner, sink)
        self.assertEqual((self.rows()[f"t1\x1f{key}"]["status"], len(sink.sends)), ("sent", 1))

        del sink.confirm, sink.landed
        sink.time_read = lambda: attested
        drain(self.owner, sink)
        row = self.rows()[f"t1\x1f{key}"]
        self.assertEqual((row["status"], row["anchored_at"], row["last_error"]), ("anchored", attested, None))

  def test_a_drain_stops_at_the_row_where_keep_going_turns_false(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    answers = iter([True, False])
    drain(self.owner, self.sink, keep_going=lambda: next(answers))
    self.assertEqual(len(self.sink.sends), 1)

  def test_erasure_removes_a_sent_row_and_its_body_and_keeps_an_anchored_one(self):
    sent, anchored = event(self.owner, account_id="acc"), event(self.owner, event_key="k2", account_id="acc")
    self.sink.send(anchored["hash"], 3, 7, 9)
    self.sink.mine()
    drain(self.owner, self.sink)
    self.assertEqual((self.rows()["t1\x1fk"]["status"], self.rows()["t1\x1fk2"]["status"]), ("sent", "anchored"))
    self.assertEqual(erase_person(self.owner, "t1", "acc"), 1)
    self.assertIsNone(self.rows()["t1\x1fk"])
    self.assertNotIn(sent["cid"], self.owner.store["r1fs"])
    self.assertEqual(self.rows()["t1\x1fk2"]["status"], "anchored")

  def test_erasure_keeps_a_sent_row_the_chain_confirmed_while_its_time_is_unread(self):
    kept = event(self.owner, account_id="acc")
    self.sink.attested_at = lambda hash_hex, registry=None: 0
    drain(self.owner, self.sink)
    self.sink.mine()
    drain(self.owner, self.sink)
    self.assertFalse(erasable(self.rows()["t1\x1fk"]))
    self.assertEqual(erase_person(self.owner, "t1", "acc"), 0)
    self.assertEqual(self.rows()["t1\x1fk"]["status"], "sent")
    self.assertIn(kept["cid"], self.owner.store["r1fs"])

  def test_a_confirmed_row_is_anchored_from_the_registry_that_holds_it_after_a_registry_change(self):
    self.sink.attested_at = lambda hash_hex, registry=None: 0
    event(self.owner)
    drain(self.owner, self.sink)
    self.sink.mine()
    drain(self.owner, self.sink)
    old, attested = self.sink.registry_address, int(time.time())
    moved = FakeAnchorSink()  # the new registry does not hold the record
    moved.registry_address = "another"
    moved.attested_at = lambda hash_hex, registry=None: attested if registry == old else 0
    self.rows()["t1\x1fk"]["sent_at"] -= outbox.REQUEUE_SECONDS
    drain(self.owner, moved)
    row = self.rows()["t1\x1fk"]
    self.assertEqual((row["status"], row.get("anchored_at"), moved.sends), ("anchored", attested, []))

  def test_the_tx_hash_comes_from_the_registry_the_date_came_from_after_a_registry_change(self):
    from unittest.mock import patch
    for old_tx in ("0x" + "0a" * 32, None):
      self.setUp()
      event(self.owner)
      drain(self.owner, self.sink)
      self.sink.mine()
      self.rows()["t1\x1fk"]["tx_hash"] = None  # the answer of the send was lost
      old = self.sink.registry_address
      moved = FakeAnchorSink()  # the new registry holds the same hash, sent by another transaction
      moved.registry_address = "another"
      txs = {old: old_tx, "another": "0x" + "0b" * 32}
      moved.find_tx = lambda hash_hex, registry=None: txs[registry or moved.registry_address]
      self.sink.find_tx = moved.find_tx
      self.sink.attested_at = lambda hash_hex, registry=None: 1
      with patch.object(outbox, "TX_LOOKUPS_PER_DRAIN", 0):
        drain(self.owner, self.sink)  # confirmed and dated by the old registry, tx hash not looked up yet
      drain(self.owner, moved)
      row = self.rows()["t1\x1fk"]
      self.assertEqual((row["status"], row["tx_hash"], moved.sends), ("anchored", old_tx, []))

  def test_a_deployment_without_an_attestation_key_writes_nothing(self):
    owner = FakeOwner(key="  ")
    self.assertIsNone(event(owner))
    self.assertEqual((owner.store["r1fs"], owner.store["cstore"]), ({}, {}))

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

  def test_two_tenants_with_one_subject_and_event_key_see_only_their_own(self):
    a = event(self.owner, tenant_id="t1")
    b = event(self.owner, tenant_id="t2")
    self.assertNotEqual(a["hash"], b["hash"])
    self.assertEqual([r["hash"] for r in list_anchors(self.owner, "t1", "job-1")], [a["hash"]])
    self.assertEqual([r["hash"] for r in list_anchors(self.owner, "t2", "job-1")], [b["hash"]])
    self.assertEqual(json.loads(read_body(self.owner, "t2", "k"))["tenant_id"], "t2")

  def test_same_event_key_returns_the_same_anchor(self):
    first = event(self.owner)
    again = event(self.owner)
    self.assertEqual((first["cid"], first["hash"]), (again["cid"], again["hash"]))
    self.assertEqual(len(list_anchors(self.owner, "t1", "job-1")), 1)

  def test_read_back_bytes_equal_hashed_bytes(self):
    anchored = event(self.owner)
    self.assertEqual(hash_body(read_body(self.owner, "t1", "k")), anchored["hash"])

  def test_queued_anchor_survives_restart_and_anchors_once(self):
    anchored = event(self.owner)
    restarted = FakeOwner(self.owner.store)
    drain(restarted, self.sink)
    self.assertEqual(list_anchors(restarted, "t1", "job-1")[0]["status"], "sent")  # tx hash alone is not anchored
    self.sink.mine()
    drain(FakeOwner(self.owner.store), self.sink)
    drain(FakeOwner(self.owner.store), self.sink)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "anchored")
    self.assertEqual(self.sink.sends, [anchored["hash"]])

  def test_crash_after_acceptance_replays_and_ends_anchored_once(self):
    anchored = event(self.owner)
    self.sink.send(anchored["hash"], 3, 7, 9)  # accepted, status never persisted
    drain(self.owner, self.sink)  # replay: duplicate, not confirmed yet
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")
    self.sink.mine()
    drain(self.owner, self.sink)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "anchored")
    self.assertEqual(self.sink.sends, [anchored["hash"]])

  def test_transient_error_stays_queued_and_retries_only_after_a_doubling_wait(self):
    event(self.owner)
    self.sink.transient = 2
    drain(self.owner, self.sink)
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["attempts"]), ("queued", 1))
    self.assertTrue(row["last_error"])
    first_wait = row["retry_at"] - time.time()
    self.assertAlmostEqual(first_wait, 2 * outbox.RETRY_BASE_SECONDS, delta=5)
    drain(self.owner, self.sink)  # inside the wait: no send, no write
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0], row)
    self.end_retry_waits()
    drain(self.owner, self.sink)
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertAlmostEqual(row["retry_at"] - time.time(), 2 * first_wait, delta=5)
    self.rows()["t1\x1fk"]["attempts"] = 30
    self.end_retry_waits()
    self.sink.transient = 1
    drain(self.owner, self.sink)
    self.assertLessEqual(list_anchors(self.owner, "t1", "job-1")[0]["retry_at"] - time.time(), outbox.RETRY_MAX_SECONDS)
    self.end_retry_waits()
    drain(self.owner, self.sink)
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual(row["status"], "sent")
    self.assertNotIn("retry_at", row)

  def test_revert_is_terminal(self):
    event(self.owner)
    self.sink.revert = True
    drain(self.owner, self.sink)
    drain(self.owner, self.sink)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "failed")
    self.assertEqual(self.sink.sends, [])

  def test_a_row_another_node_wrote_is_drained_by_any_node_and_sent_once(self):
    anchored = event(FakeOwner(self.owner.store, addr="0xai_other"))
    drain(self.owner, self.sink)
    drain(FakeOwner(self.owner.store, addr="0xai_other"), self.sink)
    self.assertEqual(self.sink.sends, [anchored["hash"]])
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")

  def test_a_row_keeps_the_account_and_the_event_time_as_its_creation_time(self):
    event(self.owner, account_id="acct-1")
    stored = self.rows()["t1\x1fk"]
    self.assertEqual((stored["account_id"], stored["created_at"]), ("acct-1", 1797760800))  # `date -ud @1797760800`: 2026-12-20T10:00:00Z

  def test_confirm_failure_keeps_tx_hash_and_other_tenants_advance(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    sink = RaisingSink(confirm_exc=TimeoutError("rpc https://x/KEY123"))
    drain(self.owner, sink)
    for tenant in ("t1", "t2"):
      row = list_anchors(self.owner, tenant, "job-1")[0]
      self.assertEqual(row["status"], "sent")
      self.assertTrue(row["tx_hash"])
      self.assertEqual(row["last_error"], "TimeoutError")
    self.assertEqual(len(sink.sends), 2)

  def test_a_send_whose_answer_was_lost_is_anchored_with_the_tx_hash_from_the_chain_log(self):
    class LostAnswerSink(FakeAnchorSink):
      """The first send lands but its answer is lost (RPC timeout, HTTP 429); the log lookup is rate limited once."""
      lookups = []

      def send(self, *args):
        tx_hash = super().send(*args)
        if len(self.sends) == 1:
          raise SinkTransientError("HTTPError")
        return tx_hash

      def find_tx(self, hash_hex, registry=None):
        self.lookups.append(hash_hex)
        if len(self.lookups) == 1:
          raise SinkTransientError("HTTPError")
        return "0x" + "ab" * 32

    sink = LostAnswerSink()
    event(self.owner)
    drain(self.owner, sink)
    self.end_retry_waits()
    sink.mine()
    drain(self.owner, sink)  # the resend is a duplicate: confirmed, its tx hash still unknown after one failed lookup
    row = self.rows()["t1\x1fk"]
    self.assertEqual((row["status"], row["tx_hash"], len(sink.sends)), ("anchored", None, 1))
    drain(self.owner, sink)
    self.assertEqual(self.rows()["t1\x1fk"]["tx_hash"], "0x" + "ab" * 32)
    drain(self.owner, sink)
    self.assertEqual(len(sink.lookups), 2)  # found: never looked up again

  def test_an_anchored_row_whose_tx_is_not_in_the_log_stops_looking_after_the_lookup_cap(self):
    event(self.owner)
    self.sink.mine = lambda: None
    self.sink.chain[next(iter(self.rows().values()))["hash"]] = ("scan", "launched", "blackbox")  # sent elsewhere
    for _ in range(outbox.TX_LOOKUPS + 2):
      drain(self.owner, self.sink)
    row = self.rows()["t1\x1fk"]
    self.assertEqual((row["status"], row["tx_hash"], row["tx_lookups"]), ("anchored", None, outbox.TX_LOOKUPS))

  def test_a_drain_runs_at_most_ten_lookups_and_a_refused_lookup_costs_none(self):
    class RateLimited(FakeAnchorSink):
      calls = 0

      def find_tx(self, hash_hex, registry=None):
        self.calls += 1
        raise SinkTransientError("HTTPError")

    sink = RateLimited()
    for index in range(13):
      sink.chain[event(self.owner, tenant_id=f"t{index}")["hash"]] = ("scan", "launched", "blackbox")  # sent elsewhere
    drain(self.owner, sink)  # anchors every row; lookups stop at the budget
    self.assertEqual(sink.calls, 10)
    self.assertTrue(all("tx_lookups" not in row for row in self.rows().values()))

  def file_events(self):
    """One row per file-event kind, each naming its own file hash, and the rows that keep their body hash."""
    files = {
      "agreement_uploaded": event(self.owner, event_key="au", category="agreement", event_type="uploaded",
                                  item_type="other", payload={"parent_id": "c_1", "file_sha256": "a1" * 32}),
      "agreement_activated": event(self.owner, event_key="aa", category="agreement", event_type="activated",
                                   item_type="framework_agreement", payload={"parent_id": "c_1", "file_sha256": "a2" * 32}),
      "signed_report_uploaded": event(self.owner, event_key="sr", category="signed_report", event_type="uploaded",
                                      item_type="assessment_report",
                                      payload={"job_id": "job-1", "pass_nr": 1, "file_sha256": "a3" * 32}),
      "qualification_uploaded": event(self.owner, event_key="q", category="qualification", event_type="uploaded",
                                      item_type="qualification_certificate", payload={"person_id": "p", "file_sha256": "a4" * 32}),
      "contract_activated": event(self.owner, event_key="ca", category="agreement", event_type="activated",
                                  item_type="contract", payload={"version": 1, "nodes": [], "document_sha256": "a6" * 32}),
      "engagement_activated": event(self.owner, event_key="ea", category="agreement", event_type="activated",
                                    item_type="engagement", payload={"version": 1, "nodes": [], "document_sha256": "a7" * 32}),
      "scan_completed": event(self.owner, event_key="c", event_type="completed",
                              payload={"pass": 1, "report_cid": "QmR", "report_sha256": "a5" * 32}),
    }
    bodies = {
      "engagement_without_pack": event(self.owner, event_key="np", category="agreement", event_type="activated",
                                       item_type="engagement", payload={"version": 1, "nodes": [], "signer": []}),
      "scan_launched": event(self.owner),
      "scan_stopped": event(self.owner, event_key="st", event_type="stopped", payload={"stop_type": "SOFT", "pass": 1}),
    }
    return files, bodies

  def test_each_file_event_kind_is_attested_by_its_file_sha256_and_keeps_its_body_hash_for_the_body(self):
    files, _ = self.file_events()
    expected = {"agreement_uploaded": "a1", "agreement_activated": "a2", "signed_report_uploaded": "a3",
                "qualification_uploaded": "a4", "contract_activated": "a6", "engagement_activated": "a7",
                "scan_completed": "a5"}
    for kind, row in files.items():
      self.assertEqual(row["hash"], expected[kind] * 32, kind)
      self.assertEqual(hash_body(read_body(self.owner, "t1", row["event_key"])), row["body_hash"], kind)

  def test_an_activation_without_a_signed_file_launched_and_stopped_keep_the_body_hash(self):
    _, bodies = self.file_events()
    for kind, row in bodies.items():
      self.assertNotIn("body_hash", row, kind)
      self.assertEqual(hash_body(read_body(self.owner, "t1", row["event_key"])), row["hash"], kind)
    drain(self.owner, self.sink)
    self.assertEqual(len(self.sink.sends), 10)
    self.assertFalse(any(row.get("duplicate") for row in self.rows().values()))

  def test_an_activation_whose_file_bytes_another_row_attested_is_anchored_as_a_duplicate(self):
    event(self.owner, event_key="fw", category="agreement", event_type="activated", item_type="framework_agreement",
          payload={"parent_id": "c_1", "file_sha256": "ab" * 32})
    drain(self.owner, self.sink)
    self.sink.mine()
    drain(self.owner, self.sink)
    first = self.rows()["t1\x1ffw"]
    event(self.owner, category="agreement", event_type="activated", item_type="contract",
          payload={"version": 1, "nodes": [], "document_sha256": "ab" * 32})
    drain(self.owner, self.sink)
    row = self.rows()["t1\x1fk"]
    self.assertEqual((row["status"], row["hash"], row["tx_hash"], row.get("duplicate"), len(self.sink.sends)),
                     ("anchored", "ab" * 32, first["tx_hash"], True, 1))
    self.assertNotIn("duplicate", first)

  def legacy_activation(self, key, **fields):
    """A contract activation as written when it was attested by its body hash."""
    row = event(self.owner, event_key=key, category="agreement", event_type="activated", item_type="contract",
                payload={"version": 1, "nodes": [], "document_sha256": "ab" * 32})
    old = {**row, "hash": row["body_hash"], **fields}
    old.pop("body_hash")
    self.rows()["t1\x1f" + key] = old
    return old

  def test_an_activation_anchored_by_its_body_hash_keeps_its_row_and_reads_as_anchored(self):
    old = self.legacy_activation("old", status="anchored", tx_hash="0x" + "cd" * 32)
    drain(self.owner, self.sink)
    again = event(self.owner, event_key="old", category="agreement", event_type="activated", item_type="contract",
                  payload={"version": 1, "nodes": [], "document_sha256": "ab" * 32})
    self.assertEqual((self.rows()["t1\x1fold"], again, self.sink.sends), (old, old, []))
    self.assertEqual(attestation_dto(JobStateRepository(self.owner).list_attest("t1"), "old", "ab" * 32),
                     {"status": "anchored", "hash": old["hash"], "txHash": old["tx_hash"]})
    self.assertEqual(hash_body(read_body(self.owner, "t1", "old")), old["hash"])

  def test_a_queued_activation_that_was_never_sent_takes_the_file_hash(self):
    old = self.legacy_activation("old")
    drain(self.owner, self.sink)
    row = self.rows()["t1\x1fold"]
    self.assertEqual((row["hash"], row["body_hash"], self.sink.sends), ("ab" * 32, old["hash"], ["ab" * 32]))

  def test_a_second_file_with_bytes_another_row_attested_is_anchored_as_a_duplicate_with_the_first_tx(self):
    payload = {"pass": 1, "report_cid": "QmR", "report_sha256": "ab" * 32}
    event(self.owner, event_key="c1", event_type="completed", payload=payload)
    drain(self.owner, self.sink)
    self.sink.mine()
    drain(self.owner, self.sink)
    first = self.rows()["t1\x1fc1"]
    event(self.owner, event_key="c2", event_type="completed", payload={**payload, "pass": 2})
    drain(self.owner, self.sink)
    second = self.rows()["t1\x1fc2"]
    self.assertEqual((second["status"], second["hash"], second["tx_hash"], second.get("duplicate"), len(self.sink.sends)),
                     ("anchored", "ab" * 32, first["tx_hash"], True, 1))
    self.assertNotIn("duplicate", first)

  def test_a_duplicate_drops_its_own_dropped_tx_for_the_first_records_or_looks_it_up(self):
    payload = {"pass": 1, "report_cid": "QmR", "report_sha256": "ab" * 32}
    for first_tx_known in (True, False):
      self.setUp()
      event(self.owner, event_key="c1", event_type="completed", payload=payload)
      drain(self.owner, self.sink)
      self.sink.mine()
      drain(self.owner, self.sink)
      if not first_tx_known:
        self.rows()["t1\x1fc1"]["tx_hash"] = None
      self.sink.find_tx = lambda hash_hex, registry=None: "0x" + "ee" * 32
      event(self.owner, event_key="c2", event_type="completed", payload={**payload, "pass": 2})
      self.rows()["t1\x1fc2"]["tx_hash"] = "0x" + "dd" * 32  # its own send, dropped and requeued
      first = dict(self.rows()["t1\x1fc1"])
      drain(self.owner, self.sink)
      second = self.rows()["t1\x1fc2"]
      expected = first["tx_hash"] if first_tx_known else "0x" + "ee" * 32
      self.assertEqual((second["status"], second["duplicate"], second["tx_hash"]), ("anchored", True, expected))

  def legacy(self, key, **fields):
    """A completed row as written before the file-hash ruling: its body hash is the row hash."""
    row = event(self.owner, event_key=key, event_type="completed",
                payload={"pass": 1, "report_cid": "QmR", "report_sha256": "ab" * 32},
                display={"pass": 1, "reportSha256": "ab" * 32})
    old = {**row, "hash": row["body_hash"], **fields}
    old.pop("body_hash")
    self.rows()["t1\x1f" + key] = old
    return old

  def test_a_queued_or_failed_legacy_row_takes_the_file_hash_unless_its_body_hash_landed(self):
    self.legacy("old", attempts=1)
    failed = self.legacy("failed", status="failed", attempts=1, last_error="SinkReverted")
    landed = self.legacy("landed")  # attempts 0: a lost send still counts
    self.sink.chain[landed["hash"]] = ("scan", "completed", "blackbox")
    drain(self.owner, self.sink)
    old, kept, failed_now = (self.rows()["t1\x1f" + key] for key in ("old", "landed", "failed"))
    self.assertEqual((old["hash"], old["status"]), ("ab" * 32, "sent"))
    self.assertEqual(hash_body(read_body(self.owner, "t1", "old")), old["body_hash"])
    self.assertEqual((kept["status"], kept["hash"], kept["body_hash"]), ("anchored", landed["hash"], landed["hash"]))
    self.assertEqual((failed_now["status"], failed_now["hash"], failed_now["body_hash"]), ("failed", "ab" * 32, failed["hash"]))
    self.assertEqual(self.sink.sends, ["ab" * 32])

  def test_a_legacy_row_broadcast_once_keeps_its_body_hash(self):
    for key, fields in (("tx", {"tx_hash": "0x" + "cd" * 32}), ("at", {"sent_at": 1.0})):
      old = self.legacy(key, **fields)
      drain(self.owner, self.sink)
      row = self.rows()["t1\x1f" + key]
      self.assertEqual((row["hash"], "body_hash" in row), (old["hash"], False), key)

  def test_a_legacy_row_whose_landed_check_fails_is_neither_swapped_nor_sent(self):
    old = self.legacy("old")
    self.sink.landed = lambda hash_hex: (_ for _ in ()).throw(SinkTransientError("HTTPError"))
    drain(self.owner, self.sink)
    self.assertEqual((self.rows()["t1\x1fold"], self.sink.sends), (old, []))

  def test_a_legacy_row_with_a_malformed_file_hash_fails_and_is_logged(self):
    self.legacy("bad", display={"pass": 1, "reportSha256": "AB" * 32})
    drain(self.owner, self.sink)
    row = self.rows()["t1\x1fbad"]
    self.assertEqual((row["status"], row["last_error"], self.sink.sends), ("failed", "InvalidFileHash", []))
    self.assertTrue(any("InvalidFileHash" in line for line in self.owner.logs))

  def test_a_row_error_is_logged_once_per_change_and_a_storm_is_capped(self):
    for index in range(outbox.LOG_LINES_PER_DRAIN + 2):
      event(self.owner, tenant_id=f"t{index}")
    sink = RaisingSink(send_exc=SinkTransientError("rpc https://x/KEY123"))
    drain(self.owner, sink)
    self.assertEqual(len(self.owner.logs), outbox.LOG_LINES_PER_DRAIN + 1)
    self.assertIn("2 more anchor errors", self.owner.logs[-1])
    self.assertIn("queued: SinkTransientError", self.owner.logs[0])
    self.assertFalse(any("KEY123" in line for line in self.owner.logs))
    self.end_retry_waits()
    drain(self.owner, sink)  # the same error again: nothing new to log
    self.assertEqual(len(self.owner.logs), outbox.LOG_LINES_PER_DRAIN + 1)

  def test_plain_send_exception_does_not_abort_the_tick(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    sink = RaisingSink(send_exc=ValueError("secret KEY123"))
    drain(self.owner, sink)
    for tenant in ("t1", "t2"):
      row = list_anchors(self.owner, tenant, "job-1")[0]
      self.assertEqual((row["status"], row["attempts"], row["last_error"]), ("queued", 1, "ValueError"))
      self.assertNotIn("KEY123", json.dumps(row))
    sink.send_exc = None
    self.end_retry_waits()
    drain(self.owner, sink)
    self.assertEqual(len(sink.sends), 2)

  def test_progress_clears_last_error_and_keeps_failed_attempt_count(self):
    event(self.owner)
    self.sink.transient = 1
    drain(self.owner, self.sink)
    self.end_retry_waits()
    drain(self.owner, self.sink)
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["attempts"], row["last_error"]), ("sent", 1, None))

  def test_event_key_retry_with_other_args_returns_original_anchor(self):
    first = event(self.owner)
    again = event(self.owner, subject_id="job-2", category="signed_report", event_type="stopped", item_type="greybox")
    self.assertEqual(again["hash"], first["hash"])
    row = list_anchors(self.owner, "t1", "job-1")[0]
    body = json.loads(read_body(self.owner, "t1", "k"))
    self.assertEqual((row["subject_id"], row["category"], row["event_type"], row["item_type"]),
                     (body["subject_id"], body["category"], body["event_type"], body["item_type"]))
    self.assertEqual(list_anchors(self.owner, "t1", "job-2"), [])

  def test_an_unknown_event_key_has_no_body_and_no_attestation(self):
    event(self.owner)
    self.assertIsNone(read_body(self.owner, "t1", "other"))
    self.assertIsNone(attestation_dto({}, "k"))

  def test_body_swapped_in_r1fs_is_rejected(self):
    anchored = event(self.owner)
    self.owner.store["r1fs"][anchored["cid"]] = {"other": 1}
    with self.assertRaises(AttestationStoreError):
      read_body(self.owner, "t1", "k")

  def test_invalid_tenant_writes_nothing_to_r1fs(self):
    for tenant in ("", None, "a\x1fb"):
      with self.assertRaises(ValueError):
        event(self.owner, tenant_id=tenant)
    self.assertEqual(self.owner.store["r1fs"], {})

  def test_a_body_whose_row_write_failed_is_unpinned_and_one_whose_row_landed_here_is_kept(self):
    self.owner.hset_raises = {"t1\x1f"}
    with self.assertRaises(TimeoutError):
      event(self.owner)
    self.assertEqual(self.owner.store["r1fs"], {})  # no row names it, so no purge would find it
    self.owner.hset_raises, self.owner.confirm_writes, self.owner.store_unconfirmed = None, False, True
    with self.assertRaises(AttestationStoreError):
      event(self.owner)
    self.assertEqual(list(self.owner.store["r1fs"]), [self.rows()["t1\x1fk"]["cid"]])

  def test_a_crash_at_each_write_step_converges_on_one_row_on_the_rerun(self):
    for step in ("body", "row", "row_unconfirmed"):
      with self.subTest(step=step):
        owner = FakeOwner()
        if step == "body":
          owner.add_json = lambda payload, **kwargs: (_ for _ in ()).throw(TimeoutError("r1fs"))
        elif step == "row":
          owner.hset_raises = {"t1\x1f"}
        else:
          owner.confirm_writes, owner.store_unconfirmed = False, True  # the row is written here only
        with self.assertRaises(Exception):
          event(owner)
        rerun = FakeOwner(owner.store)  # the retry, after a restart
        first = event(rerun)
        self.assertEqual(event(FakeOwner(owner.store, addr="0xai_node2"))["hash"], first["hash"])
        self.assertEqual(len(owner.store["cstore"][ROWS]), 1)

  def test_a_row_seen_but_not_confirmed_is_written_again_until_confirmed(self):
    self.owner.store_unconfirmed = True
    self.owner.confirm_writes = False
    with self.assertRaises(AttestationStoreError):
      event(self.owner)  # the row now exists locally, unconfirmed
    with self.assertRaises(AttestationStoreError):
      event(self.owner)  # a retry rewrites it, still unconfirmed
    self.owner.confirm_writes = True
    before = self.owner.chainstore_hset_calls
    first = event(self.owner)
    event(self.owner)
    self.assertEqual(self.owner.chainstore_hset_calls - before, 1)  # rewritten once, confirmed, then trusted
    self.assertEqual(len(self.rows()), 1)
    self.assertEqual(event(FakeOwner(self.owner.store))["hash"], first["hash"])

  def test_a_rewrite_never_resets_a_sent_row(self):
    first = event(self.owner)
    drain(FakeOwner(self.owner.store), self.sink)
    self.assertEqual(event(FakeOwner(self.owner.store))["status"], "sent")
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "sent")
    self.assertEqual(self.sink.sends, [first["hash"]])

  def test_retry_of_an_event_key_ignores_invalid_codes(self):
    first = event(self.owner)
    again = event(self.owner, category="unknown")
    self.assertEqual(again["hash"], first["hash"])
    with self.assertRaises(ValueError):
      event(self.owner, event_key="fresh", category="unknown")

  def test_store_error_on_one_row_does_not_abort_the_tick(self):
    event(self.owner, tenant_id="t1")
    event(self.owner, tenant_id="t2")
    self.owner.hset_raises = {"t1\x1f"}
    drain(self.owner, self.sink)
    self.owner.hset_raises = None
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["status"], "queued")
    self.assertEqual(list_anchors(self.owner, "t2", "job-1")[0]["status"], "sent")

  def test_anchoring_clears_a_confirm_error(self):
    event(self.owner)
    sink = RaisingSink(confirm_exc=TimeoutError("rpc"))
    drain(self.owner, sink)
    self.assertEqual(list_anchors(self.owner, "t1", "job-1")[0]["last_error"], "TimeoutError")
    sink.confirm_exc = None
    sink.mine()
    drain(self.owner, sink)
    row = list_anchors(self.owner, "t1", "job-1")[0]
    self.assertEqual((row["status"], row["last_error"]), ("anchored", None))


if __name__ == "__main__":
  unittest.main()
