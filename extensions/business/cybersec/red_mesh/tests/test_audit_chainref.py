"""RM-313 Thin V2 WP-2: the chain reference rows, the intent hook and the trail check (design 5 and 9)."""
from uuid import uuid4

import pytest
from eth_utils import to_checksum_address

from extensions.business.cybersec.red_mesh.services import audit_chainref as chainref
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore
from extensions.business.cybersec.red_mesh.tenancy.audit import validate_entry
from .test_audit_trail import MemoryOwner, body, plugin_fixture

NAMESPACE = "namespace"
RECORDING = {"CHAIN_ID": 84532, "RECORD_LOG_ADDRESS": to_checksum_address("0x" + "22" * 20), "PRIVATE_KEY": "0x" + "11" * 32}


class Node(MemoryOwner):
  """One node on a CStore dict shared with the other nodes."""

  def __init__(self, address, fields=None):
    super().__init__()
    self.ee_addr = address
    if fields is not None:
      self.fields = fields
    self.now = 1000.0
    self.lines = []

  def time(self):
    return self.now

  def P(self, text, **_kwargs):
    self.lines.append(text)


def store_of(node):
  store = CstoreAuditStore(node, NAMESPACE)
  chainref.attach(store)
  return store


def refs_of(node):
  return chainref.ChainRefs(node, NAMESPACE)


def row_of(node, entry):
  return refs_of(node).get(chainref.row_field("audit_entry", entry["entry_hash"]))


def tick(node, now):
  """What the service does with the trail check of this node's open rows."""
  node.now = now
  refs, store = refs_of(node), CstoreAuditStore(node, NAMESPACE)
  for field in refs.open_fields():
    row = refs.get(field)
    updates, done = chainref.check_row(store, refs, row, now)
    refs.apply(field, row, updates, done)


def test_a_normal_append_gives_a_stored_row_with_the_v1_hash():
  node = Node("node-a")
  entry = store_of(node).append(body())
  row = row_of(node, entry)
  assert row["state"] == "stored" and row["in_trail"] is True and row["node"] == "node-a"
  assert row["entry"] == entry
  validate_entry(row["entry"], NAMESPACE)  # the hash sent to the chain is the V1 entry_hash and recomputes
  assert refs_of(node).open_fields() == [f"audit_entry:{entry['entry_hash']}"]


def test_the_audit_writer_writes_rows_only_with_recording_on():
  for config, rows in ((None, 0), (RECORDING, 1), ({**RECORDING, "RECORD_LOG_ADDRESS": ""}, 0), ({**RECORDING, "PRIVATE_KEY": ""}, 0)):
    node = Node("node-a")
    plugin, _ = plugin_fixture(node)
    if config:
      plugin.config_data = {"ATTESTATION": config}
    plugin._log_audit_event("settings_changed", {"tenant_id": "tenant-x", "actor": "alice"})
    stored = CstoreAuditStore(node, NAMESPACE).list()["entries"]
    assert len(stored) == 1  # an entry is written whatever the switch says
    assert len([key for store, key in node.fields if store.endswith(f":chainref:{NAMESPACE}")]) == rows


def test_a_replayed_request_writes_no_second_row():
  node = Node("node-a")
  plugin, _ = plugin_fixture(node)
  plugin.config_data = {"ATTESTATION": RECORDING}
  request = str(uuid4())
  details = {"tenant_id": "tenant-x", "actor": "alice", "audit_request_id": request}
  first = plugin._log_audit_event("settings_changed", details)
  again = plugin._log_audit_event("settings_changed", details)
  assert again["_already_decided"] is True and again["entry_hash"] == first["entry_hash"]
  assert [key for store, key in node.fields if store.endswith(f":chainref:{NAMESPACE}")] == [f"audit_entry:{first['entry_hash']}"]


def test_a_failing_row_write_is_logged_by_type_and_never_fails_the_append():
  node = Node("node-a")
  plugin, _ = plugin_fixture(node)
  plugin.config_data = {"ATTESTATION": RECORDING}
  logged = []
  plugin.P = lambda text, **_kwargs: logged.append(text)
  write = node.chainstore_hset

  def broken(*, hkey, key, value):
    if "chainref" in hkey:
      raise ConnectionError("https://rpc.example/secret-key unreachable")
    return write(hkey=hkey, key=key, value=value)

  plugin.chainstore_hset = broken
  entry = plugin._log_audit_event("settings_changed", {"tenant_id": "tenant-x", "actor": "alice"})
  assert entry["seq"] == 1 and entry["entry_hash"]
  assert logged and any("ConnectionError" in line for line in logged)
  assert not any("rpc.example" in line or "secret-key" in line for line in logged)
  assert chainref.hook_errors(plugin) >= 1  # counted


def test_a_failed_intent_write_still_lets_the_post_append_write_make_the_row():
  node = Node("node-a")
  write, calls = node.chainstore_hset, []

  def first_row_write_fails(*, hkey, key, value):
    if hkey.endswith(f":chainref:{NAMESPACE}") and not calls:
      calls.append(key)
      raise OSError("cstore down")
    return write(hkey=hkey, key=key, value=value)

  node.chainstore_hset = first_row_write_fails
  store = store_of(node)
  entry = store.append(body())
  assert entry["seq"] == 1 and row_of(node, entry) is None  # only the intent write failed
  chainref.write_row(refs_of(node), entry)
  assert row_of(node, entry)["state"] == "stored"
  chainref.write_row(refs_of(node), entry)  # a second write changes nothing
  assert len([key for store_key, key in node.fields if store_key.endswith(":chainref:" + NAMESPACE)]) == 1


def test_a_crash_after_the_slot_write_leaves_the_intent_row():
  node = Node("node-a")
  store = store_of(node)

  class Crash(BaseException):
    pass

  def crash(_value):
    raise Crash()

  store._indexes = crash  # the process dies after the slot write, before `append` returns
  with pytest.raises(Crash):
    store.append(body())
  slot = node.fields[(store.chain_key, f"{1:012d}")]
  assert row_of(node, slot)["entry"] == slot  # the row exists although the post-append write never ran


def test_rows_of_two_nodes_never_share_a_field_and_a_node_writes_only_its_own_entry():
  fields = {}
  a, b = Node("node-a", fields), Node("node-b", fields)
  first = store_of(a).append(body())
  second = store_of(b).append(body())
  assert chainref.write_row(refs_of(a), second) is None  # another node's entry: no row
  assert row_of(a, first)["node"] == "node-a" and row_of(b, second)["node"] == "node-b"
  assert refs_of(a).open_key != refs_of(b).open_key
  assert refs_of(a).open_fields() == [f"audit_entry:{first['entry_hash']}"]
  assert refs_of(b).open_fields() == [f"audit_entry:{second['entry_hash']}"]


def test_the_v1_race_is_found_after_the_readback_and_kept_whole():
  fields = {}
  a, b = Node("node-a", fields), Node("node-b", fields)
  store_a, store_b = store_of(a), store_of(b)
  entries, raced = {}, []
  write = b.chainstore_hset

  def b_slot_write_runs_a_whole_append(*, hkey, key, value):
    if key == f"{1:012d}" and not raced:
      raced.append(True)
      entries["a"] = store_a.append(body())  # A reads the same head, writes its slot and head first
    return write(hkey=hkey, key=key, value=value)

  b.chainstore_hset = b_slot_write_runs_a_whole_append
  entries["b"] = store_b.append(body())
  assert CstoreAuditStore(a, NAMESPACE).list()["entries"] == [entries["b"]]  # V1 lost A's entry silently
  split_key = refs_of(a).split_key
  assert (split_key, entries["a"]["entry_hash"]) not in fields
  tick(a, a.now + 1)  # inside the read-back delay: nothing yet
  assert row_of(a, entries["a"])["in_trail"] is True
  tick(a, a.now + chainref.READBACK_SECONDS)
  tick(b, b.now + chainref.READBACK_SECONDS)
  assert row_of(a, entries["a"])["in_trail"] is False
  assert fields[(split_key, entries["a"]["entry_hash"])] == entries["a"]  # the whole entry
  assert row_of(b, entries["b"])["in_trail"] is True and (split_key, entries["b"]["entry_hash"]) not in fields
  assert chainref.chain_state(row_of(a, entries["a"]), 1, 1, True) == "not_in_trail"


def test_an_empty_slot_is_never_replaced_it_stays_open_and_is_read_again():
  # Rule changed (Codex run 7): a read that returns nothing is not a read of another entry, so the first check no longer marks the row replaced
  # after the grace; only a stored entry with another hash does (test_the_v1_race_is_found_after_the_readback_and_kept_whole).
  node = Node("node-a")
  store = store_of(node)
  entry = store.append(body())
  refs, field = refs_of(node), f"audit_entry:{entry['entry_hash']}"
  slot = (store.chain_key, f"{1:012d}")
  held = node.fields.pop(slot)  # one transient miss, long after the row was stored (a restart past the grace)
  tick(node, 1000.0 + chainref.GRACE_SECONDS)
  assert row_of(node, entry)["in_trail"] is True and row_of(node, entry)["confirmed"] is False
  assert refs.get_split(entry["entry_hash"]) is None and refs.open_fields() == [field]  # undecided: the marker stays
  node.fields[slot] = held
  tick(node, 1000.0 + chainref.GRACE_SECONDS + 10)
  assert row_of(node, entry)["confirmed"] is True  # the slot is readable again: the hash may go out


def test_the_late_recheck_reads_once_one_hour_after_recorded_and_leaves_the_open_list():
  node = Node("node-a")
  store = store_of(node)
  entry = store.append(body())
  refs, field = refs_of(node), f"audit_entry:{entry['entry_hash']}"
  refs.apply(field, row_of(node, entry), {"state": "recorded", "recorded_seen_at": 2000.0}, False)
  tick(node, 2000.0 + chainref.RECHECK_SECONDS - 1)
  assert refs.open_fields() == [field]  # not due yet
  other = {**entry, "node": "node-b", "entry_hash": "f" * 64}
  node.fields[(store.chain_key, f"{1:012d}")] = other  # replaced inside the hour
  tick(node, 2000.0 + chainref.RECHECK_SECONDS)
  assert row_of(node, entry)["in_trail"] is False
  assert refs.get_split(entry["entry_hash"]) == entry
  assert refs.open_fields() == []


def test_codex6_an_empty_read_on_the_late_recheck_of_a_recorded_row_is_not_checked_never_replaced():
  node = Node("node-a")
  store = store_of(node)
  entry = store.append(body())
  refs, field = refs_of(node), f"audit_entry:{entry['entry_hash']}"
  refs.apply(field, row_of(node, entry), {"state": "recorded", "recorded_seen_at": 2000.0}, False)
  slot = (store.chain_key, f"{1:012d}")
  held = node.fields.pop(slot)  # one transient miss: the slot reads as empty
  tick(node, 2000.0 + chainref.RECHECK_SECONDS)
  assert row_of(node, entry)["in_trail"] is not False and refs.get_split(entry["entry_hash"]) is None
  assert refs.open_fields() == [field]  # not decided: read again on the next tick
  node.fields[slot] = held
  tick(node, 2000.0 + chainref.RECHECK_SECONDS + 10)
  assert row_of(node, entry)["in_trail"] is True and refs.open_fields() == []


def test_the_wording_of_an_entry_with_no_row():
  assert chainref.BADGES[chainref.chain_state(None, 5, 5, True)] == "No chain record found"
  assert chainref.BADGES[chainref.chain_state(None, 4, 5, True)] == "Not recorded"  # below the start mark
  assert chainref.BADGES[chainref.chain_state(None, 9, 5, False)] == "Not recorded"  # recording off
  assert chainref.BADGES[chainref.chain_state(None, 9, None, True)] == "Not recorded"  # never switched on
  assert chainref.BADGES[chainref.chain_state({"state": "failed"}, 9, 5, True)] == "Not sent: chain problem"


def test_two_nodes_that_start_recording_at_once_give_every_reader_the_lowest_boundary():
  fields = {}
  a, b = Node("node-a", fields), Node("node-b", fields)
  refs_a, refs_b = refs_of(a), refs_of(b)
  a_start, b_start = refs_a.start, refs_b.start
  refs_a.start = refs_b.start = lambda: None  # both read "not set" before either writes
  refs_a.ensure_start(6)
  refs_b.ensure_start(7)
  refs_a.start, refs_b.start = a_start, b_start
  assert refs_a.start() == refs_b.start() == 6  # the later write does not decide it
  refs_b.ensure_start(9)
  assert refs_b.start() == 6


def test_the_intent_hook_does_two_store_writes_and_no_read_inside_the_audit_lock():
  node = Node("node-a")
  store = store_of(node)
  store.append(body())  # the first append loads this node's open list
  hook, inside, calls = store.before_slot_write, [], []

  def counted(entry):
    inside.append(True)
    hook(entry)
    inside.pop()

  store.before_slot_write = counted
  for name in ("chainstore_hget", "chainstore_hkeys", "chainstore_hset"):
    original = getattr(node, name)

    def wrap(*, _original=original, _name=name, **kwargs):
      if inside:
        calls.append(_name)
      return _original(**kwargs)

    setattr(node, name, wrap)
  store.append(body())
  assert calls == ["chainstore_hset", "chainstore_hset"]  # the open list, then the row


def test_a_settled_row_is_not_read_or_written_again_by_the_trail_check():
  node = Node("node-a")
  entry = store_of(node).append(body())
  tick(node, 1000.0 + chainref.READBACK_SECONDS)
  row = row_of(node, entry)
  assert row["confirmed"] is True and row["in_trail"] is True
  reads, writes = [], []
  original, write = CstoreAuditStore.raw_entry, node.chainstore_hset
  CstoreAuditStore.raw_entry = lambda self, *args, **kwargs: reads.append(args) or original(self, *args, **kwargs)
  node.chainstore_hset = lambda **kwargs: writes.append(kwargs["key"]) or write(**kwargs)
  try:
    for index in range(5):
      tick(node, 1100.0 + index)
  finally:
    CstoreAuditStore.raw_entry = original
  assert reads == [] and writes == [] and row_of(node, entry) == row


def test_the_last_trail_check_keeps_only_the_seq_and_hash_of_the_entry():
  node = Node("node-a")
  entry = store_of(node).append(body())
  refs, field = refs_of(node), f"audit_entry:{entry['entry_hash']}"
  refs.apply(field, row_of(node, entry), {"state": "recorded", "recorded_seen_at": 2000.0}, False)
  tick(node, 2000.0 + chainref.RECHECK_SECONDS)
  assert row_of(node, entry)["entry"] == {"seq": 1, "entry_hash": entry["entry_hash"]} and refs.open_fields() == []


def test_a_slot_race_loser_is_marked_not_in_the_trail_and_its_hash_is_never_sent():
  fields = {}
  a, b = Node("node-a", fields), Node("node-b", fields)
  store_a, store_b = store_of(a), store_of(b)
  entries, raced = {}, []
  write = b.chainstore_hset

  def b_slot_write_runs_a_whole_append(*, hkey, key, value):
    if key == f"{1:012d}" and not raced:
      raced.append(True)
      entries["a"] = store_a.append(body())
    return write(hkey=hkey, key=key, value=value)

  b.chainstore_hset = b_slot_write_runs_a_whole_append
  entries["b"] = store_b.append(body())
  tick(a, a.now + chainref.READBACK_SECONDS)
  tick(b, b.now + chainref.READBACK_SECONDS)
  from extensions.business.cybersec.red_mesh.services import chain_events
  ready = chain_events.AUDIT_ENTRY.ready
  assert ready(row_of(b, entries["b"])) is True  # the entry in the trail may be sent
  assert ready(row_of(a, entries["a"])) is False and row_of(a, entries["a"])["in_trail"] is False  # the loser never is
  assert refs_of(a).open_fields() == []  # and it leaves the open list: the split list keeps its whole entry
  assert refs_of(a).get_split(entries["a"]["entry_hash"]) == entries["a"]


def test_a_tick_costs_by_the_open_rows_and_not_by_history():
  def store_calls(history):
    node = Node("node-a")
    store = store_of(node)
    refs = refs_of(node)
    for index in range(history):
      entry = store.append(body())
      field = f"audit_entry:{entry['entry_hash']}"
      refs.apply(field, row_of(node, entry), {"state": "recorded", "recorded_seen_at": 100.0}, False)
    tick(node, 100.0 + chainref.RECHECK_SECONDS)  # every settled row leaves the open list
    assert refs.open_fields() == []
    node.now = 10 ** 6
    entry = store.append(body())
    calls = []
    for name in ("chainstore_hget", "chainstore_hkeys"):
      original = getattr(node, name)
      setattr(node, name, lambda *, _o=original, _n=name, **kwargs: calls.append(_n) or _o(**kwargs))
    tick(node, 10 ** 6 + chainref.READBACK_SECONDS)
    return len(calls)

  assert store_calls(0) == store_calls(25) > 0


class _SegmentStore:
  """What `observed_in_trail` asks of a store whose slot was compacted into a segment."""

  def __init__(self, archived, status="ok"):
    self.archived, self.status = archived, status

  def raw_entry(self, seq, segments=True):
    return None

  def segment_record_of(self, seq):
    return {"seq_from": 1, "seq_to": 9}

  def segment_entries(self, record):
    return self.status, {entry["seq"]: entry for entry in self.archived}


def test_i6_a_compacted_slot_confirms_only_the_hash_inside_the_segment_and_defers_when_it_cannot_be_read():
  winner, loser = {"seq": 5, "entry_hash": "a" * 64}, {"seq": 5, "entry_hash": "b" * 64}
  row = {"entry": loser, "stored_at": 0.0}
  assert chainref.observed_in_trail(_SegmentStore([winner]), row, 10.0) is False  # the range covers seq 5, the hash is another one
  assert chainref.observed_in_trail(_SegmentStore([loser]), row, 10.0) is True
  assert chainref.observed_in_trail(_SegmentStore([], "unavailable"), row, 10.0) is None
  assert chainref.observed_in_trail(_SegmentStore([], "mismatch"), row, 10.0) is None


def test_c_a_missed_open_list_read_is_not_cached_and_does_not_strand_older_rows():
  a = Node("node-a")
  old = store_of(a).append(body())
  old_field = chainref.row_field("audit_entry", old["entry_hash"])
  b = Node("node-a", fields=a.fields)  # the same node after a restart: empty process memory, the durable list is in the store
  real, misses = b.chainstore_hget, []

  def hget(hkey, key):
    if hkey.endswith(":chainref_open:" + NAMESPACE + ":node-a") and len(misses) < 2:
      misses.append(1)
      return None  # the replica is behind for the first reads
    return real(hkey=hkey, key=key)
  b.chainstore_hget = hget
  assert refs_of(b).open_fields() == []  # the tick read missed
  new = store_of(b).append(body())
  assert set(refs_of(Node("node-a", fields=a.fields)).open_fields()) == {old_field, chainref.row_field("audit_entry", new["entry_hash"])}


def test_c_a_failed_open_list_read_refuses_the_write_instead_of_overwriting():
  a = Node("node-a")
  old = store_of(a).append(body())
  b = Node("node-a", fields=a.fields)

  def hget(hkey, key):
    raise RuntimeError("store down")
  b.chainstore_hget = hget
  with pytest.raises(RuntimeError):
    refs_of(b).add_open("audit_entry:" + "f" * 64, 1.0)
  assert list(refs_of(Node("node-a", fields=a.fields)).open_fields()) == [chainref.row_field("audit_entry", old["entry_hash"])]
