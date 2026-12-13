"""Audit Trail v2 size bound of the format layer (design 3.14 rule 40, 3.15 B, C.2, C.4, C.5, C-18 to C-20, F rows 32 to 34).

The store refuses a record above 524,288 bytes. Rules a writer follows: a marker or inventory page holds at most 1024
elements and has the store field `<addr>.<6 digits>`; a batch has at most 1024 ranges; a drain statement is stored only with
at most 2048 heads; nothing is signed whose canonical stored form is above 393,216 bytes. Readers check none of the counts.
The vector cases `size_*` of `fixtures/audit_v2_vectors.json` run in `test_audit_v2_formats.py`; this file holds what a vector
cannot: the old vectors keep their bytes, the helpers, and every builder's size check."""
import hashlib
import json
import os
import unittest
from unittest import mock

import pytest

pytest.importorskip("eth_account")
pytest.importorskip("cryptography")

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import AuditFormatError, TrailContext  # noqa: E402
from .audit_v2_vector_ops import context  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "fixtures", "audit_v2_vectors.json")) as handle:
  V = json.load(handle)
KEY = lambda name: V["test_only"]["keys"][name]["private_key"]
ADDR = lambda name: V["test_only"]["keys"][name]["address"]
TRAIL = context(V["contexts"]["anchored"]).trail
ADDR_A = "0x" + "ab" * 20

# What the file held before the size bound (410 cases, 21 steps): the sha256 of the cases and of the steps, one JSON line each.
OLD_CASES, OLD_CASES_SHA = 410, "6bb149b932195974635c0063eff65dffcbc1e4e7615f73a3317cc99d0dedf697"
OLD_STEPS_SHA = "27d5875c7daa42c1b8c27547b1040671db7948df4af274e7a142dbb23f031cda"
OLD_ERRORS = ("expect is one of ok, encoding, field, range, signature, binding, hash, order, ranges_invalid, ranges_bytes, merkle, "
              "stored_copy_corrupt, stored_form")


def lines_sha(items):
  return hashlib.sha256("\n".join(json.dumps(i, separators=(",", ":"), ensure_ascii=False) for i in items).encode()).hexdigest()


def code_of(fn, *args, **kwargs):
  with pytest.raises(AuditFormatError) as caught:
    fn(*args, **kwargs)
  return caught.value.code


def ranges_of(count):
  return [{"author": ADDR("author_a"), "epoch": "%016x" % (i + 1), "seq_from": 1, "seq_to": 1, "head_entry_hash": "0x%064x" % (i + 1)} for i in range(count)]


def leaves_of(count):
  return [("0x%064x" % (i + 1), V["steps"][0]["sig"]) for i in range(count)]


class TestOldVectorsKeepTheirBytes(unittest.TestCase):
  def test_the_410_cases_and_21_steps_that_existed_before_are_byte_identical_and_first(self):
    self.assertEqual(lines_sha(V["cases"][:OLD_CASES]), OLD_CASES_SHA)
    self.assertEqual(lines_sha(V["steps"]), OLD_STEPS_SHA)
    self.assertTrue(V["scheme"]["errors"].startswith(OLD_ERRORS))

  def test_new_cases_are_all_named_size_and_come_after_the_old_ones(self):
    new = V["cases"][OLD_CASES:]
    self.assertTrue(new)
    self.assertTrue(all(item["name"].startswith("size_") for item in new))
    self.assertFalse(any(item["name"].startswith("size_") for item in V["cases"][:OLD_CASES]))


class TestPageFieldName(unittest.TestCase):
  def test_format_and_strict_parse_round_trip(self):
    self.assertEqual(f.page_field(ADDR_A, 0), ADDR_A + ".000000")
    self.assertEqual(f.page_field(ADDR_A, 999999), ADDR_A + ".999999")
    for page in (0, 1, 41, 1024, 999999):
      self.assertEqual(f.parse_page_field(f.page_field(ADDR_A, page)), (ADDR_A, page))

  def test_format_refuses_a_page_outside_six_digits_or_not_an_integer(self):
    for page in (-1, 1_000_000):
      self.assertEqual(code_of(f.page_field, ADDR_A, page), "range")
    for page in ("1", 1.0, True, None):
      self.assertEqual(code_of(f.page_field, ADDR_A, page), "field")
    self.assertEqual(code_of(f.page_field, ADDR_A.upper(), 0), "field")

  def test_parse_refuses_every_other_text(self):
    for text in (ADDR_A, ADDR_A + ".", ADDR_A + ".00000", ADDR_A + ".0000000", ADDR_A + ".00000a", ADDR_A + ".+00001", ADDR_A + ".-00001",
                 ADDR_A + ".000001\n", " " + ADDR_A + ".000001", ADDR_A + ".000001.000002", ADDR_A + ".٠٠٠٠٠١",
                 ADDR_A.upper().replace("0X", "0x") + ".000001", ADDR_A[2:] + ".000001", ADDR_A[:-1] + ".000001", ".000001", "", None, 5):
      self.assertEqual(code_of(f.parse_page_field, text), "field", repr(text))


class TestPageArithmetic(unittest.TestCase):
  def test_locate_and_count_split_at_1024(self):
    self.assertEqual([f.locate(i) for i in (0, 1023, 1024, 2047, 2048)], [(0, 0), (0, 1023), (1, 0), (1, 1023), (2, 0)])
    self.assertEqual([f.page_count(n) for n in (0, 1, 1024, 1025, 2048, 2049)], [0, 1, 1, 2, 2, 3])
    self.assertEqual(code_of(f.locate, -1), "range")
    self.assertEqual(code_of(f.locate, 1024 * 1_000_000), "range")  # page 1,000,000 has no 6-digit name

  def test_append_fills_the_last_page_then_starts_one_and_never_changes_a_full_page(self):
    pages = f.append_to_pages([], ["%016x" % i for i in range(1024)])
    self.assertEqual([len(p) for p in pages], [1024])
    more = f.append_to_pages(pages, ["%016x" % i for i in range(1024, 1030)] + ["%016x" % 5])  # 5 is already held
    self.assertEqual([len(p) for p in more], [1024, 6])
    self.assertEqual(more[0], pages[0])
    again = f.append_to_pages(more, ["%016x" % 2000])                                          # a new element goes to the last page
    self.assertEqual([len(p) for p in again], [1024, 7])
    self.assertEqual(again[1], sorted(again[1]))

  def test_append_adopts_tuples_for_pairs(self):
    pages = f.append_to_pages([[(ADDR_A, "0000000000000002")]], [[ADDR_A, "0000000000000001"]])
    self.assertEqual(pages, [[(ADDR_A, "0000000000000001"), (ADDR_A, "0000000000000002")]])


class TestUnionOfPages(unittest.TestCase):
  def elements(self, page):
    if page == "bad":
      raise AuditFormatError("signature", "not validly signed")
    return page

  def test_reads_upward_stops_at_the_first_absent_page_skips_an_invalid_one_and_unites(self):
    pages = [["a", "b"], "bad", ["b", "c"], None, ["z"]]  # page 3 is absent: page 4 is never read
    self.assertEqual(f.union_pages(pages, self.elements), ["a", "b", "c"])

  def test_no_pages_is_the_empty_set_and_an_absent_first_page_hides_the_rest(self):
    self.assertEqual(f.union_pages([], self.elements), [])
    self.assertEqual(f.union_pages([None, ["a"]], self.elements), [])

  def test_pairs_are_united_as_tuples_in_ascending_order(self):
    self.assertEqual(f.union_pages([[[ADDR_A, "02"]], [[ADDR_A, "01"], [ADDR_A, "02"]]], self.elements), [(ADDR_A, "01"), (ADDR_A, "02")])


class TestCaps(unittest.TestCase):
  def test_marker_and_inventory_page_limit_1024(self):
    f.build_marker(trail=TRAIL, author=ADDR("author_a"), epochs=["%016x" % i for i in range(1024)], private_key=KEY("author_a"))
    self.assertEqual(code_of(f.build_marker, trail=TRAIL, author=ADDR("author_a"), epochs=["%016x" % i for i in range(1025)], private_key=KEY("author_a")), "page_cap")
    pairs = lambda n: [[ADDR_A, "%016x" % i] for i in range(n)]
    f.build_inventory(trail=TRAIL, node=ADDR("node_d"), pairs=pairs(1024), private_key=KEY("node_d"))
    self.assertEqual(code_of(f.build_inventory, trail=TRAIL, node=ADDR("node_d"), pairs=pairs(1025), private_key=KEY("node_d")), "page_cap")

  def test_readers_check_no_count(self):
    ctx = context(V["contexts"]["anchored"])
    marker = f.build_marker(trail=TRAIL, author=ADDR("author_a"), epochs=["%016x" % i for i in range(1)], private_key=KEY("author_a"))
    big = f._sign_flat("marker", {k: v for k, v in marker.items() if k != "sig"} | {"epochs": ["%016x" % i for i in range(3000)]}, KEY("author_a"))
    f.verify_marker(big, ctx)                                    # a validly signed marker of 3000 epochs counts
    core = {"v": 2, "trail": TRAIL, "committer": ADDR("committer_c"), "committer_member_id": k.member_id(bytes.fromhex(V["test_only"]["member_key_hex"]), TRAIL, ADDR("committer_c")), "epoch": "%016x" % 1, "bseq": 1, "prev_own": f.ZERO,
            "ranges_hash": f.ranges_hash(ranges_of(1025)), "merkle_root": f.ZERO, "tree_size": 1025, "cut_at": 1}
    # 1025 ranges, 1025 leaves, signed as it is: the reader accepts (it does not look at the number of ranges)
    leaves = leaves_of(1025)
    core["merkle_root"] = f.to_text(f.audit_merkle.root([f.leaf(*pair) for pair in leaves]))
    f.verify_batch(f.sign_batch(core, ranges_of(1025), KEY("committer_c")), ctx, None, leaves)

  def test_cut_batch_ranges_takes_the_first_1024_and_returns_the_rest_with_its_leaves(self):
    ranges = ranges_of(1026)
    ranges[1] = {**ranges[1], "seq_to": 3}                       # range 1 holds 3 leaves
    leaves = leaves_of(1028)
    cut, cut_leaves, rest, rest_leaves = f.cut_batch_ranges(ranges, leaves)
    self.assertEqual((len(cut), len(cut_leaves), len(rest), len(rest_leaves)), (1024, 1026, 2, 2))
    self.assertEqual(cut + rest, ranges)
    self.assertEqual(cut_leaves + rest_leaves, leaves)
    same = f.cut_batch_ranges(ranges_of(1024), leaves_of(1024))
    self.assertEqual((len(same[0]), same[2], same[3]), (1024, [], []))

  def test_build_batch_signs_1024_ranges_and_refuses_1025_before_any_other_rule(self):
    common = dict(trail=TRAIL, committer=ADDR("committer_c"), committer_member_id=None, epoch="%016x" % 1, bseq=1, prev_own=f.ZERO, cut_at=1, private_key=KEY("committer_c"))
    self.assertEqual(len(f.build_batch(ranges=ranges_of(1024), leaves=leaves_of(1024), **common)["ranges"]), 1024)
    self.assertEqual(code_of(f.build_batch, ranges=ranges_of(1025), leaves=leaves_of(1025), **common), "ranges_cap")
    cut, cut_leaves, rest, _ = f.cut_batch_ranges(ranges_of(1025), leaves_of(1025))
    self.assertEqual(len(rest), 1)
    f.build_batch(ranges=cut, leaves=cut_leaves, **common)

  def test_drain_is_storable_with_at_most_2048_heads_and_always_built(self):
    heads = lambda n: [{"epoch": "%016x" % (i + 1), "head_nseq": 1, "head_entry_hash": f.ZERO} for i in range(n)]
    for count, storable in ((0, True), (2048, True), (2049, False), (3000, False)):
      drain = f.build_drain(trail=TRAIL, node=ADDR("author_b"), member_id=f.ZERO, heads=heads(count), private_key=KEY("author_b"))
      self.assertEqual(f.drain_storable(drain), storable, count)


class TestRecordSize(unittest.TestCase):
  def entry_parts(self):
    plain = next(c for c in V["cases"] if c["name"] == "entry_a_action_plain_form_no_secret")["args"]["stored"]
    return plain["header"], plain["body"]["core"], plain["body"]["detail"]

  def build(self, reason_len, secret=None):
    header, core, detail = self.entry_parts()
    return f.build_entry(header, core, {**detail, "reason": "x" * reason_len}, KEY("author_a"), secret)

  def fit(self, secret):
    low, high = 0, 400_000
    while low < high:
      mid = (low + high + 1) // 2
      header, core, detail = self.entry_parts()
      probe = {"header": header, "body_hash": f.ZERO, "sig": "0x" + "00" * 65, "body": {"core": core, "detail": {**detail, "reason": "x" * mid}}}
      low, high = (mid, high) if f.entry_stored_size(probe, secret) <= f.RECORD_MAX else (low, mid - 1)
    return low

  def test_plain_entry_at_393216_signs_and_one_byte_more_is_refused(self):
    n = self.fit(None)
    self.assertEqual(f.entry_stored_size(self.build(n), None), 393_216)
    self.assertEqual(code_of(self.build, n + 1), "record_too_large")

  def test_sealed_entry_is_measured_in_its_enc_form_not_its_body_form(self):
    n = self.fit(True)
    self.assertLess(n, self.fit(None) * 3 // 4 + 1000)             # base64 makes the stored form a third larger
    self.assertLessEqual(f.entry_stored_size(self.build(n, True), True), 393_216)
    self.assertEqual(code_of(self.build, n + 1, True), "record_too_large")
    self.build(n + 1)                                              # the same entry is storable as plain: only the stored form counts

  def test_a_sealed_measure_equals_the_real_sealed_size(self):
    stored = self.build(300)
    sealed = f.seal_entry(stored, bytes(32), f.ZERO, "00" * 12)
    self.assertEqual(f.entry_stored_size(stored, True), len(f.canonical(sealed)))

  def test_a_stream_event_kind_is_stored_in_clear_whatever_the_secret(self):
    opened = next(s for s in V["steps"] if s["name"] == "a_opened")["stored"]
    self.assertEqual(f.entry_stored_size(opened, True), len(f.canonical(opened)))

  def test_every_signing_builder_refuses_a_stored_form_above_the_record_max(self):
    """RECORD_MAX lowered to 10 bytes: each builder that signs a stored record must refuse its smallest normal one."""
    ctx_args = dict(trail=TRAIL, private_key=KEY("committer_c"))
    with mock.patch.object(f, "RECORD_MAX", 10):
      self.assertEqual(code_of(f.build_marker, trail=TRAIL, author=ADDR("author_a"), epochs=[], private_key=KEY("author_a")), "record_too_large")
      self.assertEqual(code_of(f.build_inventory, trail=TRAIL, node=ADDR("node_d"), pairs=[], private_key=KEY("node_d")), "record_too_large")
      self.assertEqual(code_of(f.build_batch, committer=ADDR("committer_c"), committer_member_id=None, epoch="%016x" % 1, bseq=1, prev_own=f.ZERO,
                               ranges=ranges_of(1), leaves=leaves_of(1), cut_at=1, **ctx_args), "record_too_large")
      self.assertEqual(code_of(f.build_anchor_record, seq="1", committer=f.ZERO, batches=[("0x" + "11" * 32, V["steps"][0]["sig"])], **ctx_args), "record_too_large")
      self.assertEqual(code_of(self.build, 0), "record_too_large")
      # a drain statement is returned by the drain call whatever its size: only its storing is bounded (2048 heads)
      f.build_drain(trail=TRAIL, node=ADDR("author_b"), member_id=f.ZERO, heads=[], private_key=KEY("author_b"))


if __name__ == "__main__":
  unittest.main()
