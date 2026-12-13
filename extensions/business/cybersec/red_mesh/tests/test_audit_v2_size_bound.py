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
CTX = context(V["contexts"]["anchored"])
TRAIL = CTX.trail
ADDR_A = "0x" + "ab" * 20

# What the file held before the size bound (410 cases, 21 steps): the sha256 of the cases and of the steps, one JSON line each.
# The lane-0 review (design C-28 to C-35) made 13 of the 410 wrong; they are named here, with their sha256 as corrected. The other 397 are pinned
# as they were, and so are the 38 `size_*` cases after them. Every case after those 448 belongs to the review.
OLD_CASES, SIZE_CASES = 410, 448
# Lane-0 round 2 (design C-36, C-37) corrected 7 more of the 410 and 2 of the 38 size cases, listed below with their sha256 as corrected;
# the 390 and the 36 others are pinned as they were, so their bytes are still those of the first file.
CHANGED_BY_ROUND_2 = {
  "entry_null_member_id_on_the_anchored_trail", "batch_null_member_id_on_the_anchored_trail",  # C-37 (a): field, not binding
  "reply_chain_unread", "reply_not_anchored",                                                  # C-36 step 4 (a): no chain, nothing verified
  "reply_c15_empty_chain_genesis_not_checked", "reply_empty_chain_genesis_ok_partial",         # C-36 step 4 (e): no counted batch, verified 0
  "reply_void_not_member_resolved"}                                                            # C-36 step 2: the committer of a not_member anchor is no member
SIZE_CHANGED_BY_ROUND_2 = {"size_entry_plain_at_record_max", "size_entry_plain_over_record_max"}  # C-37 (c): the clear form exists only on trail0
# Lane-0 round 3 (design C-43 to C-46) changed 11 of the 410 again: `verified_through` is derived, so a reply over a fork or with nothing verified carries
# other stream prefixes (10 reply cases); the 11th is an anchor case whose `batches_root` is now null. They are pinned apart, as corrected;
# the cases of the review and of round 2 that are not among them keep the sha256 of their own round.
CHANGED_BY_ROUND_3 = {
  "reply_chain_unread", "reply_member_unresolved", "reply_rejected_disputed", "reply_c15_empty_chain_genesis_missing", "reply_c15_empty_chain_genesis_not_checked",
  "reply_empty_chain_genesis_ok_partial", "reply_not_anchored", "reply_u64_above_2_53_are_strings", "reply_trail_partial_but_genesis_missing_with_no_anchor",
  "reply_trail_verified_but_disputed", "anchor_a_batch_sig_not_held"}  # the last: `batches_root` null when a batch sig is not held (C-45 e)
OLD_UNCHANGED_SHA = "b13dac55977bbe16e2e34bad46dec9a52d950d5279d8b4ea936e083951523c86"  # g2b: canonical_negative_integer moved to its own pin (C-57); round 3: 11 more cases moved to their own pin
CHANGED_ROUND_3_SHA = "ff0e36b17b35b4cf87dc0020d4ada677eb23a0641c6d419e6e60f9ff4f4c1bef"
CHANGED_ROUND_2_SHA = "54f05515bc69dcf0a61ca62530174223c2f7bdc055028c21591e3ca4f6b61839"
SIZE_UNCHANGED_SHA = "b23e07b74c17c8c3445482d7e69343766e3bb5b1d18d932b4f73851af3705122"
SIZE_CHANGED_SHA = "325e9ea15e5944f093168bfbae9900378ec5a18885bc5c77f6ed1d20456409ea"
CHANGED_BY_THE_REVIEW = {
  "entry_genesis_plain_form_no_secret", "entry_a_action_plain_form_no_secret", "entry_a_failure_plain_form_no_secret", "entry_a_member_added_plain_form_no_secret",
  "entry_b_action_plain_form_no_secret", "entry_b_carried_plain_form_no_secret",  # C-35 b: the plain form of an anchored trail is stored_form
  "entry_neither_body_nor_enc",                                                   # C-35 g: the schema has two arms, so the schema refuses it
  "genesis_chain_id_without_registry",                                            # C-35 b: sealed, so that the rule it tests is still the one that fails
  "reply_partial_genesis_member_mismatch", "reply_u64_above_2_53_are_strings", "reply_numeric_order",
  "reply_anchors_text_order_is_not_numeric_order", "reply_batch_unavailable_with_a_verdict_reason"}  # C-29
CHANGED_SHA = "6f525a0e22358178d62bcee6fad5b27d1c24e08e7ea160adab5b3eda28355295"
OLD_STEPS_SHA = "27d5875c7daa42c1b8c27547b1040671db7948df4af274e7a142dbb23f031cda"
# Lane-0 g2b (C-57): a minus sign in a number token is `encoding`, so `canonical_negative_integer` moved from `range` to `encoding` by ruling. Pinned apart, as corrected.
CHANGED_BY_G2B = {"canonical_negative_integer"}
CHANGED_G2B_SHA = "05d0161c86504367c178c96d3d4fba174a7bfb14892b6437648b8b69953a24f0"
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
  def test_the_old_cases_and_21_steps_keep_their_bytes_except_the_13_the_review_the_7_round_2_the_11_round_3_and_the_1_g2b_changed(self):
    old = V["cases"][:OLD_CASES]
    review, round2 = CHANGED_BY_THE_REVIEW - CHANGED_BY_ROUND_3, CHANGED_BY_ROUND_2 - CHANGED_BY_ROUND_3
    every = CHANGED_BY_THE_REVIEW | CHANGED_BY_ROUND_2 | CHANGED_BY_ROUND_3 | CHANGED_BY_G2B
    self.assertEqual(lines_sha([c for c in old if c["name"] not in every]), OLD_UNCHANGED_SHA)
    self.assertEqual({c["name"] for c in old} & every, every)
    self.assertEqual(lines_sha([c for c in old if c["name"] in round2]), CHANGED_ROUND_2_SHA)
    self.assertEqual(lines_sha([c for c in old if c["name"] in review]), CHANGED_SHA)
    self.assertEqual(lines_sha([c for c in old if c["name"] in CHANGED_BY_ROUND_3]), CHANGED_ROUND_3_SHA)
    self.assertEqual(lines_sha([c for c in old if c["name"] in CHANGED_BY_G2B]), CHANGED_G2B_SHA)
    self.assertEqual(lines_sha(V["steps"]), OLD_STEPS_SHA)
    self.assertTrue(V["scheme"]["errors"].startswith(OLD_ERRORS))

  def test_the_size_cases_come_after_the_old_ones_and_every_later_case_is_the_reviews(self):
    size = V["cases"][OLD_CASES:SIZE_CASES]
    self.assertEqual(lines_sha([c for c in size if c["name"] not in SIZE_CHANGED_BY_ROUND_2]), SIZE_UNCHANGED_SHA)
    self.assertEqual(lines_sha([c for c in size if c["name"] in SIZE_CHANGED_BY_ROUND_2]), SIZE_CHANGED_SHA)
    self.assertTrue(all(item["name"].startswith("size_") for item in size))
    self.assertFalse(any(item["name"].startswith("size_") for item in V["cases"][:OLD_CASES] + V["cases"][SIZE_CASES:]))
    self.assertTrue(V["cases"][SIZE_CASES:])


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
  """C-34: the reader takes the address of the field name; a page counts only as a valid signed marker or inventory of that address."""
  def setUp(self):
    self.ctx = context(V["contexts"]["anchored"])
    self.a, self.b = ADDR("author_a"), ADDR("author_b")

  def marker(self, epochs, who="author_a"):
    return f.build_marker(trail=TRAIL, author=ADDR(who), epochs=epochs, private_key=KEY(who))

  def test_reads_on_skips_invalid_and_foreign_pages_and_unites(self):
    third = self.marker(["0000000000000002", "0000000000000003"])
    pages = [self.marker(["0000000000000001", "0000000000000002"]), "junk", {**third, "epochs": ["0000000000000009"]},  # junk, then a page whose content changed
             self.marker(["0000000000000007"], "author_b"), third, None]                                                 # a page of another author; page 4 is good
    self.assertEqual(f.union_pages(pages, self.ctx, self.a, "marker"), ["0000000000000001", "0000000000000002", "0000000000000003"])

  def test_no_pages_is_the_empty_set(self):
    self.assertEqual(f.union_pages([], self.ctx, self.a, "marker"), [])
    self.assertEqual(f.union_pages([None, None, None, None], self.ctx, self.a, "marker"), [])

  def test_a_gap_of_one_two_or_three_absent_pages_is_bridged_and_four_end_the_read(self):
    page = lambda n: self.marker(["%016x" % n])
    for gap in (1, 2, 3):
      self.assertEqual(f.union_pages([page(1)] + [None] * gap + [page(2)], self.ctx, self.a, "marker"), ["%016x" % 1, "%016x" % 2], gap)
    self.assertEqual(f.union_pages([page(1)] + [None] * 4 + [page(2)], self.ctx, self.a, "marker"), ["%016x" % 1])
    self.assertEqual(f.union_pages([None, None, None, page(1)], self.ctx, self.a, "marker"), ["%016x" % 1])  # an absent first page hides nothing yet
    self.assertEqual(f.union_pages([None, page(1), None, None, page(2), None, None, None, page(3)], self.ctx, self.a, "marker"), ["%016x" % i for i in (1, 2, 3)])

  def test_the_known_bound_is_read_through_then_four_absent_pages_end_it(self):
    """C-34/C-40: every page below the bound is read, absent or not; the run of absent pages counts from the bound."""
    page = lambda n: self.marker(["%016x" % n])
    read = lambda pages, bound: f.union_pages(pages, self.ctx, self.a, "marker", bound)
    self.assertEqual(read([page(1), None, None, None, None, page(2)], 6), ["%016x" % 1, "%016x" % 2])  # a hole of 4 below the bound is crossed
    self.assertEqual(read([page(1), None, None, None, None, page(2)], 0), ["%016x" % 1])
    self.assertEqual(read([page(1), None, page(2), None, None, None, None, page(3)], 3), ["%016x" % 1, "%016x" % 2])  # the 4 after the bound stop it
    self.assertEqual(read([None, None, None, None, page(1)], 5), ["%016x" % 1])

  def test_a_hidden_suffix_after_four_absent_pages_is_not_read(self):
    page = lambda n: self.marker(["%016x" % n])
    self.assertEqual(f.union_pages([page(1)] + [None] * 4 + [page(2), page(3)], self.ctx, self.a, "marker", 1), ["%016x" % 1])

  def test_an_invalid_page_resets_the_run_of_absent_pages(self):
    page = lambda n: self.marker(["%016x" % n])
    pages = [page(1), None, None, None, "junk", None, None, None, page(2)]
    self.assertEqual(f.union_pages(pages, self.ctx, self.a, "marker"), ["%016x" % 1, "%016x" % 2])

  def test_the_known_bound_is_a_checked_integer(self):
    # C-58 (2026-12-13, lane-0 g2b): None left this list. A null optional argument is an absent one (C-52 b), so None is the omitted argument, see below.
    for bad in (-1, "1", 10 ** 9):
      with self.assertRaises(AuditFormatError, msg=repr(bad)):
        f.union_pages([], self.ctx, self.a, "marker", bad)

  def test_union_pages_known_bound_null_equals_omitted(self):
    """C-58: the result of `known_bound` None is exactly the result of the call without it, with pages and without."""
    page = lambda n: self.marker(["%016x" % n])
    for pages in ([], [page(1), None, None, None, None, page(2)], [None, None, None, None, page(1)]):
      self.assertEqual(f.union_pages(pages, self.ctx, self.a, "marker", None), f.union_pages(pages, self.ctx, self.a, "marker"))

  def test_a_page_of_another_trail_or_kind_is_skipped(self):
    other = f.build_marker(trail="0x" + "11" * 32, author=self.a, epochs=["0000000000000005"], private_key=KEY("author_a"))
    inventory = f.build_inventory(trail=TRAIL, node=self.a, pairs=[[self.b, "0000000000000001"]], private_key=KEY("author_a"))
    self.assertEqual(f.union_pages([other, inventory, self.marker(["0000000000000001"])], self.ctx, self.a, "marker"), ["0000000000000001"])

  def test_inventory_pairs_are_united_as_tuples_in_ascending_order(self):
    one = f.build_inventory(trail=TRAIL, node=self.a, pairs=[[self.b, "0000000000000002"]], private_key=KEY("author_a"))
    two = f.build_inventory(trail=TRAIL, node=self.a, pairs=[[self.b, "0000000000000001"], [self.b, "0000000000000002"]], private_key=KEY("author_a"))
    self.assertEqual(f.union_pages([one, two], self.ctx, self.a, "inventory"), [(self.b, "0000000000000001"), (self.b, "0000000000000002")])

  def test_a_hostile_page_never_raises_anything_but_a_skip(self):
    deep = [[]]
    for _ in range(3000):
      deep = [deep]
    huge = {"v": 2, "trail": TRAIL, "author": self.a, "epochs": [], "sig": "0x" + "00" * 65, "x": 10 ** 6000}
    self.assertEqual(f.union_pages([deep, huge, 7, "x", {}, self.marker(["0000000000000001"])], self.ctx, self.a, "marker"), ["0000000000000001"])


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
    big = f._sign_flat("marker", {k: v for k, v in marker.items() if k != "sig"} | {"epochs": ["%016x" % i for i in range(3000)]}, KEY("author_a"),
                       "author", ("epochs",), f._marker_extra)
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
  def entry_parts(self, clear=True):
    """The entry of an anchored trail; `clear` gives its header on trail0, the only trail with a clear form (C-37 c)."""
    plain = next(c for c in V["cases"] if c["name"] == "entry_a_action_plain_form_no_secret")["args"]["stored"]
    header = {**plain["header"], "trail": CTX.trail0, "author_member_id": None} if clear else plain["header"]
    return header, plain["body"]["core"], plain["body"]["detail"]

  def build(self, reason_len, secret=None):
    header, core, detail = self.entry_parts(clear=not secret)
    sealed = {"audit_secret": bytes(32), "nonce": "00" * 12} if secret else {}
    return f.build_entry(header, core, {**detail, "reason": "x" * reason_len}, KEY("author_a"), ctx=CTX, **sealed)

  def fit(self, secret):
    low, high = 0, 400_000
    while low < high:
      mid = (low + high + 1) // 2
      header, core, detail = self.entry_parts(clear=not secret)
      probe = {"header": header, "body_hash": f.ZERO, "sig": "0x" + "00" * 65, "body": {"core": core, "detail": {**detail, "reason": "x" * mid}}}
      low, high = (mid, high) if f.entry_stored_size(probe, secret) <= f.RECORD_MAX else (low, mid - 1)
    return low

  def test_plain_entry_at_393216_signs_and_one_byte_more_is_refused(self):
    n = self.fit(None)
    self.assertEqual(len(f.canonical(self.build(n))), 393_216)
    self.assertEqual(code_of(self.build, n + 1), "record_too_large")

  def test_sealed_entry_is_measured_in_its_enc_form_not_its_body_form(self):
    n = self.fit(True)
    self.assertLess(n, self.fit(None) * 3 // 4 + 1000)             # base64 makes the stored form a third larger
    self.assertLessEqual(len(f.canonical(self.build(n, True))), 393_216)
    self.assertEqual(code_of(self.build, n + 1, True), "record_too_large")
    self.build(n + 1)                                              # the same entry is storable as plain (on trail0): only the stored form counts

  def test_a_sealed_measure_equals_the_real_sealed_size(self):
    header, core, detail = self.entry_parts(clear=False)
    stored = next(c for c in V["cases"] if c["name"] == "entry_a_action_plain_form_no_secret")["args"]["stored"]
    sealed = f.seal_entry(stored, bytes(32), f.ZERO, "00" * 12)
    self.assertEqual(f.entry_stored_size(stored, True), len(f.canonical(sealed)))
    built = f.build_entry(header, core, detail, KEY("author_a"), ctx=CTX, audit_secret=bytes(32), nonce="00" * 12)  # the builder seals before it signs
    self.assertEqual(f.entry_stored_size({**built, "body": stored["body"]}, True), len(f.canonical(built)))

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
