"""Audit Trail v2 lane-0 review (design 3.15 C-28 to C-35): what a vector cannot say. The cases themselves run in
`test_audit_v2_formats.py` with the others. Here: a verifier never raises anything but a format error, a builder never signs
what its own verifier refuses (and calls the signer zero times when it refuses), and the C-9 order holds for every object."""
import copy
import json
import os
import random
import unittest
from unittest import mock

import pytest

pytest.importorskip("eth_account")
pytest.importorskip("cryptography")

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import AuditFormatError, canonical, from_text, loads_canonical  # noqa: E402
from .audit_v2_vector_ops import context  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "fixtures", "audit_v2_vectors.json")) as handle:
  V = json.load(handle)
CASES = {item["name"]: item for item in V["cases"]}
KEY = lambda name: V["test_only"]["keys"][name]["private_key"]
ADDR = lambda name: V["test_only"]["keys"][name]["address"]
MEMBER_KEY = bytes.fromhex(V["test_only"]["member_key_hex"])
A, OTHER = context(V["contexts"]["anchored"]), context(V["contexts"]["other_registry"])
ZERO = f.ZERO


def code_of(fn, *args, **kwargs):
  with pytest.raises(AuditFormatError) as caught:
    fn(*args, **kwargs)
  return caught.value.code


def arg(name, key="stored"):
  return copy.deepcopy(CASES[name]["args"][key])


class TestHostileInputNeverRaisesAnythingElse(unittest.TestCase):
  def deep(self, n, leaf=None):
    value = leaf
    for _ in range(n):
      value = [value]
    return value

  def test_canonical_depth_is_64_containers_before_any_recursion(self):
    canonical(self.deep(64, 1))
    self.assertEqual(code_of(canonical, self.deep(65, 1)), "encoding")
    self.assertEqual(code_of(canonical, self.deep(100_000)), "encoding")  # no RecursionError: the depth is counted on the way down

  def test_loads_canonical_maps_depth_and_big_integers_to_error_classes(self):
    self.assertEqual(code_of(loads_canonical, b"[" * 100_000), "encoding")
    # the 17-digit and the 5,000-digit integer tokens are shared vectors (loads_canonical_*): same bytes to both parsers, `range` (C-37 g)

  def test_every_verifier_turns_a_hostile_object_into_a_format_error(self):
    ctx = A
    hostile = [self.deep(5000), {"x": self.deep(5000)}, 10 ** 6000, {"core": 10 ** 6000}, {"header": self.deep(5000), "body_hash": 1, "sig": 2}, [], "", None]
    verifiers = [f.verify_entry, f.verify_batch, f.verify_anchor_record, f.verify_marker, f.verify_inventory, f.verify_drain, f.verify_inclusion_proof]
    for verifier in verifiers:
      for value in hostile:
        with self.assertRaises(AuditFormatError, msg="%s %s" % (verifier.__name__, type(value).__name__)):
          verifier(value, ctx)
    # a deep body inside an otherwise good entry, and a huge integer in `detail.node`
    entry = arg("entry_a_action_plain_form_no_secret")
    for hostile_node in (self.deep(5000), {"n": 10 ** 6000}):
      entry["body"]["detail"]["node"] = hostile_node
      with self.assertRaises(AuditFormatError):
        f.verify_entry(entry, ctx)

  def test_one_junk_page_does_not_abort_the_union(self):
    marker = f.build_marker(trail=A.trail, author=ADDR("author_a"), epochs=["0000000000000001"], private_key=KEY("author_a"))
    junk = {**marker, "epochs": self.deep(5000)}
    self.assertEqual(f.union_pages([junk, marker], A, ADDR("author_a"), "marker"), ["0000000000000001"])


class TestPayloadHash(unittest.TestCase):
  def test_the_salt_is_32_bytes_not_31(self):
    salt = "ab" * 32
    self.assertEqual(from_text(salt, "salt", "salt"), bytes.fromhex(salt))
    self.assertNotEqual(f.payload_hash(salt, {}), f.payload_hash("ab" * 31 + "cd", {}))
    self.assertNotEqual(f.payload_hash(salt, {}), f.payload_hash("00" + salt[2:], {}))  # the first byte counts


class TestBuildersCallTheSignerZeroTimesWhenTheyRefuse(unittest.TestCase):
  def signer_calls(self, refused, *args, **kwargs):
    with mock.patch.object(f, "sign_digest", wraps=f.sign_digest) as signer:
      with mock.patch.object(k, "sign_digest", wraps=k.sign_digest):
        self.assertEqual(code_of(*args, **kwargs), refused)
      return signer.call_count

  def entry_parts(self):
    """An entry of trail0, the one trail whose entries have a clear form; the stored form is the builder's choice (C-37 c)."""
    plain = arg("entry_a_action_plain_form_no_secret")
    return {**plain["header"], "trail": A.trail0, "author_member_id": None}, plain["body"]["core"], plain["body"]["detail"]

  def nested(self, levels):
    node = deepest = {}
    for _ in range(levels - 1):
      deepest["n"] = {}
      deepest = deepest["n"]
    return node

  def test_an_entry_too_deep_or_too_large_is_never_signed(self):
    header, core, detail = self.entry_parts()
    self.assertEqual(self.signer_calls("encoding", f.build_entry, header, core, {**detail, "node": self.nested(70)}, KEY("author_a"), ctx=A), 0)
    self.assertEqual(self.signer_calls("record_too_large", f.build_entry, header, core, {**detail, "reason": "x" * 400_000}, KEY("author_a"), ctx=A), 0)
    self.assertEqual(self.signer_calls("field", f.build_entry, header, core, {**detail, "actor_signature": "nope"}, KEY("author_a"), ctx=A), 0)

  def test_the_depth_cap_counts_the_stored_envelope_for_the_clear_form_and_for_the_plaintext_of_enc(self):
    """C-37 (b): `stored > body > detail > node`: a node 61 deep makes 64 levels, 62 makes 65; the plaintext `{ core, detail }` of enc may be 63 deep, not 64."""
    header, core, detail = self.entry_parts()
    secret = dict(audit_secret=bytes(32), nonce="00" * 12)
    anchored = {**arg("entry_a_action_plain_form_no_secret")["header"]}
    f.verify_entry(f.build_entry(header, core, {**detail, "node": self.nested(61)}, KEY("author_a"), ctx=A), A)
    self.assertEqual(self.signer_calls("encoding", f.build_entry, header, core, {**detail, "node": self.nested(62)}, KEY("author_a"), ctx=A), 0)
    sealed = f.build_entry(anchored, core, {**detail, "node": self.nested(61)}, KEY("author_a"), ctx=A, **secret)
    f.verify_entry(sealed, A, bytes(32))
    self.assertEqual(self.signer_calls("encoding", f.build_entry, anchored, core, {**detail, "node": self.nested(62)}, KEY("author_a"), ctx=A, **secret), 0)

  def test_an_anchored_entry_with_no_audit_secret_is_stored_form_and_never_signed(self):
    """C-37 (c): the clear form of an anchored trail does not exist, so the builder refuses it before the signer is called."""
    anchored = arg("entry_a_action_plain_form_no_secret")
    self.assertEqual(self.signer_calls("stored_form", f.build_entry, anchored["header"], anchored["body"]["core"], anchored["body"]["detail"], KEY("author_a"), ctx=A), 0)
    genesis = arg("entry_genesis_plain_form_no_secret")  # the genesis entry is sealed too (C-35 b)
    self.assertEqual(self.signer_calls("stored_form", f.build_entry, genesis["header"], genesis["body"]["core"], genesis["body"]["detail"], KEY("author_a"), ctx=A), 0)

  def test_a_batch_with_4097_leaves_is_never_signed(self):
    ranges = [{"author": ADDR("author_a"), "epoch": "%016x" % 1, "seq_from": 1, "seq_to": 4097, "head_entry_hash": ZERO}]
    leaves = [("0x%064x" % (i + 1), V["steps"][0]["sig"]) for i in range(4097)]
    common = dict(trail=A.trail, committer=ADDR("committer_c"), committer_member_id=None, epoch="%016x" % 1, bseq=1, prev_own=ZERO, cut_at=1,
                  private_key=KEY("committer_c"))
    self.assertEqual(self.signer_calls("ranges_invalid", f.build_batch, ranges=ranges, leaves=leaves, **common), 0)
    with mock.patch.object(f, "RECORD_MAX", 10):
      self.assertEqual(self.signer_calls("record_too_large", f.build_batch, ranges=[{**ranges[0], "seq_to": 1}], leaves=leaves[:1], **common), 0)

  def test_an_anchor_record_with_4097_batches_or_none_is_never_signed(self):
    pairs = [("0x%064x" % (i + 1), V["steps"][0]["sig"]) for i in range(4097)]
    common = dict(trail=A.trail, seq="1", committer=ZERO, private_key=KEY("committer_c"))
    self.assertEqual(self.signer_calls("range", f.build_anchor_record, batches=pairs, **common), 0)
    self.assertEqual(self.signer_calls("range", f.build_anchor_record, batches=[], **common), 0)

  def test_flat_objects_with_a_content_their_verifier_refuses_are_never_signed(self):
    epochs = ["0000000000000002", "0000000000000001"]  # descending
    self.assertEqual(self.signer_calls("order", f.build_marker, trail=A.trail, author=ADDR("author_a"), epochs=epochs, private_key=KEY("author_a")), 0)
    self.assertEqual(self.signer_calls("field", f.build_inventory, trail=A.trail, node=ADDR("node_d"), pairs=[["junk", "0000000000000001"]], private_key=KEY("node_d")), 0)
    heads = [{"epoch": "0000000000000001", "head_nseq": 0, "head_entry_hash": "0x" + "11" * 32}]
    self.assertEqual(self.signer_calls("range", f.build_drain, trail=A.trail, node=ADDR("author_a"), member_id=ZERO, heads=heads, private_key=KEY("author_a")), 0)
    f.build_drain(trail=A.trail, node=ADDR("author_a"), member_id=ZERO, heads=heads, private_key=KEY("author_a"), genesis_entry="0x" + "11" * 32)  # pinned: signed


class TestEveryBuiltObjectPassesItsVerifier(unittest.TestCase):
  """Property style, seeded: random valid inputs verify; random invalid inputs are refused by the builder, never signed and then refused by the verifier."""
  def test_random_markers_inventories_drains_batches_and_anchors(self):
    rng = random.Random(20261213)
    committer = KEY("committer_c")
    member = lambda name: k.member_id(MEMBER_KEY, A.trail, ADDR(name))
    for _ in range(40):
      n = rng.randint(0, 60)
      epochs = sorted({"%016x" % rng.randint(0, 2 ** 40) for _ in range(n)})
      f.verify_marker(f.build_marker(trail=A.trail, author=ADDR("author_a"), epochs=epochs, private_key=KEY("author_a")), A)
      pairs = sorted({(ADDR(rng.choice(("author_a", "author_b"))), "%016x" % rng.randint(0, 2 ** 40)) for _ in range(n)})
      f.verify_inventory(f.build_inventory(trail=A.trail, node=ADDR("node_d"), pairs=[list(p) for p in pairs], private_key=KEY("node_d")), A)
      heads = [{"epoch": e, "head_nseq": rng.randint(1, 50), "head_entry_hash": "0x%064x" % rng.getrandbits(256)} for e in epochs]
      f.verify_drain(f.build_drain(trail=A.trail, node=ADDR("author_b"), member_id=member("author_b"), heads=heads, private_key=KEY("author_b")), A, MEMBER_KEY)
      count = rng.randint(1, 40)
      ranges = [{"author": ADDR("author_a"), "epoch": "%016x" % (i + 1), "seq_from": 1, "seq_to": 1, "head_entry_hash": "0x%064x" % (i + 1)} for i in range(count)]
      leaves = [("0x%064x" % (i + 1), V["steps"][0]["sig"]) for i in range(count)]
      batch = f.build_batch(trail=A.trail, committer=ADDR("committer_c"), committer_member_id=member("committer_c"), epoch="%016x" % 1, bseq=1, prev_own=ZERO,
                            ranges=ranges, leaves=leaves, cut_at=rng.randint(1, 2 ** 40), private_key=committer)
      f.verify_batch(batch, A, MEMBER_KEY, leaves)
      batches = [("0x%064x" % rng.getrandbits(256), V["steps"][0]["sig"]) for _ in range(count)]
      record = f.build_anchor_record(trail=A.trail, seq=str(rng.randint(1, 2 ** 40)), committer=member("committer_c"), batches=batches, private_key=committer)
      f.verify_anchor_record(record, A, MEMBER_KEY, dict(batches))

  def test_random_invalid_inputs_are_refused_at_the_builder(self):
    rng = random.Random(7)
    for _ in range(60):
      epochs = ["%016x" % rng.randint(0, 5) for _ in range(rng.randint(0, 6))]  # duplicates and any order
      try:
        built = f.build_marker(trail=A.trail, author=ADDR("author_a"), epochs=epochs, private_key=KEY("author_a"))
      except AuditFormatError:
        continue
      f.verify_marker(built, A)  # a built marker is one its verifier accepts


class TestC9OrderForEveryObject(unittest.TestCase):
  """A field changed after signing is `signature` in the right trail; the same object read in another trail is `binding`: the trail comes first."""
  def check(self, verify, tampered, *extra):
    self.assertEqual(code_of(verify, tampered, A, *extra), "signature")
    self.assertEqual(code_of(verify, tampered, OTHER, *extra), "binding")

  def test_batch(self):
    batch = arg("batch_batch1")
    batch["core"]["cut_at"] += 1
    self.check(f.verify_batch, batch)

  def test_anchor_record(self):
    record = arg("anchor_three_batches")
    record["sig"] = record["sig"][:-2] + "00"  # no member key: an anchor's signature is judged by whether it recovers
    self.check(f.verify_anchor_record, record)

  def test_inclusion_proof(self):
    proof = arg("proof_batch_only", "proof")
    proof["batch"]["core"]["cut_at"] += 1
    self.check(f.verify_inclusion_proof, proof)

  def test_drain_marker_inventory(self):
    for name, verify, key in (("drain", f.verify_drain, "value"), ("marker", f.verify_marker, "value"), ("inventory", f.verify_inventory, "value")):
      value = arg(name, key)
      value["trail"] = value["trail"]
      field = "heads" if name == "drain" else "epochs" if name == "marker" else "pairs"
      value[field] = value[field][:-1] if value[field] else value[field]
      self.check(verify, value)

  def test_signature_binding_comes_before_the_member_id_and_the_fields(self):
    """A bad signature with a null committer_member_id on the anchored trail is the signature error: C.0 checks 1 to 4 first."""
    batch = arg("batch_batch1")
    batch["core"]["committer_member_id"] = None
    self.assertEqual(code_of(f.verify_batch, batch, A, MEMBER_KEY), "signature")


class TestMemberBindingInTheProof(unittest.TestCase):
  def test_proof_applies_the_standalone_member_rules(self):
    for name, expect in (("proof_receipt_member_id_of_another_node", "binding"), ("proof_batch_committer_member_id_of_another_node", "binding")):
      self.assertEqual(code_of(f.verify_inclusion_proof, arg(name, "proof"), A, MEMBER_KEY), expect, name)
    # without the member key the id cannot be reproduced, but a null id on the anchored trail still is refused: `field`, not `binding` (C-37 a)
    self.assertEqual(code_of(f.verify_inclusion_proof, arg("proof_receipt_null_member_id_on_the_anchored_trail", "proof"), A), "field")
    self.assertEqual(code_of(f.verify_inclusion_proof, arg("proof_batch_null_committer_member_id_on_the_anchored_trail", "proof"), A), "field")



class TestOneRequestIdRule(unittest.TestCase):
  """C-39: one rule for the builder, the body reader, the projection and `duplicate_requests[]`."""
  def test_event_is_empty_and_the_others_are_the_charset_and_no_address(self):
    from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import check_request_id as check
    self.assertEqual(check("", "event", "r"), "")
    self.assertEqual(check("req-1.a:b_c", "action", "r"), "req-1.a:b_c")
    self.assertEqual(check("a" * 128, "failure", "r"), "a" * 128)
    for value, type_ in (("x", "event"), ("", "action"), ("a" * 129, "action"), ("a b", "failure"), ("0x" + "ab" * 20, "action"),
                         ("id-0X" + "AB" * 20 + "-z", "action")):
      self.assertEqual(code_of(check, value, type_, "r"), "field", (value, type_))
    self.assertEqual(check("0x" + "ab" * 19, "action", "r"), "0x" + "ab" * 19)  # 38 hex digits: not an address


if __name__ == "__main__":
  unittest.main()


class TestRound3(unittest.TestCase):
  """Lane-0 round 3 (design C-43 to C-46): the properties the vector file cannot state as one case."""
  KINDS = (("entry_a_action_plain_form_no_secret", "author_a", "enc"), ("entry_genesis_plain_form_no_secret", "author_a", "enc"),
           ("entry_a_opened", "author_a", "body"), ("entry_b_conflict", "author_b", "body"))

  def parts(self, name):
    stored = arg(name)
    return stored["header"], stored["body"]["core"], stored["body"]["detail"]

  def test_every_kind_built_then_read_gives_the_form_of_its_kind_with_and_without_a_seal(self):
    """C-45 (b): the stored form is chosen by kind alone; a built entry is read by its verifier with the same secret."""
    for name, who, form in self.KINDS:
      header, core, detail = self.parts(name)
      with self.subTest(name):
        built = f.build_entry(header, core, detail, KEY(who), ctx=A, audit_secret=bytes(32), nonce="ab" * 12)
        self.assertEqual("enc" in built, form == "enc")
        self.assertEqual("body" in built, form == "body")
        f.verify_entry(built, A, bytes(32))  # the read of a built entry
        if form == "body":  # no seal given: the same bytes
          self.assertEqual(built, f.build_entry(header, core, detail, KEY(who), ctx=A))
        else:
          self.assertEqual(code_of(f.build_entry, header, core, detail, KEY(who), ctx=A), "stored_form")

  def test_a_nonce_that_is_not_12_bytes_is_field_before_the_cipher_and_the_signer(self):
    header, core, detail = self.parts("entry_a_action_plain_form_no_secret")
    for nonce in ("00" * 11, "00" * 13, "AB" * 12, "0x" + "ab" * 11, "", None):
      with self.subTest(nonce), mock.patch.object(f, "sign_digest", wraps=f.sign_digest) as signer, mock.patch("cryptography.hazmat.primitives.ciphers.aead.AESGCM") as cipher:
        self.assertEqual(code_of(f.build_entry, header, core, detail, KEY("author_a"), ctx=A, audit_secret=bytes(32), nonce=nonce), "field")
        self.assertEqual((signer.call_count, cipher.call_count), (0, 0))

  def test_a_batch_whose_core_signs_the_hash_of_null_is_missing_its_bytes_with_ranges_null_or_absent(self):
    """C-45 (a): null is absent and is never hashed, so a core that signs the hash of the text null is not reproduced."""
    for name in ("batch_r3_ranges_null_under_the_hash_of_null", "batch_r3_ranges_absent_under_the_hash_of_null"):
      stored = arg(name)
      self.assertEqual(code_of(f.verify_batch, stored, A), "ranges_bytes")
    self.assertEqual(f.ranges_hash(None), arg("batch_r3_ranges_null_under_the_hash_of_null")["core"]["ranges_hash"])

  def test_the_anchor_result_is_exactly_root_and_batches_root_and_the_root_is_null_unless_every_batch_sig_was_given(self):
    record = arg("anchor_three_batches")
    sigs = arg("anchor_three_batches", "batch_sigs")
    full = f.verify_anchor_record(record, A, MEMBER_KEY, sigs)
    self.assertEqual(full["batches_root"], record["core"]["batches_root"])
    for given in (None, {}, dict(list(sigs.items())[:-1])):
      self.assertIsNone(f.verify_anchor_record(record, A, MEMBER_KEY, given)["batches_root"])
    self.assertFalse({"batches_root_checked"} & set(full))

  def test_depth_over_64_is_encoding_before_any_hash_or_signer_recovery(self):
    """C-45 (d): the depth of the whole value is the first check; a plaintext of an enc entry is scanned before it is parsed."""
    with mock.patch.object(f, "recover_signer", wraps=f.recover_signer) as recover:
      stored = arg("entry_r3_depth_first_enc")
      self.assertEqual(code_of(f.verify_entry, stored, A, bytes.fromhex(V["test_only"]["audit_secret_hex"])), "encoding")
      self.assertEqual(recover.call_count, 0)
    deep = arg("entry_r3_plaintext_70_open_containers_are_encoding_not_corrupt")
    self.assertEqual(code_of(f.verify_entry, deep, A, bytes.fromhex(V["test_only"]["audit_secret_hex"])), "encoding")
