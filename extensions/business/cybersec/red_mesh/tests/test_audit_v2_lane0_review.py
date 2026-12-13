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
    self.assertEqual(code_of(loads_canonical, b'{"a":' + b"9" * 5000 + b"}"), "range")
    self.assertEqual(code_of(loads_canonical, b'{"a":12345678901234567}'), "range")
    self.assertEqual(loads_canonical(b'{"a":9007199254740991}'), {"a": 9007199254740991})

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
    plain = arg("entry_a_action_plain_form_no_secret")
    return plain["header"], plain["body"]["core"], plain["body"]["detail"]

  def test_an_entry_too_deep_or_too_large_is_never_signed(self):
    header, core, detail = self.entry_parts()
    deep = {}
    node = deep
    for _ in range(70):
      node["n"] = {}
      node = node["n"]
    self.assertEqual(self.signer_calls("encoding", f.build_entry, header, core, {**detail, "node": deep}, KEY("author_a")), 0)
    self.assertEqual(self.signer_calls("record_too_large", f.build_entry, header, core, {**detail, "reason": "x" * 400_000}, KEY("author_a")), 0)
    self.assertEqual(self.signer_calls("field", f.build_entry, header, core, {**detail, "actor_signature": "nope"}, KEY("author_a")), 0)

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
    # without the member key the id cannot be reproduced, but a null id on the anchored trail still is refused
    self.assertEqual(code_of(f.verify_inclusion_proof, arg("proof_receipt_null_member_id_on_the_anchored_trail", "proof"), A), "binding")
    self.assertEqual(code_of(f.verify_inclusion_proof, arg("proof_batch_null_committer_member_id_on_the_anchored_trail", "proof"), A), "binding")


if __name__ == "__main__":
  unittest.main()
