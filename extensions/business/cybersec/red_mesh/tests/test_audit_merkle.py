"""Audit Trail v2 Merkle tree (RFC 6962 section 2.1, SHA-256; verification RFC 9162 section 2.1.3.2). The vectors in
`fixtures/audit_merkle_vectors.json` hold the public Certificate Transparency values and generated proofs; a TypeScript
implementation reads the same file."""
import hashlib
import json
import os
import unittest

from extensions.business.cybersec.red_mesh.tenancy import audit_merkle as m

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "audit_merkle_vectors.json")) as handle:
  VECTORS = json.load(handle)
LEAVES = [bytes.fromhex(item) for item in VECTORS["leaves"]]


def raw(items):
  return [bytes.fromhex(item) for item in items]


def verify(case):
  return m.verify_inclusion(bytes.fromhex(case["leaf"]), case["index"], case["tree_size"], raw(case["proof"]), bytes.fromhex(case["root"]))


class TestRoots(unittest.TestCase):
  def test_the_empty_tree_does_not_exist_and_its_public_constant_is_sha256_of_the_empty_string(self):
    with self.assertRaises(m.MerkleError):
      m.root([])
    self.assertEqual(hashlib.sha256(b"").hexdigest(), VECTORS["empty_root"])

  def test_public_ct_roots_for_sizes_1_to_8(self):
    for item in VECTORS["roots"]:
      self.assertEqual(m.root(LEAVES[:item["tree_size"]]).hex(), item["root"], item["tree_size"])

  def test_single_leaf_root_is_the_leaf_hash_and_prefixes_are_the_rfc_ones(self):
    self.assertEqual(m.root([b"abc"]), hashlib.sha256(b"\x00abc").digest())
    two = hashlib.sha256(b"\x01" + m.leaf_hash(b"a") + m.leaf_hash(b"b")).digest()
    self.assertEqual(m.root([b"a", b"b"]), two)

  def test_split_at_the_largest_power_of_two_below_n(self):
    a, b, c = (m.leaf_hash(x) for x in (b"a", b"b", b"c"))
    self.assertEqual(m.root([b"a", b"b", b"c"]), m.node_hash(m.node_hash(a, b), c))

  def test_leaves_must_be_bytes_in_a_list(self):
    for bad in ("abc", bytearray(b"a"), None, 1):
      with self.assertRaises(m.MerkleError):
        m.root([bad])
    with self.assertRaises(m.MerkleError):
      m.root("ab")


class TestProofs(unittest.TestCase):
  def test_public_ct_paths(self):
    for case in VECTORS["public_paths"]:
      leaves = LEAVES[:case["tree_size"]]
      self.assertEqual([x.hex() for x in m.inclusion_proof(case["index"], leaves)], case["proof"])
      self.assertTrue(m.verify_inclusion(leaves[case["index"]], case["index"], case["tree_size"], raw(case["proof"]), bytes.fromhex(case["root"])))

  def test_every_index_and_size_1_to_8_matches_the_vectors_and_verifies(self):
    self.assertEqual(len(VECTORS["inclusion_proofs"]), 36)
    for case in VECTORS["inclusion_proofs"]:
      leaves = LEAVES[:case["tree_size"]]
      self.assertEqual([x.hex() for x in m.inclusion_proof(case["index"], leaves)], case["proof"])
      self.assertTrue(verify(case), case)

  def test_proof_length_is_the_shape_of_the_tree(self):
    self.assertEqual(m.inclusion_proof(0, LEAVES[:1]), [])
    self.assertEqual(len(m.inclusion_proof(4, LEAVES[:5])), 1)
    self.assertEqual(len(m.inclusion_proof(0, LEAVES[:5])), 3)

  def test_larger_trees_round_trip(self):
    leaves = [bytes([i % 256]) * (i % 5) for i in range(37)]
    r = m.root(leaves)
    for i in (0, 1, 15, 16, 31, 32, 36):
      self.assertTrue(m.verify_inclusion(leaves[i], i, 37, m.inclusion_proof(i, leaves), r))

  def test_proof_input_checks(self):
    for index in (-1, 8, True, 1.0, "0"):
      with self.assertRaises(m.MerkleError):
        m.inclusion_proof(index, LEAVES)
    with self.assertRaises(m.MerkleError):
      m.inclusion_proof(0, [])


class TestNegatives(unittest.TestCase):
  def test_every_negative_vector_is_rejected(self):
    kinds = set()
    for case in VECTORS["negatives"]:
      self.assertFalse(verify(case), case["case"])
      kinds.add(case["case"].rsplit("_n", 1)[0])
    self.assertEqual(kinds, {"wrong_index", "index_outside_size", "wrong_size", "truncated_proof", "extra_node",
                             "flipped_proof_bit", "flipped_root_bit", "flipped_leaf_bit"})

  def test_malformed_input_is_false_not_an_exception(self):
    leaf, proof, r = LEAVES[2], m.inclusion_proof(2, LEAVES), m.root(LEAVES)
    self.assertTrue(m.verify_inclusion(leaf, 2, 8, proof, r))
    bad_calls = [
      ("leaf", "00", 2, 8, proof, r), ("leaf", leaf, "2", 8, proof, r), ("size", leaf, 2, 8.0, proof, r),
      ("bool", leaf, True, 8, proof, r), ("neg", leaf, -1, 8, proof, r), ("range", leaf, 8, 8, proof, r),
      ("size0", leaf, 0, 0, [], hashlib.sha256(b"").digest()), ("root", leaf, 2, 8, proof, r.hex()), ("root len", leaf, 2, 8, proof, r[:31]),
      ("node type", leaf, 2, 8, [proof[0].hex()] + proof[1:], r), ("node len", leaf, 2, 8, [proof[0][:31]] + proof[1:], r),
      ("proof type", leaf, 2, 8, None, r), ("proof type str", leaf, 2, 8, "abc", r)]
    for name, *args in bad_calls:
      self.assertIs(m.verify_inclusion(*args), False, name)

  def test_empty_tree_has_no_inclusion(self):
    self.assertFalse(m.verify_inclusion(b"", 0, 0, [], hashlib.sha256(b"").digest()))

  def test_an_internal_node_presented_as_a_leaf_does_not_verify(self):
    # second preimage: the node over leaves 0 and 1 of a 4-leaf tree must not pass as a leaf of the 2-leaf tree
    four = LEAVES[:4]
    node01 = m.node_hash(m.leaf_hash(four[0]), m.leaf_hash(four[1]))
    node23 = m.node_hash(m.leaf_hash(four[2]), m.leaf_hash(four[3]))
    r = m.root(four)
    self.assertEqual(r, m.node_hash(node01, node23))
    self.assertFalse(m.verify_inclusion(node01, 0, 2, [node23], r))
    # the forged leaf bytes (0x01 || left || right) are not what the leaf hash prefix hashes either
    forged = b"\x01" + m.leaf_hash(four[0]) + m.leaf_hash(four[1])
    self.assertNotEqual(m.leaf_hash(forged), node01)
    self.assertFalse(m.verify_inclusion(forged, 0, 2, [node23], r))
    # and an internal node value as the root of a one-leaf claim is not the leaf hash of anything it was built from
    self.assertFalse(m.verify_inclusion(node01, 0, 1, [], node01))
