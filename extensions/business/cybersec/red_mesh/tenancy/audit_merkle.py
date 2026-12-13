"""RFC 6962 section 2.1 Merkle tree (SHA-256) for Audit Trail v2. Pure: standard library only, no I/O.

Leaf hash = SHA-256(0x00 || leaf), node hash = SHA-256(0x01 || left || right). Leaves are opaque bytes; the two
prefixes give second-preimage resistance (an internal node is never a valid leaf). Hashes are raw 32 bytes: text
forms and leaf payload formats belong to the caller. Verification follows RFC 9162 section 2.1.3.2 and binds
`index` and `tree_size`.
"""
import hashlib
import hmac

HASH_SIZE = 32


class MerkleError(ValueError):
  """Invalid leaf, leaf list or index."""


def leaf_hash(leaf):
  if type(leaf) is not bytes:
    raise MerkleError("leaf must be bytes")
  return hashlib.sha256(b"\x00" + leaf).digest()


def node_hash(left, right):
  return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
  """Largest power of two smaller than n (n >= 2)."""
  return 1 << ((n - 1).bit_length() - 1)


def _hashes(leaves):
  if type(leaves) not in (list, tuple):
    raise MerkleError("leaves must be a list or tuple of bytes")
  return [leaf_hash(leaf) for leaf in leaves]


def _mth(hashes):
  if len(hashes) == 1:
    return hashes[0]
  k = _split(len(hashes))
  return node_hash(_mth(hashes[:k]), _mth(hashes[k:]))


def _path(hashes, index):
  """PATH(index, D[n]), leaf upwards."""
  if len(hashes) == 1:
    return []
  k = _split(len(hashes))
  if index < k:
    return _path(hashes[:k], index) + [_mth(hashes[k:])]
  return _path(hashes[k:], index - k) + [_mth(hashes[:k])]


def root(leaves):
  """MTH(D[n]) as 32 raw bytes. An empty tree does not exist in this format (a batch has 1 to 4096 leaves, an anchor record
  1 to 4096 batches): no leaves is an error, never a root."""
  hashes = _hashes(leaves)
  if not hashes:
    raise MerkleError("a tree has at least one leaf")
  return _mth(hashes)


def inclusion_proof(index, leaves):
  """Audit path for leaf `index` as a list of 32-byte nodes, leaf upwards (empty for a single leaf)."""
  hashes = _hashes(leaves)
  if type(index) is not int or not 0 <= index < len(hashes):
    raise MerkleError("index out of range")
  return _path(hashes, index)


def _is_hash(value):
  return type(value) is bytes and len(value) == HASH_SIZE


def verify_inclusion(leaf, index, tree_size, proof, expected_root):
  """True only when `leaf` is leaf `index` of a tree of `tree_size` leaves with root `expected_root`.

  Malformed input (wrong types, index outside the tree, a proof with extra or missing nodes) is False, never an
  exception.
  """
  if type(leaf) is not bytes or type(index) is not int or type(tree_size) is not int:
    return False
  if not 0 <= index < tree_size or type(proof) not in (list, tuple):
    return False
  if not _is_hash(expected_root) or not all(_is_hash(node) for node in proof):
    return False
  fn, sn = index, tree_size - 1
  r = leaf_hash(leaf)
  for p in proof:
    if sn == 0:
      return False
    if fn & 1 or fn == sn:
      r = node_hash(p, r)
      while not fn & 1 and fn != 0:
        fn >>= 1
        sn >>= 1
    else:
      r = node_hash(r, p)
    fn >>= 1
    sn >>= 1
  return sn == 0 and hmac.compare_digest(r, expected_root)
