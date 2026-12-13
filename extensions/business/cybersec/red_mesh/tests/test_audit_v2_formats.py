"""Audit Trail v2 formats (design 3.15 C): the shared vector file `fixtures/audit_v2_vectors.json` run against the
Python implementation. Every `cases[]` item is accepted (`ok`) or rejected with a named error class; every rejection
carries `base`, the accepted case it was derived from by one mutation, so a negative that passes for the wrong reason
shows up as a base that no longer passes. A TypeScript implementation reads the same file. Needs `eth_account` and
`cryptography` (the SDK has both)."""
import base64
import copy
import hashlib
import json
import os
import unittest

import pytest

pytest.importorskip("eth_account")
pytest.importorskip("cryptography")

from eth_account import Account  # noqa: E402
from eth_account.messages import encode_defunct  # noqa: E402

from extensions.business.cybersec.red_mesh.tenancy import audit_merkle  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k  # noqa: E402
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import AuditFormatError, TrailContext, canonical  # noqa: E402
from .audit_v2_vector_ops import context, run_case  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "fixtures", "audit_v2_vectors.json")) as handle:
  V = json.load(handle)
CASES = {item["name"]: item for item in V["cases"]}
ACCEPTED = [item for item in V["cases"] if item["expect"] == "ok"]
REJECTED = [item for item in V["cases"] if item["expect"] != "ok"]
STEPS = {item["name"]: item for item in V["steps"]}
SHA = lambda tag, raw: "0x" + hashlib.sha256(tag.encode() + raw).hexdigest()


def recover(sig_text, digest_text):
  return Account.recover_message(encode_defunct(primitive=bytes.fromhex(digest_text[2:])), signature=bytes.fromhex(sig_text[2:])).lower()


class TestVectorFile(unittest.TestCase):
  def test_the_builder_reproduces_the_committed_file(self):
    """A stale vector file fails here, not in a consumer. Rebuild: `python3 -m ...tests.audit_v2_vectors_build`."""
    from . import audit_v2_vectors_build as build
    with open(os.path.join(HERE, "fixtures", "audit_v2_vectors.json")) as handle:
      self.assertEqual(handle.read(), build.dump(build.build()))

  def test_every_key_is_marked_test_only_and_derived_from_a_public_label(self):
    self.assertIn("TEST_ONLY", V)
    for name, item in V["test_only"]["keys"].items():
      self.assertEqual(item["private_key"], "0x" + hashlib.sha256(b"redmesh audit-v2 TEST-ONLY vector key " + name.encode()).hexdigest())
      self.assertEqual(k.address_of(item["private_key"]), item["address"])

  def test_every_rejection_names_an_accepted_base_and_a_known_error_class(self):
    classes = set(V["scheme"]["errors"].split("is one of ")[1].split(", ")) - {"ok"}
    for item in REJECTED:
      self.assertIn(item["expect"], classes, item["name"])
      self.assertIn(item["base"], CASES, item["name"])
      self.assertEqual(CASES[item["base"]]["expect"], "ok", item["name"])
      self.assertTrue(item["mutation"], item["name"])


class TestAcceptedCases(unittest.TestCase):
  def test_every_accepted_case_is_accepted_and_gives_exactly_its_recorded_result(self):
    """C-11: the result has the fixed key set of its operation (no key missing, none extra), and a value not established is null."""
    for item in ACCEPTED:
      with self.subTest(item["name"]):
        self.assertEqual(run_case(item, V["contexts"]), item.get("result"))

  def test_every_accepted_case_is_deterministic(self):
    for item in ACCEPTED:
      self.assertEqual(run_case(item, V["contexts"]), run_case(item, V["contexts"]), item["name"])


class TestRejectedCases(unittest.TestCase):
  def test_every_rejection_has_its_error_class(self):
    for item in REJECTED:
      with self.subTest(item["name"]):
        with self.assertRaises(AuditFormatError) as caught:
          run_case(item, V["contexts"])
        self.assertEqual(caught.exception.code, item["expect"], str(caught.exception))

  def test_c9_the_trail_binding_comes_before_the_signature_and_the_signature_before_the_field_rules(self):
    """One object that breaks several rules reports the first of: trail binding, signature binding, field rules."""
    def run(item, context=None, sig=None):
      item = copy.deepcopy(item)
      item["context"] = context or item["context"]
      if sig:
        item["args"]["stored"]["sig"] = sig
      with self.assertRaises(AuditFormatError) as caught:
        run_case(item, V["contexts"])
      return caught.exception.code
    field = CASES["entry_nseq_is_text"]                                    # a field rule, signed again: valid trail and signature
    stale = CASES["entry_a_action"]["args"]["stored"]["sig"]               # the signature of the entry before the mutation
    self.assertEqual(run(field), "field")
    self.assertEqual(run(field, sig=stale), "signature")                   # field and signature: the signature first
    self.assertEqual(run(field, context="other_registry"), "binding")      # field and trail: the trail first
    self.assertEqual(run(field, context="other_registry", sig=stale), "binding")

  def test_the_set_covers_every_class_and_every_object(self):
    self.assertEqual({item["expect"] for item in REJECTED}, set(V["scheme"]["errors"].split("is one of ")[1].split(", ")) - {"ok"})
    for prefix in ("entry_", "genesis_", "batch_", "anchor_", "marker_", "inventory_", "drain_", "proof_", "member_id_", "signature_", "canonical_"):
      self.assertTrue(any(item["name"].startswith(prefix) for item in REJECTED), prefix)


class TestHashesFromThePreimages(unittest.TestCase):
  """Each step recomputed with hashlib and eth_account only, from the preimage hex the file records."""

  def test_entries(self):
    for name, step in STEPS.items():
      if step["kind"] != "entry":
        continue
      with self.subTest(name):
        detail = bytes.fromhex(step["detail_preimage_hex"])
        self.assertEqual(SHA("redmesh.audit-detail/2", detail), step["detail_hash"])
        self.assertEqual(canonical(json.loads(detail)), detail)
        self.assertEqual(SHA("redmesh.audit-body-hash/2", bytes.fromhex(step["body_preimage_hex"])), step["body_hash"])
        self.assertEqual(SHA("redmesh.audit-entry-digest/2", bytes.fromhex(step["digest_preimage_hex"])), step["digest"])
        self.assertEqual(SHA("redmesh.audit-entry/2", bytes.fromhex(step["digest"][2:])), step["entry_hash"])
        self.assertEqual(recover(step["sig"], step["digest"]), V["test_only"]["keys"][step["author"]]["address"])
        self.assertEqual(step["leaf_hex"], step["entry_hash"][2:] + step["sig"][2:])
        self.assertEqual(canonical(json.loads(bytes.fromhex(step["digest_preimage_hex"]))).hex(), step["digest_preimage_hex"])

  def test_batches_and_anchor_records(self):
    for name, step in STEPS.items():
      if step["kind"] == "batch":
        self.assertEqual(SHA("redmesh.audit-ranges/2", bytes.fromhex(step["ranges_preimage_hex"])), step["ranges_hash"], name)
        self.assertEqual(SHA("redmesh.audit-batch-digest/2", bytes.fromhex(step["digest_preimage_hex"])), step["digest"], name)
        self.assertEqual(SHA("redmesh.audit-batch/2", bytes.fromhex(step["digest"][2:])), step["batch_hash"], name)
        self.assertEqual(recover(step["sig"], step["digest"]), V["test_only"]["keys"][step["committer"]]["address"], name)
        self.assertEqual(step["batch_leaf_hex"], step["batch_hash"][2:] + step["sig"][2:])
        self.assertEqual(step["stored"]["core"]["ranges_hash"], step["ranges_hash"])
      if step["kind"] == "anchor_record":
        self.assertEqual(SHA("redmesh.audit-root-digest/2", bytes.fromhex(step["digest_preimage_hex"])), step["digest"], name)
        self.assertEqual(SHA("redmesh.audit-root/2", bytes.fromhex(step["root_preimage_hex"])), step["root"], name)
        self.assertEqual(step["root_preimage_hex"], step["digest"][2:] + step["sig"][2:])
        self.assertEqual(recover(step["sig"], step["digest"]), V["test_only"]["keys"][step["committer"]]["address"], name)

  def test_the_merkle_commitments_use_97_byte_leaves_in_range_order_and_the_signed_size(self):
    by_position = {(s["stored"]["header"]["author"], s["stored"]["header"]["epoch"], s["stored"]["header"]["nseq"]): bytes.fromhex(s["leaf_hex"])
                   for s in STEPS.values() if s["kind"] == "entry"}
    batch = STEPS["batch1"]["stored"]
    leaves = [by_position[(r["author"], r["epoch"], n)] for r in batch["ranges"] for n in range(r["seq_from"], r["seq_to"] + 1)]
    self.assertEqual(len(leaves), batch["core"]["tree_size"])
    self.assertTrue(all(len(item) == 97 for item in leaves))
    self.assertEqual("0x" + audit_merkle.root(leaves).hex(), batch["core"]["merkle_root"])
    record = STEPS["record_three_batches"]["stored"]
    batch_leaves = {s["batch_hash"]: bytes.fromhex(s["batch_leaf_hex"]) for s in STEPS.values() if s["kind"] == "batch"}
    self.assertEqual("0x" + audit_merkle.root([batch_leaves[item] for item in record["batches"]]).hex(), record["core"]["batches_root"])
    self.assertEqual((record["core"]["batch_count"], record["batches"] == sorted(record["batches"])), (3, True))

  def test_the_signing_message_is_keccak_of_the_eip191_prefix_and_the_digest(self):
    from eth_utils import keccak
    for step in V["steps"]:
      self.assertEqual("0x" + keccak(b"\x19Ethereum Signed Message:\n32" + bytes.fromhex(step["digest"][2:])).hex(), step["message"], step["name"])

  def test_trail_ids_member_ids_and_kids(self):
    for name, ctx in V["contexts"].items():
      self.assertEqual(SHA("redmesh.audit-genesis/2", ctx["ns"].encode()), ctx["genesis"], name)
      self.assertEqual(SHA("redmesh.audit-trail/2", bytes.fromhex(ctx["trail_preimage_hex"])), ctx["trail"], name)
    self.assertNotEqual(V["contexts"]["anchored"]["trail"], V["contexts"]["unanchored"]["trail"])
    self.assertEqual(V["contexts"]["unanchored"]["trail"], V["contexts"]["anchored"]["trail0"])
    # member id from first principles: HKDF and HMAC, then the same node under another registry has another id
    import hmac
    key = bytes.fromhex(V["test_only"]["member_key_hex"])
    for item in V["member_ids"]:
      message = b"redmesh.audit-member/2" + bytes.fromhex(V["contexts"]["anchored"]["trail"][2:]) + bytes.fromhex(item["address"][2:])
      self.assertEqual("0x" + hmac.new(key, message, hashlib.sha256).hexdigest(), item["member_id"])
    self.assertEqual(k.member_key(bytes.fromhex(V["test_only"]["audit_secret_hex"])), key)
    self.assertEqual(hashlib.sha256(b"redmesh.audit-kid/2" + key).hexdigest()[:16], V["test_only"]["member_kid"])
    self.assertNotEqual(k.member_id(key, V["contexts"]["other_registry"]["trail"], V["member_ids"][0]["address"]), V["member_ids"][0]["member_id"])

  def test_the_encrypted_form_decrypts_to_the_signed_body_hash_and_carried_copies_share_it(self):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    secret = bytes.fromhex(V["test_only"]["audit_secret_hex"])
    step = STEPS["a_action"]
    enc = step["stored"]["enc"]
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"redmesh.audit-body/2|" + V["contexts"]["anchored"]["genesis"].encode()).derive(secret)
    plain = AESGCM(key).decrypt(bytes.fromhex(enc["nonce"]), base64.b64decode(enc["ct"]), bytes.fromhex(step["digest"][2:]))
    self.assertEqual(enc["kid"], hashlib.sha256(b"redmesh.audit-kid/2" + secret).hexdigest()[:16])
    body = json.loads(plain)
    self.assertEqual(plain, canonical(body))
    self.assertEqual(f.body_hash(body["core"], body["detail"]), step["body_hash"])
    plain_entry, carried = STEPS["b_action"], STEPS["b_carried"]
    self.assertEqual(plain_entry["body_hash"], carried["body_hash"])
    self.assertEqual(plain_entry["stored"]["header"]["entry_id"] if "header" in plain_entry["stored"] else None, carried["stored"]["header"]["entry_id"])
    self.assertNotEqual(plain_entry["entry_hash"], carried["entry_hash"])


class TestEncodingAndKeys(unittest.TestCase):
  def test_signing_normalises_v_and_high_s_then_recovers_the_signer(self):
    key = V["test_only"]["keys"]["author_a"]
    digest = hashlib.sha256(b"normalise").digest()
    sig = k.sign_digest(key["private_key"], digest)
    r, s, v = k.parse_sig(sig)
    self.assertEqual(k.normalise_rsv(r, s, v - 27), (r, s, v))                                  # a library that returns v in {0, 1}
    self.assertEqual(k.normalise_rsv(r, k.SECP256K1_N - s, 55 - v), (r, s, v))                 # a library that returns a high s
    self.assertEqual(k.recover_signer(sig, digest), key["address"])
    self.assertEqual(k.sign_digest(key["private_key"], digest), sig)                            # RFC 6979: no randomness

  def test_the_signature_range_checks_are_exact_at_the_boundaries(self):
    r, s, v = k.parse_sig(CASES["signature_valid"]["args"]["sig"])
    self.assertEqual(k.parse_sig(k.sig_text(r, k.HALF_N, v))[1], k.HALF_N)
    self.assertEqual(k.parse_sig(k.sig_text(k.SECP256K1_N - 1, s, v))[0], k.SECP256K1_N - 1)
    for bad_r, bad_s in ((0, s), (k.SECP256K1_N, s), (r, 0), (r, k.HALF_N + 1)):
      with self.assertRaises(AuditFormatError, msg=(bad_r, bad_s)):
        k.parse_sig(k.sig_text(bad_r, bad_s, v))

  def test_canonical_is_sorted_compact_ascii_keyed_and_refuses_what_it_cannot_encode(self):
    self.assertEqual(canonical({"b": [1, True, None], "a": "x"}), b'{"a":"x","b":[1,true,null]}')
    for bad_value in (1.5, -1, 2 ** 53, {1: 2}, {"é": 1}, {"a": b"x"}, {"a": "\ud800"}):
      with self.assertRaises(AuditFormatError):
        canonical(bad_value)
    self.assertEqual(canonical(2 ** 53 - 1), b"9007199254740991")

  def test_trail_context_discards_another_trail_but_allows_trail0_for_entries_only(self):
    ctx = context(V["contexts"]["anchored"])
    ctx.require_trail(ctx.trail0, "x", allow_trail0=True)
    with self.assertRaises(AuditFormatError):
      ctx.require_trail(ctx.trail0, "x")
    self.assertEqual(TrailContext("vector-ns").trail, ctx.trail0)


class TestBuildersRefuseWhatVerifiersRefuse(unittest.TestCase):
  def test_a_batch_over_4097_leaves_or_with_a_repeated_entry_cannot_be_built(self):
    batch = STEPS["batch1"]["stored"]
    key = V["test_only"]["keys"]["committer_c"]["private_key"]
    common = dict(trail=batch["core"]["trail"], committer=batch["core"]["committer"], committer_member_id=batch["core"]["committer_member_id"],
                  epoch=batch["core"]["epoch"], bseq=1, prev_own="0x" + "00" * 32, cut_at=1, private_key=key)
    one = [{"author": batch["ranges"][0]["author"], "epoch": batch["ranges"][0]["epoch"], "seq_from": 1, "seq_to": 2, "head_entry_hash": "0x" + "11" * 32}]
    with self.assertRaises(AuditFormatError) as caught:
      f.build_batch(ranges=one, leaves=[("0x" + "22" * 32, STEPS["genesis"]["sig"])] * 2, **common)
    self.assertEqual(caught.exception.code, "ranges_invalid")
    huge = [{**one[0], "seq_to": 4097}]
    with self.assertRaises(AuditFormatError) as caught:
      f.build_batch(ranges=huge, leaves=[("0x%064x" % i, STEPS["genesis"]["sig"]) for i in range(4097)], **common)
    self.assertEqual(caught.exception.code, "ranges_invalid")


if __name__ == "__main__":
  unittest.main()
