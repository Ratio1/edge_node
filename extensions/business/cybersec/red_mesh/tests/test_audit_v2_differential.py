"""Audit Trail v2, design 3.15 C-48: the cross-language differential corpus.

`fixtures/audit_v2_differential.json` is written by `audit_v2_differential_build.py` and read by the TypeScript test of the same name: a mutant is a splice of the
canonical text of one argument of one accepted vector case, and what the Python reader gives is stored with it. This test regenerates the corpus and
compares it byte for byte with the committed file, so the stored outcomes are the Python reader's as it is now; the file is pinned, and the Navigator copy has its own pin.
"""
import collections
import hashlib
import json
import os
import unittest

from extensions.business.cybersec.red_mesh.tests import audit_v2_differential_build as build

PIN = "a5885ee2b6d4a713a2b9d79f0009caa3443215b2c78404e23880faa623f9aa2b"
with open(build.PATH, "rb") as handle:
  RAW = handle.read()
CORPUS = json.loads(RAW)


class TestDifferentialCorpus(unittest.TestCase):
  def test_the_committed_file_is_the_pinned_one(self):
    self.assertEqual(hashlib.sha256(RAW).hexdigest(), PIN)

  def test_it_has_at_least_8150_mutants_and_25_per_operation_and_class_that_exists(self):
    self.assertGreaterEqual(len(CORPUS["mutants"]), 8150)  # C-59
    counts = collections.Counter((m[0], m[1]) for m in CORPUS["mutants"])
    old = {key: n for key, n in counts.items() if key[1] in build.CLASSES}
    self.assertGreaterEqual(min(old.values()), 25)
    self.assertEqual({op for op, _ in old}, set(build.MUTATED))  # every operation is mutated
    self.assertEqual(set(CORPUS["classes"]), set(build.CLASSES))
    absent = {tuple(x.split("/")) for x in CORPUS["absent_classes"]}
    self.assertEqual({(op, k) for op in build.MUTATED for k in build.CLASSES} - set(old), absent)  # a class is absent only where the object has no such site

  def test_the_class_table_is_what_the_mutants_hold(self):
    """C-59 (4): the file carries its own table of counts, and it is the recount of its mutants, so an empty class is a number that is 0 or a key that is missing."""
    self.assertEqual(CORPUS["class_table"], build.class_table(CORPUS["mutants"]))

  def test_the_g2_classes_have_their_sizes(self):
    """C-53, C-59: every class at its floor, read from the file's own table; a class with no mutant fails here."""
    table = CORPUS["class_table"]["by_class"]
    for name, floor in (("compound", 1000), ("resigned", 1000), ("wire_text", 500), ("plaintext", 400), ("aux_arg", 250)):
      self.assertGreaterEqual(table.get(name, 0), floor, name)
    self.assertGreaterEqual(sum(table.get(name, 0) for name in build.CLASSES), 5000)  # classes 1 to 7
    self.assertEqual(set(CORPUS["new_classes"]), set(build.NEW_CLASSES))
    pairs = collections.Counter((m[0], m[1]) for m in CORPUS["mutants"] if m[1] == "compound" or m[1].startswith("resigned/"))
    self.assertGreaterEqual(min(pairs.values()), 25)
    # every capped list of C-53 is crossed: a list of its cap and one of its cap plus one, as a recipe or as the splice of a signed object
    self.assertEqual(table.get("cap_cross", 0), 2 * len(build.CAP_CROSS))

  def test_every_reader_of_bytes_has_its_wire_text_mutants(self):
    """C-59 (1): the four reply readers and the canonical parser, at least 100 each."""
    readers = CORPUS["class_table"]["wire_text_by_reader"]
    self.assertEqual(set(readers), set(build.WIRE))
    self.assertEqual(len(build.WIRE), 5)
    self.assertGreaterEqual(min(readers.values()), 100)

  def test_every_optional_argument_has_every_value_at_least_once(self):
    """C-59 (2): each (operation, argument, value) of the required list, with `batch_sigs` null on anchor_three_batches, `known_bound` null and the arguments of open_entry."""
    triples = CORPUS["class_table"]["aux_arg_triples"]
    for op, _case, arguments in build.AUX_REQUIRED:
      for name in arguments:
        for value in build.AUX_TRIPLE_VALUES:
          if value == "absent" and name in build.REQUIRED_ARGUMENTS:
            continue
          key = "%s|%s|%s" % (op, name, "absent" if value == "absent" else json.dumps(value, separators=(",", ":")))
          self.assertGreaterEqual(triples.get(key, 0), 1, key)
    self.assertEqual({op for op, _, _ in build.AUX_REQUIRED}, {"verify_entry", "verify_batch", "verify_anchor", "verify_drain", "verify_inclusion_proof", "open_entry", "union_pages"})
    # open_entry is run on a clear and on an enc entry
    bases = {CORPUS["names"][m[2]] for m in CORPUS["mutants"] if m[0] == "open_entry" and m[1] == "aux_arg"}
    self.assertEqual(bases, {"open_entry_clear_entry_of_trail0", "open_entry_enc_entry_with_secret"})

  def test_plaintext_mutants_come_in_two_forms_and_the_second_reaches_the_body_rules(self):
    """C-59 (3): (i) sealed again under the old signed body_hash, (ii) body_hash made over the new body and the header signed again."""
    forms = CORPUS["class_table"]["plaintext_forms"]
    self.assertGreaterEqual(forms.get("i", 0) + forms.get("ii", 0), 400)
    self.assertGreaterEqual(forms.get("ii", 0), 200)
    self.assertEqual({m[0] for m in CORPUS["mutants"] if m[1].startswith("plaintext/")}, {"verify_entry"})
    # form (i) stops at the body_hash; form (ii) gets past the signature and the digest: a `field` or `range` there is a body rule
    first = collections.Counter(m[6] for m in CORPUS["mutants"] if m[1] == "plaintext/i")
    self.assertEqual(set(first), {"stored_copy_corrupt", "encoding"})
    second = collections.Counter(m[6] for m in CORPUS["mutants"] if m[1] == "plaintext/ii")
    self.assertGreaterEqual(second["field"] + second["range"], 100)
    self.assertNotIn("stored_copy_corrupt", second)

  def test_nothing_is_excluded(self):
    self.assertEqual(CORPUS["exclusions"], {})  # C-49 decided the one case that was left out

  def test_no_reader_crashes_on_a_mutant(self):
    self.assertEqual([m for m in CORPUS["mutants"] if m[6].startswith("crash:")], [])

  def test_the_corpus_is_what_the_generator_makes_and_the_outcomes_are_pythons(self):
    self.assertEqual(build.dump(build.build()), RAW.decode())


if __name__ == "__main__":
  unittest.main()
