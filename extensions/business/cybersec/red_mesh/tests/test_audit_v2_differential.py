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

PIN = "1a9c6c86b1d5ff6e774fea68a4d30c03f287ec2bdda71e959483c09e33124ae7"
with open(build.PATH, "rb") as handle:
  RAW = handle.read()
CORPUS = json.loads(RAW)


class TestDifferentialCorpus(unittest.TestCase):
  def test_the_committed_file_is_the_pinned_one(self):
    self.assertEqual(hashlib.sha256(RAW).hexdigest(), PIN)

  def test_it_has_at_least_8000_mutants_and_25_per_operation_and_class_that_exists(self):
    self.assertGreaterEqual(len(CORPUS["mutants"]), 8000)
    counts = collections.Counter((m[0], m[1]) for m in CORPUS["mutants"])
    old = {key: n for key, n in counts.items() if key[1] in build.CLASSES}
    self.assertGreaterEqual(min(old.values()), 25)
    self.assertEqual({op for op, _ in old}, set(build.MUTATED))  # every operation is mutated
    self.assertEqual(set(CORPUS["classes"]), set(build.CLASSES))
    absent = {tuple(x.split("/")) for x in CORPUS["absent_classes"]}
    self.assertEqual({(op, k) for op in build.MUTATED for k in build.CLASSES} - set(old), absent)  # a class is absent only where the object has no such site

  def test_the_g2_classes_have_their_sizes(self):
    """C-53: compound, resigned, wire_text, plaintext, aux_arg and cap_cross, at their floors."""
    by_class = collections.Counter(m[1].split("/")[0] for m in CORPUS["mutants"])
    for name, floor in (("compound", 1000), ("resigned", 1000), ("wire_text", 500), ("plaintext", 300), ("aux_arg", 200), ("cap_cross", 12)):
      self.assertGreaterEqual(by_class[name], floor, name)
    self.assertEqual(set(CORPUS["new_classes"]), set(build.NEW_CLASSES))
    pairs = collections.Counter((m[0], m[1]) for m in CORPUS["mutants"] if m[1] == "compound" or m[1].startswith("resigned/"))
    self.assertGreaterEqual(min(pairs.values()), 25)
    readers = collections.Counter(m[0] for m in CORPUS["mutants"] if m[1] == "wire_text")
    self.assertEqual(set(readers), set(build.WIRE))
    self.assertGreaterEqual(min(readers.values()), 100)
    ops_with_aux = {m[0] for m in CORPUS["mutants"] if m[1] == "aux_arg"}
    self.assertEqual(ops_with_aux, set(build.AUX))
    # every capped list of C-53 is crossed: a list of its cap and one of its cap plus one, as a recipe or as the splice of a signed object
    self.assertEqual(len([m for m in CORPUS["mutants"] if m[1] == "cap_cross"]), 2 * len(build.CAP_CROSS))

  def test_nothing_is_excluded(self):
    self.assertEqual(CORPUS["exclusions"], {})  # C-49 decided the one case that was left out

  def test_no_reader_crashes_on_a_mutant(self):
    self.assertEqual([m for m in CORPUS["mutants"] if m[6].startswith("crash:")], [])

  def test_the_corpus_is_what_the_generator_makes_and_the_outcomes_are_pythons(self):
    self.assertEqual(build.dump(build.build()), RAW.decode())


if __name__ == "__main__":
  unittest.main()
