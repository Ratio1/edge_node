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

PIN = "9c24038ddda187ee47aaee55dee5b80f58623420ef46e1407b279aea3727a8b0"
with open(build.PATH, "rb") as handle:
  RAW = handle.read()
CORPUS = json.loads(RAW)


class TestDifferentialCorpus(unittest.TestCase):
  def test_the_committed_file_is_the_pinned_one(self):
    self.assertEqual(hashlib.sha256(RAW).hexdigest(), PIN)

  def test_it_has_at_least_5000_mutants_and_25_per_operation_and_class_that_exists(self):
    self.assertGreaterEqual(len(CORPUS["mutants"]), 5000)
    counts = collections.Counter((m[0], m[1]) for m in CORPUS["mutants"])
    self.assertGreaterEqual(min(counts.values()), 25)
    self.assertEqual({op for op, _ in counts}, set(build.MUTATED))  # every operation is mutated
    self.assertEqual(set(CORPUS["classes"]), set(build.CLASSES))
    absent = {tuple(x.split("/")) for x in CORPUS["absent_classes"]}
    self.assertEqual({(op, k) for op in build.MUTATED for k in build.CLASSES} - set(counts), absent)  # a class is absent only where the object has no such site

  def test_nothing_is_excluded(self):
    self.assertEqual(CORPUS["exclusions"], {})  # C-49 decided the one case that was left out

  def test_no_reader_crashes_on_a_mutant(self):
    self.assertEqual([m for m in CORPUS["mutants"] if m[6].startswith("crash:")], [])

  def test_the_corpus_is_what_the_generator_makes_and_the_outcomes_are_pythons(self):
    self.assertEqual(build.dump(build.build()), RAW.decode())


if __name__ == "__main__":
  unittest.main()
