"""RM-308 Codex gate 3 r3 -> g4: one exhaustive table over small chains instead of one test per counterexample.

Every chain of up to four slots, each slot present or missing, every layout of checkpoint ranges, every state of the proof of each
checkpoint (`proven_match`, `proven_mismatch`, `unavailable`, `not_final`), a right or a wrong root, and (for the pure verifier) a
stored head one behind and an unreadable compacted range, runs the REAL verifier and compares its reply with one oracle written
from the contract (design/tenancy/audit-trail.md). The service level (`verify_chain`, with its caches) runs the same table cold,
warm and after the proofs and the slots a first call lacked have arrived.

Invariants (each is also asserted on its own, so a wrong oracle cannot hide a wrong reply):
- `ok` and `verified` only with full proof over the whole range: no hole, no unreadable range, every checkpoint proven;
- `broken` only with a proven mismatch (a wrong root or a failed receipt) inside the verified prefix, or a head the prefix contradicts;
- nothing at or after the first hole is anything but `not_checked`, and no receipt there is read;
- coverage (`anchored_through`) stops before every range that is not proven, whatever verifies after it;
- every reply validates against schema v2;
- a second call (warm cache) never differs from the first, a result that proved less than everything is never remembered, and
  when the missing proof or slot arrives the next call says so.
"""
import itertools
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.services import audit_chain_verify as acv
from extensions.business.cybersec.red_mesh.tenancy import audit_verify as av
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_audit import CstoreAuditStore

from . import audit_reply_schema as schema
from .test_audit_checkpoint import NAMESPACE, Memory, append, stored

MATCH, MISMATCH, UNAVAILABLE, NOT_FINAL = av.MATCH, av.MISMATCH, av.UNAVAILABLE, "not_final"
PROOFS = (MATCH, MISMATCH, UNAVAILABLE, NOT_FINAL)
CHECK = {MATCH: "verified", MISMATCH: "no_receipt", UNAVAILABLE: "unavailable", NOT_FINAL: "not_final"}  # what `_check_row` answers
INF = float("inf")
TX = "0x" + "ab" * 32
WRONG_ROOT = "ab" * 32
BASE_MEMORY = Memory()
AUDIT = append(CstoreAuditStore(BASE_MEMORY, NAMESPACE), 4)
ITEMS = stored(AUDIT)  # the one chain every scenario cuts from: its entries carry a clock, so two builds never agree
CHAIN_KEY = AUDIT.chain_key


def layouts(n):
  """Every way to cut `1..n` into contiguous checkpoint ranges, the tail after the last one left uncovered."""
  for count in range(n + 1):
    for ends in itertools.combinations(range(1, n + 1), count):
      yield [(low + 1, high) for low, high in zip((0,) + ends, ends)]


def checkpoint_sets(n, proofs):
  """`[(seq_from, seq_to, proof, wrong_root)]`: every layout x every proof per range x no wrong root or exactly one."""
  for ranges in layouts(n):
    for states in itertools.product(proofs, repeat=len(ranges)):
      for wrong in [None] + list(range(len(ranges))):
        yield tuple((low, high, state, index == wrong) for index, ((low, high), state) in enumerate(zip(ranges, states)))


def slot_sets(n, outside=()):
  slots = [seq for seq in range(1, n + 1) if seq not in outside]
  for count in range(len(slots) + 1):
    for present in itertools.combinations(slots, count):
      yield frozenset(present)


def expect(scenario):
  """The reply the contract demands, from the scenario alone."""
  n, present, gap, head, cps = scenario
  top = max([head] + [high for _, high, _, _ in cps])
  gapped = set(range(gap[0], gap[1] + 1)) if gap else set()
  hole = next((seq for seq in range(1, top + 1) if seq not in present and seq not in gapped), None)
  limit = INF if hole is None else hole
  lost = min(limit, gap[0] if gap else INF)  # the first slot nothing proves
  states, mismatched, unproven = [], [], []
  for low, high, proof, wrong in cps:
    if high >= limit:  # past the hole nothing is read, judged or credited
      states.append("not_checked")
    elif (high < lost and wrong) or proof == MISMATCH:  # a hash inside an unread range is a claim, never compared
      states.append("mismatched")
      mismatched.append(low)
    elif high >= lost:
      states.append("not_checked")
    elif proof == MATCH:
      states.append("verified")
    else:
      states.append("not_checked")
      unproven.append(low)
  behind = head < max([high for _, high, _, _ in cps if high < limit], default=0)
  broken = bool(mismatched) or behind
  partial = (gap is not None and gap[0] < limit) or bool(unproven)
  status = "broken" if broken else "replica_incomplete" if hole else "partial" if partial else "ok"
  stop = min([lost] + unproven + mismatched)
  covered = max([0] + [high for state, (_, high, _, _) in zip(states, cps) if state == "verified" and high < stop])
  last = hole - 1 if hole else top
  return {"status": status, "hole": hole, "states": states, "covered": covered, "entries": last, "not_anchored": last - covered, "broken": broken}


def invariants(test, reply, scenario, expected):
  """What every reply must satisfy, stated on its own and then against the oracle."""
  _, _, gap, _, cps = scenario
  hole = expected["hole"]
  states = [item["status"] for item in reply["checkpoints"]]
  test.assertEqual(schema.errors({**reply, "chain_id": NAMESPACE, "anchors": "not_checked", "unchecked": 0, "factory_check": "skipped",
                                  "checked_at": "2026-12-11T00:00:00+00:00",
                                  "checkpoints": [{**item, "anchor_status": "submitted"} for item in reply["checkpoints"]]}), [], reply)
  if reply["ok"]:  # full proof over the whole range
    test.assertTrue(hole is None and gap is None and set(states) <= {"verified"} and reply["status"] == "ok", (scenario, reply))
  test.assertEqual(reply["ok"], reply["status"] == "ok")
  for (_, high, _, _), state in zip(cps, states):
    if hole is not None and high >= hole:
      test.assertEqual(state, "not_checked", (scenario, reply))  # nothing at or after the first hole is anything but not checked
    if state == "verified":
      test.assertTrue(hole is None or high < hole)
  if reply["status"] == "broken":  # a proven mismatch inside the verified prefix, or a head the prefix contradicts
    found = reply["break"]
    test.assertTrue(found["kind"] in ("checkpoint", "head") and (found["kind"] == "head" or hole is None or found["seq_to"] < hole), (scenario, reply))
  covered = reply["anchored_through"]
  if covered:
    test.assertTrue(hole is None or covered < hole)
    test.assertTrue(all(state == "verified" for (_, high, _, _), state in zip(cps, states) if high <= covered), (scenario, reply))
  test.assertEqual((reply["status"], states, covered, reply["entries"], reply["not_anchored"], reply["break"] is not None),
                   (expected["status"], expected["states"], expected["covered"], expected["entries"], expected["not_anchored"], expected["broken"]),
                   scenario)
  test.assertEqual(reply.get("first_missing_seq"), hole)


def pure(scenario):
  n, present, gap, head, cps = scenario
  top = max([head] + [high for _, high, _, _ in cps])
  slots = [seq for seq in range(1, top + 1) if seq in present]
  gaps = {gap[0]: (gap[1], ITEMS[gap[1] - 1]["entry_hash"], "unavailable", ITEMS[gap[0] - 2]["entry_hash"] if gap[0] > 1 else None, gap[0])} if gap else None
  rows = [{"seq_from": low, "seq_to": high, "root_hash": WRONG_ROOT if wrong else ITEMS[high - 1]["entry_hash"], "status": "submitted", "tx_hash": TX}
          for low, high, _, wrong in cps]
  return av.verify_entries([ITEMS[seq - 1] for seq in slots], chain_id=NAMESPACE, checkpoints=rows,
                           chain_checks={high: CHECK[proof] for _, high, proof, _ in cps},
                           head={"seq": head, "entry_hash": ITEMS[head - 1]["entry_hash"]}, top=top, slots=slots, gaps=gaps)


def pure_scenarios():
  for n in range(1, 5):
    for head in sorted({n, n - 1} - {0}):  # a stored head one behind the last checkpoint
      for cps in checkpoint_sets(n, PROOFS):
        for present in slot_sets(n):
          top = max([head] + [high for _, high, _, _ in cps])
          if all(seq <= top for seq in present):  # a slot beyond the claimed top is never read
            yield (n, present, None, head, cps)
  for n in (3, 4):  # an unreadable compacted range anywhere in the chain
    for low, high in itertools.combinations_with_replacement(range(1, n + 1), 2):
      for cps in checkpoint_sets(n, (MATCH, UNAVAILABLE)):
        for present in slot_sets(n, outside=set(range(low, high + 1))):
          yield (n, present, (low, high), n, cps)


# --- the service level: `verify_chain` with its caches ----------------------------------------------------

def base_fields(n):
  """The stored chain of `n` slots: the first `n` entries of `ITEMS` and the head that names the last."""
  fields = {key: value for key, value in BASE_MEMORY.fields.items() if key[0] != CHAIN_KEY or key[1] == "head" or int(key[1]) <= n}
  fields[(CHAIN_KEY, "head")] = {"seq": n, "entry_hash": ITEMS[n - 1]["entry_hash"]}
  return fields


class Service:
  """`verify_chain` over a real CStore chain and stubbed registry reads: each row answers what its scenario says."""

  def __init__(self, scenario):
    self.n, self.present, _, _, self.cps = scenario
    self.table = {high: proof for _, high, proof, _ in self.cps}
    self.reads = []
    self.memory = Memory()
    self.memory.fields = dict(base_fields(self.n))
    self.audit = CstoreAuditStore(self.memory, NAMESPACE)
    for seq in range(1, self.n + 1):
      if seq not in self.present:
        del self.memory.fields[(self.audit.chain_key, f"{seq:012d}")]
    rows = {f"{high:012d}": {"seq_from": low, "seq_to": high, "root_hash": WRONG_ROOT if wrong else ITEMS[high - 1]["entry_hash"],
                             "status": "submitted", "tx_hash": TX} for low, high, _, wrong in self.cps}
    self.store = SimpleNamespace(list_audit_checkpoints=lambda namespace: (dict(rows), []))
    self.owner = SimpleNamespace(time=lambda: 1000.0, get_attestation_status=lambda check_registry=False: {"state": "enabled"},
                                 _attestation_expected_chain_id=lambda: 1, _attestation_web3=lambda **options: SimpleNamespace(eth=SimpleNamespace()))
    self.config = {"PROOF": "enabled", "REGISTRY_ADDRESS": "0x" + "11" * 20, "FACTORY_ADDRESS": "", "DEPLOYMENT_ID_HASH": "", "FACTORY_STATE": "unpinned",
                   "ANCHOR_SWEEP_SECONDS": 300, "ANCHOR_RPC_TIMEOUT": 1, "ANCHOR_BUDGET_SECONDS": 1000}

  def backfill(self):
    for seq in range(1, self.n + 1):
      self.memory.fields[(self.audit.chain_key, f"{seq:012d}")] = BASE_MEMORY.fields[(CHAIN_KEY, f"{seq:012d}")]
    self.present = frozenset(range(1, self.n + 1))

  def call(self):
    self.reads.clear()

    def check_row(chain, row):
      self.reads.append(row["seq_to"])
      return CHECK[self.table[row["seq_to"]]]
    with patch.object(acv, "get_attestation_config", lambda owner: self.config), patch.object(acv, "_check_row", check_row), \
         patch.object(acv, "read_onchain_extras", lambda *args, **kwargs: ([], "checked")), \
         patch.object(acv.registry, "check_registry", lambda *args: (True, "")), patch.object(acv.registry, "check_factory", lambda *args: (True, "")):
      reply = acv.verify_chain(self.owner, self.store, self.audit)
    return {key: value for key, value in reply.items() if key != "checked_at"}


def service_scenarios():
  for n in (1, 2, 3):
    for cps in checkpoint_sets(n, PROOFS):
      for present in slot_sets(n):
        yield (n, present, None, n, cps)
  for cps in checkpoint_sets(4, (MATCH, UNAVAILABLE)):
    for present in slot_sets(4):
      yield (4, present, None, 4, cps)


# the nine counterexamples of Codex gate 3 r3 that a chain of up to four slots can show (the others: the predecessor of an export is
# `test_audit_export.TestAnchorRoot`, the sweep's stamp `test_engagement_anchor`, a duplicate test is a deletion)
ALL4 = frozenset({1, 2, 3, 4})
COUNTEREXAMPLES = {
  "1 unavailable range 1-2, 3-4 verified": (4, ALL4, None, 4, ((1, 2, UNAVAILABLE, False), (3, 4, MATCH, False))),
  "5 hole at 2, head 3, checkpoint ending at 4": (4, frozenset({1, 3, 4}), None, 3, ((1, 4, MATCH, False),)),
  "6 checkpoint 1-4 over an unreadable range at 2, endpoint differs": (4, frozenset({1, 3, 4}), (2, 2), 4, ((1, 4, MATCH, True),)),
}
SERVICE_COUNTEREXAMPLES = {
  "2 indexing receipt, then readable": (3, frozenset({1, 2, 3}), None, 3, ((1, 3, UNAVAILABLE, False),)),
  "3 checkpoint break at 1, hole at 2, backfilled": (3, frozenset({1, 3}), None, 3, ((1, 1, MISMATCH, False),)),
  "7 receipt beyond the hole before one in the prefix": (3, frozenset({1, 3}), None, 3, ((1, 1, MATCH, False), (2, 3, MATCH, False))),
}


class TestEveryProofState(unittest.TestCase):
  def test_the_pure_verifier_keeps_every_invariant_over_every_small_chain(self):
    count, seen, failures = 0, set(), []
    for scenario in pure_scenarios():
      count += 1
      if scenario in COUNTEREXAMPLES.values():
        seen.add(scenario)
      try:
        invariants(self, pure(scenario), scenario, expect(scenario))
      except AssertionError as error:
        failures.append(str(error)[:600])
        if len(failures) > 3:
          break
    self.assertEqual(failures, [])
    self.assertEqual(seen, set(COUNTEREXAMPLES.values()))
    self.assertGreater(count, 100000)
    print(f"[property] pure verifier scenarios: {count}")

  def test_verify_chain_keeps_every_invariant_cold_warm_and_after_the_proof_or_the_slots_arrive(self):
    count, seen, failures = 0, set(), []
    for scenario in service_scenarios():
      count += 1
      if scenario in SERVICE_COUNTEREXAMPLES.values():
        seen.add(scenario)
      service, expected = Service(scenario), expect(scenario)
      try:
        cold = service.call()
        invariants(self, cold, scenario, expected)
        hole = expected["hole"]
        self.assertTrue(all(hole is None or seq < hole for seq in service.reads), (scenario, service.reads))  # no receipt past the hole is read
        warm_reads = service.call(), list(service.reads)
        self.assertEqual(warm_reads[0], cold, scenario)  # a second call never differs without new proof
        final = hole is None and all(proof in (MATCH, MISMATCH) for _, _, proof, _ in scenario[4])
        if final:
          self.assertEqual(warm_reads[1], [], scenario)  # a final proven result is remembered
        unproven = [high for _, high, proof, _ in scenario[4] if proof in (UNAVAILABLE, NOT_FINAL) and (hole is None or high < hole)]
        self.assertTrue(set(unproven) <= set(warm_reads[1]), (scenario, warm_reads))  # an unavailable or not final answer is never remembered
        service.table = {high: MATCH if proof in (UNAVAILABLE, NOT_FINAL) else proof for high, proof in service.table.items()}
        service.backfill()
        arrived = (scenario[0], service.present, None, scenario[3],
                   tuple((low, high, MATCH if proof in (UNAVAILABLE, NOT_FINAL) else proof, wrong) for low, high, proof, wrong in scenario[4]))
        invariants(self, service.call(), arrived, expect(arrived))  # the proof and the slots arrived under the same head: the new answer shows
      except AssertionError as error:
        failures.append(str(error)[:600])
        if len(failures) > 3:
          break
    self.assertEqual(failures, [])
    self.assertEqual(seen, set(SERVICE_COUNTEREXAMPLES.values()))
    self.assertGreater(count, 8000)
    print(f"[property] verify_chain scenarios: {count}")
