"""RM-308 Codex gate 3 r3 -> g4: one exhaustive table over small chains instead of one test per counterexample.

Every chain of up to four slots, each slot present or missing, every layout of checkpoint ranges, every state of the proof of each
checkpoint (`proven_match`, `proven_mismatch`, `unavailable`, `not_final`), a defect of one checkpoint (a wrong root, or a stored
status `mismatched` or `failed`), and (for the pure verifier) a stored head one behind and an unreadable compacted range, runs the
REAL verifier and compares its reply with one oracle written from the contract (design/tenancy/audit-trail.md). The service level
(`verify_chain`, which caches nothing) runs the same table under an RPC budget (unlimited, none, one receipt), twice, and again
after the proofs and the slots a first call lacked have arrived.

Invariants (each is also asserted on its own, so a wrong oracle cannot hide a wrong reply):
- `ok` and `verified` only with full proof over the whole range: no hole, no unreadable range, every checkpoint proven;
- `broken` only with a proven mismatch (a wrong root or a failed receipt) inside the verified prefix, or a head the prefix contradicts;
- nothing at or after the first hole is anything but `not_checked`, and no receipt there is read;
- coverage (`anchored_through`) stops before every range that is not proven, whatever verifies after it;
- every reply validates against schema v2;
- a stored `mismatched` or `failed` checkpoint is a break and coverage stops before its range;
- a spent RPC budget leaves the receipts it did not read unproven (`partial`, never `ok`, never `broken`);
- every call reads every receipt fresh (a second call reads the same ones), and when the missing proof or slot arrives the next call says so.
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
STORED = ("mismatched", "failed", "failed_open", "failed_final", "legacy_final", "lost", "unavail")  # a checkpoint row's own stored status: never read from the chain
# A stored chain verdict is proven only with `final: True` AND the `block_hash` it was final at (`failed_final`: a break). `failed_open` records no
# finality, `legacy_final` has `final` but no block hash (an old row), `lost` and `unavail` are `confirmation_lost` / `receipt_unavailable`, never
# terminal: all four are not proven (RM-308 finality model).
STORED_FIELDS = {"mismatched": {"status": "mismatched"}, "failed": {"status": "failed"},
                 "failed_open": {"status": "failed", "reason": "reverted"},
                 "failed_final": {"status": "failed", "reason": "reverted", "final": True, "block_hash": "cd" * 32},
                 "legacy_final": {"status": "failed", "reason": "reverted", "final": True},
                 "lost": {"status": "mismatched", "reason": "confirmation_lost", "final": True, "block_hash": "cd" * 32},
                 "unavail": {"status": "mismatched", "reason": "receipt_unavailable"}}
UNPROVEN = ("failed_open", "legacy_final", "lost", "unavail")
DEFECTS = ("root",) + STORED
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
  """`[(seq_from, seq_to, proof, defect)]`: every layout x every proof per range x no defect or exactly one (`DEFECTS`).
  A stored status is never read from the chain, so its row carries only the proof `MATCH`."""
  for ranges in layouts(n):
    for states in itertools.product(proofs, repeat=len(ranges)):
      for wrong in [None] + [(index, kind) for index in range(len(ranges)) for kind in DEFECTS]:
        if wrong and wrong[1] in STORED and states[wrong[0]] != MATCH:
          continue
        yield tuple((low, high, state, wrong[1] if wrong and wrong[0] == index else False)
                    for index, ((low, high), state) in enumerate(zip(ranges, states)))


def overlap_sets(n, proofs):
  """Two checkpoint rows over any ranges of `1..n`, overlapping or not, each with a proof and no defect or one."""
  spans = [(low, high) for high in range(1, n + 1) for low in range(1, high + 1)]
  for first, second in itertools.combinations(spans, 2):
    if first[1] == second[1]:
      continue  # a row is stored per `seq_to`: two of them never end at the same slot
    ranges = sorted((first, second), key=lambda span: (span[1], span[0]))
    for states in itertools.product(proofs, repeat=2):
      for wrong in [None] + [(index, kind) for index in range(2) for kind in DEFECTS]:
        if wrong and wrong[1] in STORED and states[wrong[0]] != MATCH:
          continue
        yield tuple((low, high, state, wrong[1] if wrong and wrong[0] == index else False)
                    for index, ((low, high), state) in enumerate(zip(ranges, states)))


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
  states, mismatched, unproven, stored, unproven_rows = [], [], [], [], []
  previous, continuity = 0, False
  for low, high, proof, wrong in cps:
    if high >= limit:  # past the hole nothing is read, judged or credited
      states.append("not_checked")
      previous = high
      continue
    continuity = continuity or low != previous + 1  # a range that does not start where the last ended
    previous = high
    if wrong in UNPROVEN:  # a stored verdict without final data proves nothing: an unproven range, as an unavailable receipt is, and coverage stops at its start even in an unread range
      proof, wrong = UNAVAILABLE, False
      unproven_rows.append(low)
    if wrong in STORED:  # the row's own stored failure is a break whatever it holds, and no receipt was read for it
      stored.append(low)
    if wrong in STORED:
      states.append("not_checked" if high >= lost else "local_only")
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
  broken = bool(mismatched) or bool(stored) or behind or continuity
  partial = (gap is not None and gap[0] < limit) or bool(unproven)
  status = "broken" if broken else "replica_incomplete" if hole else "partial" if partial else "ok"
  stop = min([lost] + unproven + mismatched + stored + unproven_rows)  # coverage ends at the start of a range nothing proves, a stored failure too
  covered = max([0] + [high for state, (_, high, _, _) in zip(states, cps) if state == "verified" and high < stop])
  last = hole - 1 if hole else top
  return {"status": status, "hole": hole, "states": states, "covered": covered, "entries": last, "not_anchored": last - covered, "broken": broken}


def invariants(test, reply, scenario, expected, fill=False):
  """What every reply must satisfy, stated on its own and then against the oracle."""
  _, _, gap, _, cps = scenario
  hole = expected["hole"]
  states = [item["status"] for item in reply["checkpoints"]]
  # the pure verifier lacks the service's fields (`fill`); a service reply is validated exactly as returned
  fields = {"chain_id": NAMESPACE, "anchors": "not_checked", "unchecked": 0, "factory_check": "skipped", "checked_at": "2026-12-11T00:00:00+00:00"}
  test.assertEqual(schema.errors({**fields, **reply, "checkpoints": [{"anchor_status": "submitted", **item} for item in reply["checkpoints"]]} if fill else reply), [], reply)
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
    test.assertTrue(found["kind"] in ("checkpoint", "head", "continuity") and (found["kind"] == "head" or hole is None or found["seq_to"] < hole), (scenario, reply))
  covered = reply["anchored_through"]
  for (low, high, _, wrong), state in zip(cps, states):
    if wrong in STORED and (hole is None or high < hole):  # a stored failure ends the coverage at its range start; an unproven one is no break
      test.assertNotEqual(reply["status"], "ok", (scenario, reply))
      test.assertTrue(covered < low, (scenario, reply))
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
  rows = [{"seq_from": low, "seq_to": high, "root_hash": WRONG_ROOT if wrong == "root" else ITEMS[high - 1]["entry_hash"],
           **STORED_FIELDS.get(wrong, {"status": "submitted"}), "tx_hash": TX} for low, high, _, wrong in cps]
  return av.verify_entries([ITEMS[seq - 1] for seq in slots], chain_id=NAMESPACE, checkpoints=rows,
                           chain_checks={high: CHECK[proof] for _, high, proof, wrong in cps if wrong not in STORED},
                           head={"seq": head, "entry_hash": ITEMS[head - 1]["entry_hash"]}, top=top, slots=slots, gaps=gaps)


def pure_scenarios():
  for n in range(1, 5):
    for head in sorted({n, n - 1} - {0}):  # a stored head one behind the last checkpoint
      for cps in checkpoint_sets(n, PROOFS):
        for present in slot_sets(n):
          top = max([head] + [high for _, high, _, _ in cps])
          if all(seq <= top for seq in present):  # a slot beyond the claimed top is never read
            yield (n, present, None, head, cps)
  for n in (3, 4):  # overlapping or detached ranges, the stored failures of Codex gate 4 r2 among them
    for cps in overlap_sets(n, (MATCH, UNAVAILABLE)):
      for present in slot_sets(n):
        yield (n, present, None, n, cps)
  for n in (3, 4):  # an unreadable compacted range anywhere in the chain
    for low, high in itertools.combinations_with_replacement(range(1, n + 1), 2):
      for cps in checkpoint_sets(n, (MATCH, UNAVAILABLE)):
        for present in slot_sets(n, outside=set(range(low, high + 1))):
          yield (n, present, (low, high), n, cps)
  for slot in range(1, 5):  # overlapping ranges over one unreadable compacted slot, the rest present (Codex gate 5 r1 finding 3)
    for cps in overlap_sets(4, (MATCH, UNAVAILABLE)):
      yield (4, frozenset(range(1, 5)) - {slot}, (slot, slot), 4, cps)


# --- the service level: `verify_chain` with its caches ----------------------------------------------------

def base_fields(n):
  """The stored chain of `n` slots: the first `n` entries of `ITEMS` and the head that names the last."""
  fields = {key: value for key, value in BASE_MEMORY.fields.items() if key[0] != CHAIN_KEY or key[1] == "head" or int(key[1]) <= n}
  fields[(CHAIN_KEY, "head")] = {"seq": n, "entry_hash": ITEMS[n - 1]["entry_hash"]}
  return fields


class Service:
  """`verify_chain` over a real CStore chain and stubbed registry reads: each row answers what its scenario says."""

  def __init__(self, scenario, budget=None):
    self.n, self.present, _, _, self.cps = scenario
    self.budget = budget  # receipts the RPC budget allows before it is spent (None: no limit)
    self.table = {high: proof for _, high, proof, _ in self.cps}
    self.reads = []
    self.memory = Memory()
    self.memory.fields = dict(base_fields(self.n))
    self.audit = CstoreAuditStore(self.memory, NAMESPACE)
    for seq in range(1, self.n + 1):
      if seq not in self.present:
        del self.memory.fields[(self.audit.chain_key, f"{seq:012d}")]
    rows = {f"{high:012d}": {"seq_from": low, "seq_to": high, "root_hash": WRONG_ROOT if wrong == "root" else ITEMS[high - 1]["entry_hash"],
                             **STORED_FIELDS.get(wrong, {"status": "submitted"}), "tx_hash": TX} for low, high, _, wrong in self.cps}
    self.store = SimpleNamespace(list_audit_checkpoints=lambda namespace: (dict(rows), []))
    self.owner = SimpleNamespace(time=lambda: 1000.0, P=lambda *args, **kwargs: None, get_attestation_status=lambda check_registry=False: {"state": "enabled"},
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
      if self.budget is not None and len(self.reads) >= self.budget:
        raise TimeoutError("the RPC budget is spent")  # what `_BudgetedWeb3` raises: the reading stops, the rest is unchecked
      self.reads.append(row["seq_to"])
      return CHECK[self.table[row["seq_to"]]]
    with patch.object(acv, "get_attestation_config", lambda owner: self.config), patch.object(acv, "_check_row", check_row), patch.object(acv, "_open", lambda *args: SimpleNamespace(eth=SimpleNamespace())), \
         patch.object(acv, "read_onchain_extras", lambda *args, **kwargs: ([], "checked")), \
         patch.object(acv.registry, "check_registry", lambda *args: (True, "")), patch.object(acv.registry, "check_factory", lambda *args: (True, "")):
      reply = acv.verify_chain(self.owner, self.store, self.audit)
    return reply


def service_scenarios():
  """`(scenario, budget)`: the RPC budget is unlimited, spent at once, or spent after one receipt."""
  for n in (1, 2, 3):
    for cps in checkpoint_sets(n, PROOFS):
      for present in slot_sets(n):
        for budget in (None, 0, 1):
          yield (n, present, None, n, cps), budget
  for cps in checkpoint_sets(4, (MATCH, UNAVAILABLE)):
    for present in slot_sets(4):
      yield (4, present, None, 4, cps), None


# the nine counterexamples of Codex gate 3 r3 that a chain of up to four slots can show (the others: the predecessor of an export is
# `test_audit_export.TestAnchorRoot`, the sweep's stamp `test_engagement_anchor`, a duplicate test is a deletion)
ALL4 = frozenset({1, 2, 3, 4})
COUNTEREXAMPLES = {
  "1 unavailable range 1-2, 3-4 verified": (4, ALL4, None, 4, ((1, 2, UNAVAILABLE, False), (3, 4, MATCH, False))),
  "5 hole at 2, head 3, checkpoint ending at 4": (4, frozenset({1, 3, 4}), None, 3, ((1, 4, MATCH, False),)),
  "g4-1 verified 1-2 before a hole at 3, a stored failure over 2-4": (4, frozenset({1, 2, 4}), None, 4, ((1, 2, MATCH, False), (2, 4, MATCH, "failed"))),
  "g5-3 verified 1-2, slot 3 unreadable, an unproven stored revert over 2-4": (4, frozenset({1, 2, 4}), (3, 3), 4, ((1, 2, MATCH, False), (2, 4, MATCH, "failed_open"))),
  "g5-3b the same with a legacy final row without a block hash": (4, frozenset({1, 2, 4}), (3, 3), 4, ((1, 2, MATCH, False), (2, 4, MATCH, "legacy_final"))),
  "g5-4 a stored receipt_unavailable is no break": (2, frozenset({1, 2}), None, 2, ((1, 2, MATCH, "unavail"),)),
  "g5-1 a stored confirmation_lost is no break": (2, frozenset({1, 2}), None, 2, ((1, 2, MATCH, "lost"),)),
  "6 checkpoint 1-4 over an unreadable range at 2, endpoint differs": (4, frozenset({1, 3, 4}), (2, 2), 4, ((1, 4, MATCH, "root"),)),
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
        invariants(self, pure(scenario), scenario, expect(scenario), fill=True)
      except AssertionError as error:
        failures.append(str(error)[:600])
        if len(failures) > 3:
          break
    self.assertEqual(failures, [])
    self.assertEqual(seen, set(COUNTEREXAMPLES.values()))
    self.assertGreater(count, 100000)
    print(f"[property] pure verifier scenarios: {count}")

  def test_verify_chain_keeps_every_invariant_fresh_under_every_budget_and_after_the_proof_or_the_slots_arrive(self):
    count, seen, failures = 0, set(), []
    for scenario, budget in service_scenarios():
      count += 1
      if budget is None and scenario in SERVICE_COUNTEREXAMPLES.values():
        seen.add(scenario)
      service = Service(scenario, budget)
      try:
        hole = expect(scenario)["hole"]
        # The receipts one call may read: newest first, none past the hole, none for a stored status. The budget cuts the rest.
        readable = sorted((high for _, high, _, wrong in scenario[4] if wrong not in STORED and (hole is None or high < hole)), reverse=True)
        reads = readable if budget is None else readable[:budget]
        cut = {high for high in readable if high not in reads}
        effective = (*scenario[:4], tuple((low, high, UNAVAILABLE if high in cut else proof, wrong) for low, high, proof, wrong in scenario[4]))
        expected = expect(effective)
        cold = service.call()
        invariants(self, cold, effective, expected)
        self.assertEqual(service.reads, reads, scenario)  # every receipt is read fresh, none past the hole
        self.assertEqual(cold["anchors"] == "partial", bool(cut or any(proof in (UNAVAILABLE, NOT_FINAL) for _, high, proof, _ in effective[4] if high in readable)), scenario)
        again = service.call()
        self.assertEqual((service.reads, {k: v for k, v in again.items() if k != "checked_at"}), (reads, {k: v for k, v in cold.items() if k != "checked_at"}), scenario)  # nothing remembered: the same fresh read
        service.table = {high: MATCH if proof in (UNAVAILABLE, NOT_FINAL) else proof for high, proof in service.table.items()}
        service.budget = None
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


# --- the finality model of one receipt (`_check_row`), then the verifier (Codex gate 5 r1) ---------------------------------------------

class FinalityChain:
  """Just enough chain for `_check_row`: one receipt, the `finalized` height and the canonical hash of every height."""

  def __init__(self, receipt, finalized, canonical, transactions=None):
    self.receipt, self.finalized, self.canonical, self.transactions = receipt, finalized, canonical, transactions
    self.eth = SimpleNamespace(get_transaction_receipt=lambda tx: self.receipt, get_block=self.get_block, block_number=10**6)

  def get_block(self, number):
    return {"number": self.finalized} if number == "finalized" else {"number": number, "hash": self.canonical(number), **({"transactions": self.transactions} if self.transactions is not None else {})}


def finality_check(*, verified, reverted, moved, tag_covers, canonical_matches):
  """What `_check_row` answers for a row whose receipt is in block 120 (the row says 120, or 118 when `moved`)."""
  hash_a, hash_b = b"\xaa" * 32, b"\xbb" * 32
  receipt = {"status": 0 if reverted else 1, "blockNumber": 120, "blockHash": hash_a, "logs": []}
  chain = SimpleNamespace(w3=FinalityChain(receipt, 120 if tag_covers else 119, lambda number: hash_a if canonical_matches else hash_b),
                          config={"REGISTRY_ADDRESS": "0x" + "11" * 20, "ANCHOR_DROP_SECONDS": 1800}, expected_chain_id=1, attestor_role=None)
  row = {"registry": "0x" + "11" * 20, "chain_id_evm": 1, "tx_hash": TX, "status": "verified" if verified else "submitted", "seq_from": 1, "seq_to": 2,
         "root_hash": "00" * 32, "chain_id_hash": "00" * 32, "attester": "0x" + "22" * 20, **({"block": 118 if moved else 120} if verified else {})}
  with patch.object(acv, "audit_message", lambda row: {"chainIdHash": b"", "seqFrom": 1, "seqTo": 2, "rootHash": b""}):
    return acv._check_row(chain, row)


class TestFinalityModel(unittest.TestCase):
  def test_only_a_receipt_at_or_below_the_finalized_block_on_the_canonical_chain_gives_a_terminal_answer(self):
    count = 0
    for verified, reverted, moved, tag_covers, canonical_matches in itertools.product((True, False), repeat=5):
      if moved and not verified:
        continue  # a submitted row has no recorded block to have moved from
      count += 1
      check = finality_check(verified=verified, reverted=reverted, moved=moved, tag_covers=tag_covers, canonical_matches=canonical_matches)
      final = tag_covers and canonical_matches
      expected = ("confirmation_lost" if verified else "not_final") if not final else "block_changed" if moved else "reverted" if reverted else "no_event"
      with self.subTest(verified=verified, reverted=reverted, moved=moved, tag=tag_covers, canonical=canonical_matches):
        self.assertEqual(check, expected)
        reply = av.verify_entries(ITEMS[:2], chain_id=NAMESPACE, chain_checks={2: check},
                                  checkpoints=[{"seq_from": 1, "seq_to": 2, "root_hash": ITEMS[1]["entry_hash"], "status": "verified" if verified else "submitted", "tx_hash": TX}])
        self.assertEqual((reply["status"] == "broken", reply["checkpoints"][0]["status"]), (final, "mismatched" if final else "not_checked"))
    self.assertEqual(count, 24)

  def test_a_receipt_with_no_block_hash_is_not_final(self):
    receipt = {"status": 0, "blockNumber": 120, "logs": []}
    chain = SimpleNamespace(w3=FinalityChain(receipt, 1000, lambda number: b"\xaa" * 32), config={"REGISTRY_ADDRESS": "0x" + "11" * 20, "ANCHOR_DROP_SECONDS": 1800}, expected_chain_id=1)
    row = {"registry": "0x" + "11" * 20, "chain_id_evm": 1, "tx_hash": TX, "status": "submitted"}
    self.assertEqual(acv._check_row(chain, row), "not_final")


def absent_receipt_check(*, claims_final, tag_covers, canonical_matches, transactions=None, with_hash=True, final_flag=True):
  """What `_check_row` answers when the chain says no such transaction, for a row at block 120 that may claim final inclusion."""
  hash_a = "aa" * 32
  chain = SimpleNamespace(w3=FinalityChain(None, 120 if tag_covers else 119,
                                           lambda number: bytes.fromhex(hash_a if canonical_matches else "bb" * 32), transactions),
                          config={"REGISTRY_ADDRESS": "0x" + "11" * 20, "ANCHOR_DROP_SECONDS": 1800}, expected_chain_id=1, attestor_role=None)
  chain.w3.eth.get_transaction_receipt = lambda tx: (_ for _ in ()).throw(type("TransactionNotFound", (Exception,), {})(tx))
  row = {"registry": "0x" + "11" * 20, "chain_id_evm": 1, "tx_hash": TX, "status": "verified", "block": 120,
         **({"final": final_flag, **({"block_hash": hash_a} if with_hash else {})} if claims_final else {})}
  return acv._check_row(chain, row)


class TestAbsentReceipt(unittest.TestCase):
  def test_an_absent_receipt_breaks_only_a_final_claim_the_finalized_chain_contradicts(self):
    for claims_final, with_hash, tag_covers, canonical_matches in itertools.product((True, False), (True, False), repeat=2):
      expected = "no_receipt" if claims_final and with_hash and tag_covers and not canonical_matches else "unavailable"
      with self.subTest(claims_final=claims_final, with_hash=with_hash, tag=tag_covers, canonical=canonical_matches):
        check = absent_receipt_check(claims_final=claims_final, with_hash=with_hash, tag_covers=tag_covers, canonical_matches=canonical_matches)
        self.assertEqual(check, expected)
        self.assertEqual(av.chain_proof(check), MISMATCH if expected == "no_receipt" else UNAVAILABLE)

  def test_a_final_flag_that_is_not_the_boolean_true_proves_nothing(self):
    for flag in ("false", "true", 1, "yes"):
      self.assertEqual(absent_receipt_check(claims_final=True, tag_covers=True, canonical_matches=False, final_flag=flag), "unavailable", flag)
    self.assertEqual(absent_receipt_check(claims_final=True, tag_covers=True, canonical_matches=False), "no_receipt")

  def test_on_the_same_canonical_block_the_transaction_list_decides_and_an_unlisted_block_proves_nothing(self):
    listed, other = [bytes.fromhex(TX[2:])], [b"\xcc" * 32]
    for transactions, expected in ((listed, "unavailable"), (other, "no_receipt"), ([], "no_receipt"), (None, "unavailable")):  # None: the block came without its list
      with self.subTest(listed=transactions):
        self.assertEqual(absent_receipt_check(claims_final=True, tag_covers=True, canonical_matches=True, transactions=transactions), expected)
