"""RM-291 phase 2: re-walk a deployment audit chain and compare it with its checkpoints.

Pure: no store, no chain client. The caller supplies the entries (as stored or as an export holds them), the
checkpoints, and, when it read them, the roots the registry holds. Encoding is that of `audit.py`:
`body_hash = sha256(canonical(body))` and `entry_hash = sha256(prev ‖ body_hash)` over the raw 32-byte digests,
with 32 zero bytes before `seq` 1.

Two modes (contract multi-tenant-workspaces.md §Audit anchoring):
- `full`: every item is an entry as stored; every `body_hash` is recomputed.
- `tenant`: the tenant's own entries are full; every other item is `{seq, body_hash, entry_hash}`. Only the own
  entries are recomputed. A break in a foreign item is reported as "chain break before/after your entry seq X",
  never with the foreign `seq` or any content.
"""
import hashlib
import re

from .audit import canonical, unmask, validate_stored_shape
from .ports import AuditStoreError

_HEX = re.compile(r"[0-9a-f]{64}\Z")
_REDACTED = frozenset({"seq", "body_hash", "entry_hash"})
_ZERO = bytes(32)
SCHEMA_VERSION = 2  # `schemas/audit_verify_reply.schema.json`: the one definition of a verify reply (design/tenancy/audit-trail.md)


MATCH, MISMATCH, UNAVAILABLE = "proven_match", "proven_mismatch", "unavailable"  # the three answers a chain proof can give


# Not proof of anything: no answer, or an answer about data that is not final (a block a reorg may still replace, a receipt not served now).
_NON_TERMINAL = (None, "not_final", "unavailable", "confirmation_lost", "receipt_unavailable")


def chain_proof(check):
  """The ONE reading of what the registry said of a submitted checkpoint (`chain_checks` value) or of a predecessor, as a tri-state.
  `proven_match`: `verified`. `unavailable`: the chain did not answer in time or at all (`None`, an RPC error, a timeout, a budget,
  indexing), or a receipt that cannot yet be told absent. `not_final` (mined, not final yet) and `confirmation_lost` (a verified row's
  receipt moved or reverted in a block that is not final) are unavailable too: only data in a block that is final (`engagement_anchor._final`:
  at or below the `finalized` block, canonical hash equal to the receipt's) may be a proven answer. A checkpoint reads
  `not_checked` and the result is `partial`. `proven_mismatch`: the chain answered
  and the answer is no (a failed check named by its reason). Only `proven_mismatch` may become a break, only `proven_match` may
  become `verified` or `anchored`; `unavailable` is `partial` or `not_checked`, never `broken` and never `ok`."""
  if check == "verified":
    return MATCH
  return UNAVAILABLE if check in _NON_TERMINAL else MISMATCH


def derive_status(*, broken, missing, partial):
  """The one place a verify reply's `status` is decided, from the facts a verifier collected. Precedence: a break is
  `broken`; else a slot the replica lacks (the walk stopped at the first one) is `replica_incomplete`; else a range the walk could not
  cover (cap, unreadable segment) is `partial`; else `ok`. `ok` of a reply is `status == "ok"`."""
  return "broken" if broken else "replica_incomplete" if missing else "partial" if partial else "ok"


def body_hash(entry):
  """`sha256(canonical(body))`, hex, of a stored entry."""
  body = {key: value for key, value in entry.items() if key not in ("prev_hash", "entry_hash")}
  return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


def link_hash(prev_hash, body_digest):
  return hashlib.sha256((bytes.fromhex(prev_hash) if prev_hash else _ZERO) + bytes.fromhex(body_digest)).hexdigest()


def _is_hash(value):
  return isinstance(value, str) and _HEX.match(value) is not None


def _is_redacted(item):
  """A foreign item of a tenant view: `{seq, body_hash, entry_hash}` as an export holds it, or with `prev_hash` as the
  endpoint reads it from the stored chain (so the link to the entry before is checked as well)."""
  return isinstance(item, dict) and item.keys() in (_REDACTED, _REDACTED | {"prev_hash"})


def _step(item, chain_id, prev, expected_seq, allow_masked=False):
  """`(entry_hash, break_reason)` for one item over the running `prev`; the reason is None when the item holds."""
  if not isinstance(item, dict) or type(item.get("seq")) is not int:
    return None, "malformed"
  if item["seq"] != expected_seq:
    return None, "sequence"
  if _is_redacted(item):
    if not (_is_hash(item["body_hash"]) and _is_hash(item["entry_hash"])):
      return None, "malformed"
    if prev is _ANY:
      prev = item.get("prev_hash")  # the link into the range cannot be checked: the entry's own is taken
    if "prev_hash" in item and item["prev_hash"] != prev:
      return item["entry_hash"], "link"
    return item["entry_hash"], (None if link_hash(prev, item["body_hash"]) == item["entry_hash"] else "link")
  try:
    # RM-313: an export with the node IPs hidden cannot be recomputed; its shape and link are still judged. A stored row is never masked.
    item, masked = unmask(item) if allow_masked else (item, False)
    validate_stored_shape(item, chain_id)  # what the store applies on append, body fields included
    if not _is_hash(item["entry_hash"]):
      return None, "malformed"
    if prev is _ANY:
      prev = item.get("prev_hash")
    if item.get("prev_hash") != prev:
      return item["entry_hash"], "link"
    if masked:
      return item["entry_hash"], None
    return item["entry_hash"], (None if link_hash(prev, body_hash(item)) == item["entry_hash"] else "entry_hash")
  except (AuditStoreError, TypeError, ValueError, AttributeError):
    return None, "malformed"


def _nearest_own(own, seq):
  """The own entry nearest to `seq`, the earlier one on a tie; None when there is none."""
  return min(own, key=lambda value: (abs(value - seq), value), default=None)


def _describe(seq, reason, own, mode, through=None):
  """The break as the caller may see it. A tenant caller never gets the seq of an entry that is not its own."""
  if mode == "full" or seq in own:
    return {"kind": "entry", "seq": seq, "reason": reason, **({"through": through} if mode == "full" and through else {})}
  following = min((value for value in own if value > seq), default=None)  # the caller's next own entry, by the own index
  if following is not None:
    return {"kind": "foreign", "message": f"chain break before your entry seq {following}"}
  near = _nearest_own(own, seq)
  if near is None:
    return {"kind": "foreign", "message": "chain break in the exported range"}
  return {"kind": "foreign", "message": f"chain break after your entry seq {near}"}


_UNSET = object()
_ANY = object()  # the hash that links into a compacted range is not known: the next entry's own link is taken
_END = float("inf")


def _segment_break(seq_from, seq_to, own, mode, reason="segment_mismatch", seq=None):
  """A compacted segment whose content or link is not the one its record names; `seq`, when known, the first live entry
  that differs from the archive. A tenant caller is not told its range (nor that entry)."""
  if mode == "full":
    return {"kind": "segment", "seq_from": seq_from, "seq_to": seq_to, **({"seq": seq} if seq is not None else {}), "reason": reason}
  return _describe(seq_from, reason, own, mode)


def _unproven_stored(row):
  """A stored `failed` or `mismatched` row whose verdict came from the chain (a revert, a receipt mismatch, a lost confirmation) and that does
  not record `final: True` with the `block_hash` it was final at: an old row, or one the sweep wrote before the finality model (RM-308). Nothing is
  judged against it. `confirmation_lost` and `receipt_unavailable` are never terminal, whatever else the row says."""
  reason = row.get("reason")
  chain_derived = isinstance(reason, str) and (reason in ("reverted", "anchored_with_other_digest", "block_changed", "confirmation_lost", "receipt_unavailable")
                                               or reason.startswith("mismatch:"))
  proven = row.get("final") is True and isinstance(row.get("block_hash"), str) and reason not in ("confirmation_lost", "receipt_unavailable")
  return row.get("status") in ("mismatched", "failed") and chain_derived and not proven


def verify_entries(items, *, chain_id, mode="full", checkpoints=(), chain_checks=None, anchor_root=None,
                   anchor_verified=False, head=_UNSET, top=0, invalid=0, slots=None, gaps=None, walked_to=None,
                   anchor_problem=None, anchor_unproven=False, allow_masked=False):
  """Verify `items` (in `seq` order) and each checkpoint against them.

  `checkpoints`: dicts in `seq_to` order with `seq_from`, `seq_to`, `root_hash` (hex) and, when stored, `status` and
  `reason`. `chain_checks`: `{seq_to: result}` for the checkpoints the caller read from the registry (None: it read none, a local re-walk; a submitted
  checkpoint of a caller that tried and is missing here is `unavailable`, not `local_only`): `verified`,
  `not_final` (mined, not yet final) or the name of the check that failed; a checkpoint missing from it was not read
  (`local_only`). `anchor_root`: `{"seq", "entry_hash"}` when the range starts after an earlier checkpoint; it is the
  predecessor of the first item; it is credited to `anchored_through` only when the caller says `anchor_verified` (its receipt was read and held). `head`: the stored head
  pointer as it is (None: none stored); left out, it is not judged. `top`: the highest seq the store claims (the
  head or the last checkpoint's `seq_to`); entries the walk does not reach up to it are a break. `invalid`: the
  number of stored checkpoint rows that did not validate. `slots`: the seq of the slot each item was read from (default:
  consecutive from the first); a tenant's own slots are these, never the seq an item claims. `gaps` (RM-291 phase 5):
  `{seq_from: (seq_to, entry_hash, status, prev_hash)}` for the compacted ranges whose segment was not read: `items` holds none of
  them, and the walk steps over each with the segment record's `entry_hash` as the entry that ends it, so the entries
  after it are still linked and checked. `status` `unavailable` is no problem (R1FS did not return the segment);
  `mismatch` (it returned another document) is a break at the range's first seq (an optional sixth item names the first live
  entry that differs from the archive), and so is a record whose `prev_hash` is not the hash the walk carried in. `entry_hash` None: the range's end is not known (live entries follow the removed ones): the next entry's own link is taken.

  `walked_to`: the last slot the caller's walk read (default `top`); the slots after it up to `top` are `unwalked_ranges`
  (the walk cap). `anchor_problem`: the reason an export's anchor root does not hold; it is the lowest break. `anchor_unproven`: the
  anchor root's receipt could not be read (no chain answer): an unavailable segment at the anchor, so `partial`, never a break or ok.
  `allow_masked`: the items are an uploaded export, where a reader without the right to see node IPs may have had them hidden
  (`node_facts_masked`); such an entry is linked, not recomputed, and listed in `not_recomputed`. A walk of the stored chain never sets it:
  a masked-shaped stored row is `malformed`.

  The walk goes in slot order and STOPS at the first slot the local replica lacks (a CStore replication gap): that is
  `replica_incomplete`, with `first_missing_seq` in `full` mode (the verified prefix is the slots before it); nothing
  after the hole is read, so no checkpoint at or past it is judged or credited (`not_checked`).
  Precedence (`status`, `derive_status`): any break found before the hole (a hash or link that does not hold, a
  malformed slot, a checkpoint or head problem) is `broken`. Else a hole is `replica_incomplete`. Else a range the walk
  could not cover (`unwalked_ranges`, `unavailable_segments`) is `partial`. Else `ok`. A `break` is tampering.

  Returns `{"ok", "mode", "entries", "break", "checkpoints", "not_anchored", "anchored_through", "invalid_checkpoints"}` (and `not_anchored_own` in `tenant` mode). `break` is the lowest-positioned
  problem or None. A problem is a broken or missing entry, a checkpoint whose root differs (from the chain or from
  the registry) or whose anchor is `mismatched` or `failed`, checkpoint ranges that overlap or leave a gap, a
  head that does not match, or a row that did not validate. A mismatched checkpoint carries its `reason`, and the
  count of rows that did not validate is always in the result (`invalid_checkpoints`), whatever problem comes first. Each checkpoint reads `verified` (root equals the
  recomputed entry hash and every check on the registry's record held), `not_final`, `local_only` (equals the entry
  hash, registry not read), `mismatched`, `not_checked` (beyond a break or outside the range). In `tenant` mode the
  counts are those of the tenant's own entries. `anchored_through` is the `seq_to` of the highest `verified` checkpoint (0 when none): every entry at or below it
  is covered, so a caller reads per-entry coverage as `seq <= anchored_through`. `not_anchored` counts the counted
  entries above it; in `tenant` mode `not_anchored_own` repeats that count for the tenant's own entries.
  """
  if mode not in ("full", "tenant"):
    raise AuditStoreError("Invalid verification mode")
  consulted = chain_checks is not None  # None: the caller did not read the registry at all (a local re-walk); {}: it tried and got nothing
  chain_checks = chain_checks or {}
  items = list(items)
  # The tenant's own slots are the slots they sit in, never the seq a damaged row claims for itself: a break is
  # worded from slots, so no foreign seq can be named through a lying own row.
  first = anchor_root["seq"] + 1 if anchor_root else 1
  slots = list(slots) if slots is not None else range(first, first + len(items))  # the slot each item was read from
  own = {slot for slot, item in zip(slots, items) if isinstance(item, dict) and not _is_redacted(item)}
  hashes = {}
  not_recomputed = []
  proven = set()  # the slots whose hash this walk recomputed (a segment record's claim is in `hashes`, never here)
  prev = anchor_root["entry_hash"] if anchor_root else None
  expected = anchor_root["seq"] + 1 if anchor_root else 1
  if anchor_root:
    hashes[anchor_root["seq"]] = anchor_root["entry_hash"]
  broken = None
  gaps = gaps or {}
  segment_problems = []
  first_missing = None  # the first slot the local replica lacks (a replica gap, no tampering): the walk stops there

  def step_over_gaps():
    nonlocal prev, expected
    while expected in gaps:
      seq_to, ends_with, status, record_prev = gaps[expected][:4]
      if status == "mismatch":
        segment_problems.append((expected, 0, _segment_break(expected, seq_to, own, mode, seq=gaps[expected][5] if len(gaps[expected]) > 5 else None)))
      elif prev is not _ANY and record_prev is not _ANY and record_prev != prev:  # the record's link must be the hash the walk carried in
        segment_problems.append((expected, 0, _segment_break(expected, seq_to, own, mode, "segment_link")))
      if ends_with is None:
        prev = _ANY  # the live entries after the removed ones carry the link on
      else:
        hashes[seq_to] = prev = ends_with
      expected = seq_to + 1

  for item, slot in zip(items, slots):
    step_over_gaps()
    if slot > expected:
      first_missing = expected  # nothing after the hole is read
      break
    if mode == "full" and _is_redacted(item):
      broken = (expected, "malformed")
      break
    entry_hash, reason = _step(item, chain_id, prev, expected, allow_masked)
    if reason is not None:
      broken = (expected, reason)
      break
    hashes[expected] = prev = entry_hash
    if allow_masked and isinstance(item, dict) and unmask(item)[1]:
      not_recomputed.append(expected)  # its hash is the stored claim: linked, never recomputed, never credited as proven
    else:
      proven.add(expected)
    expected += 1
  if broken is None and first_missing is None:
    step_over_gaps()
  walked_to = top if walked_to is None else min(walked_to, top)
  if broken is None and first_missing is None and expected - 1 < walked_to:
    first_missing = expected  # the store claims entries the walk did not find: the tail is absent here
  unwalked = [(walked_to + 1, top)] if first_missing is None and walked_to < top else []  # the walk stopped (cap): these slots were not read
  reached = _END if first_missing is None else first_missing  # a range after the hole was never reached
  unavailable = [(start, gap[0]) for start, gap in sorted(gaps.items()) if gap[2] == "unavailable" and start < reached]
  if anchor_unproven:  # the anchor's receipt could not be read: its proof is unavailable, which is not a break
    unavailable.insert(0, (anchor_root["seq"], anchor_root["seq"]))
  problems = [(broken[0], 0, _describe(broken[0], broken[1], own, mode))] if broken else []
  problems += segment_problems
  if anchor_problem:  # the anchor is the lowest position of an export
    problems.append((-1, 0, {"kind": "checkpoint", "seq_to": anchor_root["seq"], "reason": anchor_problem}))
  results, previous = [], anchor_root["seq"] if anchor_root else 0
  # An unread or mismatched segment proves nothing: a checkpoint inside it or ending it is credited by no one (its end hash is the
  # record's claim, not a recomputed one), a receipt failure there is still a problem, and coverage stops before it.
  # A gap's fifth item is the start of its segment: credit stops there, not at the first missing slot inside it.
  first_lost = min(([anchor_root["seq"]] if anchor_unproven else [])  # an anchor whose proof is unavailable credits nothing after it
                   + [gap[4] if len(gap) > 4 else start for start, gap in gaps.items() if gap[2] in ("unavailable", "mismatch")]
                   + ([first_missing] if first_missing is not None else []) + [start for start, _ in unwalked], default=None)  # a hole also stops the credit
  for checkpoint in checkpoints:
    seq_to, root = checkpoint["seq_to"], checkpoint["root_hash"]
    if first_missing is not None and seq_to >= first_missing:  # past the hole nothing is read, so nothing is judged or credited
      previous = seq_to
      results.append({"seq_from": checkpoint["seq_from"], "seq_to": seq_to, "status": "not_checked"})
      continue
    reason = checkpoint.get("reason")  # a mismatch carries its own cause; else the row's stored one, when it has any
    if checkpoint["seq_from"] != previous + 1:
      problems.append((seq_to, 0.5, {"kind": "continuity", "seq_to": seq_to,
                                     "reason": "gap" if checkpoint["seq_from"] > previous + 1 else "overlap",
                                     "expected_from": previous + 1, "seq_from": checkpoint["seq_from"]}))
    previous = seq_to
    state = "not_checked"
    unread = first_lost is not None and seq_to >= first_lost  # no credit at or past the first unread range: coverage stops there
    if seq_to in hashes or unread:
      check = chain_checks.get(seq_to)
      due = check is not None or (consulted and checkpoint.get("status") in ("submitted", "verified") and "tx_hash" in checkpoint)  # a receipt was read, or was to be
      proof = chain_proof(check) if due else None
      if not unread and seq_to in proven and hashes[seq_to] != root:  # inside an unread range the hash is a claim, never compared
        state, reason = "mismatched", "root_mismatch"
        problems.append((seq_to, 1, {"kind": "checkpoint", "seq_to": seq_to, "reason": reason}))
      elif proof == MISMATCH:
        state, reason = "mismatched", check
        problems.append((seq_to, 1, {"kind": "checkpoint", "seq_to": seq_to, "reason": reason}))
      elif not unread:
        state = "local_only" if proof is None else "verified" if proof == MATCH else "not_checked"
        if state == "not_checked":  # the receipt could not be read: the range is not proven, so the result is partial
          unavailable.append((checkpoint["seq_from"], seq_to))
    if _unproven_stored(checkpoint):  # the sweep stored a chain verdict without recording that its block was final: not proven
      if state != "mismatched":
        state = "not_checked"
        if not unread:
          unavailable.append((checkpoint["seq_from"], seq_to))
    elif checkpoint.get("status") in ("mismatched", "failed"):
      problems.append((seq_to, 2, {"kind": "checkpoint", "seq_to": seq_to, "reason": "anchor_" + checkpoint["status"],
                                   **({"detail": checkpoint["reason"]} if "reason" in checkpoint else {})}))
    results.append({"seq_from": checkpoint["seq_from"], "seq_to": seq_to, "status": state,
                    **({"reason": reason} if reason else {})})
  last = expected - 1
  if head is not _UNSET:
    stored = head if (isinstance(head, dict) and head.keys() == {"seq", "entry_hash"} and type(head["seq"]) is int
                      and head["seq"] >= 0 and isinstance(head["entry_hash"], str)
                      and (head["seq"] >= 1 or head["entry_hash"] in ("", "0" * 64))) else None  # seq 0 is the empty chain
    if head is None:
      if top > 0:
        problems.append((_END, 0, {"kind": "head", "reason": "head_missing"}))
    elif stored is None:
      problems.append((_END, 0, {"kind": "head", "reason": "head_invalid"}))
    elif stored["seq"] in proven and hashes[stored["seq"]] != stored["entry_hash"]:
      problems.append((_END, 0, {"kind": "head", "reason": "head_mismatch"}))
    elif stored["seq"] < (top if first_missing is None else max([row["seq_to"] for row in checkpoints if row["seq_to"] < first_missing], default=0)):  # past a hole nothing is judged against the head
      problems.append((_END, 0, {"kind": "head", "reason": "head_behind"}))  # a checkpoint lies beyond the head
  if invalid:
    problems.append((_END, 1, {"kind": "checkpoint_rows", "reason": "invalid", "count": invalid}))
  problems.sort(key=lambda problem: problem[:2])
  start = anchor_root["seq"] + 1 if anchor_root else 1
  # A verified checkpoint proves every entry up to its `seq_to` through the links, so one covers all before it.
  # Coverage stops before the first range no proof covers: an unavailable or mismatched receipt too, whatever verifies after it.
  stop = min(([first_lost] if first_lost is not None else []) + [low for low, _ in unavailable]
             + [result["seq_from"] for result in results if result["status"] == "mismatched"]
             + [row["seq_from"] for row in checkpoints if row.get("status") in ("mismatched", "failed")
                and (first_missing is None or row["seq_to"] < first_missing)], default=None)  # a stored failure, proven or not, ends coverage at its range start; one past the hole was never judged
  covered = max([start - 1 if anchor_verified else 0] + [result["seq_to"] for result in results if result["status"] == "verified"
                                                          and (stop is None or result["seq_to"] < stop)])
  counted = [seq for seq in range(start, last + 1) if mode == "full" or seq in own]
  status = derive_status(broken=problems, missing=first_missing is not None, partial=unwalked or unavailable or not_recomputed)  # a skipped entry is never a plain ok
  cover = lambda low, high, reason: {"reason": reason} if mode == "tenant" else {"seq_from": low, "seq_to": high, "reason": reason}
  return {"schema_version": SCHEMA_VERSION, "ok": status == "ok", "status": status, "mode": mode, "entries": len(counted), "invalid_checkpoints": invalid,
          "break": problems[0][2] if problems else None, "checkpoints": results,
          # a tenant reader is told that slots are missing, never which: the slot may be another tenant's
          **({"first_missing_seq": first_missing} if first_missing is not None and mode == "full" else {}),
          # a tenant reader is told that a range was not covered, never where: the slots may be another tenant's
          **({"unavailable_segments": [cover(low, high, "segment_unavailable") for low, high in unavailable]} if unavailable else {}),
          **({"unwalked_ranges": [cover(low, high, "walk_cap") for low, high in unwalked]} if unwalked else {}),
          **({"not_recomputed": not_recomputed} if not_recomputed else {}),
          "anchored_through": covered, "not_anchored": (above := sum(1 for seq in counted if seq > covered)),
          **({"not_anchored_own": above} if mode == "tenant" else {})}
