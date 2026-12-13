"""Audit Trail v2 replies (design 3.15 D, clarifications C-11, C-15, C-27, C-31 to C-33, C-35 f): the write reply, the verifier output
"schema 3", and the list reply and detail reply of "List reply and detail reply".

Format layer only: shape, key sets, value rules, the ascending orders and the cross-field rules the tables of D state, and the
`trail` precedence table. The logic that DERIVES a verdict from a store and a chain (which position is `disputed`, which anchor
is `void`) is not here: `trail_verdict` takes those facts as input, `reply_facts` reads them back out of a finished reply.

Error classes are those of `audit_v2_encoding`: a wrong JSON type, a missing or unknown key or a value outside an enum is `field`,
a number outside its range is `range`, an array that must ascend is `order`, a value that names another trail, chain or registry
than the verifying context is `binding`. A reply whose `trail` differs from what its own facts give is `field`.
"""
import re

from .audit_v2_encoding import (BATCH_CAP, BINDING, FIELD, MAX_SEQ12, ORDER, RANGE, AuditFormatError, canonical, check, check_bool,
                                check_depth, check_enum, check_list, check_object, check_request_id, check_str, check_uint,
                                loads_canonical, read_list)
from .audit_v2_formats import DETAIL_TYPES, KINDS, OUTCOMES, _PROTOCOL_CORE, verify_entry

SCHEMA = 3
WRITE_STATUSES = ("executed", "already_decided", "pending", "decided_elsewhere", "request_conflict", "audit_unavailable")
RECEIPT_STATUSES = ("executed", "already_decided", "pending")
TRAILS = ("verified", "partial", "unavailable", "rejected", "not_checked")
ANCHORING = ("configured", "not_configured")
GENESIS_STATES = ("ok", "missing", "member_mismatch", "not_checked")
MEMBERSHIP_CHECKS = ("complete", "not_checked")
MEMBERSHIP_LOGS = ("agrees", "mismatch", "not_checked")
ANCHOR_STATUSES = ("ok", "unavailable", "void")
VOID_REASONS = ("not_member", "no_record")
BATCH_RESULTS = ("counts", "rejected", "unavailable")
REJECTED_REASONS = ("not_member", "time", "merkle", "head_mismatch", "ranges_invalid")
UNAVAILABLE_REASONS = ("ranges_bytes", "entries", "batch")
CONFLICT_KINDS = ("two_entries", "two_bodies", "disappeared")
BLAME_REASONS = ("equivocation", "eid_conflict", "merkle", "head_mismatch", "ranges_invalid")
DUPLICATE_CHECKS = ("complete", "partial", "not_checked")
DRAIN_STATES = ("open", "complete", "blamed")
NOTES = ("postdated", "stalled", "stored_copy_corrupt", "legacy_data_present", "pre_anchoring_entries", "audit_secret_missing",
         "member_key_missing", "member_unresolved", "void_anchor", "page_gap_observed")

_REPLY = ("schema", "trail", "trail_id", "genesis_hash", "ns", "anchoring", "chain", "genesis", "membership_check", "membership_log",
          "resolved_through", "anchors", "streams", "counts", "conflicts", "blame", "duplicate_check", "duplicate_requests", "bodies",
          "unrecognised", "drains", "members", "notes")
ROW_STATES = ("pending", "recorded", "anchored", "unavailable", "disputed")
PROOFS = ("none", "batch", "anchored")
LIST_MAX = 200  # `limit` of a list request is 1 to 200 (D "Requests"): a page holds at most that many rows
_ROW = ("entry_hash", "entry_id", "kind", "author_member_id", "author_node", "occurred_at", "tenant_id", "action", "object", "outcome", "type",
        "actor", "reason", "decision", "wallet_signed", "ref_entry_id", "state", "committer_member_id", "committer_node", "anchor_seq",
        "duplicate_request", "proof")
_LIST = ("schema", "entries", "next_cursor", "streams_incomplete", "anchoring", "finalized_block", "duplicate_check")
_DETAIL = ("schema", "entry", "epoch", "nseq", "copies", "request_id", "body_hash", "actor_signature", "batch_hash", "anchor", "node_facts",
           "finalized_block")
# a node address in a text: `0x` and 40 hex digits (C-32 b: the writer refuses a request_id that contains one), and as a whole token
# (not the start of a 64-digit member id) for the ids a non-admin caller gets
_ADDR_TOKEN = re.compile(r"0[xX][0-9a-fA-F]{40}(?![0-9a-fA-F])")
_CHAIN = ("evm_chain_id", "registry", "owner", "genesis_entry", "last_seq", "finalized_block", "finalized_time_s")


# ======================================================================================================== trail verdict ===

def trail_verdict(facts):
  """The `trail` table of D, in its order of rows. `facts` is `{ anchoring, chain_read, membership_check, disputed, last_seq,
  genesis_state, anchor_gap, settled_conflict }`: `chain_read` is whether `chain` is non-null; `last_seq` is a u64 text (null
  when `chain_read` is false); `anchor_gap` is "an anchor from 1 to `last_seq` has no record or lists a batch or entries nobody
  supplied"; `settled_conflict` is "every anchor is resolved and a conflict exists that an anchor settled, or one entry id has
  two bodies". Each fact is the verifier's own finding; this function only orders them (C-15: `unavailable` above `partial`)."""
  check_object(facts, ("anchoring", "chain_read", "membership_check", "disputed", "last_seq", "genesis_state", "anchor_gap",
                       "settled_conflict"), where="facts")
  check_enum(facts["anchoring"], ANCHORING, "facts.anchoring")
  check_enum(facts["membership_check"], MEMBERSHIP_CHECKS, "facts.membership_check")
  check_enum(facts["genesis_state"], GENESIS_STATES, "facts.genesis_state")
  for name in ("chain_read", "disputed", "anchor_gap", "settled_conflict"):
    check_bool(facts[name], "facts." + name)
  if facts["last_seq"] is not None:
    check("u64", facts["last_seq"], "facts.last_seq")
  if (facts["last_seq"] is None) == facts["chain_read"]:
    raise AuditFormatError(FIELD, "facts.last_seq: null exactly when the chain was not read")
  configured = facts["anchoring"] == "configured"
  if facts["chain_read"] and not configured:
    raise AuditFormatError(FIELD, "facts.chain_read: the chain is read only when anchoring is configured")
  genesis_unread = facts["genesis_state"] in ("missing", "not_checked")
  if (configured and not facts["chain_read"]) or facts["membership_check"] == "not_checked":
    return "not_checked"
  if facts["disputed"]:
    return "rejected"
  if configured and facts["last_seq"] == "0":
    return "unavailable" if genesis_unread else "partial"
  if not configured:
    return "partial"
  if facts["anchor_gap"] or genesis_unread:
    return "unavailable"
  if facts["settled_conflict"] or facts["genesis_state"] == "member_mismatch":
    return "partial"
  return "verified"


def reply_facts(reply):
  """The facts `trail_verdict` orders, read from a reply that has passed `parse_verifier_reply`."""
  chain = reply["chain"]
  gap = chain is not None and int(reply["resolved_through"]) < int(chain["last_seq"])  # C-36 step 3: the anchor gap is the prefix
  settled = (any(c["canonical"] is not None or c["kind"] == "two_bodies" for c in reply["conflicts"])
             or any(b["reason"] == "eid_conflict" for b in reply["blame"]))
  return {"anchoring": reply["anchoring"], "chain_read": chain is not None, "membership_check": reply["membership_check"],
          "disputed": reply["counts"]["disputed"] > 0, "last_seq": None if chain is None else chain["last_seq"],
          "genesis_state": reply["genesis"]["state"], "anchor_gap": gap, "settled_conflict": settled}


# ========================================================================================================== write reply ===

def parse_write_reply(reply):
  """`{ schema: 3, status, receipt? }`; `receipt` is present with `executed`, `already_decided` and `pending` and with no other."""
  check_depth(reply)  # C-45 (d): the depth of the value as handed in is the first check
  check_object(reply, ("schema", "status"), ("receipt",), "write reply")
  _schema(reply["schema"], "write reply.schema")
  status = check_enum(reply["status"], WRITE_STATUSES, "write reply.status")
  if (status in RECEIPT_STATUSES) != ("receipt" in reply):
    raise AuditFormatError(FIELD, f"write reply.receipt: present exactly with {', '.join(RECEIPT_STATUSES)}")
  if "receipt" in reply:
    check_object(reply["receipt"], ("header", "body_hash", "sig"), where="receipt")
  return reply


def verify_write_reply(reply, ctx):
  """The shape of `parse_write_reply`, then the receipt as an entry header: its trail, its signature, its fields (`verify_entry`,
  header only). The receipt is the stored entry's `{ header, body_hash, sig }`."""
  parse_write_reply(reply)
  if "receipt" in reply:
    verify_entry(reply["receipt"], ctx, receipt=True)
  return reply


# ====================================================================================================== verifier output ===

def _schema(value, where):
  if type(value) is not int or value != SCHEMA:
    raise AuditFormatError(FIELD, f"{where}: must be the integer {SCHEMA}")


def _u64_order(items, where):
  if any(int(a) >= int(b) for a, b in zip(items, items[1:])):
    raise AuditFormatError(ORDER, f"{where}: must be strictly ascending")


def _nullable(kind, value, where):
  return None if value is None else check(kind, value, where)


def _chain(chain):
  if chain is None:
    return
  check_object(chain, _CHAIN, where="chain")
  check("u64", chain["evm_chain_id"], "chain.evm_chain_id")
  check("addr", chain["registry"], "chain.registry")
  check("addr", chain["owner"], "chain.owner")
  check("hash", chain["genesis_entry"], "chain.genesis_entry")
  for name in ("last_seq", "finalized_block", "finalized_time_s"):
    check("u64", chain[name], "chain." + name)


def _genesis(genesis):
  check_object(genesis, ("state", "entry_hash"), where="genesis")
  check_enum(genesis["state"], GENESIS_STATES, "genesis.state")
  _nullable("hash", genesis["entry_hash"], "genesis.entry_hash")


def _batch(item, where):
  check_object(item, ("batch_hash", "result"), ("reason",), where)
  check("hash", item["batch_hash"], where + ".batch_hash")
  result = check_enum(item["result"], BATCH_RESULTS, where + ".result")
  if result == "counts":
    if "reason" in item:
      raise AuditFormatError(FIELD, where + ".reason: a batch that counts has none")
    return
  if "reason" not in item:
    raise AuditFormatError(FIELD, f"{where}.reason: required with {result}")
  check_enum(item["reason"], REJECTED_REASONS if result == "rejected" else UNAVAILABLE_REASONS, where + ".reason")


def _anchor(item, where):
  """One anchor of the reply, fields in the order of the schema (C-51 (b)): `void_reason` follows `status`; `batches` is an array of at most
  `BATCH_CAP`, then every batch item in index order (R2), then no `batch_hash` twice in the anchor (R4, step 1a (ii))."""
  check_object(item, ("seq", "status", "committer", "sender", "root", "time_s", "batches"), ("void_reason",), where)
  check("u64", item["seq"], where + ".seq")
  status = check_enum(item["status"], ANCHOR_STATUSES, where + ".status")
  if (status == "void") != ("void_reason" in item):
    raise AuditFormatError(FIELD, where + ".void_reason: present exactly with status void")
  if status == "void":
    check_enum(item["void_reason"], VOID_REASONS, where + ".void_reason")
  _nullable("member_id", item["committer"], where + ".committer")
  check("addr", item["sender"], where + ".sender")
  check("hash", item["root"], where + ".root")
  check("u64", item["time_s"], where + ".time_s")
  batches = read_list(item["batches"], where + ".batches", _batch, BATCH_CAP)
  batch_list_rule(batches, where + ".batches")


def _stream(item, where):
  check_object(item, ("author", "epoch", "head", "verified_through", "pre_anchoring"), where=where)
  check("addr", item["author"], where + ".author")
  check("epoch", item["epoch"], where + ".epoch")
  head = None if item["head"] is None else check_uint(item["head"], where + ".head")
  through = None if item["verified_through"] is None else check_uint(item["verified_through"], where + ".verified_through")
  check_bool(item["pre_anchoring"], where + ".pre_anchoring")
  if through is not None and (head is None or through > head):
    raise AuditFormatError(FIELD, where + ".verified_through: a position the verifier read, so not above head")


def _conflict(item, where):
  check_object(item, ("author", "epoch", "nseq", "kind", "hashes", "canonical"), where=where)
  check("addr", item["author"], where + ".author")
  check("epoch", item["epoch"], where + ".epoch")
  check_uint(item["nseq"], where + ".nseq")
  kind = check_enum(item["kind"], CONFLICT_KINDS, where + ".kind")
  hashes = read_list(item["hashes"], where + ".hashes", lambda h, w: check("hash", h, w))
  _nullable("hash", item["canonical"], where + ".canonical")
  if len(hashes) != (1 if kind == "disappeared" else 2):  # R3, after every field
    raise AuditFormatError(FIELD, where + ".hashes: one for disappeared, else two")


def _member(item, where):
  check_object(item, ("member_id", "node", "added_seq", "removed_seq"), where=where)
  check("member_id", item["member_id"], where + ".member_id")
  _nullable("addr", item["node"], where + ".node")
  check("u64", item["added_seq"], where + ".added_seq")
  check("u64", item["removed_seq"], where + ".removed_seq")


def _chain_rules(reply, chain, anchors):
  """C-29, with a non-null `chain`: the anchors are every sequence number from 1 to `last_seq`, and `resolved_through` and `members`
  are read. Integer arithmetic, never JSON numbers."""
  last = int(chain["last_seq"])
  if len(anchors) != last or any(int(a["seq"]) != index + 1 for index, a in enumerate(anchors)):
    raise AuditFormatError(FIELD, "anchors: one item for every sequence number from 1 to chain.last_seq, ascending and contiguous")
  if reply["resolved_through"] is None or reply["members"] is None:
    raise AuditFormatError(FIELD, "resolved_through and members: read whenever the chain is read")


# ============================================================================================ C-36: derivation chain ===
# One function per step, in the order of the table of C-36. Each derives a fact from other facts of the reply and refuses (`field`) a
# reply whose claimed value differs. The verifier that builds a reply and the parser that reads one call these same functions.

def _resolved(anchor):
  """C-36 step 3: an anchor is resolved when it is `ok`, or `void` with `not_member` (C-14)."""
  return anchor["status"] == "ok" or (anchor["status"] == "void" and anchor["void_reason"] == "not_member")


def batch_list_rule(batches, where="batches"):
  """Step 1a (C-43, C-51 (b)). `batches` of one anchor: (i) at most `BATCH_CAP` items, tested on the array before any item is read (`_anchor`,
  `read_list`), so a longer list is `field` whatever it holds; (ii) this function, called after every item is read: no `batch_hash` twice in
  one anchor, so one batch has one result per anchor (the same hash in two anchors is allowed: rejected for `time` at one, it can count at a
  later one, rule 13)."""
  hashes = [b["batch_hash"] for b in batches]
  if len(set(hashes)) != len(hashes):
    raise AuditFormatError(FIELD, f"{where}: no batch_hash twice in one anchor (C-43 step 1a)")


def anchor_status_rule(anchor, where="anchor"):
  """Step 1. The status of an anchor against its batches and its committer. Returns the status."""
  status, committer, results = anchor["status"], anchor["committer"], [b["result"] for b in anchor["batches"]]
  if status == "ok":
    if committer is None or not results or "unavailable" in results:
      raise AuditFormatError(FIELD, where + ": ok needs a record, at least one batch and no batch unavailable (C-36 step 1)")
  elif status == "unavailable":
    if committer is None and results:
      raise AuditFormatError(FIELD, where + ".batches: empty while no record is read (C-36 step 1)")
    if results and "unavailable" not in results:
      raise AuditFormatError(FIELD, where + ".status: unavailable lists a batch that is unavailable, else it is ok (C-36 step 1)")
  elif anchor["void_reason"] == "no_record":
    if committer is not None or results:
      raise AuditFormatError(FIELD, where + ": void no_record has no committer and no batch (C-36 step 1)")
  elif committer is None or "counts" in results:
    raise AuditFormatError(FIELD, where + ": void not_member has a committer and no batch that counts (C-36 step 1)")
  return status


def members_unique(members):
  """Step 2, first half: `members[]` holds no `member_id` twice."""
  ids = [m["member_id"] for m in members]
  if len(set(ids)) != len(ids):
    raise AuditFormatError(FIELD, "members: no member_id twice (C-36 step 2)")


def member_for(members, anchor, where="anchor"):
  """Step 2. Whether the committer of `anchor` is a member for its `seq` (the member expression of A). `ok` and `unavailable` with a
  committer need it, `void` with `not_member` needs its absence. Returns the derived bool, None when no record is read."""
  if anchor["committer"] is None:
    return None
  n = int(anchor["seq"])
  found = [m for m in members if m["member_id"] == anchor["committer"]]
  derived = len(found) == 1 and int(found[0]["added_seq"]) != 0 and int(found[0]["added_seq"]) <= n and (
      int(found[0]["removed_seq"]) == 0 or n < int(found[0]["removed_seq"]))
  if (anchor["status"] != "void") != derived:
    raise AuditFormatError(FIELD, f"{where}.committer: a member for seq {n} exactly when the anchor is not void (C-36 step 2)")
  return derived


def resolved_prefix(anchors, claimed):
  """Step 3. The highest n with anchors 1 to n all resolved (0 for none); `resolved_through` is exactly that. Returns it. The anchor
  gap of the `trail` table is `resolved_through < last_seq`: the same predicate."""
  prefix = 0
  while prefix < len(anchors) and _resolved(anchors[prefix]):
    prefix += 1
  if int(claimed) != prefix:
    raise AuditFormatError(FIELD, f"resolved_through: exactly the resolved prefix, {prefix} here (C-36 step 3)")
  return prefix


def _member_expression(member, n):
  """The member expression of A on the `added_seq` and `removed_seq` of one `members[]` item, at anchor `n`."""
  return int(member["added_seq"]) != 0 and int(member["added_seq"]) <= n and (int(member["removed_seq"]) == 0 or n < int(member["removed_seq"]))


def author_member(members, node):
  """C-43: the one item of `members[]` whose `node` is the address `node`; none, or more than one, is no member (None)."""
  found = [m for m in members or [] if m["node"] == node]
  return found[0] if len(found) == 1 else None


def counted_for(reply, node, last):
  """C-43: the anchors `n <= last` that list at least one batch with `result: "counts"` and at which the author `node` is a member
  (with `membership_check: not_checked` no node is known and the membership test is left out). Which position a counted batch covers is
  not in a reply, so this is a necessary condition only."""
  member = author_member(reply["members"], node)
  checked = reply["membership_check"] != "not_checked"
  return [a["seq"] for a in reply["anchors"] if int(a["seq"]) <= last and any(b["result"] == "counts" for b in a["batches"])
          and (not checked or (member is not None and _member_expression(member, int(a["seq"]))))]


def conflict_counts(reply, prefix):
  """Step 4. `conflicts[]` and `counts` against the resolved prefix `prefix` (None with no chain). Returns U, the number of positions
  with a `two_entries` fork and no canonical entry."""
  chain, conflicts, counts = reply["chain"], reply["conflicts"], reply["counts"]
  if chain is None and (counts["verified"] != 0 or any(c["canonical"] is not None for c in conflicts)):
    raise AuditFormatError(FIELD, "conflicts and counts: no chain, so no canonical entry and nothing verified (C-36 step 4 a)")
  for index, item in enumerate(conflicts):
    if item["canonical"] is None:
      continue
    if item["kind"] == "disappeared" or item["canonical"] not in item["hashes"] or not prefix:
      raise AuditFormatError(FIELD, f"conflicts[{index}].canonical: one of hashes, never for disappeared, and an anchor resolved (C-36 step 4 b)")
  positions = {}
  for item in conflicts:
    if item["kind"] == "two_entries":
      positions.setdefault((item["author"], item["epoch"], item["nseq"]), set()).add(item["canonical"])
  if any(len(found) > 1 for found in positions.values()):
    raise AuditFormatError(FIELD, "conflicts: the two_entries items of one position carry one canonical (C-36 step 4 c)")
  forks = sum(1 for found in positions.values() if found == {None})
  settled = reply["anchoring"] == "not_configured" or (chain is not None and prefix == int(chain["last_seq"]))
  if settled and counts["disputed"] != forks:
    raise AuditFormatError(FIELD, f"counts.disputed: the {forks} fork(s) with no canonical entry, every anchor being resolved (C-36 step 4 d)")
  if not settled and (counts["disputed"] != 0 or counts["unavailable"] < forks):
    raise AuditFormatError(FIELD, "counts: disputed 0 while an anchor is unresolved, and unavailable at least the forks (C-36 step 4 d)")
  if counts["verified"] != 0 and not any(b["result"] == "counts" for a in reply["anchors"] for b in a["batches"]):
    raise AuditFormatError(FIELD, "counts.verified: 0 when no batch counts (C-36 step 4 e)")
  for index, item in enumerate(conflicts):  # step 4 (f), C-43: a canonical entry needs a counted batch in the resolved prefix whose author is a member
    if item["canonical"] is not None and not counted_for(reply, item["author"], prefix):
      raise AuditFormatError(FIELD, f"conflicts[{index}].canonical: a batch counts in the resolved prefix and its author is a member (C-43 step 4 f)")
  return forks


def stream_prefix_rule(reply, prefix):
  """Step 4a (C-43, C-44). `verified_through` is derived: the last position of the contiguous prefix of positions whose entries count at a
  final anchor. A reply holds no `ranges`, so only the necessary conditions are tested: (a) the sum of `verified_through` (null as 0) is at
  most `counts.verified`; (b) a stream with a `two_entries` fork that has no canonical entry stops below its `nseq`; (c) with
  `membership_check: complete` a stream with `verified_through` of 1 or more has an author that is a member at an anchor that counts a batch;
  (d) (C-50) position 0 is in one stream per trail: among the streams of one `pre_anchoring` value at most one has `head` 0 or `verified_through` 0
  (null is not 0)."""
  streams, chain = reply["streams"], reply["chain"]
  if sum(s["verified_through"] or 0 for s in streams) > reply["counts"]["verified"]:
    raise AuditFormatError(FIELD, "streams: the verified_through of every stream adds up to at most counts.verified (C-43 step 4a a)")
  forks = {}
  for item in reply["conflicts"]:
    if item["kind"] == "two_entries" and item["canonical"] is None:
      key = (item["author"], item["epoch"])
      forks[key] = min(item["nseq"], forks.get(key, item["nseq"]))
  for index, stream in enumerate(streams):
    through = stream["verified_through"]
    fork = forks.get((stream["author"], stream["epoch"]))
    if fork is not None and through is not None and through >= fork:
      raise AuditFormatError(FIELD, f"streams[{index}].verified_through: below the fork at nseq {fork} that has no canonical entry (C-43 step 4a b)")
    if chain is not None and reply["membership_check"] == "complete" and (through or 0) >= 1 and not counted_for(reply, stream["author"], int(chain["last_seq"])):
      raise AuditFormatError(FIELD, f"streams[{index}].verified_through: the author is a member at an anchor that counts a batch (C-44 step 4a c)")
  genesis_streams = {}
  for index, stream in enumerate(streams):
    if stream["head"] == 0 or stream["verified_through"] == 0:
      if stream["pre_anchoring"] in genesis_streams:
        raise AuditFormatError(FIELD, f"streams[{index}]: position 0 is in one stream per trail, streams[{genesis_streams[stream['pre_anchoring']]}] shows it (C-50 step 4a d)")
      genesis_streams[stream["pre_anchoring"]] = index


def duplicate_rule(duplicate_check, claimed):
  """Step 5. A scan that did not run found nothing: `claimed` (`duplicate_requests[]` of a verifier reply, the rows with
  `duplicate_request: true` of a list reply) is empty with `not_checked`. Returns whether the scan ran."""
  if duplicate_check == "not_checked" and claimed:
    raise AuditFormatError(FIELD, "duplicate requests: none when duplicate_check is not_checked (C-36 step 5)")
  return duplicate_check != "not_checked"


def membership_rule(membership_check, members):
  """Step 6. `membership_check` is an input of the verifier; `not_checked` gives members with no node. Returns whether it ran."""
  if membership_check == "not_checked" and any(m["node"] is not None for m in members or []):
    raise AuditFormatError(FIELD, "members[].node: null when membership_check is not_checked (C-36 step 6)")
  return membership_check != "not_checked"


def genesis_rule(genesis, chain):
  """Step 7. `genesis.state` against the chain: no chain, not_checked; ok and member_mismatch name the chain's genesis entry; missing
  names none. Returns the state."""
  state, entry = genesis["state"], genesis["entry_hash"]
  if chain is None and state != "not_checked":
    raise AuditFormatError(FIELD, "genesis.state: not_checked while the chain is not read (C-36 step 7)")
  if chain is not None and state in ("ok", "member_mismatch") and entry != chain["genesis_entry"]:
    raise AuditFormatError(FIELD, "genesis.entry_hash: the genesis entry that was checked hashes to chain.genesis_entry (C-36 step 7)")
  if state == "missing" and entry is not None:
    raise AuditFormatError(FIELD, "genesis.entry_hash: null when no genesis entry was supplied (C-36 step 7)")
  return state


def _derive(reply):
  """Steps 1 to 7 over a reply that passed the shape checks; step 8 is `trail_verdict` over `reply_facts`."""
  chain, anchors = reply["chain"], reply["anchors"]
  for index, item in enumerate(anchors):
    anchor_status_rule(item, f"anchors[{index}]")
  prefix = None
  if chain is not None:
    members_unique(reply["members"])
    for index, item in enumerate(anchors):
      member_for(reply["members"], item, f"anchors[{index}]")
    prefix = resolved_prefix(anchors, reply["resolved_through"])
  conflict_counts(reply, prefix)
  stream_prefix_rule(reply, prefix)
  duplicate_rule(reply["duplicate_check"], reply["duplicate_requests"])
  membership_rule(reply["membership_check"], reply["members"])
  genesis_rule(reply["genesis"], chain)


def _blame(item, where):
  check_object(item, ("node", "reason"), where=where)
  check("addr", item["node"], where + ".node")
  check_enum(item["reason"], BLAME_REASONS, where + ".reason")


def _duplicate_request(item, where):
  check_object(item, ("request_id", "authors"), where=where)
  check_request_id(item["request_id"], "action", where + ".request_id")
  authors = read_list(item["authors"], where + ".authors", lambda a, w: check("addr", a, w))
  if len(authors) < 2:  # R3, then R4
    raise AuditFormatError(FIELD, where + ".authors: a duplicate has at least two signers")
  if any(not a < b for a, b in zip(authors, authors[1:])):
    raise AuditFormatError(ORDER, where + ".authors: must be strictly ascending")


def _counts(counts, names, where):
  check_object(counts, names, where=where)
  for name in names:
    check_uint(counts[name], f"{where}.{name}")


def _unrecognised(item, where):
  check_object(item, ("author", "entry_id"), where=where)
  check("addr", item["author"], where + ".author")
  check("id128", item["entry_id"], where + ".entry_id")


def _drain(item, where):
  check_object(item, ("node", "state", "heads", "covered"), where=where)
  check("addr", item["node"], where + ".node")
  check_enum(item["state"], DRAIN_STATES, where + ".state")
  heads, covered = check_uint(item["heads"], where + ".heads"), check_uint(item["covered"], where + ".covered")
  if covered > heads:  # R5 of the element
    raise AuditFormatError(FIELD, where + ".covered: at most heads")


def parse_verifier_reply(reply):
  """Shape, value rules, orders and the cross-field rules of D, in the one order of C-51: R1 the key set, R2 every field in the order of the
  schema (a list: its cap, then each element whole), R3 counts, R4 the order of each list in schema order, R5 the cross-field rules and the
  derivation chain. The first failing rule gives the class. Returns `reply`."""
  check_depth(reply)  # C-45 (d)
  check_object(reply, _REPLY, where="verifier reply")
  _schema(reply["schema"], "verifier reply.schema")
  check_enum(reply["trail"], TRAILS, "trail")
  check("hash", reply["trail_id"], "trail_id")
  check("hash", reply["genesis_hash"], "genesis_hash")
  check_str(reply["ns"], "ns")
  anchoring = check_enum(reply["anchoring"], ANCHORING, "anchoring")
  chain = reply["chain"]
  _chain(chain)
  _genesis(reply["genesis"])
  check_enum(reply["membership_check"], MEMBERSHIP_CHECKS, "membership_check")
  check_enum(reply["membership_log"], MEMBERSHIP_LOGS, "membership_log")
  _nullable("u64", reply["resolved_through"], "resolved_through")
  anchors = read_list(reply["anchors"], "anchors", _anchor)
  streams = read_list(reply["streams"], "streams", _stream)
  _counts(reply["counts"], ("verified", "unanchored", "unavailable", "disputed"), "counts")
  read_list(reply["conflicts"], "conflicts", _conflict)
  read_list(reply["blame"], "blame", _blame)
  check_enum(reply["duplicate_check"], DUPLICATE_CHECKS, "duplicate_check")
  requests = read_list(reply["duplicate_requests"], "duplicate_requests", _duplicate_request)
  _counts(reply["bodies"], ("read", "key_missing", "corrupt"), "bodies")
  read_list(reply["unrecognised"], "unrecognised", _unrecognised)
  read_list(reply["drains"], "drains", _drain)
  if reply["members"] is not None:
    read_list(reply["members"], "members", _member)
  read_list(reply["notes"], "notes", lambda note, where: check_enum(note, NOTES, "notes[]"))
  # R4: the order of each list, in schema order
  _u64_order([a["seq"] for a in anchors], "anchors")
  keys = [(s["author"], s["epoch"]) for s in streams]
  if any(not a < b for a, b in zip(keys, keys[1:])):
    raise AuditFormatError(ORDER, "streams: must be strictly ascending by (author, epoch)")
  ids = [r["request_id"] for r in requests]
  if any(not a < b for a, b in zip(ids, ids[1:])):
    raise AuditFormatError(ORDER, "duplicate_requests: must be strictly ascending by request_id")
  # R5: cross-field rules (D: chain, resolved_through, anchors, members, genesis)
  if chain is None:
    if reply["resolved_through"] is not None or anchors or reply["members"] is not None:
      raise AuditFormatError(FIELD, "chain: null leaves resolved_through and members null and anchors empty")
  elif anchoring != "configured":
    raise AuditFormatError(FIELD, "chain: read only when anchoring is configured")
  else:
    _chain_rules(reply, chain, anchors)
  _derive(reply)
  if reply["trail"] != trail_verdict(reply_facts(reply)):
    raise AuditFormatError(FIELD, f"trail: {reply['trail']} is not what the facts of this reply give (the table of D)")
  return reply


def verify_verifier_reply(reply, ctx):
  """`parse_verifier_reply`, then what the verifier computed against the verifying context: `ns`, `genesis_hash`, `trail_id`,
  and the chain id and registry of `chain` (what an export claims is never printed here)."""
  parse_verifier_reply(reply)
  if (reply["ns"], reply["genesis_hash"], reply["trail_id"]) != (ctx.ns, ctx.genesis, ctx.trail):
    raise AuditFormatError(BINDING, "ns, genesis_hash and trail_id are those of the verifying context")
  if reply["chain"] is not None and (reply["chain"]["evm_chain_id"], reply["chain"]["registry"]) != (ctx.evm_chain_id, ctx.registry):
    raise AuditFormatError(BINDING, "chain: the chain id and registry of the verifying context")
  return reply



# ========================================================================================== list reply and detail reply ===
# Format layer only (C-27): shape, value rules and the cross-field rules that a reply states by itself. Not checked here, because a
# reply alone cannot show it: the display order of `entries` (its key holds `t`, `epoch_ord`, `epoch` and `nseq`, which a row does
# not carry), that a row is one the caller may read, and the Super-Tenant Admin decision, which is a parameter of the
# parsers, `caller_scope` (C-38 (d)): "admin" or "reader", given by the trusted side and never read from the reply.

def _row_shape(row, where):
  """R1 and R2 of a row, in the order of `_ROW` (C-51 (b)): `object` and `actor` are nested objects, read whole at their own place."""
  check_object(row, _ROW, where=where)
  check("hash", row["entry_hash"], where + ".entry_hash")
  check("id128", row["entry_id"], where + ".entry_id")
  check_enum(row["kind"], KINDS, where + ".kind")
  _nullable("member_id", row["author_member_id"], where + ".author_member_id")
  _nullable("addr", row["author_node"], where + ".author_node")
  check_uint(row["occurred_at"], where + ".occurred_at")
  check_str(row["tenant_id"], where + ".tenant_id")
  check_str(row["action"], where + ".action")
  check_object(row["object"], ("kind", "id"), where=where + ".object")
  check_str(row["object"]["kind"], where + ".object.kind")
  check_str(row["object"]["id"], where + ".object.id")
  check_enum(row["outcome"], OUTCOMES, where + ".outcome")
  check_enum(row["type"], DETAIL_TYPES, where + ".type")
  check_object(row["actor"], ("id", "role", "source"), where=where + ".actor")
  if row["actor"]["id"] is not None:
    check_str(row["actor"]["id"], where + ".actor.id")
  check_str(row["actor"]["role"], where + ".actor.role")
  check_str(row["actor"]["source"], where + ".actor.source")
  if row["reason"] is not None:
    check_str(row["reason"], where + ".reason")
  check_bool(row["decision"], where + ".decision")
  check_bool(row["wallet_signed"], where + ".wallet_signed")
  _nullable("id128", row["ref_entry_id"], where + ".ref_entry_id")
  check_enum(row["state"], ROW_STATES, where + ".state")
  _nullable("member_id", row["committer_member_id"], where + ".committer_member_id")
  _nullable("addr", row["committer_node"], where + ".committer_node")
  _nullable("u64", row["anchor_seq"], where + ".anchor_seq")
  check_bool(row["duplicate_request"], where + ".duplicate_request")
  check_enum(row["proof"], PROOFS, where + ".proof")


SCOPES = ("admin", "reader")


def _scope(caller_scope):
  return check_enum(caller_scope, SCOPES, "caller_scope")


def _row_state(row, where):
  """D, C-35 f: the pairings of `state` with the fields it explains, all `field` errors."""
  state = row["state"]
  if (state == "anchored") != (row["anchor_seq"] is not None):
    raise AuditFormatError(FIELD, where + ".anchor_seq: non-null exactly with state anchored")
  if row["anchor_seq"] is not None and int(row["anchor_seq"]) < 1:
    raise AuditFormatError(RANGE, where + ".anchor_seq: at least 1, the registry starts at 1 (C-37 e)")
  if state == "anchored" and row["committer_member_id"] is None:
    raise AuditFormatError(FIELD, where + ".committer_member_id: a counted batch is a batch of the trail, so its committer id is signed (C-37 e)")
  if state in ("pending", "unavailable", "disputed") and (row["committer_member_id"] is not None or row["committer_node"] is not None):
    raise AuditFormatError(FIELD, f"{where}.committer_member_id and committer_node: null with state {state} (no batch gives the state)")
  if row["proof"] == "anchored" and state != "anchored":
    raise AuditFormatError(FIELD, where + ".proof: anchored only with state anchored")


def _row_kind(row, where):
  """The rules `kind`, `type` and `wallet_signed` give (C.1, C-31, C-32 c): a protocol kind has fixed values in its row."""
  if (row["type"] == "failure") != (row["ref_entry_id"] is not None):
    raise AuditFormatError(FIELD, where + ".ref_entry_id: non-null exactly with type failure")
  if row["type"] == "failure" and row["outcome"] != "failed":
    raise AuditFormatError(FIELD, where + ".outcome: a failure entry has outcome failed")
  if row["wallet_signed"] and (row["kind"] != "entry" or row["type"] != "action"):
    raise AuditFormatError(FIELD, where + ".wallet_signed: only kind entry with type action has an actor signature (C-31)")
  if row["kind"] == "entry":
    return
  core = _PROTOCOL_CORE[row["kind"]]
  fixed = {"tenant_id": core["tenant_id"], "action": core["action"], "outcome": core["outcome"], "type": "event", "reason": None,
           "decision": False, "ref_entry_id": None}
  for name, want in fixed.items():
    if row[name] != want or type(row[name]) is not type(want):
      raise AuditFormatError(FIELD, f"{where}.{name}: {want!r} for a {row['kind']} row (C-32 c)")
  if row["object"]["kind"] != core["object_kind"]:
    raise AuditFormatError(FIELD, f"{where}.object.kind: {core['object_kind']} for a {row['kind']} row")
  if row["actor"]["role"] != "node" or row["actor"]["source"] != "system":
    raise AuditFormatError(FIELD, where + ".actor: role node and source system for a protocol row (C-32 c)")
  if row["actor"]["id"] != row["author_node"]:
    raise AuditFormatError(FIELD, where + ".actor.id: the author's node address for the Super-Tenant Admin, else null (C-32 c)")
  if row["kind"] != "deployment_genesis":
    check("epoch", row["object"]["id"], where + ".object.id")


def _row_privacy(row, where, caller_scope):
  """D "Caller", C-32, C-38 (d): an `"admin"` row names the author's node, and the committer's node exactly with `recorded` and
  `anchored`; a `"reader"` row shows no node address."""
  admin = caller_scope == "admin"
  actor_id, role = row["actor"]["id"], row["actor"]["role"]
  if admin:
    if row["author_node"] is None:
      raise AuditFormatError(FIELD, where + ".author_node: the Super-Tenant Admin gets the node of every author (C-38 (d))")
    if (row["committer_node"] is not None) != (row["state"] in ("recorded", "anchored")):
      raise AuditFormatError(FIELD, where + ".committer_node: non-null exactly with recorded and anchored, for the Super-Tenant Admin (C-38 (d))")
  elif row["author_node"] is not None or row["committer_node"] is not None:
    raise AuditFormatError(FIELD, where + ".author_node and committer_node: null for a caller who is not the Super-Tenant Admin (C-38 (d))")
  if row["kind"] == "entry" and (actor_id is None) != (role == "node" and not admin):
    raise AuditFormatError(FIELD, where + ".actor.id: null exactly for a node actor and a caller who is not the Super-Tenant Admin")
  if admin:
    return
  kind, ident = row["object"]["kind"], row["object"]["id"]
  texts = [("actor.id", actor_id)]
  if kind in ("node", "member"):
    if ident != "":
      check("member_id", ident, where + ".object.id")
    if (ident == "") != (row["author_member_id"] is None):
      raise AuditFormatError(FIELD, where + ".object.id: the member id of the node, and \"\" only for an entry of trail0 (C-32 a)")
  else:
    texts.append(("object.id", ident))
  for name, text in texts:
    if text is not None and _ADDR_TOKEN.search(text):
      raise AuditFormatError(FIELD, f"{where}.{name}: a node address in a reply to a caller who is not the Super-Tenant Admin (C-32)")


def parse_row(row, where, caller_scope):
  """One row of a list reply, or the `entry` of a detail reply, for a caller of `caller_scope`. Returns `row`."""
  _scope(caller_scope)
  _row_shape(row, where)
  _row_state(row, where)
  _row_kind(row, where)
  _row_privacy(row, where, caller_scope)
  return row


def parse_list_reply(reply, caller_scope):
  """`{ schema: 3, entries, next_cursor, streams_incomplete, anchoring, finalized_block, duplicate_check }`, read for a caller of
  `caller_scope` (`"admin"` or `"reader"`, C-38 (d)). Returns `reply`. Handed a V1 error envelope instead of `data` it fails as `field`."""
  _scope(caller_scope)
  check_depth(reply)  # C-45 (d)
  check_object(reply, _LIST, where="list reply")
  _schema(reply["schema"], "list reply.schema")
  rows = read_list(reply["entries"], "list reply.entries", lambda row, where: parse_row(row, where, caller_scope), LIST_MAX, RANGE)
  cursor = _nullable("hash", reply["next_cursor"], "list reply.next_cursor")
  check_bool(reply["streams_incomplete"], "list reply.streams_incomplete")
  anchoring = check_enum(reply["anchoring"], ANCHORING, "list reply.anchoring")
  block = _nullable("u64", reply["finalized_block"], "list reply.finalized_block")
  scan = check_enum(reply["duplicate_check"], DUPLICATE_CHECKS, "list reply.duplicate_check")
  hashes = [row["entry_hash"] for row in rows]
  if len(set(hashes)) != len(hashes):
    raise AuditFormatError(ORDER, "entries: no two rows share an entry_hash (the sort key ends in it, C-33)")
  # C-38 (f): author uniqueness only where an identity is visible; two trail0 rows a reader gets with no identity differ by entry_hash alone
  authors = [(row["entry_id"], row["author_member_id"], row["author_node"]) for row in rows
             if row["author_member_id"] is not None or row["author_node"] is not None]
  if len(set(authors)) != len(authors):
    raise AuditFormatError(FIELD, "entries: one row per entry_id and author")
  if len({row["author_node"] is None for row in rows}) > 1:  # a consistency check of one page; the scope is the proof
    raise AuditFormatError(FIELD, "entries: one caller, so author_node is null in every row or in none")
  if cursor is not None and (not rows or cursor != hashes[-1]):
    raise AuditFormatError(FIELD, "next_cursor: null, or the entry_hash of the last row")
  if anchoring == "not_configured" and block is not None:
    raise AuditFormatError(FIELD, "finalized_block: null when anchoring is not configured")
  if block is None and any(row["state"] == "anchored" for row in rows):
    raise AuditFormatError(FIELD, "finalized_block: with null no row is anchored (3.6)")
  duplicate_rule(scan, [row for row in rows if row["duplicate_request"]])
  # C-46: `recorded` with a null committer_member_id is a valid row in both anchoring modes (a trail0 batch, kept as historical state)
  return reply


def _node_facts(row, facts, where):
  """C-38 (b): the `node_facts` an `"admin"` gets, by kind, with the exact key set of the verified stored `detail`."""
  kind = row["kind"]
  if kind == "deployment_genesis":
    if facts is not None:
      raise AuditFormatError(FIELD, where + ": null for the genesis entry")
  elif kind == "entry":
    if facts is not None:
      if type(facts) is not dict:
        raise AuditFormatError(FIELD, where + ": an object or null")
      canonical(facts)
  elif kind == "stream_opened":
    check_object(facts, ("prev_epoch", "prev_head_nseq"), where=where)
    _nullable("epoch", facts["prev_epoch"], where + ".prev_epoch")
    check_uint(facts["prev_head_nseq"], where + ".prev_head_nseq")
  else:
    check_object(facts, ("author", "epoch", "nseq", "observed", "entry_hash_a", "entry_hash_b"), where=where)
    check("addr", facts["author"], where + ".author")
    check("epoch", facts["epoch"], where + ".epoch")
    check_uint(facts["nseq"], where + ".nseq", 0, MAX_SEQ12)
    observed = check_enum(facts["observed"], CONFLICT_KINDS, where + ".observed")
    check("hash", facts["entry_hash_a"], where + ".entry_hash_a")
    if (facts["entry_hash_b"] is None) != (observed == "disappeared"):
      raise AuditFormatError(FIELD, where + ".entry_hash_b: null exactly for disappeared")
    _nullable("hash", facts["entry_hash_b"], where + ".entry_hash_b")


def parse_detail_reply(reply, caller_scope):
  """`{ schema: 3, entry, epoch, nseq, copies, request_id, body_hash, actor_signature, batch_hash, anchor, node_facts, finalized_block }`,
  read for a caller of `caller_scope` (C-38 (d))."""
  _scope(caller_scope)
  check_depth(reply)  # C-45 (d)
  check_object(reply, _DETAIL, where="detail reply")
  _schema(reply["schema"], "detail reply.schema")
  row = parse_row(reply["entry"], "entry", caller_scope)
  epoch = check("epoch", reply["epoch"], "detail reply.epoch")
  nseq = check_uint(reply["nseq"], "detail reply.nseq", 0, MAX_SEQ12)
  check_uint(reply["copies"], "detail reply.copies", 1)
  request_id = check_request_id(reply["request_id"], row["type"], "detail reply.request_id")
  check("hash", reply["body_hash"], "detail reply.body_hash")
  signature = _nullable("hash", reply["actor_signature"], "detail reply.actor_signature")
  batch = _nullable("hash", reply["batch_hash"], "detail reply.batch_hash")
  anchor = reply["anchor"]
  if anchor is not None:
    check_object(anchor, ("seq", "root", "time_s"), where="detail reply.anchor")
    if check("u64", anchor["seq"], "detail reply.anchor.seq") and int(anchor["seq"]) < 1:
      raise AuditFormatError(RANGE, "detail reply.anchor.seq: at least 1 (C-37 e)")
    check("hash", anchor["root"], "detail reply.anchor.root")
    check("u64", anchor["time_s"], "detail reply.anchor.time_s")
  facts = reply["node_facts"]
  if caller_scope == "reader":  # `node_facts` sits before `finalized_block` in the schema: read whole at its place (C-51 (b) R2)
    if facts is not None:
      raise AuditFormatError(FIELD, "node_facts: null for a caller who is not the Super-Tenant Admin (D)")
  else:
    _node_facts(row, facts, "detail reply.node_facts")
  block = _nullable("u64", reply["finalized_block"], "detail reply.finalized_block")
  state = row["state"]
  if (row["kind"] == "deployment_genesis") != (nseq == 0) or (row["kind"] == "stream_opened") != (nseq == 1):
    raise AuditFormatError(FIELD, "nseq: 0 only for the genesis entry, 1 only for stream_opened (C.1)")
  if row["kind"] == "stream_opened" and row["object"]["id"] != epoch:
    raise AuditFormatError(FIELD, "entry.object.id: the epoch of a stream_opened entry (C-32 c)")
  if (signature is not None) != row["wallet_signed"]:
    raise AuditFormatError(FIELD, "actor_signature: non-null exactly with entry.wallet_signed (C-31)")
  if (batch is not None) != (state in ("recorded", "anchored")):
    raise AuditFormatError(FIELD, "batch_hash: non-null exactly with recorded and anchored (C-35 f)")
  if (anchor is not None) != (state == "anchored"):
    raise AuditFormatError(FIELD, "anchor: non-null exactly with state anchored")
  if anchor is not None and int(anchor["seq"]) != int(row["anchor_seq"]):
    raise AuditFormatError(FIELD, "anchor.seq: equals entry.anchor_seq (C-35 f)")
  if state == "anchored" and block is None:
    raise AuditFormatError(FIELD, "finalized_block: an anchored entry was judged at a finalized block")
  return reply


# ================================================================================ received bytes (C-45 (c), plan LR-2) ===
# The one entry point of each reply parser for data that was received: bytes, read by the canonical parser, which judges every number on its
# token text (`0.0`, `1e0`, `-0`, `01` are `encoding`, more than 16 digits `range`) before any conversion. The parsers above take values that came from
# that parser, or that a builder made; there a number that is not an integer is `field`.

def verify_write_reply_bytes(raw, ctx):
  return verify_write_reply(loads_canonical(raw), ctx)


def verify_verifier_reply_bytes(raw, ctx):
  return verify_verifier_reply(loads_canonical(raw), ctx)


def parse_list_reply_bytes(raw, caller_scope):
  _scope(caller_scope)
  return parse_list_reply(loads_canonical(raw), caller_scope)


def parse_detail_reply_bytes(raw, caller_scope):
  _scope(caller_scope)
  return parse_detail_reply(loads_canonical(raw), caller_scope)
