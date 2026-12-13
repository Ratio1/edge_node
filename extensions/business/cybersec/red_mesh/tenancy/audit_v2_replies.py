"""Audit Trail v2 replies (design 3.15 D, clarifications C-11, C-15): the write reply and the verifier output "schema 3".

Format layer only: shape, key sets, value rules, the ascending orders and the cross-field rules the tables of D state, and the
`trail` precedence table. The logic that DERIVES a verdict from a store and a chain (which position is `disputed`, which anchor
is `void`) is not here: `trail_verdict` takes those facts as input, `reply_facts` reads them back out of a finished reply.

Error classes are those of `audit_v2_encoding`: a wrong JSON type, a missing or unknown key or a value outside an enum is `field`,
a number outside its range is `range`, an array that must ascend is `order`, a value that names another trail, chain or registry
than the verifying context is `binding`. A reply whose `trail` differs from what its own facts give is `field`.
"""
from .audit_v2_encoding import (BINDING, FIELD, ORDER, AuditFormatError, check, check_bool, check_enum, check_list, check_object,
                                check_request_id, check_str, check_uint)
from .audit_v2_formats import verify_entry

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
         "member_key_missing", "member_unresolved", "void_anchor")

_REPLY = ("schema", "trail", "trail_id", "genesis_hash", "ns", "anchoring", "chain", "genesis", "membership_check", "membership_log",
          "resolved_through", "anchors", "streams", "counts", "conflicts", "blame", "duplicate_check", "duplicate_requests", "bodies",
          "unrecognised", "drains", "members", "notes")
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
  gap = any(a["status"] == "unavailable" or (a["status"] == "void" and a["void_reason"] == "no_record")
            or any(b["result"] == "unavailable" for b in a["batches"]) for a in reply["anchors"])
  settled = (any(c["canonical"] is not None or c["kind"] == "two_bodies" for c in reply["conflicts"])
             or any(b["reason"] == "eid_conflict" for b in reply["blame"]))
  return {"anchoring": reply["anchoring"], "chain_read": chain is not None, "membership_check": reply["membership_check"],
          "disputed": reply["counts"]["disputed"] > 0, "last_seq": None if chain is None else chain["last_seq"],
          "genesis_state": reply["genesis"]["state"], "anchor_gap": gap, "settled_conflict": settled}


# ========================================================================================================== write reply ===

def parse_write_reply(reply):
  """`{ schema: 3, status, receipt? }`; `receipt` is present with `executed`, `already_decided` and `pending` and with no other."""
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
  state = check_enum(genesis["state"], GENESIS_STATES, "genesis.state")
  entry = _nullable("hash", genesis["entry_hash"], "genesis.entry_hash")
  if state == "missing" and entry is not None:
    raise AuditFormatError(FIELD, "genesis.entry_hash: null when no genesis entry was supplied")
  if state in ("ok", "member_mismatch") and entry is None:
    raise AuditFormatError(FIELD, f"genesis.entry_hash: the entry that was checked is named with state {state}")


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
  check_object(item, ("seq", "status", "committer", "sender", "root", "time_s", "batches"), ("void_reason",), where)
  check("u64", item["seq"], where + ".seq")
  status = check_enum(item["status"], ANCHOR_STATUSES, where + ".status")
  committer = _nullable("member_id", item["committer"], where + ".committer")
  check("addr", item["sender"], where + ".sender")
  check("hash", item["root"], where + ".root")
  check("u64", item["time_s"], where + ".time_s")
  if (status == "void") != ("void_reason" in item):
    raise AuditFormatError(FIELD, where + ".void_reason: present exactly with status void")
  if status == "void":
    reason = check_enum(item["void_reason"], VOID_REASONS, where + ".void_reason")
    if (reason == "no_record") != (committer is None):
      raise AuditFormatError(FIELD, where + ".committer: null exactly while no record is read (void no_record)")
  elif status == "ok" and committer is None:
    raise AuditFormatError(FIELD, where + ".committer: an anchor that is ok has a record")
  if status == "ok" and not item["batches"]:
    raise AuditFormatError(FIELD, where + ".batches: an anchor that is ok lists at least one batch (C-29 b)")
  for index, batch in enumerate(check_list(item["batches"], where + ".batches")):
    _batch(batch, f"{where}.batches[{index}]")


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
  hashes = [check("hash", h, f"{where}.hashes[]") for h in check_list(item["hashes"], where + ".hashes")]
  if len(hashes) != (1 if kind == "disappeared" else 2):
    raise AuditFormatError(FIELD, where + ".hashes: one for disappeared, else two")
  if _nullable("hash", item["canonical"], where + ".canonical") is not None and kind == "disappeared":
    raise AuditFormatError(FIELD, where + ".canonical: always null for disappeared")


def _members(members, not_checked):
  for index, item in enumerate(check_list(members, "members")):
    where = f"members[{index}]"
    check_object(item, ("member_id", "node", "added_seq", "removed_seq"), where=where)
    check("member_id", item["member_id"], where + ".member_id")
    node = _nullable("addr", item["node"], where + ".node")
    check("u64", item["added_seq"], where + ".added_seq")
    check("u64", item["removed_seq"], where + ".removed_seq")
    if not_checked and node is not None:
      raise AuditFormatError(FIELD, where + ".node: null when membership_check is not_checked")


def _chain_rules(reply, chain, anchors):
  """C-29, with a non-null `chain`: the anchors are every sequence number from 1 to `last_seq`, `resolved_through` is exactly the
  resolved prefix, it and `members` are read, and the genesis entry of `ok` and of `member_mismatch` is the chain's. Integer arithmetic, never JSON numbers."""
  last = int(chain["last_seq"])
  if len(anchors) != last or any(int(a["seq"]) != index + 1 for index, a in enumerate(anchors)):
    raise AuditFormatError(FIELD, "anchors: one item for every sequence number from 1 to chain.last_seq, ascending and contiguous")
  if reply["resolved_through"] is None or reply["members"] is None:
    raise AuditFormatError(FIELD, "resolved_through and members: read whenever the chain is read")
  prefix = 0
  while prefix < len(anchors) and anchors[prefix]["status"] != "unavailable" and not (
      anchors[prefix]["status"] == "void" and anchors[prefix]["void_reason"] == "no_record"):
    prefix += 1
  if int(reply["resolved_through"]) != prefix:
    raise AuditFormatError(FIELD, f"resolved_through: exactly the highest resolved prefix, {prefix} here")
  if reply["genesis"]["state"] in ("ok", "member_mismatch") and reply["genesis"]["entry_hash"] != chain["genesis_entry"]:
    raise AuditFormatError(FIELD, "genesis.entry_hash: the genesis entry that was checked hashes to chain.genesis_entry")


def parse_verifier_reply(reply):
  """Shape, value rules, orders and the cross-field rules of D. Returns `reply`."""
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
  anchors = check_list(reply["anchors"], "anchors")
  for index, item in enumerate(anchors):
    _anchor(item, f"anchors[{index}]")
  _u64_order([a["seq"] for a in anchors], "anchors")
  streams = check_list(reply["streams"], "streams")
  for index, item in enumerate(streams):
    _stream(item, f"streams[{index}]")
  if any(not a < b for a, b in zip([(s["author"], s["epoch"]) for s in streams], [(s["author"], s["epoch"]) for s in streams][1:])):
    raise AuditFormatError(ORDER, "streams: must be strictly ascending by (author, epoch)")
  check_object(reply["counts"], ("verified", "unanchored", "unavailable", "disputed"), where="counts")
  for name, value in reply["counts"].items():
    check_uint(value, "counts." + name)
  for index, item in enumerate(check_list(reply["conflicts"], "conflicts")):
    _conflict(item, f"conflicts[{index}]")
  for index, item in enumerate(check_list(reply["blame"], "blame")):
    check_object(item, ("node", "reason"), where=f"blame[{index}]")
    check("addr", item["node"], f"blame[{index}].node")
    check_enum(item["reason"], BLAME_REASONS, f"blame[{index}].reason")
  check_enum(reply["duplicate_check"], DUPLICATE_CHECKS, "duplicate_check")
  requests = check_list(reply["duplicate_requests"], "duplicate_requests")
  for index, item in enumerate(requests):
    where = f"duplicate_requests[{index}]"
    check_object(item, ("request_id", "authors"), where=where)
    check_request_id(item["request_id"], where + ".request_id", False)
    authors = [check("addr", a, where + ".authors[]") for a in check_list(item["authors"], where + ".authors")]
    if len(authors) < 2:
      raise AuditFormatError(FIELD, where + ".authors: a duplicate has at least two signers")
    if any(not a < b for a, b in zip(authors, authors[1:])):
      raise AuditFormatError(ORDER, where + ".authors: must be strictly ascending")
  if any(not a < b for a, b in zip([r["request_id"] for r in requests], [r["request_id"] for r in requests][1:])):
    raise AuditFormatError(ORDER, "duplicate_requests: must be strictly ascending by request_id")
  check_object(reply["bodies"], ("read", "key_missing", "corrupt"), where="bodies")
  for name, value in reply["bodies"].items():
    check_uint(value, "bodies." + name)
  for index, item in enumerate(check_list(reply["unrecognised"], "unrecognised")):
    check_object(item, ("author", "entry_id"), where=f"unrecognised[{index}]")
    check("addr", item["author"], f"unrecognised[{index}].author")
    check("id128", item["entry_id"], f"unrecognised[{index}].entry_id")
  for index, item in enumerate(check_list(reply["drains"], "drains")):
    where = f"drains[{index}]"
    check_object(item, ("node", "state", "heads", "covered"), where=where)
    check("addr", item["node"], where + ".node")
    check_enum(item["state"], DRAIN_STATES, where + ".state")
    heads, covered = check_uint(item["heads"], where + ".heads"), check_uint(item["covered"], where + ".covered")
    if covered > heads:
      raise AuditFormatError(FIELD, where + ".covered: at most heads")
  if reply["members"] is not None:
    _members(reply["members"], reply["membership_check"] == "not_checked")
  for note in check_list(reply["notes"], "notes"):
    check_enum(note, NOTES, "notes[]")
  # cross-field rules (D: chain, resolved_through, anchors, members, genesis)
  if chain is None:
    if reply["resolved_through"] is not None or anchors or reply["members"] is not None or reply["genesis"]["state"] != "not_checked":
      raise AuditFormatError(FIELD, "chain: null leaves resolved_through and members null, anchors empty and genesis not_checked")
  elif anchoring != "configured":
    raise AuditFormatError(FIELD, "chain: read only when anchoring is configured")
  else:
    _chain_rules(reply, chain, anchors)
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

