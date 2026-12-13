"""Vector cases of the replies of design 3.15 D (write reply, verifier output schema 3, `trail` precedence table), written into
`fixtures/audit_v2_vectors.json` by `audit_v2_vectors_build.py`. Format layer only: the facts a reply states are inputs here, never
derived from a store. Every rejection derives from an accepted case by one mutation and breaks one rule (C-9 spirit)."""
import copy

FACTS = {"anchoring": "configured", "chain_read": True, "membership_check": "complete", "disputed": False, "last_seq": "2",
         "genesis_state": "ok", "anchor_gap": False, "settled_conflict": False}
MAX_U64 = str(2 ** 64 - 1)


def reply_cases(*, hh, addr, member_id, registry, other_registry, genesis_entry, contexts, receipt, pre_receipt, later, round2, round3):
  """`hh(label)` 32 bytes; `addr[name]`; `member_id(name)`; the anchored context `contexts["anchored"]`. Returns case dicts; the cases of the lane-0 review that are new (not a corrected old one) are appended to `later`, so the
  older cases keep their positions in the file."""
  out = []
  A, U = contexts["anchored"], contexts["unanchored"]
  x = lambda label: "0x" + hh(label).hex()

  def case(name, op, ctx, args, expect="ok", base=None, mutation=None, result=None):
    out.append({"name": name, "op": op, "context": ctx, "args": args, "expect": expect,
                **({"base": base, "mutation": mutation} if base else {}), **({"result": result} if result is not None else {})})

  # ---------------------------------------------------------------------------------------------------- write reply ---
  write = lambda status, rec=None: {"schema": 3, "status": status, **({"receipt": rec} if rec else {})}
  for status in ("executed", "already_decided", "pending"):
    case("write_reply_" + status, "verify_write_reply", "anchored", {"value": write(status, receipt)})
  for status in ("decided_elsewhere", "request_conflict", "audit_unavailable"):
    case("write_reply_" + status, "verify_write_reply", "anchored", {"value": write(status)})
  case("write_reply_unanchored_executed", "verify_write_reply", "unanchored", {"value": write("executed", pre_receipt)})

  def wbad(name, base, mutation, value, expect, ctx="anchored"):
    case(name, "verify_write_reply", ctx, {"value": value}, expect, base="write_reply_" + base, mutation=mutation)

  wbad("write_reply_schema_2", "executed", "schema 2", {**write("executed", receipt), "schema": 2}, "field")
  wbad("write_reply_schema_text", "executed", 'schema "3"', {**write("executed", receipt), "schema": "3"}, "field")
  wbad("write_reply_unknown_status", "executed", "status applied", write("applied", receipt), "field")
  wbad("write_reply_unknown_key", "executed", "an extra key", {**write("executed", receipt), "note": "x"}, "field")
  wbad("write_reply_no_receipt_with_executed", "executed", "receipt removed", write("executed"), "field")
  wbad("write_reply_no_receipt_with_pending", "pending", "receipt removed", write("pending"), "field")
  wbad("write_reply_receipt_with_request_conflict", "request_conflict", "a receipt added", write("request_conflict", receipt), "field")
  wbad("write_reply_receipt_with_audit_unavailable", "audit_unavailable", "a receipt added", write("audit_unavailable", receipt), "field")
  wbad("write_reply_receipt_with_body", "executed", "receipt carries a body", write("executed", {**receipt, "body": {"core": {}, "detail": {}}}), "field")
  wbad("write_reply_receipt_other_trail", "executed", "checked against another registry", write("executed", receipt), "binding", "other_registry")
  tampered = copy.deepcopy(receipt)
  tampered["header"]["occurred_at"] += 1
  wbad("write_reply_receipt_tampered", "executed", "occurred_at changed, signature kept", write("executed", tampered), "signature")

  # ------------------------------------------------------------------------------------------------ trail verdict ---
  def verdict(name, expect_trail, **facts):
    case(name, "trail_verdict", "anchored", {"facts": {**FACTS, **facts}}, result={"trail": expect_trail})

  verdict("verdict_verified", "verified")
  verdict("verdict_chain_unread", "not_checked", chain_read=False, last_seq=None, genesis_state="not_checked")
  verdict("verdict_membership_not_checked", "not_checked", membership_check="not_checked")
  verdict("verdict_not_checked_above_rejected", "not_checked", membership_check="not_checked", disputed=True)
  verdict("verdict_rejected", "rejected", disputed=True)
  verdict("verdict_rejected_above_unavailable", "rejected", disputed=True, anchor_gap=True, genesis_state="missing")
  verdict("verdict_empty_chain_genesis_checked_partial", "partial", last_seq="0")
  verdict("verdict_empty_chain_genesis_mismatch_partial", "partial", last_seq="0", genesis_state="member_mismatch")
  verdict("verdict_c15_empty_chain_genesis_missing_unavailable", "unavailable", last_seq="0", genesis_state="missing")
  verdict("verdict_c15_empty_chain_genesis_not_checked_unavailable", "unavailable", last_seq="0", genesis_state="not_checked")
  verdict("verdict_not_anchored_partial", "partial", anchoring="not_configured", chain_read=False, last_seq=None, genesis_state="not_checked")
  verdict("verdict_not_anchored_membership_not_checked", "not_checked", anchoring="not_configured", chain_read=False, last_seq=None,
          genesis_state="not_checked", membership_check="not_checked")
  verdict("verdict_anchor_gap_unavailable", "unavailable", anchor_gap=True)
  verdict("verdict_genesis_missing_with_anchors_unavailable", "unavailable", genesis_state="missing")
  verdict("verdict_genesis_not_checked_with_anchors_unavailable", "unavailable", genesis_state="not_checked")
  verdict("verdict_unavailable_above_settled_conflict", "unavailable", anchor_gap=True, settled_conflict=True)
  verdict("verdict_settled_conflict_partial", "partial", settled_conflict=True)
  verdict("verdict_genesis_member_mismatch_partial", "partial", genesis_state="member_mismatch")
  verdict("verdict_u64_last_seq_above_2_53", "verified", last_seq="9007199254740993")
  verdict("verdict_u64_last_seq_maximum", "verified", last_seq=MAX_U64)

  def vbad(name, base, mutation, facts, expect):
    case(name, "trail_verdict", "anchored", {"facts": facts}, expect, base=base, mutation=mutation)

  vbad("verdict_last_seq_number", "verdict_verified", "last_seq as a JSON number", {**FACTS, "last_seq": 2}, "field")
  vbad("verdict_last_seq_leading_zero", "verdict_verified", 'last_seq "02"', {**FACTS, "last_seq": "02"}, "field")
  vbad("verdict_last_seq_above_u64", "verdict_verified", "last_seq 2^64", {**FACTS, "last_seq": str(2 ** 64)}, "range")
  vbad("verdict_last_seq_null_with_chain", "verdict_verified", "last_seq null while the chain was read", {**FACTS, "last_seq": None}, "field")
  vbad("verdict_last_seq_without_chain", "verdict_chain_unread", "last_seq set while the chain was not read",
       {**FACTS, "chain_read": False, "genesis_state": "not_checked"}, "field")
  vbad("verdict_chain_read_without_anchoring", "verdict_verified", "chain read with anchoring not configured", {**FACTS, "anchoring": "not_configured"}, "field")
  vbad("verdict_unknown_genesis_state", "verdict_verified", "genesis_state absent", {**FACTS, "genesis_state": "absent"}, "field")
  vbad("verdict_flag_not_boolean", "verdict_verified", "disputed as 0", {**FACTS, "disputed": 0}, "field")
  vbad("verdict_unknown_key", "verdict_verified", "an extra key", {**FACTS, "extra": True}, "field")
  vbad("verdict_missing_key", "verdict_verified", "anchor_gap removed", {k: v for k, v in FACTS.items() if k != "anchor_gap"}, "field")

  # ------------------------------------------------------------------------------------------------ verifier reply ---
  members = [{"member_id": member_id(n), "node": addr[n], "added_seq": "1", "removed_seq": "0"} for n in ("author_a", "author_b", "committer_c", "node_d")]
  sender = addr["node_d"]
  streams = sorted([{"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "head": 4, "verified_through": 4, "pre_anchoring": False},
                    {"author": addr["author_b"], "epoch": "b1b1b1b1b1b1b1b1", "head": 2, "verified_through": None, "pre_anchoring": False},
                    {"author": addr["author_b"], "epoch": "b2b2b2b2b2b2b2b2", "head": None, "verified_through": None, "pre_anchoring": True},
                    {"author": addr["committer_c"], "epoch": "c0c0c0c0c0c0c0c0", "head": 0, "verified_through": 0, "pre_anchoring": False}],
                   key=lambda s: (s["author"], s["epoch"]))
  # C-43, C-44 (lane-0 r3): `verified_through` is derived. With `counts.verified` 0, or no chain, no stream has a prefix; over a fork with no canonical entry
  # at nseq 2 a stream stops at 1; a stream whose author is no member of the members[] list has none.
  no_prefix = [{**s_, "verified_through": None} if s_["verified_through"] else s_ for s_ in streams]
  fork_prefix = [{**s_, "verified_through": 1} if s_["epoch"] == "a1a1a1a1a1a1a1a1" else s_ for s_ in streams]
  anchor = lambda seq, **kw: {"seq": seq, "status": "ok", "committer": member_id("committer_c"), "sender": sender, "root": x("root " + seq),
                              "time_s": "1780000" + seq.rjust(3, "0"), "batches": [{"batch_hash": x("batch " + seq), "result": "counts"}], **kw}

  def reply(ctx=A, **kw):
    chain = {"evm_chain_id": ctx.evm_chain_id, "registry": ctx.registry, "owner": "0x" + "0a" * 20, "genesis_entry": genesis_entry,
             "last_seq": "2", "finalized_block": "7000001", "finalized_time_s": "1780000500"}
    base = {"schema": 3, "trail": "verified", "trail_id": ctx.trail, "genesis_hash": ctx.genesis, "ns": ctx.ns, "anchoring": "configured", "chain": chain,
            "genesis": {"state": "ok", "entry_hash": genesis_entry}, "membership_check": "complete", "membership_log": "agrees", "resolved_through": "2",
            "anchors": [anchor("1"), anchor("2")], "streams": streams, "counts": {"verified": 9, "unanchored": 1, "unavailable": 0, "disputed": 0},
            "conflicts": [], "blame": [], "duplicate_check": "complete", "duplicate_requests": [], "bodies": {"read": 10, "key_missing": 0, "corrupt": 0},
            "unrecognised": [], "drains": [], "members": members, "notes": []}
    return {**base, **kw}

  def chain_of(**kw):
    return {**reply()["chain"], **kw}

  def accept(name, value, ctx="anchored"):
    case(name, "verify_verifier_reply", ctx, {"value": value})

  accept("reply_verified", reply())
  # C-36 step 4 (a, e): with no chain no anchor was read, so `counts.verified` is 0 (it was 9 here, and in reply_not_anchored)
  accept("reply_chain_unread", reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[],
                                    members=None, membership_log="not_checked", counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, streams=no_prefix))
  accept("reply_membership_not_checked", reply(trail="not_checked", membership_check="not_checked", membership_log="not_checked", duplicate_check="not_checked",
                                               members=[{**m, "node": None} for m in members], notes=["audit_secret_missing", "member_key_missing"]))
  accept("reply_member_unresolved", reply(members=[{**members[0], "node": None}, *members[1:]], notes=["member_unresolved"], streams=no_prefix))  # C-44 step 4a (c): an unresolved author has no prefix
  accept("reply_rejected_disputed", reply(
      trail="rejected", counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 1}, streams=fork_prefix,
      conflicts=[{"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "nseq": 2, "kind": "two_entries", "hashes": [x("two a"), x("two b")], "canonical": None}],
      blame=[{"node": addr["author_a"], "reason": "equivocation"}]))
  accept("reply_c15_empty_chain_genesis_missing", reply(
      trail="unavailable", chain=chain_of(last_seq="0"), genesis={"state": "missing", "entry_hash": None}, resolved_through="0", anchors=[],
      counts={"verified": 0, "unanchored": 0, "unavailable": 0, "disputed": 0}, members=members, streams=no_prefix))
  accept("reply_c15_empty_chain_genesis_not_checked", reply(
      trail="unavailable", chain=chain_of(last_seq="0"), genesis={"state": "not_checked", "entry_hash": None}, resolved_through="0", anchors=[],
      notes=["audit_secret_missing"], counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, streams=no_prefix))  # C-36 step 4 (e): no counted batch, verified 0 (it was 9)
  accept("reply_empty_chain_genesis_ok_partial", reply(trail="partial", chain=chain_of(last_seq="0"), resolved_through="0", anchors=[],
                                                       counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, streams=no_prefix))  # C-36 step 4 (e): verified 0 (it was 9)
  accept("reply_anchor_unavailable", reply(
      trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", batches=[
          {"batch_hash": x("batch 2"), "result": "unavailable", "reason": "entries"}, {"batch_hash": x("batch 2b"), "result": "unavailable", "reason": "ranges_bytes"},
          {"batch_hash": x("batch 2c"), "result": "unavailable", "reason": "batch"}, {"batch_hash": x("batch 2d"), "result": "counts"}])],
      counts={"verified": 5, "unanchored": 0, "unavailable": 4, "disputed": 0}))
  accept("reply_batch_rejected_still_verified", reply(anchors=[anchor("1", batches=[
      {"batch_hash": x("r1"), "result": "rejected", "reason": "not_member"}, {"batch_hash": x("r2"), "result": "rejected", "reason": "time"},
      {"batch_hash": x("r3"), "result": "rejected", "reason": "merkle"}, {"batch_hash": x("r4"), "result": "rejected", "reason": "head_mismatch"},
      {"batch_hash": x("r5"), "result": "rejected", "reason": "ranges_invalid"}, {"batch_hash": x("batch 1"), "result": "counts"}]), anchor("2")],
      blame=[{"node": addr["node_d"], "reason": "merkle"}, {"node": addr["node_d"], "reason": "ranges_invalid"}]))
  accept("reply_anchor_unavailable_no_record", reply(
      trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", committer=None, batches=[])]))
  # C-36 step 2: a void not_member anchor's committer is no member for its seq (it was committer_c, a member since 1)
  accept("reply_void_not_member_resolved", reply(anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", committer=member_id("outsider"), batches=[
      {"batch_hash": x("batch 2"), "result": "rejected", "reason": "not_member"}])], notes=["void_anchor"]))
  accept("reply_void_no_record_unavailable", reply(
      trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="void", void_reason="no_record", committer=None, batches=[])],
      notes=["void_anchor"]))
  accept("reply_partial_settled_conflict", reply(
      trail="partial", conflicts=[{"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "nseq": 2, "kind": "two_entries", "hashes": [x("two a"), x("two b")],
                                   "canonical": x("two a")}, {"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "nseq": 3, "kind": "disappeared",
                                                            "hashes": [x("gone")], "canonical": None}],
      blame=[{"node": addr["author_a"], "reason": "equivocation"}]))
  accept("reply_partial_two_bodies", reply(
      trail="partial", conflicts=[{"author": addr["author_b"], "epoch": "b1b1b1b1b1b1b1b1", "nseq": 2, "kind": "two_bodies", "hashes": [x("body a"), x("body b")],
                                   "canonical": None}], blame=[{"node": addr["author_b"], "reason": "eid_conflict"}]))
  # C-29 (e), lane-0 review: the genesis entry that was checked is the chain's also when its member list disagrees (it was x("other genesis"))
  accept("reply_partial_genesis_member_mismatch", reply(trail="partial", genesis={"state": "member_mismatch", "entry_hash": genesis_entry}, membership_log="mismatch"))
  accept("reply_not_anchored", reply(U, trail="partial", anchoring="not_configured", chain=None, genesis={"state": "not_checked", "entry_hash": None},
                                     resolved_through=None, anchors=[], members=None, membership_log="not_checked", notes=["pre_anchoring_entries"],
                                     counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, streams=no_prefix), "unanchored")  # C-36 step 4 (a)
  # C-29 (a), lane-0 review: `anchors` is every number from 1 to last_seq, so last_seq is no longer 2^53 + 1 here (it was); the other u64 stay large
  accept("reply_u64_above_2_53_are_strings", reply(
      chain=chain_of(finalized_block=MAX_U64, finalized_time_s="18446744073709551614"),
      anchors=[anchor("1"), anchor("2", time_s=MAX_U64)], members=[{**members[0], "added_seq": "9007199254740993",
                                                                      "removed_seq": MAX_U64}, *members[1:]], streams=no_prefix), "anchored")  # C-44: author_a joins after every anchor, so it has no prefix
  ten = [anchor(str(i)) for i in range(1, 11)]
  accept("reply_numeric_order", reply(anchors=ten, chain=chain_of(last_seq="10"), resolved_through="10"))
  accept("reply_duplicates_drains_unrecognised", reply(
      duplicate_check="partial", duplicate_requests=[{"request_id": "req-0001", "authors": sorted([addr["author_a"], addr["author_b"]])},
                                                     {"request_id": "req-0002", "authors": sorted([addr["author_a"], addr["author_b"], addr["node_d"]])}],
      bodies={"read": 8, "key_missing": 1, "corrupt": 1}, notes=["stored_copy_corrupt", "postdated", "stalled", "legacy_data_present"],
      unrecognised=[{"author": addr["outsider"], "entry_id": "ab" * 16}],
      drains=[{"node": addr["author_b"], "state": "open", "heads": 2, "covered": 1}, {"node": addr["node_d"], "state": "complete", "heads": 1, "covered": 1},
              {"node": addr["committer_c"], "state": "blamed", "heads": 0, "covered": 0}]))

  # the same reply read in another context: nothing that the verifier computed may differ from the verifying context
  for ctx in ("other_registry", "other_chain", "other_namespace", "unanchored"):
    case("reply_in_context_" + ctx, "verify_verifier_reply", ctx, {"value": reply()}, "binding", base="reply_verified", mutation="checked against context " + ctx)

  def rbad(name, base, mutation, value, expect, ctx="anchored"):
    case(name, "verify_verifier_reply", ctx, {"value": value}, expect, base="reply_" + base, mutation=mutation)

  v = reply()
  drop = lambda key: {k: val for k, val in v.items() if k != key}
  rbad("reply_schema_2", "verified", "schema 2", reply(schema=2), "field")
  rbad("reply_missing_key", "verified", "notes removed", drop("notes"), "field")
  rbad("reply_unknown_key", "verified", "an extra key", {**v, "extra": 1}, "field")
  rbad("reply_unknown_trail", "verified", 'trail "green"', reply(trail="green"), "field")
  rbad("reply_trail_id_uppercase", "verified", "trail_id in upper case", reply(trail_id="0x" + A.trail[2:].upper()), "field")
  rbad("reply_trail_id_short", "verified", "trail_id of 62 hex digits", reply(trail_id=A.trail[:-2]), "field")
  rbad("reply_anchor_root_without_prefix", "verified", "anchors[0].root without 0x", reply(anchors=[anchor("1", root=x("root 1")[2:]), anchor("2")]), "field")
  rbad("reply_chain_owner_short", "verified", "chain.owner of 38 hex digits", reply(chain=chain_of(owner="0x" + "0a" * 19)), "field")
  rbad("reply_ns_not_text", "verified", "ns 7", reply(ns=7), "field")
  rbad("reply_unknown_anchoring", "verified", 'anchoring "on"', reply(anchoring="on"), "field")
  rbad("reply_chain_unknown_key", "verified", "chain.extra", reply(chain={**chain_of(), "extra": "0"}), "field")
  rbad("reply_chain_last_seq_number", "verified", "chain.last_seq as a number", reply(chain=chain_of(last_seq=2)), "field")
  rbad("reply_chain_last_seq_leading_zero", "verified", 'chain.last_seq "02"', reply(chain=chain_of(last_seq="02")), "field")
  rbad("reply_chain_last_seq_above_u64", "verified", "chain.last_seq 2^64", reply(chain=chain_of(last_seq=str(2 ** 64))), "range")
  rbad("reply_chain_registry_checksum_case", "verified", "chain.registry in mixed case", reply(chain=chain_of(registry="0x" + "5E" * 20)), "field")
  rbad("reply_chain_owner_null", "verified", "chain.owner null", reply(chain=chain_of(owner=None)), "field")
  rbad("reply_resolved_through_number", "verified", "resolved_through as a number", reply(resolved_through=2), "field")
  rbad("reply_unknown_genesis_state", "verified", 'genesis.state "absent"', reply(genesis={"state": "absent", "entry_hash": genesis_entry}), "field")
  rbad("reply_genesis_ok_with_other_entry_hash", "verified", "genesis.entry_hash is not chain.genesis_entry", reply(genesis={"state": "ok", "entry_hash": x("not it")}), "field")
  rbad("reply_genesis_ok_without_entry_hash", "verified", "genesis.entry_hash null with ok", reply(genesis={"state": "ok", "entry_hash": None}), "field")
  rbad("reply_genesis_missing_with_entry_hash", "c15_empty_chain_genesis_missing", "genesis.entry_hash set with missing",
       reply(trail="unavailable", chain=chain_of(last_seq="0"), genesis={"state": "missing", "entry_hash": genesis_entry}, resolved_through="0", anchors=[]), "field")
  rbad("reply_genesis_checked_without_chain", "chain_unread", "genesis ok while the chain is null",
       reply(trail="not_checked", chain=None, genesis={"state": "ok", "entry_hash": genesis_entry}, resolved_through=None, anchors=[], members=None), "field")
  rbad("reply_anchors_with_null_chain", "chain_unread", "anchors listed while the chain is null",
       reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, members=None), "field")
  rbad("reply_members_with_null_chain", "chain_unread", "members listed while the chain is null",
       reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[]), "field")
  rbad("reply_resolved_through_with_null_chain", "chain_unread", "resolved_through set while the chain is null",
       reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through="0", anchors=[], members=None), "field")
  rbad("reply_chain_with_anchoring_off", "not_anchored", "a chain object with anchoring not configured",
       reply(U, trail="partial", anchoring="not_configured", genesis={"state": "not_checked", "entry_hash": None}), "field", "unanchored")
  rbad("reply_anchors_not_ascending", "verified", "anchors 2 then 1", reply(anchors=[anchor("2"), anchor("1")]), "order")
  rbad("reply_anchors_repeat_a_seq", "verified", "anchor 1 twice", reply(anchors=[anchor("1"), anchor("1")]), "order")
  rbad("reply_anchors_text_order_is_not_numeric_order", "numeric_order", 'seq "10" before "9"',
       reply(anchors=sorted(ten, key=lambda a: a["seq"]), chain=chain_of(last_seq="10"), resolved_through="10"), "order")
  rbad("reply_anchor_unknown_status", "verified", 'status "done"', reply(anchors=[anchor("1", status="done"), anchor("2")]), "field")
  rbad("reply_anchor_void_without_reason", "void_not_member_resolved", "void_reason removed",
       reply(anchors=[anchor("1"), anchor("2", status="void", batches=[])]), "field")
  rbad("reply_anchor_ok_with_void_reason", "verified", "void_reason on an ok anchor", reply(anchors=[anchor("1", void_reason="not_member"), anchor("2")]), "field")
  rbad("reply_anchor_unknown_void_reason", "void_not_member_resolved", 'void_reason "late"',
       reply(anchors=[anchor("1"), anchor("2", status="void", void_reason="late", batches=[])]), "field")
  rbad("reply_anchor_ok_without_committer", "verified", "committer null on an ok anchor", reply(anchors=[anchor("1", committer=None), anchor("2")]), "field")
  rbad("reply_anchor_no_record_with_committer", "void_no_record_unavailable", "committer set with no record",
       reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="void", void_reason="no_record", batches=[])], notes=["void_anchor"]), "field")
  rbad("reply_anchor_committer_is_an_address", "verified", "committer is an address, not a member id", reply(anchors=[anchor("1", committer=sender), anchor("2")]), "field")
  rbad("reply_anchor_time_s_number", "verified", "time_s as a number", reply(anchors=[anchor("1", time_s=1780000001), anchor("2")]), "field")
  rbad("reply_batch_counts_with_reason", "verified", "reason on a batch that counts",
       reply(anchors=[anchor("1", batches=[{"batch_hash": x("batch 1"), "result": "counts", "reason": "time"}]), anchor("2")]), "field")
  rbad("reply_batch_rejected_without_reason", "verified", "reason removed from a rejected batch",
       reply(anchors=[anchor("1", batches=[{"batch_hash": x("batch 1"), "result": "rejected"}]), anchor("2")]), "field")
  rbad("reply_batch_rejected_with_a_bytes_reason", "verified", "rejected with ranges_bytes",
       reply(anchors=[anchor("1", batches=[{"batch_hash": x("batch 1"), "result": "rejected", "reason": "ranges_bytes"}]), anchor("2")]), "field")
  rbad("reply_batch_unavailable_with_a_verdict_reason", "verified", "unavailable with merkle",
       reply(trail="unavailable", resolved_through="0", anchors=[anchor("1", status="unavailable", batches=[{"batch_hash": x("batch 1"), "result": "unavailable", "reason": "merkle"}]), anchor("2")]), "field")
  rbad("reply_batch_unknown_result", "verified", 'result "late"', reply(anchors=[anchor("1", batches=[{"batch_hash": x("batch 1"), "result": "late"}]), anchor("2")]), "field")
  rbad("reply_stream_head_text", "verified", "head as text", reply(streams=[{**streams[0], "head": "4"}, *streams[1:]]), "field")
  rbad("reply_stream_head_above_2_53", "verified", "head 2^53", reply(streams=[{**streams[0], "head": 2 ** 53}, *streams[1:]]), "range")
  rbad("reply_stream_head_negative", "verified", "head -1", reply(streams=[{**streams[0], "head": -1}, *streams[1:]]), "range")
  rbad("reply_stream_verified_through_above_head", "verified", "verified_through 5 with head 4", reply(streams=[{**streams[0], "verified_through": 5}, *streams[1:]]), "field")
  unread = next(i for i, s in enumerate(streams) if s["head"] is None)
  rbad("reply_stream_verified_through_without_head", "verified", "verified_through 0 with head null",
       reply(streams=[{**s, "verified_through": 0} if i == unread else s for i, s in enumerate(streams)]), "field")
  rbad("reply_streams_not_ascending", "verified", "two streams swapped", reply(streams=[streams[1], streams[0], *streams[2:]]), "order")
  rbad("reply_stream_pre_anchoring_text", "verified", 'pre_anchoring "no"', reply(streams=[{**streams[0], "pre_anchoring": "no"}, *streams[1:]]), "field")
  rbad("reply_counts_missing_key", "verified", "counts.disputed removed", reply(counts={"verified": 9, "unanchored": 1, "unavailable": 0}), "field")
  rbad("reply_counts_negative", "verified", "counts.verified -1", reply(counts={"verified": -1, "unanchored": 1, "unavailable": 0, "disputed": 0}), "range")
  rbad("reply_counts_above_2_53", "verified", "counts.verified 2^53", reply(counts={"verified": 2 ** 53, "unanchored": 1, "unavailable": 0, "disputed": 0}), "range")
  conflict = {"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "nseq": 2, "kind": "two_entries", "hashes": [x("two a"), x("two b")], "canonical": None}
  rbad("reply_conflict_two_entries_one_hash", "verified", "one hash for two_entries", reply(conflicts=[{**conflict, "hashes": [x("two a")]}]), "field")
  rbad("reply_conflict_disappeared_two_hashes", "verified", "two hashes for disappeared", reply(conflicts=[{**conflict, "kind": "disappeared"}]), "field")
  rbad("reply_conflict_disappeared_with_canonical", "verified", "canonical set for disappeared",
       reply(conflicts=[{**conflict, "kind": "disappeared", "hashes": [x("gone")], "canonical": x("gone")}]), "field")
  rbad("reply_conflict_unknown_kind", "verified", 'kind "fork"', reply(conflicts=[{**conflict, "kind": "fork"}]), "field")
  rbad("reply_blame_unknown_reason", "verified", 'blame reason "late"', reply(blame=[{"node": addr["node_d"], "reason": "late"}]), "field")
  rbad("reply_duplicate_check_unknown", "verified", 'duplicate_check "yes"', reply(duplicate_check="yes"), "field")
  two = sorted([addr["author_a"], addr["author_b"]])
  rbad("reply_duplicate_one_author", "duplicates_drains_unrecognised", "a duplicate with one signer",
       reply(duplicate_requests=[{"request_id": "req-0001", "authors": [addr["author_a"]]}]), "field")
  rbad("reply_duplicate_authors_not_ascending", "duplicates_drains_unrecognised", "authors descending",
       reply(duplicate_requests=[{"request_id": "req-0001", "authors": two[::-1]}]), "order")
  rbad("reply_duplicate_requests_not_ascending", "duplicates_drains_unrecognised", "request ids descending",
       reply(duplicate_requests=[{"request_id": "req-0002", "authors": two}, {"request_id": "req-0001", "authors": two}]), "order")
  rbad("reply_duplicate_request_id_empty", "duplicates_drains_unrecognised", "empty request_id", reply(duplicate_requests=[{"request_id": "", "authors": two}]), "field")
  rbad("reply_bodies_unknown_key", "verified", "bodies.extra", reply(bodies={"read": 1, "key_missing": 0, "corrupt": 0, "extra": 0}), "field")
  rbad("reply_unrecognised_entry_id_short", "verified", "entry_id of 16 hex", reply(unrecognised=[{"author": addr["outsider"], "entry_id": "ab" * 8}]), "field")
  rbad("reply_drain_covered_above_heads", "verified", "covered 3 of 2 heads", reply(drains=[{"node": addr["author_b"], "state": "open", "heads": 2, "covered": 3}]), "field")
  rbad("reply_drain_unknown_state", "verified", 'state "late"', reply(drains=[{"node": addr["author_b"], "state": "late", "heads": 2, "covered": 2}]), "field")
  rbad("reply_member_node_set_without_membership_check", "membership_not_checked", "a node address with membership_check not_checked",
       reply(trail="not_checked", membership_check="not_checked", membership_log="not_checked", duplicate_check="not_checked", members=members), "field")
  rbad("reply_member_removed_seq_number", "verified", "removed_seq as a number", reply(members=[{**members[0], "removed_seq": 0}, *members[1:]]), "field")
  rbad("reply_member_id_is_an_address", "verified", "member_id as an address", reply(members=[{**members[0], "member_id": addr["author_a"]}, *members[1:]]), "field")
  rbad("reply_unknown_note", "verified", 'note "all good"', reply(notes=["all good"]), "field")
  rbad("reply_trail_verified_but_anchor_unavailable", "anchor_unavailable", "trail verified over an unavailable anchor",
       {**copy.deepcopy(next(c for c in out if c["name"] == "reply_anchor_unavailable")["args"]["value"]), "trail": "verified"}, "field")
  rbad("reply_trail_partial_but_genesis_missing_with_no_anchor", "c15_empty_chain_genesis_missing", "partial where C-15 says unavailable",
       {**copy.deepcopy(next(c for c in out if c["name"] == "reply_c15_empty_chain_genesis_missing")["args"]["value"]), "trail": "partial"}, "field")
  rbad("reply_trail_verified_but_disputed", "rejected_disputed", "verified over a disputed position",
       {**copy.deepcopy(next(c for c in out if c["name"] == "reply_rejected_disputed")["args"]["value"]), "trail": "verified"}, "field")
  rbad("reply_trail_verified_but_unread_membership", "membership_not_checked", "verified without a membership check",
       {**copy.deepcopy(next(c for c in out if c["name"] == "reply_membership_not_checked")["args"]["value"]), "trail": "verified"}, "field")
  rbad("reply_trail_verified_but_conflict_settled", "partial_settled_conflict", "verified over a settled conflict",
       {**copy.deepcopy(next(c for c in out if c["name"] == "reply_partial_settled_conflict")["args"]["value"]), "trail": "verified"}, "field")

  # ------------------------------------------------------------------------- lane-0 review: C-29, C-30 (appended) ---
  def later_case(name, base, mutation, value, expect="field", ctx="anchored"):
    later.append({"name": name, "op": "verify_verifier_reply", "context": ctx, "args": {"value": value}, "expect": expect,
                  **({"base": "reply_" + base, "mutation": mutation} if base else {})})

  three = [anchor("1"), anchor("2", status="unavailable", batches=[{"batch_hash": x("batch 2"), "result": "unavailable", "reason": "entries"}]), anchor("3")]
  later_case("reply_c29_resolved_through_stops_at_the_first_unresolved", None, None,
             reply(trail="unavailable", chain=chain_of(last_seq="3"), resolved_through="1", anchors=three), "ok")
  later_case("reply_c29_anchors_with_a_gap", "verified", "anchors [2] with last_seq 2", reply(anchors=[anchor("2")], resolved_through="0"))
  later_case("reply_c29_anchors_short", "verified", "anchors [1] with last_seq 2", reply(anchors=[anchor("1")], resolved_through="1"))
  later_case("reply_c29_anchors_beyond_last_seq", "verified", "anchors 1 to 3 with last_seq 2", reply(anchors=[anchor("1"), anchor("2"), anchor("3")], resolved_through="3"))
  later_case("reply_c29_anchors_start_at_0", "verified", "anchors 0 and 1 with last_seq 2", reply(anchors=[anchor("0"), anchor("1")], resolved_through="2"))
  later_case("reply_c29_ok_anchor_without_batches", "verified", "anchor 2 ok with no batch", reply(anchors=[anchor("1"), anchor("2", batches=[])]))
  later_case("reply_c29_resolved_through_over_an_unavailable_anchor", "anchor_unavailable", "resolved_through 2 with anchor 2 unavailable",
             {**copy.deepcopy(next(c for c in out if c["name"] == "reply_anchor_unavailable")["args"]["value"]), "resolved_through": "2"})
  later_case("reply_c29_resolved_through_over_a_void_no_record_anchor", "void_no_record_unavailable", "resolved_through 2 with anchor 2 void no_record",
             {**copy.deepcopy(next(c for c in out if c["name"] == "reply_void_no_record_unavailable")["args"]["value"]), "resolved_through": "2"})
  later_case("reply_c29_resolved_through_below_the_prefix", "verified", "resolved_through 1 with both anchors resolved", reply(resolved_through="1"))
  later_case("reply_c29_resolved_through_skips_the_first_unresolved", "verified", "resolved_through 3 with anchor 2 unavailable and 3 ok",
             reply(trail="unavailable", chain=chain_of(last_seq="3"), resolved_through="3", anchors=three))
  later_case("reply_c29_chain_read_without_resolved_through", "verified", "resolved_through null with a chain", reply(resolved_through=None))
  later_case("reply_c29_chain_read_without_members", "verified", "members null with a chain", reply(members=None))
  later_case("reply_c29_member_mismatch_with_another_genesis_entry", "partial_genesis_member_mismatch", "genesis.entry_hash is not chain.genesis_entry",
             reply(trail="partial", genesis={"state": "member_mismatch", "entry_hash": x("other genesis")}, membership_log="mismatch"))
  # C-30 (1): a void not_member anchor is resolved and leaves `trail` alone: a reply that says `unavailable` for it is wrong
  later_case("reply_c30_void_not_member_is_not_a_gap", "void_not_member_resolved", "trail unavailable over a void not_member anchor",
             {**copy.deepcopy(next(c for c in out if c["name"] == "reply_void_not_member_resolved")["args"]["value"]), "trail": "unavailable"})

  # --------------------------------------------------------------- lane-0 round 2: the derivation chain of C-36 (appended) ---
  # Each rejection is a reply that a node could emit and that two facts of its own make contradictory; it breaks exactly one step.
  def r2(name, base, mutation, value, expect="field", ctx="anchored"):
    round2.append({"name": name, "op": "verify_verifier_reply", "context": ctx, "args": {"value": value}, "expect": expect,
                   **({"base": "reply_" + base, "mutation": mutation} if base else {})})

  unavail = lambda label: {"batch_hash": x(label), "result": "unavailable", "reason": "entries"}
  counted = lambda label: {"batch_hash": x(label), "result": "counts"}
  rejected = lambda label: {"batch_hash": x(label), "result": "rejected", "reason": "not_member"}
  outsider = member_id("outsider")
  fork = {"author": addr["author_a"], "epoch": "a1a1a1a1a1a1a1a1", "nseq": 2, "kind": "two_entries", "hashes": [x("fork a"), x("fork b")], "canonical": None}
  unavailable_first = reply(trail="unavailable", resolved_through="0", anchors=[anchor("1", status="unavailable", batches=[unavail("batch 1")]), anchor("2")],
                            counts={"verified": 4, "unanchored": 1, "unavailable": 5, "disputed": 0})
  # accepted: what the chain allows
  r2("reply_r2_unavailable_batch_makes_the_anchor_unavailable_and_the_prefix_stops", None, None, unavailable_first, "ok")
  r2("reply_r2_member_removed_after_its_anchors", None, None, reply(members=[{**members[2], "removed_seq": "3"} if m["member_id"] == members[2]["member_id"] else m for m in members]), "ok")
  r2("reply_r2_a_removed_member_is_void_at_its_removal", None, None, reply(
      members=[{**m, "removed_seq": "2"} if m["member_id"] == members[2]["member_id"] else m for m in members],
      anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", batches=[rejected("batch 2")])], notes=["void_anchor"]), "ok")
  r2("reply_r2_void_not_member_lists_no_batch", None, None, reply(
      anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", committer=outsider, batches=[])], notes=["void_anchor"]), "ok")
  r2("reply_r2_fork_with_every_anchor_resolved_is_disputed", None, None, reply(
      trail="rejected", conflicts=[fork], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 1}, streams=fork_prefix), "ok")
  r2("reply_r2_two_items_of_one_position_are_one_dispute", None, None, reply(
      trail="rejected", conflicts=[fork, {**fork, "hashes": [x("fork a"), x("fork c")]}], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 1}, streams=fork_prefix), "ok")
  r2("reply_r2_two_positions_are_two_disputes", None, None, reply(
      trail="rejected", conflicts=[fork, {**fork, "nseq": 3, "hashes": [x("fork d"), x("fork e")]}], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 2}, streams=fork_prefix), "ok")
  r2("reply_r2_fork_while_an_anchor_is_unresolved_is_unavailable_not_disputed", None, None, reply(
      trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", batches=[unavail("batch 2")])], conflicts=[fork],
      counts={"verified": 4, "unanchored": 0, "unavailable": 1, "disputed": 0}, streams=fork_prefix), "ok")
  r2("reply_r2_fork_without_anchoring_is_disputed", None, None, reply(
      U, trail="rejected", anchoring="not_configured", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[],
      members=None, membership_log="not_checked", conflicts=[fork], counts={"verified": 0, "unanchored": 3, "unavailable": 0, "disputed": 1}, streams=no_prefix), "ok", "unanchored")
  r2("reply_r2_duplicate_check_not_checked_and_none_found", None, None, reply(duplicate_check="not_checked", notes=["audit_secret_missing"]), "ok")
  r2("reply_r2_note_page_gap_observed", None, None, reply(notes=["page_gap_observed"]), "ok")
  # step 1: anchor_status_rule
  r2("reply_r2_s1_ok_anchor_with_an_unavailable_batch", "verified", "anchor 1 ok and lists a batch unavailable: entries",
     reply(anchors=[anchor("1", batches=[counted("batch 1"), unavail("batch 1b")]), anchor("2")]))
  r2("reply_r2_s1_unavailable_anchor_whose_batches_all_count", "anchor_unavailable", "anchor 2 unavailable and lists only a batch that counts",
     reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", batches=[counted("batch 2")])]))
  r2("reply_r2_s1_unavailable_anchor_without_a_record_lists_a_batch", "anchor_unavailable_no_record", "anchor 2 unavailable, no committer, one batch",
     reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", committer=None, batches=[unavail("batch 2")])]))
  r2("reply_r2_s1_void_not_member_counts_a_batch", "void_not_member_resolved", "anchor 2 void not_member lists a batch that counts",
     reply(anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", committer=outsider, batches=[counted("batch 2")])], notes=["void_anchor"]))
  r2("reply_r2_s1_void_not_member_without_a_committer", "void_not_member_resolved", "anchor 2 void not_member with committer null",
     reply(anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", committer=None, batches=[])], notes=["void_anchor"]))
  r2("reply_r2_s1_void_no_record_lists_a_batch", "void_no_record_unavailable", "anchor 2 void no_record lists a rejected batch",
     reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="void", void_reason="no_record", committer=None, batches=[rejected("batch 2")])],
           notes=["void_anchor"]))
  # step 2: member_for
  removed = [{**m, "removed_seq": "2"} if m["member_id"] == members[2]["member_id"] else m for m in members]
  r2("reply_r2_s2_ok_anchor_of_a_removed_member", "verified", "committer_c has removed_seq 2 and anchor 2 is ok", reply(members=removed))
  r2("reply_r2_s2_ok_anchor_of_a_member_added_later", "verified", "committer_c has added_seq 2 and anchor 1 is ok",
     reply(members=[{**m, "added_seq": "2"} if m["member_id"] == members[2]["member_id"] else m for m in members]))
  r2("reply_r2_s2_ok_anchor_of_a_member_never_added", "verified", "committer_c has added_seq 0 (never added)",
     reply(members=[{**m, "added_seq": "0"} if m["member_id"] == members[2]["member_id"] else m for m in members]))
  r2("reply_r2_s2_ok_anchor_of_an_unlisted_committer", "verified", "anchor 2 ok with a committer that is no member", reply(anchors=[anchor("1"), anchor("2", committer=outsider)]))
  r2("reply_r2_s2_unavailable_anchor_of_a_non_member", "anchor_unavailable", "anchor 2 unavailable with a committer that is no member",
     reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", committer=outsider, batches=[unavail("batch 2")])],
           counts={"verified": 5, "unanchored": 0, "unavailable": 4, "disputed": 0}))
  r2("reply_r2_s2_void_not_member_anchor_of_a_member", "void_not_member_resolved", "anchor 2 void not_member and its committer is a member for 2",
     reply(anchors=[anchor("1"), anchor("2", status="void", void_reason="not_member", batches=[rejected("batch 2")])], notes=["void_anchor"]))
  r2("reply_r2_s2_member_listed_twice", "verified", "a member that signs no anchor listed twice (the committer check alone would pass)", reply(members=[members[0], {**members[0], "added_seq": "2"}, *members[1:]]))
  # step 3: resolved_prefix
  r2("reply_r2_s3_resolved_through_over_an_unavailable_first_anchor", "r2_unavailable_batch_makes_the_anchor_unavailable_and_the_prefix_stops",
     "resolved_through 2 with anchor 1 unavailable", {**unavailable_first, "resolved_through": "2"})
  r2("reply_r2_s3_resolved_through_above_the_chain", "verified", "resolved_through 3 with last_seq 2", reply(resolved_through="3"))
  # step 4: conflict_counts
  r2("reply_r2_s4_fork_with_every_anchor_resolved_not_counted_disputed", "r2_fork_with_every_anchor_resolved_is_disputed", "disputed 0 with one fork without a canonical entry",
     reply(trail="verified", conflicts=[fork], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 0}))
  r2("reply_r2_s4_two_positions_counted_once", "r2_two_positions_are_two_disputes", "disputed 1 with two forks",
     reply(trail="rejected", conflicts=[fork, {**fork, "nseq": 3, "hashes": [x("fork d"), x("fork e")]}], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 1}))
  r2("reply_r2_s4_disputed_while_an_anchor_is_unresolved", "r2_fork_while_an_anchor_is_unresolved_is_unavailable_not_disputed", "disputed 1 with anchor 2 unavailable",
     reply(trail="rejected", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", batches=[unavail("batch 2")])], conflicts=[fork],
           counts={"verified": 4, "unanchored": 0, "unavailable": 1, "disputed": 1}))
  r2("reply_r2_s4_fewer_unavailable_than_forks", "r2_fork_while_an_anchor_is_unresolved_is_unavailable_not_disputed", "counts.unavailable 0 with one fork",
     reply(trail="unavailable", resolved_through="1", anchors=[anchor("1"), anchor("2", status="unavailable", batches=[unavail("batch 2")])], conflicts=[fork],
           counts={"verified": 4, "unanchored": 0, "unavailable": 0, "disputed": 0}))
  r2("reply_r2_s4_fork_without_anchoring_not_counted_disputed", "r2_fork_without_anchoring_is_disputed", "disputed 0 with one fork",
     reply(U, trail="partial", anchoring="not_configured", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[],
           members=None, membership_log="not_checked", conflicts=[fork], counts={"verified": 0, "unanchored": 3, "unavailable": 0, "disputed": 0}), "field", "unanchored")
  r2("reply_r2_s4_canonical_that_is_not_one_of_the_hashes", "partial_settled_conflict", "canonical is a hash of neither entry",
     reply(trail="partial", conflicts=[{**fork, "canonical": x("neither")}], blame=[{"node": addr["author_a"], "reason": "equivocation"}]))
  r2("reply_r2_s4_canonical_with_no_resolved_anchor", "r2_unavailable_batch_makes_the_anchor_unavailable_and_the_prefix_stops", "canonical set with resolved_through 0",
     {**unavailable_first, "conflicts": [{**fork, "canonical": x("fork a")}]})
  r2("reply_r2_s4_two_canonicals_for_one_position", "r2_two_items_of_one_position_are_one_dispute", "one item of the position has a canonical entry, the other none",
     reply(trail="partial", conflicts=[{**fork, "canonical": x("fork a")}, {**fork, "hashes": [x("fork a"), x("fork c")]}], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 0}))
  r2("reply_r2_s4_verified_with_no_counted_batch", "verified", "every batch of every anchor is rejected and verified is 9",
     reply(anchors=[anchor("1", batches=[rejected("batch 1")]), anchor("2", batches=[rejected("batch 2")])]))
  r2("reply_r2_s4_verified_without_a_chain", "chain_unread", "verified 9 with no chain",
     reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[], members=None, membership_log="not_checked"))
  r2("reply_r2_s4_canonical_without_a_chain", "chain_unread", "a canonical entry with no chain",
     reply(trail="not_checked", chain=None, genesis={"state": "not_checked", "entry_hash": None}, resolved_through=None, anchors=[], members=None, membership_log="not_checked",
           counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, conflicts=[{**fork, "canonical": x("fork a")}]))
  # step 5: duplicate_rule (and the one request_id rule, C-39)
  r2("reply_r2_s5_duplicates_listed_with_duplicate_check_not_checked", "r2_duplicate_check_not_checked_and_none_found", "a duplicate request while the scan did not run",
     reply(duplicate_check="not_checked", notes=["audit_secret_missing"], duplicate_requests=[{"request_id": "req-0001", "authors": two}]))
  r2("reply_r2_s5_duplicate_request_id_with_an_address_inside", "duplicates_drains_unrecognised", "request_id holds a node address",
     reply(duplicate_check="partial", duplicate_requests=[{"request_id": "req:" + addr["author_a"] + ":1", "authors": two}]))
  # step 6: membership_rule
  r2("reply_r2_s6_member_node_listed_with_membership_not_checked", "membership_not_checked", "one members[].node set while membership_check is not_checked",
     {**copy.deepcopy(next(c for c in out if c["name"] == "reply_membership_not_checked")["args"]["value"]), "members": [members[0], *[{**m, "node": None} for m in members[1:]]]})
  # step 7: genesis_rule
  r2("reply_r2_s7_genesis_checked_with_no_chain", "chain_unread", "genesis.state ok with no chain",
     reply(trail="not_checked", chain=None, genesis={"state": "ok", "entry_hash": genesis_entry}, resolved_through=None, anchors=[], members=None, membership_log="not_checked",
           counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}))
  # step 8: trail_verdict over reply_facts
  r2("reply_r2_s8_verified_over_an_unavailable_first_anchor", "r2_unavailable_batch_makes_the_anchor_unavailable_and_the_prefix_stops", "trail verified with resolved_through 0 below last_seq 2",
     {**unavailable_first, "trail": "verified"})
  # C-42: the tenth note
  r2("reply_r2_note_other_string", "r2_note_page_gap_observed", 'note "page_gap" (not the tenth value)', reply(notes=["page_gap"]))

  # ------------------------------------------------------------------ lane-0 round 3: steps 1a, 4 (f) and 4a (C-43, C-44) ---
  # Each rejection is a worked rejection of design 3.15 (5 to 9) or a case of step 1a; it breaks exactly one step. The accepted cases are the corrected twins.
  late_time = lambda label: {"batch_hash": x(label), "result": "rejected", "reason": "time"}
  r2("reply_r3_the_same_batch_hash_in_two_anchors", None, None, reply(anchors=[anchor("1", batches=[late_time("shared batch")]), anchor("2", batches=[counted("shared batch")])]), "ok")
  r2("reply_r3_unsettled_fork_with_no_counted_batch", None, None, reply(
      trail="rejected", anchors=[anchor("1", batches=[rejected("batch 1")]), anchor("2", batches=[rejected("batch 2")])], conflicts=[fork],
      counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 1}, streams=no_prefix), "ok")
  r2("reply_r3_author_removed_before_the_counted_anchor_has_no_prefix", None, None, reply(
      members=[{**m, "removed_seq": "2"} if m["node"] == addr["author_a"] else m for m in members],
      anchors=[anchor("1", batches=[late_time("batch 1")]), anchor("2")], streams=[{**s_, "verified_through": None} if s_["epoch"] == "a1a1a1a1a1a1a1a1" else s_ for s_ in streams],
      counts={"verified": 5, "unanchored": 5, "unavailable": 0, "disputed": 0}), "ok")
  r2("reply_r3_batch_hash_twice_in_one_anchor", "verified", "anchor 1 lists the hash once with counts and once with rejected",
     reply(anchors=[anchor("1", batches=[counted("twice"), {"batch_hash": x("twice"), "result": "rejected", "reason": "time"}]), anchor("2")]))
  r2("reply_r3_4097_batches_in_one_anchor", "verified", "anchor 1 lists 4097 batches (step 1a, before any item is read)",
     reply(anchors=[anchor("1", batches=[counted("many %d" % i) for i in range(4097)]), anchor("2")]))
  r2("reply_r3_verified_prefix_with_nothing_counted", "verified", "every batch rejected, counts.verified 0, one stream with verified_through 1 (worked rejection 5)",
     reply(anchors=[anchor("1", batches=[rejected("batch 1")]), anchor("2", batches=[rejected("batch 2")])], counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0},
           streams=[{**s_, "verified_through": 1} if s_["epoch"] == "a1a1a1a1a1a1a1a1" else s_ for s_ in streams]))
  r2("reply_r3_prefix_sum_above_counts_verified", "verified", "streams add up to 4 verified positions and counts.verified is 3 (step 4a a)",
     reply(counts={"verified": 3, "unanchored": 7, "unavailable": 0, "disputed": 0}))
  r2("reply_r3_prefix_through_an_unresolved_fork", "r2_fork_with_every_anchor_resolved_is_disputed", "the stream over the fork keeps verified_through 4 (worked rejection 6)",
     reply(trail="rejected", conflicts=[fork], counts={"verified": 7, "unanchored": 0, "unavailable": 0, "disputed": 1}))
  r2("reply_r3_canonical_with_no_counted_batch", "r3_unsettled_fork_with_no_counted_batch", "canonical set, every batch rejected (worked rejection 8)",
     reply(trail="partial", anchors=[anchor("1", batches=[rejected("batch 1")]), anchor("2", batches=[rejected("batch 2")])], conflicts=[{**fork, "canonical": x("fork a")}],
           counts={"verified": 0, "unanchored": 1, "unavailable": 0, "disputed": 0}, streams=no_prefix))
  r2("reply_r3_prefix_of_an_author_removed_before_the_counted_anchor", "r3_author_removed_before_the_counted_anchor_has_no_prefix", "verified_through 3 for the removed author (worked rejection 9)",
     reply(members=[{**m, "removed_seq": "2"} if m["node"] == addr["author_a"] else m for m in members],
           anchors=[anchor("1", batches=[late_time("batch 1")]), anchor("2")], streams=[{**s_, "verified_through": 3} if s_["epoch"] == "a1a1a1a1a1a1a1a1" else s_ for s_ in streams]))
  round3.extend(round2[-10:])  # the ten cases above come last in the file, after every older case, so no older case changes position
  del round2[-10:]
  return out
