"""Vector cases of the list reply and the detail reply of design 3.15 D (C-27, C-31 to C-33, C-35 f), written into
`fixtures/audit_v2_vectors.json` by `audit_v2_vectors_build.py` after every older case. Format layer only: the rows are inputs, never
derived from a store. Every rejection derives from an accepted case by one mutation and breaks one rule (C-9 spirit). The caller is
an argument, `caller_scope` (C-38 d): `"admin"` for the Super-Tenant Admin, `"reader"` for every other caller; a case takes it from the
first row of the accepted case it derives from (a page with no row is a reader's), and a rejection keeps that scope."""
import copy

MAX_U64 = str(2 ** 64 - 1)
EPOCH = "a1a1a1a1a1a1a1a1"


def list_detail_cases(*, hh, addr, member_id, round2):
  out = []
  x = lambda label: "0x" + hh(label).hex()

  def scope_of(value):
    first = value["entry"] if "entry" in value else (value["entries"][0] if value["entries"] else None)
    return "admin" if first is not None and first["author_node"] is not None else "reader"

  def case(name, op, value, expect="ok", base=None, mutation=None, scope=None):
    out.append({"name": name, "op": op, "context": "anchored", "args": {"value": value, "caller_scope": scope or scope_of(value)}, "expect": expect,
                **({"base": base, "mutation": mutation} if base else {})})

  def edit(value, change):
    value = copy.deepcopy(value)
    change(value)
    return value

  # ------------------------------------------------------------------------------------------------------- builders ---
  def row(i, admin=True, **kw):
    base = {"entry_hash": x("list row %d" % i), "entry_id": hh("list id %d" % i).hex()[:32], "kind": "entry",
            "author_member_id": member_id("author_a"), "author_node": addr["author_a"] if admin else None, "occurred_at": 1_780_000_000_000 + i,
            "tenant_id": "t-0001", "action": "tenant_updated", "object": {"kind": "tenant", "id": "t-0001"}, "outcome": "allowed", "type": "action",
            "actor": {"id": "AB12CD34", "role": "admin", "source": "navigator"}, "reason": None, "decision": False, "wallet_signed": False,
            "ref_entry_id": None, "state": "pending", "committer_member_id": None, "committer_node": None, "anchor_seq": None,
            "duplicate_request": False, "proof": "none"}
    return {**base, **kw}

  def recorded(i, admin=True, **kw):
    return row(i, admin, **{"state": "recorded", "committer_member_id": member_id("committer_c"),
                            "committer_node": addr["committer_c"] if admin else None, "proof": "batch", **kw})

  def anchored(i, admin=True, **kw):
    return recorded(i, admin, **{"state": "anchored", "anchor_seq": "2", "proof": "anchored", **kw})

  def proto(i, kind, admin=True, **kw):
    objects = {"stream_opened": {"kind": "stream", "id": EPOCH}, "conflict_observed": {"kind": "stream", "id": "b2b2b2b2b2b2b2b2"},
               "deployment_genesis": {"kind": "deployment", "id": "vector-ns"}}
    return row(i, admin, **{"kind": kind, "tenant_id": "", "action": kind, "object": objects[kind], "type": "event",
                            "actor": {"id": addr["author_a"] if admin else None, "role": "node", "source": "system"}, **kw})

  def lst(entries, **kw):
    cursor = entries[-1]["entry_hash"] if entries else None
    return {"schema": 3, "entries": entries, "next_cursor": cursor, "streams_incomplete": False, "anchoring": "configured",
            "finalized_block": "7000001", "duplicate_check": "complete", **kw}

  def detail(entry, **kw):
    base = {"schema": 3, "entry": entry, "epoch": EPOCH, "nseq": 2, "copies": 1, "request_id": "req-0001", "body_hash": x("detail body"),
            "actor_signature": None, "batch_hash": None, "anchor": None, "node_facts": None, "finalized_block": "7000001"}
    return {**base, **kw}

  recorded_detail = lambda i=2, admin=True, **kw: detail(recorded(i, admin), batch_hash=x("detail batch"), **kw)
  anchored_detail = lambda i=3, admin=True, **kw: detail(anchored(i, admin), batch_hash=x("detail batch"),
                                                         anchor={"seq": "2", "root": x("detail root"), "time_s": "1780000502"}, **kw)
  L, D = "parse_list_reply", "parse_detail_reply"
  page = [row(1), recorded(2), anchored(3)]

  # ------------------------------------------------------------------------------------------------ accepted lists ---
  case("list_empty", L, lst([]))
  case("list_full_page_with_cursor", L, lst(page))
  case("list_last_page_null_cursor", L, lst(page, next_cursor=None))
  case("list_admin_rows_with_node_fields", L, lst([
    row(1), recorded(2), row(3, actor={"id": addr["node_d"], "role": "node", "source": "system"}, object={"kind": "node", "id": addr["node_d"]})]))
  case("list_non_admin_null_node_fields_member_id_object", L, lst([
    row(1, False, actor={"id": None, "role": "node", "source": "system"}, object={"kind": "node", "id": member_id("node_d")}),
    recorded(2, False, object={"kind": "member", "id": member_id("node_d")}), anchored(3, False)]))
  case("list_state_pending", L, lst([row(1)]))
  case("list_state_recorded", L, lst([recorded(1)]))
  case("list_state_anchored", L, lst([anchored(1)]))
  case("list_state_unavailable", L, lst([row(1, state="unavailable")]))
  case("list_state_disputed", L, lst([row(1, state="disputed")]))
  case("list_state_anchored_proof_batch", L, lst([anchored(1, proof="batch")]))
  case("list_state_recorded_proof_none", L, lst([recorded(1, proof="none")]))
  case("list_duplicate_request_true", L, lst([row(1, duplicate_request=True)], duplicate_check="partial"))
  case("list_wallet_signed_row", L, lst([row(1, wallet_signed=True)]))
  case("list_failure_row", L, lst([row(1, type="failure", outcome="failed", reason="store_error", ref_entry_id=hh("list id 0").hex()[:32])]))
  case("list_event_row", L, lst([row(1, type="event", decision=True, reason="x")]))
  case("list_trail0_non_admin_row_empty_object_id", L, lst([
    row(1, False, author_member_id=None, object={"kind": "node", "id": ""}, actor={"id": None, "role": "node", "source": "system"})]))
  case("list_trail0_admin_row_without_member_id", L, lst([row(1, author_member_id=None, object={"kind": "node", "id": addr["node_d"]})]))
  case("list_protocol_rows_admin", L, lst([proto(1, "stream_opened"), proto(2, "conflict_observed"), proto(3, "deployment_genesis")]))
  case("list_protocol_rows_non_admin", L, lst([proto(1, "stream_opened", False), proto(2, "conflict_observed", False), proto(3, "deployment_genesis", False)]))
  case("list_anchoring_not_configured", L, lst([row(1), recorded(2)], anchoring="not_configured", finalized_block=None, duplicate_check="not_checked"))
  case("list_streams_incomplete", L, lst(page, streams_incomplete=True))
  case("list_u64_above_2_53", L, lst([anchored(1, anchor_seq="9007199254740993")], finalized_block=MAX_U64))
  case("list_no_finalized_block_yet", L, lst([row(1)], finalized_block=None))
  case("list_duplicate_check_not_checked_all_false", L, lst([row(1)], duplicate_check="not_checked"))

  # ------------------------------------------------------------------------------------------------ accepted details ---
  pending_detail = detail(row(1), node_facts={"node": addr["author_a"], "version": "2.10.900"})
  case("detail_pending_proof_none_admin_node_facts", D, pending_detail)
  case("detail_recorded_proof_batch", D, recorded_detail())
  case("detail_anchored_proof_anchored", D, anchored_detail())
  case("detail_anchored_proof_batch", D, detail(anchored(3, proof="batch"), batch_hash=x("detail batch"),
                                                 anchor={"seq": "2", "root": x("detail root"), "time_s": "1780000502"}))
  case("detail_non_admin_null_node_facts", D, anchored_detail(admin=False))
  case("detail_unavailable", D, detail(row(1, state="unavailable")))
  case("detail_disputed", D, detail(row(1, state="disputed")))
  case("detail_wallet_signed", D, detail(row(1, wallet_signed=True), actor_signature=x("wallet signature record")))
  case("detail_event_empty_request_id", D, detail(row(1, type="event"), request_id=""))
  case("detail_failure_parent_request_id", D, detail(row(1, type="failure", outcome="failed", ref_entry_id=hh("list id 0").hex()[:32])))
  case("detail_stream_opened", D, detail(proto(1, "stream_opened"), nseq=1, request_id="", node_facts={"prev_epoch": None, "prev_head_nseq": 0}))
  case("detail_conflict_observed_non_admin", D, detail(proto(1, "conflict_observed", False), request_id=""))
  case("detail_genesis", D, detail(proto(1, "deployment_genesis"), nseq=0, request_id=""))
  case("detail_copies_two", D, detail(row(1), copies=2))
  case("detail_u64_above_2_53", D, detail(anchored(3, anchor_seq="9007199254740993"), batch_hash=x("detail batch"),
                                           anchor={"seq": "9007199254740993", "root": x("detail root"), "time_s": MAX_U64}, finalized_block=MAX_U64))
  case("detail_no_finalized_block_yet", D, detail(row(1), finalized_block=None))

  # ------------------------------------------------------------------------------------------- rejected lists, rows ---
  base_list = lst(page)
  failure_page = lst([row(1, type="failure", outcome="failed", reason="store_error", ref_entry_id=hh("list id 0").hex()[:32])])
  not_configured = lst([row(1), recorded(2)], anchoring="not_configured", finalized_block=None, duplicate_check="not_checked")

  def bad(name, op, base_name, base_value, mutation, change, expect="field"):
    case(name, op, edit(base_value, change), expect, base=base_name, mutation=mutation, scope=scope_of(base_value))

  lbad_ = lambda name, mutation, change, expect="field": bad(name, L, "list_full_page_with_cursor", base_list, mutation, change, expect)
  lbad_("list_schema_2", "schema 2", lambda v: v.update(schema=2))
  lbad_("list_schema_text", 'schema "3"', lambda v: v.update(schema="3"))
  lbad_("list_unknown_key", "an extra key", lambda v: v.update(total=3))
  lbad_("list_missing_next_cursor", "next_cursor removed", lambda v: v.pop("next_cursor"))
  lbad_("list_entries_not_an_array", "entries an object", lambda v: v.update(entries={}))
  lbad_("list_next_cursor_not_the_last_row", "next_cursor names the first row", lambda v: v.update(next_cursor=v["entries"][0]["entry_hash"]))
  lbad_("list_next_cursor_unknown_hash", "next_cursor a hash of no row", lambda v: v.update(next_cursor=x("no such row")))
  bad("list_next_cursor_with_no_rows", L, "list_empty", lst([]), "next_cursor set with no row", lambda v: v.update(next_cursor=x("no such row")))
  lbad_("list_streams_incomplete_number", "streams_incomplete 0", lambda v: v.update(streams_incomplete=0))
  lbad_("list_anchoring_unknown", 'anchoring "on"', lambda v: v.update(anchoring="on"))
  lbad_("list_duplicate_check_unknown", 'duplicate_check "yes"', lambda v: v.update(duplicate_check="yes"))
  lbad_("list_finalized_block_number", "finalized_block as a number", lambda v: v.update(finalized_block=7000001))
  lbad_("list_finalized_block_leading_zero", 'finalized_block "07000001"', lambda v: v.update(finalized_block="07000001"))
  lbad_("list_finalized_block_above_u64", "finalized_block 2^64", lambda v: v.update(finalized_block=str(2 ** 64)), "range")
  bad("list_finalized_block_with_anchoring_not_configured", L, "list_anchoring_not_configured", not_configured, "finalized_block set with anchoring not_configured",
      lambda v: v.update(finalized_block="7000001"))
  lbad_("list_anchored_row_without_finalized_block", "finalized_block null with an anchored row", lambda v: v.update(finalized_block=None))
  lbad_("list_duplicate_request_with_check_not_checked", "a row with duplicate_request true, duplicate_check not_checked",
        lambda v: (v.update(duplicate_check="not_checked"), v["entries"][0].update(duplicate_request=True)))
  lbad_("list_row_hash_twice", "the second row repeats the first entry_hash", lambda v: v["entries"][1].update(entry_hash=v["entries"][0]["entry_hash"]), "order")
  lbad_("list_entry_id_twice_for_one_author", "the second row repeats the entry_id of the first", lambda v: v["entries"][1].update(entry_id=v["entries"][0]["entry_id"]))
  lbad_("list_rows_of_mixed_callers", "the second row has author_node null, the others do not",
        lambda v: v["entries"][1].update(author_node=None, committer_node=None))
  # a row: shape
  r = lambda name, mutation, change, expect="field", index=0: lbad_(name, mutation, lambda v: change(v["entries"][index]), expect)
  r("row_unknown_key", "an extra key", lambda e: e.update(seq=1))
  r("row_missing_wallet_signed", "wallet_signed removed", lambda e: e.pop("wallet_signed"))
  r("row_entry_hash_short", "entry_hash of 62 hex", lambda e: e.update(entry_hash=e["entry_hash"][:-2]))
  r("row_entry_hash_uppercase", "entry_hash in uppercase hex", lambda e: e.update(entry_hash="0x" + e["entry_hash"][2:].upper()))
  r("row_entry_id_with_0x", "entry_id with 0x", lambda e: e.update(entry_id="0x" + e["entry_id"][2:]))
  r("row_kind_unknown", 'kind "fork"', lambda e: e.update(kind="fork"))
  r("row_author_member_id_is_an_address", "author_member_id an address", lambda e: e.update(author_member_id=addr["author_a"]))
  r("row_author_node_is_a_member_id", "author_node a member id", lambda e: e.update(author_node=member_id("author_a")))
  r("row_occurred_at_text", "occurred_at as text", lambda e: e.update(occurred_at="1780000000001"))
  r("row_occurred_at_2_53", "occurred_at 2^53", lambda e: e.update(occurred_at=2 ** 53), "range")
  r("row_occurred_at_negative", "occurred_at -1", lambda e: e.update(occurred_at=-1), "range")
  r("row_tenant_id_null", "tenant_id null", lambda e: e.update(tenant_id=None))
  r("row_outcome_refused", 'outcome "refused" (V1 value)', lambda e: e.update(outcome="refused"))
  r("row_type_unknown", 'type "request"', lambda e: e.update(type="request"))
  r("row_object_unknown_key", "object with an extra key", lambda e: e["object"].update(name="x"))
  r("row_object_id_null", "object.id null", lambda e: e["object"].update(id=None))
  r("row_actor_unknown_key", "actor with an extra key", lambda e: e["actor"].update(name="x"))
  r("row_actor_id_number", "actor.id a number", lambda e: e["actor"].update(id=7))
  r("row_actor_role_null", "actor.role null", lambda e: e["actor"].update(role=None))
  r("row_reason_number", "reason 5", lambda e: e.update(reason=5))
  r("row_decision_null", "decision null", lambda e: e.update(decision=None))
  r("row_wallet_signed_null", "wallet_signed null", lambda e: e.update(wallet_signed=None))
  r("row_wallet_signed_number", "wallet_signed 1", lambda e: e.update(wallet_signed=1))
  bad("row_ref_entry_id_short", L, "list_failure_row", failure_page, "ref_entry_id of 16 hex", lambda v: v["entries"][0].update(ref_entry_id="ab" * 8))
  r("row_duplicate_request_null", "duplicate_request null", lambda e: e.update(duplicate_request=None))
  r("row_state_unknown", 'state "counted"', lambda e: e.update(state="counted"))
  r("row_proof_unknown", 'proof "enabled" (V1 value)', lambda e: e.update(proof="enabled"))
  r("row_committer_member_id_is_an_address", "committer_member_id an address", lambda e: e.update(committer_member_id=addr["committer_c"]), index=1)
  r("row_committer_node_is_a_hash", "committer_node a hash", lambda e: e.update(committer_node=x("node")), index=1)
  r("row_anchor_seq_number", "anchor_seq 2 as a number", lambda e: e.update(anchor_seq=2), index=2)
  r("row_anchor_seq_leading_zero", 'anchor_seq "02"', lambda e: e.update(anchor_seq="02"), index=2)
  r("row_anchor_seq_above_u64", "anchor_seq 2^64", lambda e: e.update(anchor_seq=str(2 ** 64)), "range", index=2)
  # a row: cross-field rules
  r("row_anchored_without_anchor_seq", "state anchored with anchor_seq null", lambda e: e.update(anchor_seq=None), index=2)
  r("row_recorded_with_anchor_seq", "state recorded with anchor_seq 2", lambda e: e.update(anchor_seq="2"), index=1)
  r("row_pending_with_committer_member_id", "state pending with a committer_member_id", lambda e: e.update(committer_member_id=member_id("committer_c")))
  r("row_unavailable_with_committer_node", "state unavailable with a committer_node", lambda e: e.update(state="unavailable", committer_node=addr["committer_c"]))
  r("row_disputed_with_committer_member_id", "state disputed with a committer_member_id", lambda e: e.update(state="disputed", committer_member_id=member_id("committer_c")))
  r("row_proof_anchored_with_state_recorded", "state recorded with proof anchored", lambda e: e.update(proof="anchored"), index=1)
  r("row_proof_anchored_with_state_pending", "state pending with proof anchored", lambda e: e.update(proof="anchored"))
  r("row_failure_without_ref_entry_id", "type failure with ref_entry_id null",
    lambda e: e.update(type="failure", outcome="failed", ref_entry_id=None))
  r("row_action_with_ref_entry_id", "type action with a ref_entry_id", lambda e: e.update(ref_entry_id=hh("list id 0").hex()[:32]))
  r("row_failure_with_outcome_allowed", "type failure, ref_entry_id set, outcome allowed", lambda e: e.update(type="failure", ref_entry_id=hh("list id 0").hex()[:32]))
  r("row_wallet_signed_on_an_event", "wallet_signed true with type event", lambda e: e.update(type="event", wallet_signed=True))
  r("row_wallet_signed_on_a_failure", "wallet_signed true with type failure",
    lambda e: e.update(type="failure", outcome="failed", ref_entry_id=hh("list id 0").hex()[:32], wallet_signed=True))
  r("row_wallet_signed_on_a_protocol_kind", "wallet_signed true with kind stream_opened",
    lambda e: e.update(kind="stream_opened", action="stream_opened", tenant_id="", type="event", object={"kind": "stream", "id": EPOCH}, wallet_signed=True,
                       actor={"id": addr["author_a"], "role": "node", "source": "system"}))
  # protocol kinds: the fixed values of C-32 c
  proto_page = lst([proto(1, "stream_opened"), proto(2, "conflict_observed"), proto(3, "deployment_genesis")])
  p = lambda name, mutation, change, index=0, expect="field": bad(name, L, "list_protocol_rows_admin", proto_page, mutation,
                                                                lambda v: change(v["entries"][index]), expect)
  p("proto_tenant_id_set", "tenant_id t-0001", lambda e: e.update(tenant_id="t-0001"))
  p("proto_action_other", 'action "tenant_updated"', lambda e: e.update(action="tenant_updated"))
  p("proto_outcome_denied", 'outcome "denied"', lambda e: e.update(outcome="denied"))
  p("proto_type_action", 'type "action"', lambda e: e.update(type="action"))
  p("proto_reason_set", 'reason "x"', lambda e: e.update(reason="x"))
  p("proto_decision_true", "decision true", lambda e: e.update(decision=True))
  p("proto_object_kind_other", 'object.kind "tenant"', lambda e: e["object"].update(kind="tenant"))
  p("proto_object_id_not_an_epoch", "object.id of a stream_opened row is not an epoch", lambda e: e["object"].update(id="vector-ns"))
  p("proto_conflict_object_id_not_an_epoch", "object.id of a conflict_observed row is not an epoch", lambda e: e["object"].update(id=addr["author_b"]), index=1)
  p("proto_actor_role_admin", 'actor.role "admin"', lambda e: e["actor"].update(role="admin"))
  p("proto_actor_source_navigator", 'actor.source "navigator"', lambda e: e["actor"].update(source="navigator"))
  p("proto_actor_id_other_than_author_node", "actor.id the address of another node", lambda e: e["actor"].update(id=addr["node_d"]))
  p("proto_actor_id_null_for_the_admin", "actor.id null with author_node set", lambda e: e["actor"].update(id=None))
  bad("proto_actor_id_set_for_a_non_admin", L, "list_protocol_rows_non_admin", lst([proto(1, "stream_opened", False)]),
      "actor.id set with author_node null", lambda v: v["entries"][0]["actor"].update(id="node-a"))
  # privacy (C-32)
  priv = lst([row(1, False, actor={"id": None, "role": "node", "source": "system"}, object={"kind": "node", "id": member_id("node_d")}), recorded(2, False)])
  q = lambda name, mutation, change, index=0, expect="field": bad(name, L, "list_non_admin_null_node_fields_member_id_object", priv, mutation,
                                                                lambda v: change(v["entries"][index]), expect)
  q("priv_node_actor_id_set_for_a_non_admin", "a node actor with an id, author_node null", lambda e: e["actor"].update(id="node-d"))
  q("priv_committer_node_set_for_a_non_admin", "committer_node set, author_node null", lambda e: e.update(committer_node=addr["committer_c"]), index=1)
  q("priv_node_object_id_is_an_address", "object.id the address of the node", lambda e: e["object"].update(id=addr["node_d"]))
  q("priv_node_object_id_is_text", "object.id of a node object is not a member id", lambda e: e["object"].update(id="node-d"))
  q("priv_node_object_id_empty_on_the_anchored_trail", 'object.id "" with an author_member_id', lambda e: e["object"].update(id=""))
  q("priv_member_object_id_with_no_author_member_id", "object.id a member id, author_member_id null",
    lambda e: e.update(author_member_id=None))
  q("priv_other_object_id_is_an_address", "a tenant object whose id is a node address", lambda e: e["object"].update(kind="tenant", id=addr["node_d"]))
  q("priv_other_actor_id_is_an_address", "actor.id of an admin actor holds a node address",
    lambda e: e["actor"].update(id=addr["author_a"], role="admin"), index=1)
  bad("priv_admin_node_actor_without_id", L, "list_admin_rows_with_node_fields", lst([row(1, actor={"id": addr["node_d"], "role": "node", "source": "system"})]),
      "a node actor with id null, author_node set", lambda v: v["entries"][0]["actor"].update(id=None))
  bad("priv_actor_id_null_for_a_user", L, "list_full_page_with_cursor", base_list, "actor.id null with role admin",
      lambda v: v["entries"][0]["actor"].update(id=None))

  # ------------------------------------------------------------------------------------------------ rejected details ---
  base_detail = recorded_detail()
  anchored_base = anchored_detail()
  db = lambda name, mutation, change, expect="field", base="detail_recorded_proof_batch", value=None: bad(
    name, D, base, value or base_detail, mutation, change, expect)
  da = lambda name, mutation, change, expect="field": db(name, mutation, change, expect, "detail_anchored_proof_anchored", anchored_base)
  db("detail_schema_2", "schema 2", lambda v: v.update(schema=2))
  db("detail_unknown_key", "an extra key", lambda v: v.update(note="x"))
  db("detail_missing_actor_signature", "actor_signature removed", lambda v: v.pop("actor_signature"))
  db("detail_entry_is_a_hash", "entry as a hash", lambda v: v.update(entry=v["entry"]["entry_hash"]))
  db("detail_entry_state_unknown", "entry.state counted", lambda v: v["entry"].update(state="counted"))
  db("detail_entry_missing_key", "entry.proof removed", lambda v: v["entry"].pop("proof"))
  db("detail_epoch_uppercase", "epoch in uppercase hex", lambda v: v.update(epoch="A1A1A1A1A1A1A1A1"))
  db("detail_nseq_text", 'nseq "2"', lambda v: v.update(nseq="2"))
  db("detail_nseq_above_12_digits", "nseq 10^12", lambda v: v.update(nseq=10 ** 12), "range")
  db("detail_nseq_negative", "nseq -1", lambda v: v.update(nseq=-1), "range")
  db("detail_copies_zero", "copies 0", lambda v: v.update(copies=0), "range")
  db("detail_copies_text", 'copies "1"', lambda v: v.update(copies="1"))
  db("detail_request_id_bad_character", "request_id with a space", lambda v: v.update(request_id="req 0001"))
  db("detail_request_id_129_characters", "request_id of 129 characters", lambda v: v.update(request_id="a" * 129))
  db("detail_request_id_null", "request_id null", lambda v: v.update(request_id=None))
  db("detail_request_id_empty_for_an_action", "request_id empty with type action", lambda v: v.update(request_id=""))
  db("detail_request_id_set_for_an_event", "request_id set with type event", lambda v: v["entry"].update(type="event"))
  db("detail_request_id_holds_a_node_address", "request_id the node address of the author", lambda v: v.update(request_id=addr["author_a"]))
  db("detail_request_id_embeds_a_node_address", "request_id with a node address inside", lambda v: v.update(request_id="req:" + addr["author_a"] + ":1"))
  db("detail_body_hash_null", "body_hash null", lambda v: v.update(body_hash=None))
  db("detail_actor_signature_with_sha256_prefix", "actor_signature as sha256:<hex> (the V1 form)",
     lambda v: v.update(actor_signature="sha256:" + "ab" * 32), value=detail(row(1, wallet_signed=True), actor_signature=x("wallet signature record")),
     base="detail_wallet_signed")
  db("detail_actor_signature_with_wallet_signed_false", "actor_signature set, entry.wallet_signed false", lambda v: v.update(actor_signature=x("record")))
  db("detail_actor_signature_null_with_wallet_signed_true", "actor_signature null, entry.wallet_signed true", lambda v: v["entry"].update(wallet_signed=True))
  db("detail_batch_hash_null_with_recorded", "batch_hash null with state recorded", lambda v: v.update(batch_hash=None))
  db("detail_batch_hash_with_pending", "batch_hash set with state pending",
     lambda v: v.update(batch_hash=x("detail batch")), base="detail_pending_proof_none_admin_node_facts", value=pending_detail)
  db("detail_batch_hash_not_a_hash", "batch_hash of 40 hex", lambda v: v.update(batch_hash="0x" + "ab" * 20))
  da("detail_anchor_null_with_anchored", "anchor null with state anchored", lambda v: v.update(anchor=None))
  db("detail_anchor_with_recorded", "anchor set with state recorded", lambda v: v.update(anchor={"seq": "2", "root": x("detail root"), "time_s": "1780000502"}))
  da("detail_anchor_seq_other_than_entry_anchor_seq", "anchor.seq 3 and entry.anchor_seq 2", lambda v: v["anchor"].update(seq="3"))
  da("detail_anchor_unknown_key", "anchor with a tx_hash", lambda v: v["anchor"].update(tx_hash=x("tx")))
  da("detail_anchor_missing_root", "anchor.root removed", lambda v: v["anchor"].pop("root"))
  da("detail_anchor_time_number", "anchor.time_s as a number", lambda v: v["anchor"].update(time_s=1780000502))
  da("detail_anchored_without_finalized_block", "finalized_block null with state anchored", lambda v: v.update(finalized_block=None))
  db("detail_finalized_block_number", "finalized_block as a number", lambda v: v.update(finalized_block=7000001))
  db("detail_node_facts_for_a_non_admin", "node_facts set, author_node null",
     lambda v: v.update(node_facts={"node": addr["author_a"]}), base="detail_non_admin_null_node_facts", value=anchored_detail(admin=False))
  db("detail_node_facts_an_array", "node_facts an array", lambda v: v.update(node_facts=[]))
  db("detail_node_facts_non_ascii_key", "node_facts with a key outside ASCII", lambda v: v.update(node_facts={"né": 1}), "encoding")
  db("detail_nseq_0_for_an_entry", "nseq 0 with kind entry", lambda v: v.update(nseq=0))
  db("detail_nseq_1_for_an_entry", "nseq 1 with kind entry", lambda v: v.update(nseq=1))
  opened_detail = detail(proto(1, "stream_opened"), nseq=1, request_id="", node_facts={"prev_epoch": None, "prev_head_nseq": 0})
  db("detail_stream_opened_at_nseq_2", "nseq 2 with kind stream_opened", lambda v: v.update(nseq=2), base="detail_stream_opened", value=opened_detail)
  db("detail_stream_opened_object_id_other_epoch", "entry.object.id another epoch", lambda v: v["entry"]["object"].update(id="b2b2b2b2b2b2b2b2"),
     base="detail_stream_opened", value=opened_detail)
  genesis_detail = detail(proto(1, "deployment_genesis"), nseq=0, request_id="")
  db("detail_genesis_at_nseq_1", "nseq 1 with kind deployment_genesis", lambda v: v.update(nseq=1), base="detail_genesis", value=genesis_detail)

  # ----------------------------------------------------------------------------- lane-0 round 2: C-37 (e), C-38, C-39 (appended) ---
  def r2(name, op, value, expect="ok", base=None, mutation=None, scope=None):
    round2.append({"name": name, "op": op, "context": "anchored", "args": {"value": value, "caller_scope": scope or scope_of(value)}, "expect": expect,
                   **({"base": base, "mutation": mutation} if base else {})})

  # accepted
  shared = hh("list id shared").hex()[:32]
  r2("list_r2_reader_two_trail0_rows_share_an_entry_id", L, lst([
      row(1, False, author_member_id=None, entry_id=shared), row(2, False, author_member_id=None, entry_id=shared)]))
  r2("list_r2_reader_recorded_with_no_anchoring_has_no_committer_id", L, lst(
      [row(1, False, state="recorded", proof="batch")], anchoring="not_configured", finalized_block=None))
  r2("list_r2_reader_actor_id_that_is_a_member_id_is_not_an_address", L, lst(
      [row(1, False, actor={"id": member_id("author_a"), "role": "admin", "source": "navigator"})]))
  r2("detail_r2_admin_conflict_observed_node_facts", D, detail(proto(1, "conflict_observed"), nseq=3, request_id="", node_facts={
      "author": addr["author_a"], "epoch": EPOCH, "nseq": 2, "observed": "two_entries", "entry_hash_a": x("fork a"), "entry_hash_b": x("fork b")}))
  r2("detail_r2_admin_conflict_observed_disappeared_node_facts", D, detail(proto(1, "conflict_observed"), nseq=3, request_id="", node_facts={
      "author": addr["author_a"], "epoch": EPOCH, "nseq": 2, "observed": "disappeared", "entry_hash_a": x("gone"), "entry_hash_b": None}))
  r2("detail_r2_admin_stream_opened_after_an_epoch", D, detail(proto(1, "stream_opened"), nseq=1, request_id="", node_facts={"prev_epoch": "b2b2b2b2b2b2b2b2", "prev_head_nseq": 7}))
  # the caller scope (C-38 d)
  r2("list_r2_admin_scope_with_reader_rows", L, lst([row(1, False), recorded(2, False)]), "field", "list_non_admin_null_node_fields_member_id_object",
     "the page of a reader read as the Super-Tenant Admin's: author_node null", "admin")
  r2("list_r2_reader_scope_with_admin_rows", L, lst(page), "field", "list_full_page_with_cursor", "the page of the admin read as a reader's: author_node set", "reader")
  r2("detail_r2_reader_scope_with_an_admin_entry", D, recorded_detail(), "field", "detail_recorded_proof_batch", "the admin's entry read as a reader's", "reader")
  r2("detail_r2_admin_scope_with_a_reader_entry", D, anchored_detail(admin=False), "field", "detail_non_admin_null_node_facts", "the reader's entry read as the admin's", "admin")
  r2("list_r2_admin_recorded_without_committer_node", L, lst([recorded(1, committer_node=None)]), "field", "list_state_recorded", "committer_node null with state recorded, for the admin")
  r2("list_r2_caller_scope_unknown", L, lst(page), "field", "list_full_page_with_cursor", 'caller_scope "root"', "root")
  # anchor_seq and committer id (C-37 e)
  r2("list_r2_anchor_seq_zero", L, lst([anchored(1, anchor_seq="0")]), "range", "list_state_anchored", 'anchor_seq "0": the registry starts at 1')
  r2("list_r2_anchored_without_committer_member_id", L, lst([anchored(1, committer_member_id=None)]), "field", "list_state_anchored", "state anchored with committer_member_id null")
  # C-46 (changed case: it expected `field`): a recorded row with a null committer id is a historical trail0 batch and is valid in both anchoring modes
  r2("list_r2_recorded_without_committer_member_id_on_a_configured_trail", L, lst([row(1, False, state="recorded", proof="batch")]))
  r2("detail_r2_anchor_seq_zero", D, detail(anchored(3, anchor_seq="0"), batch_hash=x("detail batch"), anchor={"seq": "0", "root": x("detail root"), "time_s": "1780000502"}),
     "range", "detail_anchored_proof_anchored", 'entry.anchor_seq and anchor.seq "0"')
  r2("detail_r2_anchor_seq_zero_in_the_anchor_only", D, detail(anchored(3, anchor_seq="2"), batch_hash=x("detail batch"), anchor={"seq": "0", "root": x("detail root"), "time_s": "1780000502"}),
     "range", "detail_anchored_proof_anchored", 'anchor.seq "0" and entry.anchor_seq "2"')
  # V1 envelopes handed to a parser (C-38 a)
  for label, envelope in (("edge_v1_error", {"success": False, "error": "not_found", "status_code": 404}),
                          ("edge_v1_success_wrapper", {"success": True, "status_code": 200, "data": lst(page)}),
                          ("navigator_error", {"status": "error", "error": "not_found"})):
    r2("list_r2_envelope_" + label, L, envelope, "field", "list_full_page_with_cursor", "an envelope, not the data of a success", "admin")
    r2("detail_r2_envelope_" + label, D, envelope, "field", "detail_recorded_proof_batch", "an envelope, not the data of a success", "admin")
  # node_facts by kind (C-38 b)
  facts_opened = {"prev_epoch": None, "prev_head_nseq": 0}
  opened_admin = detail(proto(1, "stream_opened"), nseq=1, request_id="", node_facts=facts_opened)
  r2("detail_r2_stream_opened_node_facts_missing_a_key", D, edit(opened_admin, lambda v: v["node_facts"].pop("prev_head_nseq")), "field", "detail_stream_opened", "prev_head_nseq removed")
  r2("detail_r2_stream_opened_node_facts_with_an_extra_key", D, edit(opened_admin, lambda v: v["node_facts"].update(node=addr["author_a"])), "field", "detail_stream_opened", "an extra key")
  r2("detail_r2_stream_opened_node_facts_null", D, edit(opened_admin, lambda v: v.update(node_facts=None)), "field", "detail_stream_opened", "node_facts null for the admin")
  conflict_admin = detail(proto(1, "conflict_observed"), nseq=3, request_id="", node_facts={
      "author": addr["author_a"], "epoch": EPOCH, "nseq": 2, "observed": "two_entries", "entry_hash_a": x("fork a"), "entry_hash_b": x("fork b")})
  r2("detail_r2_conflict_observed_node_facts_missing_a_key", D, edit(conflict_admin, lambda v: v["node_facts"].pop("entry_hash_b")), "field",
     "detail_r2_admin_conflict_observed_node_facts", "entry_hash_b removed")
  r2("detail_r2_conflict_observed_node_facts_of_the_wrong_kind", D, edit(conflict_admin, lambda v: v.update(node_facts=facts_opened)), "field",
     "detail_r2_admin_conflict_observed_node_facts", "the node_facts of a stream_opened entry")
  r2("detail_r2_genesis_node_facts_not_null", D, detail(proto(1, "deployment_genesis"), nseq=0, request_id="", node_facts={}), "field", "detail_genesis", "node_facts {} for the genesis entry")
  # one request_id rule (C-39)
  r2("detail_r2_request_id_set_for_a_protocol_kind", D, detail(proto(1, "stream_opened"), nseq=1, request_id="req-0001", node_facts=facts_opened), "field",
     "detail_stream_opened", "request_id set for a stream_opened entry")
  r2("detail_r2_request_id_holds_a_64_hex_id", D, edit(recorded_detail(), lambda v: v.update(request_id=member_id("author_a"))), "field", "detail_recorded_proof_batch",
     "request_id is a member id: 0x and 40 hex digits inside it")
  r2("detail_r2_request_id_with_an_uppercase_address", D, edit(recorded_detail(), lambda v: v.update(request_id="0X" + addr["author_a"][2:].upper())), "field",
     "detail_recorded_proof_batch", "request_id 0X and 40 hex digits in upper case")
  r2("priv_r2_reader_actor_id_with_a_prefix_before_an_address", L, lst([row(1, False, actor={"id": "acct-" + addr["author_a"], "role": "admin", "source": "navigator"})]), "field",
     "list_r2_reader_actor_id_that_is_a_member_id_is_not_an_address", "actor.id acct- then a node address")
  r2("priv_r2_reader_actor_id_with_an_address_and_a_suffix", L, lst([row(1, False, actor={"id": addr["author_a"] + ":1", "role": "admin", "source": "navigator"})]), "field",
     "list_r2_reader_actor_id_that_is_a_member_id_is_not_an_address", "actor.id a node address, a colon and 1")
  return out
