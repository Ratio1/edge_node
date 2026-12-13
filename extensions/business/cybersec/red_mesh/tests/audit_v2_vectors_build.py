"""Builds `fixtures/audit_v2_vectors.json`, the shared vectors of the Audit Trail v2 formats (design 3.15 C, Revision 8).

Run from the repository root with the signature and cipher libraries installed:

    python3 -m extensions.business.cybersec.red_mesh.tests.audit_v2_vectors_build [--check]

`--check` rebuilds in memory and fails when the committed file differs. Every key and secret below is TEST ONLY: it is
derived from a public label, so anyone can recompute it. Never use one outside a vector or a test.
"""
import copy
import hashlib
import json
import os
import re
import sys

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import (TAG_PREFIX, TrailContext, ZERO, ZERO_ADDR, canonical,
                                                                              tagged, to_text, trail_id_of)

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "audit_v2_vectors.json")
LABEL = b"redmesh audit-v2 TEST-ONLY vector "
REGISTRY = "0x" + "5e" * 20
OTHER_REGISTRY = "0x" + "5f" * 20


def h(label):
  return hashlib.sha256(LABEL + label.encode()).digest()


KEYS = {name: "0x" + h("key " + name).hex() for name in ("author_a", "author_b", "committer_c", "node_d", "outsider")}
ADDR = {name: k.address_of(key) for name, key in KEYS.items()}
SECRET = h("audit secret")
MKEY = k.member_key(SECRET)
CONTEXTS = {
  "anchored": TrailContext("vector-ns", "84532", REGISTRY),
  "unanchored": TrailContext("vector-ns", "0", ZERO_ADDR),
  "other_registry": TrailContext("vector-ns", "84532", OTHER_REGISTRY),
  "other_chain": TrailContext("vector-ns", "8453", REGISTRY),
  "other_namespace": TrailContext("other-ns", "84532", REGISTRY),
  "chain_without_registry": TrailContext("vector-ns", "84532", ZERO_ADDR),
}
A = CONTEXTS["anchored"]
CASES = []
COUPLED = {}  # rejections that break the rules of more than one stage on purpose (name to the stages): the first stage is the expected class
ROUND3 = []  # the cases of lane-0 round 3 (C-43 to C-48) that are made among the older ones: moved to the end of the file, so no older case changes position


def mid(name, ctx=A):
  return k.member_id(MKEY, ctx.trail, ADDR[name])


def case(name, op, ctx, args, expect="ok", base=None, mutation=None, result=None):
  CASES.append({"name": name, "op": op, "context": ctx, "args": args, "expect": expect,
                **({"base": base, "mutation": mutation} if base else {}), **({"result": result} if result else {})})


def hexb(raw):
  return raw.hex()


# ------------------------------------------------------------------------------------------------------------ entries ---

def header(author, epoch, nseq, prev, kind, n, ctx=A, member=True):
  return {"v": 2, "trail": ctx.trail, "author": ADDR[author], "author_member_id": mid(author, ctx) if member else None,
          "epoch": epoch, "nseq": nseq, "prev_hash": prev, "entry_id": h("entry id %s" % n).hex()[:32], "kind": kind,
          "occurred_at": 1_780_000_000_000 + n}


def legacy_payload_hash(salt, payload):
  """What `payload_hash` returned before the lane-0 review (finding 8): the salt text without its first two characters, so 31 bytes.
  The 448 older cases keep their bytes (the frozen V4 vectors); `payload_hash` itself has its own vector below, with all 32 bytes."""
  return to_text(tagged(TAG_PREFIX + "payload/2", bytes.fromhex(salt[2:]), canonical(payload)))


def general(n, request_id="req-%04d", detail_type="action", **extra):
  salt = h("salt %d" % n).hex()
  core = {"tenant_id": "t-0001", "action": "tenant_updated", "object_kind": "tenant", "outcome": "allowed"}
  detail = {"type": detail_type, "salt": salt, "actor": {"id": "AB12CD34", "role": "admin", "source": "navigator"},
            "object_id": "t-0001", "payload_hash": legacy_payload_hash(salt, {"name": "Acme", "limit": 5}),
            "request_id": request_id % n if "%" in request_id else request_id, **extra}
  return core, detail


def opened(n, prev_epoch=None, prev_head=0):
  core = dict(f._PROTOCOL_CORE["stream_opened"])
  return core, {"type": "event", "salt": h("salt %d" % n).hex(), "prev_epoch": prev_epoch, "prev_head_nseq": prev_head}


def genesis_body(n, ctx=A, nodes=("author_a", "author_b", "committer_c", "node_d"), occurred=None):
  anchored = ctx.registry != ZERO_ADDR
  core = dict(f._PROTOCOL_CORE["deployment_genesis"])
  members = [{"member_id": mid(x, ctx) if anchored else None, "node": ADDR[x]} for x in nodes]
  return core, {"type": "event", "salt": h("salt %d" % n).hex(), "genesis": {
    "format": 2, "evm_chain_id": ctx.evm_chain_id, "registry": ctx.registry, "contract_version": "2" if anchored else "",
    "deployment_id": ctx.ns, "tenant_id": "", "owner": "0x" + "0a" * 20 if anchored else ZERO_ADDR, "node_count": len(members),
    "members": members,
    "params": {"hash": "sha-256", "merkle": "rfc6962", "batch_cap": 4096, "term_ms": 1800000, "cadence_ms": 10000,
               "anchor_interval_ms": 300000, "takeover_ticks": 3, "drain_window": 25, "time_slack_ms": 300000, "finality": "finalized"},
    "versions": {"edge": "2.10.900", "navigator": "1.4.0"}, "created_at": occurred, "created_by": "AbC12345",
    "audit_kid": k.key_id(SECRET) if anchored else None, "member_kid": k.key_id(MKEY) if anchored else None}}


def resign(stored, who):
  """Recompute `body_hash` and `sig` of a plain stored entry after a mutation: a validly signed bad entry."""
  out = copy.deepcopy(stored)
  out["body_hash"] = f.body_hash(out["body"]["core"], out["body"]["detail"])
  out["sig"] = k.sign_digest(KEYS[who], f.entry_digest(out["header"], out["body_hash"]))
  return out


def resign_header(stored, who):
  out = copy.deepcopy(stored)
  out["sig"] = k.sign_digest(KEYS[who], f.entry_digest(out["header"], out["body_hash"]))
  return out


def build_plain(header_, core, detail, key):
  """An entry signed in its plain form, whatever its trail: the vector file holds clear entries of anchored trails as the negative
  cases of C-35 (b), and the production builder refuses to sign one (C-37 (c)). The bytes are those the old builder gave."""
  f.parse_header(header_)
  f.parse_body(header_, core, detail)
  body_hash = f.body_hash(core, detail)
  return {"header": header_, "body_hash": body_hash, "sig": k.sign_digest(key, f.entry_digest(header_, body_hash)), "body": {"core": core, "detail": detail}}


def make(who, epoch, nseq, prev, kind, n, body, ctx=A, member=True):
  hd = header(who, epoch, nseq, prev, kind, n, ctx, member)
  if kind == "deployment_genesis":
    body[1]["genesis"]["created_at"] = hd["occurred_at"]
  return build_plain(hd, body[0], body[1], KEYS[who])


def ehash(stored):
  return f.entry_hash(f.entry_digest(stored["header"], stored["body_hash"]))


EA, EB1, EB2, EB3 = "a1a1a1a1a1a1a1a1", "b1b1b1b1b1b1b1b1", "b2b2b2b2b2b2b2b2", "c3c3c3c3c3c3c3c3"
ENTRIES = {}
ENTRIES["genesis"] = make("author_a", EA, 0, ZERO, "deployment_genesis", 1, genesis_body(1))
ENTRIES["a_opened"] = make("author_a", EA, 1, ehash(ENTRIES["genesis"]), "stream_opened", 2, opened(2))
ENTRIES["a_action"] = make("author_a", EA, 2, ehash(ENTRIES["a_opened"]), "entry", 3, general(3))
ENTRIES["a_failure"] = make("author_a", EA, 3, ehash(ENTRIES["a_action"]), "entry", 4, (
  lambda c, d: ({**c, "outcome": "failed"}, {**d, "type": "failure", "request_id": ENTRIES["a_action"]["body"]["detail"]["request_id"],
                  "ref": {"author": ADDR["author_a"], "entry_id": ENTRIES["a_action"]["header"]["entry_id"]}, "reason": "store_error"}))(*general(4)))
ENTRIES["a_member_added"] = make("author_a", EA, 4, ehash(ENTRIES["a_failure"]), "entry", 5, (
  lambda c, d: ({"tenant_id": "", "action": "member_added", "object_kind": "member", "outcome": "allowed"},
                {**d, "type": "event", "request_id": "", "member": {"member_id": mid("node_d"), "node": ADDR["node_d"], "seq": "1"}}))(*general(5)))
ENTRIES["b_opened"] = make("author_b", EB1, 1, ZERO, "stream_opened", 6, opened(6))
ENTRIES["b_action"] = make("author_b", EB1, 2, ehash(ENTRIES["b_opened"]), "entry", 7, general(7))
ENTRIES["b_opened2"] = make("author_b", EB2, 1, ZERO, "stream_opened", 8, opened(8, EB1, 2))
# the same entry carried into a second epoch: one entry_id and one body_hash, a new header and so a new entry_hash
carried_header = {**ENTRIES["b_action"]["header"], "epoch": EB2, "nseq": 2, "prev_hash": ehash(ENTRIES["b_opened2"])}
ENTRIES["b_carried"] = build_plain(carried_header, ENTRIES["b_action"]["body"]["core"], ENTRIES["b_action"]["body"]["detail"], KEYS["author_b"])
ENTRIES["b_conflict"] = make("author_b", EB2, 3, ehash(ENTRIES["b_carried"]), "conflict_observed", 9, (
  {"tenant_id": "", "action": "conflict_observed", "object_kind": "stream", "outcome": "allowed"},
  {"type": "event", "salt": h("salt 9").hex(), "author": ADDR["author_a"], "epoch": EA, "nseq": 2, "observed": "disappeared",
   "entry_hash_a": ehash(ENTRIES["a_action"]), "entry_hash_b": None}))
U = CONTEXTS["unanchored"]
ENTRIES["pre_opened"] = make("author_b", EB3, 1, ZERO, "stream_opened", 10, opened(10), ctx=A, member=False)
ENTRIES["pre_opened"] = build_plain({**ENTRIES["pre_opened"]["header"], "trail": A.trail0}, *[ENTRIES["pre_opened"]["body"][x] for x in ("core", "detail")], KEYS["author_b"])
ENTRIES["pre_genesis"] = make("author_a", "d4d4d4d4d4d4d4d4", 0, ZERO, "deployment_genesis", 11, genesis_body(11, U), ctx=U, member=False)
GENESIS_HASH = ehash(ENTRIES["genesis"])


def sealed(name, nonce_label):
  return f.seal_entry(ENTRIES[name], SECRET, A.genesis, h(nonce_label).hex()[:24])


def entry_args(stored, **extra):
  return {"stored": stored, **extra}


SEALED_KINDS = {"genesis", "a_action", "a_failure", "a_member_added", "b_action", "b_carried"}
STORED = {name: (sealed(name, "nonce " + name) if name in SEALED_KINDS else e) for name, e in ENTRIES.items()}
SEC = {"audit_secret_hex": SECRET.hex(), "secret_configured": True, "member_key_hex": MKEY.hex()}

for name, e in ENTRIES.items():
  ctx = "unanchored" if name == "pre_genesis" else "anchored"
  extra = {} if name == "pre_genesis" else dict(SEC)
  if name == "pre_genesis":
    extra = {"secret_configured": False}
  if name == "pre_opened":
    extra = {"secret_configured": True, "member_key_hex": MKEY.hex()}
  case("entry_" + name, "verify_entry", ctx, {"stored": STORED[name], **extra}, result={"entry_hash": ehash(e), "body_hash": e["body_hash"]})
  if name in SEALED_KINDS:
    # C-35 (b), lane-0 review: anchoring needs an audit secret, so the plain form of an entry of an anchored trail is no longer accepted
    case("entry_%s_plain_form_no_secret" % name, "verify_entry", ctx, {"stored": e, "secret_configured": False}, "stored_form",
         base="entry_" + name, mutation="plain body, no secret, on an anchored trail (C-35 b)")
case("entry_encrypted_without_secret_header_only", "verify_entry", "anchored", {"stored": STORED["a_action"]},
     result={"entry_hash": ehash(ENTRIES["a_action"]), "body_hash": ENTRIES["a_action"]["body_hash"]})


def bad(name, base, mutation, op, ctx, args, expect):
  case(name, op, ctx, args, expect, base=base, mutation=mutation)


def entry_neg(name, base, mutation, stored, expect, ctx="anchored", drop=(), **extra):
  """A rejected `verify_entry`. `drop` names inputs of the base case left out because they would add a second violation."""
  args = {"stored": stored, **{**SEC, **extra}}
  bad(name, "entry_" + base, mutation, "verify_entry", ctx, {key: value for key, value in args.items() if key not in drop}, expect)


def mutated(base, fn, plain=True):
  out = copy.deepcopy(ENTRIES[base] if plain else STORED[base])
  fn(out)
  return out


def author_of(base):
  return next(x for x in ADDR if ADDR[x] == ENTRIES[base]["header"]["author"])


def forged_plain(base, fn, signed=True):
  """The plain base entry after `fn`. `signed`: signed again by its author, so only the rule the mutation breaks is broken.
  Not `signed`: the old `sig` and `body_hash` stay."""
  plain = copy.deepcopy(ENTRIES[base])
  fn(plain)
  return resign(plain, author_of(base)) if signed else plain


def forged(name, base, fn, signed=True):
  """`forged_plain` in the stored form of the base case (a sealed form is sealed again under the new digest, so the
  ciphertext still opens)."""
  plain = forged_plain(base, fn, signed)
  return f.seal_entry(plain, SECRET, A.genesis, h("nonce neg " + name).hex()[:24]) if base in SEALED_KINDS else plain


def ent_mut(name, base, mutation, fn, expect, signed=True, **extra):
  entry_neg(name, base, mutation, forged(name, base, fn, signed), expect, **extra)


def header_edit(**edits):
  return lambda o: o["header"].update(edits)


b_ = "a_action"
# field rules: the content is signed again, so the signature, the trail and the member id are all valid
ent_mut("entry_unknown_header_field", b_, "header.extra added, re-signed", header_edit(extra=1), "field")
ent_mut("entry_missing_header_field", b_, "header.kind removed, re-signed", lambda o: o["header"].pop("kind"), "field")
entry_neg("entry_unknown_top_field", b_, "stored.extra added", mutated(b_, lambda o: o.update(extra=1), False), "field")
ent_mut("entry_nseq_is_text", b_, "header.nseq as a string, re-signed", header_edit(nseq="2"), "field")
ent_mut("entry_nseq_above_12_digits", b_, "header.nseq 1000000000000, re-signed", header_edit(nseq=1_000_000_000_000), "range")
# a negative `occurred_at` has no canonical form: no digest and so no valid signature can exist; the digest step reports the range error
entry_neg("entry_occurred_at_negative", b_, "header.occurred_at -1 (no canonical form, so it cannot be signed)", mutated(b_, lambda o: o["header"].update(occurred_at=-1), False), "range")
ent_mut("entry_version_3", b_, "header.v 3, re-signed", header_edit(v=3), "field")
ent_mut("entry_version_as_text", b_, 'header.v "2", re-signed', header_edit(v="2"), "field")
ent_mut("entry_unknown_kind", b_, 'header.kind "other", re-signed', header_edit(kind="other"), "field")
ent_mut("entry_uppercase_hash", b_, "header.prev_hash uppercase hex, re-signed", lambda o: o["header"].update(prev_hash="0x" + o["header"]["prev_hash"][2:].upper()), "field")
ent_mut("entry_hash_without_0x", b_, "header.prev_hash without 0x, re-signed", lambda o: o["header"].update(prev_hash=o["header"]["prev_hash"][2:]), "field")
ent_mut("entry_short_entry_id", b_, "header.entry_id 31 characters, re-signed", lambda o: o["header"].update(entry_id=o["header"]["entry_id"][:31]), "field")
ent_mut("entry_non_genesis_at_position_0", "a_opened", "stream_opened at nseq 0 with prev_hash ZERO, re-signed", header_edit(nseq=0, prev_hash=ZERO), "field")
ent_mut("entry_position_1_not_stream_opened", b_, "kind entry at nseq 1, re-signed", header_edit(nseq=1), "field")
ent_mut("entry_genesis_at_position_5", "genesis", "genesis kind at nseq 5 with a prev_hash, re-signed", header_edit(nseq=5, prev_hash=ehash(ENTRIES["a_opened"])), "field")
ent_mut("entry_stream_opened_at_position_2", "a_opened", "stream_opened at nseq 2 (C-5), re-signed", header_edit(nseq=2, prev_hash=ehash(ENTRIES["a_opened"])), "field")
# signature negatives: the sig bytes change, nothing else
h_ = ENTRIES[b_]["sig"]
r_, s_, v_ = k.parse_sig(h_)
entry_neg("entry_high_s", b_, "s replaced by n - s, v flipped", mutated(b_, lambda o: o.update(sig=k.sig_text(r_, k.SECP256K1_N - s_, 55 - v_)), False), "signature")
entry_neg("entry_v_0", b_, "v byte 00", mutated(b_, lambda o: o.update(sig=h_[:-2] + "00"), False), "signature")
entry_neg("entry_v_1", b_, "v byte 01", mutated(b_, lambda o: o.update(sig=h_[:-2] + "01"), False), "signature")
entry_neg("entry_v_eip155", b_, "v byte 0x23 (35)", mutated(b_, lambda o: o.update(sig=h_[:-2] + "23"), False), "signature")
entry_neg("entry_sig_uppercase", b_, "sig hex uppercase", mutated(b_, lambda o: o.update(sig="0x" + h_[2:].upper()), False), "signature")
entry_neg("entry_sig_compact_64_bytes", b_, "EIP-2098 64-byte form", mutated(b_, lambda o: o.update(sig=h_[:130]), False), "signature")
entry_neg("entry_sig_no_prefix", b_, "sig without 0x", mutated(b_, lambda o: o.update(sig=h_[2:]), False), "signature")
entry_neg("entry_sig_zero_r", b_, "r = 0", mutated(b_, lambda o: o.update(sig="0x" + "00" * 32 + h_[66:]), False), "signature")
other = build_plain(ENTRIES[b_]["header"], ENTRIES[b_]["body"]["core"], ENTRIES[b_]["body"]["detail"], KEYS["outsider"])
entry_neg("entry_signed_by_another_key", b_, "signed by a key that is not header.author", mutated(b_, lambda o: o.update(sig=other["sig"]), False), "signature")
ent_mut("entry_header_changed_after_signing", b_, "entry_id changed, sig kept (a sealed body is sealed again under the new digest)", header_edit(entry_id="0" * 32), "signature", signed=False)
ent_mut("entry_member_id_changed_after_signing", b_, "author_member_id of another node, sig kept", header_edit(author_member_id=mid("node_d")), "signature", signed=False)
# trail binding: only the context changes. The member key and the audit secret are left out, because the member id and the
# body key depend on the trail and the namespace of the context and would be a second violation
entry_neg("entry_under_another_registry", b_, "verified against another registry", STORED[b_], "binding", ctx="other_registry", drop=("member_key_hex", "audit_secret_hex"))
entry_neg("entry_under_another_chain_id", b_, "verified against another chain id", STORED[b_], "binding", ctx="other_chain", drop=("member_key_hex", "audit_secret_hex"))
entry_neg("entry_under_another_namespace", b_, "verified against another namespace", STORED[b_], "binding", ctx="other_namespace", drop=("member_key_hex", "audit_secret_hex"))
# member id (part of the signature binding, C-9 step 2): the entry is signed again, so the signature is valid
ent_mut("entry_wrong_member_id_resigned", b_, "author_member_id of another node, re-signed by the author", header_edit(author_member_id=mid("node_d")), "binding")
ent_mut("entry_null_member_id_on_the_anchored_trail", b_, "author_member_id null while trail is not trail0, re-signed", header_edit(author_member_id=None), "field")  # C-37 (a): a null id off trail0 is field, not binding
entry_neg("entry_member_id_under_another_key", b_, "verified with another member key", STORED[b_], "binding", member_key_hex=h("other member key").hex())
# stored form
both = copy.deepcopy(STORED[b_]); both["body"] = ENTRIES[b_]["body"]
entry_neg("entry_body_and_enc_both", b_, "both body and enc", both, "stored_form", secret_configured=None)
entry_neg("entry_neither_body_nor_enc", b_, "neither body nor enc: a receipt is not a stored entry", {x: y for x, y in STORED[b_].items() if x != "enc"}, "stored_form", secret_configured=None)
entry_neg("entry_body_and_enc_with_other_enc", b_, "a stored entry with a body and the enc of another entry", {**both, "enc": STORED["a_failure"]["enc"]}, "stored_form", secret_configured=None)
entry_neg("entry_plain_body_with_secret_configured", b_, "kind entry stored as body while an audit secret is configured", ENTRIES[b_], "stored_form")
entry_neg("entry_genesis_plain_with_secret_configured", "genesis", "genesis stored as body while an audit secret is configured", ENTRIES["genesis"], "stored_form")
entry_neg("entry_stream_opened_encrypted", "a_opened", "stream_opened stored as enc", f.seal_entry(ENTRIES["a_opened"], SECRET, A.genesis, h("n3").hex()[:24]), "stored_form")
entry_neg("entry_enc_while_no_secret_is_configured", b_, "enc form while no audit secret is configured", STORED[b_], "stored_form", secret_configured=False)
# body
ent_mut("entry_body_changed_after_signing", b_, "body.detail.object_id changed, body_hash and sig kept", lambda o: o["body"]["detail"].update(object_id="t-9999"), "stored_copy_corrupt", signed=False)
ct = bytearray(__import__("base64").b64decode(STORED[b_]["enc"]["ct"])); ct[0] ^= 1
entry_neg("entry_ciphertext_bit_flipped", b_, "one ciphertext bit flipped", mutated(b_, lambda o: o["enc"].update(ct=__import__("base64").b64encode(bytes(ct)).decode()), False), "stored_copy_corrupt")
entry_neg("entry_wrong_audit_secret", b_, "decrypted with another audit secret", STORED[b_], "stored_copy_corrupt", audit_secret_hex=h("wrong secret").hex())
entry_neg("entry_ciphertext_moved_to_another_position", b_, "enc of another entry (other digest as associated data)",
          {**{x: STORED[b_][x] for x in ("header", "body_hash", "sig")}, "enc": STORED["a_failure"]["enc"]}, "stored_copy_corrupt")
entry_neg("entry_nonce_uppercase", b_, "enc.nonce uppercase", mutated(b_, lambda o: o["enc"].update(nonce=o["enc"]["nonce"].upper()), False), "field")
entry_neg("entry_ct_not_base64", b_, "enc.ct with a line break", mutated(b_, lambda o: o["enc"].update(ct=o["enc"]["ct"][:8] + "\n" + o["enc"]["ct"][8:]), False), "field")

# body rules: signed again
body_neg = ent_mut
body_neg("entry_unknown_detail_field", b_, "detail.extra added, re-signed", lambda o: o["body"]["detail"].update(extra="x"), "field")
body_neg("entry_unknown_core_field", b_, "core.extra added, re-signed", lambda o: o["body"]["core"].update(extra="x"), "field")
body_neg("entry_unknown_actor_field", b_, "detail.actor.extra added (C-2: only detail.node is free-form), re-signed", lambda o: o["body"]["detail"]["actor"].update(extra="x"), "field")
body_neg("entry_node_not_an_object", b_, 'detail.node "x" (C-2: an object), re-signed', lambda o: o["body"]["detail"].update(node="x"), "field")
body_neg("entry_bad_outcome", b_, 'core.outcome "maybe", re-signed', lambda o: o["body"]["core"].update(outcome="maybe"), "field")
body_neg("entry_salt_uppercase", b_, "detail.salt uppercase, re-signed", lambda o: o["body"]["detail"].update(salt=o["body"]["detail"]["salt"].upper()), "field")
body_neg("entry_action_with_empty_request_id", b_, 'request_id "" with type action, re-signed', lambda o: o["body"]["detail"].update(request_id=""), "field")
body_neg("entry_request_id_with_space", b_, 'request_id "a b", re-signed', lambda o: o["body"]["detail"].update(request_id="a b"), "field")
body_neg("entry_request_id_129_characters", b_, "request_id of 129 characters, re-signed", lambda o: o["body"]["detail"].update(request_id="a" * 129), "field")
body_neg("entry_action_with_ref", b_, "type action with a ref, re-signed", lambda o: o["body"]["detail"].update(ref={"author": ADDR["author_a"], "entry_id": "0" * 32}), "field")
body_neg("entry_failure_without_ref", "a_failure", "ref removed from a failure, re-signed", lambda o: o["body"]["detail"].pop("ref"), "field")
body_neg("entry_failure_with_outcome_allowed", "a_failure", "failure with outcome allowed, re-signed", lambda o: o["body"]["core"].update(outcome="allowed"), "field")
body_neg("entry_member_on_another_action", "a_member_added", "detail.member on action tenant_updated (C-3), re-signed", lambda o: o["body"]["core"].update(action="tenant_updated"), "field")
body_neg("entry_member_added_without_member", "a_member_added", "detail.member removed from a member_added entry (C-3), re-signed", lambda o: o["body"]["detail"].pop("member"), "field")
body_neg("entry_member_node_not_an_address", "a_member_added", "detail.member.node in upper case, re-signed", lambda o: o["body"]["detail"]["member"].update(node=ADDR["node_d"].upper().replace("0X", "0x")), "field")
_unknown_node = lambda o: o["body"]["detail"]["member"].update(node=None)  # an id with no known address (member_unresolved): node is null, never absent
case("entry_a_member_added_node_unknown", "verify_entry", "anchored", {"stored": forged("node unknown", "a_member_added", _unknown_node), **SEC},
     result={"entry_hash": ehash(forged_plain("a_member_added", _unknown_node)), "body_hash": forged_plain("a_member_added", _unknown_node)["body_hash"]})
body_neg("entry_member_node_absent", "a_member_added", "detail.member.node removed, re-signed", lambda o: o["body"]["detail"]["member"].pop("node"), "field")
body_neg("entry_member_seq_as_number", "a_member_added", "detail.member.seq as an integer, re-signed", lambda o: o["body"]["detail"]["member"].update(seq=1), "field")
body_neg("entry_member_seq_above_u64", "a_member_added", "detail.member.seq 2^64 as text, re-signed", lambda o: o["body"]["detail"]["member"].update(seq=str(2 ** 64)), "range")
body_neg("entry_member_seq_leading_zero", "a_member_added", 'detail.member.seq "01", re-signed', lambda o: o["body"]["detail"]["member"].update(seq="01"), "field")
body_neg("entry_stream_opened_with_other_core", "a_opened", "core.action changed, re-signed", lambda o: o["body"]["core"].update(action="x"), "field")
body_neg("entry_conflict_disappeared_with_second_hash", "b_conflict", "entry_hash_b set for disappeared, re-signed", lambda o: o["body"]["detail"].update(entry_hash_b=ZERO), "field")
body_neg("entry_conflict_two_entries_without_second_hash", "b_conflict", "observed two_entries with entry_hash_b null, re-signed", lambda o: o["body"]["detail"].update(observed="two_entries"), "field")
# C-2: `detail.node` is free-form, any canonical object is accepted whatever keys it has
_free = lambda o: o["body"]["detail"].update(node={"zz": [1, {"k": None}], "any": True, "nested": {"a": "b"}})
_free_plain = forged_plain(b_, _free)
case("entry_detail_node_free_form", "verify_entry", "anchored", {"stored": forged("entry_detail_node_free_form", b_, _free), **SEC},
     result={"entry_hash": ehash(_free_plain), "body_hash": _free_plain["body_hash"]})
# C-4: the format layer checks only the shape of `ref`; `ref.author == header.author` is the request scan's rule
_other_ref = forged_plain("a_failure", lambda o: o["body"]["detail"]["ref"].update(author=ADDR["author_b"]))
case("entry_failure_ref_to_another_author", "verify_entry", "anchored", {"stored": forged("entry_failure_ref_to_another_author", "a_failure", lambda o: o["body"]["detail"]["ref"].update(author=ADDR["author_b"])), **SEC},
     result={"entry_hash": ehash(_other_ref), "body_hash": _other_ref["body_hash"]})
# genesis entry
G = lambda fn: (lambda o: fn(o["body"]["detail"]["genesis"]))
gen_neg = lambda name, mutation, fn, expect: ent_mut(name, "genesis", mutation, G(fn), expect)
gen_neg("genesis_format_3", "genesis.format 3, re-signed", lambda g: g.update(format=3), "field")
gen_neg("genesis_unknown_field", "genesis.extra, re-signed", lambda g: g.update(extra=1), "field")
gen_neg("genesis_node_count_mismatch", "node_count 3 for 4 members, re-signed", lambda g: g.update(node_count=3), "field")
gen_neg("genesis_other_deployment_id", "deployment_id changed, re-signed", lambda g: g.update(deployment_id="other-ns"), "binding")
gen_neg("genesis_other_registry", "registry changed, re-signed", lambda g: g.update(registry=OTHER_REGISTRY), "binding")
gen_neg("genesis_chain_id_as_number", "evm_chain_id 84532 as an integer, re-signed", lambda g: g.update(evm_chain_id=84532), "field")
gen_neg("genesis_null_member_id_with_anchoring", "members[0].member_id null, re-signed", lambda g: g["members"][0].update(member_id=None), "field")
gen_neg("genesis_member_id_of_another_node", "members[0].member_id of another node, re-signed", lambda g: g["members"][0].update(member_id=mid("outsider")), "binding")
gen_neg("genesis_unknown_param", "params.extra, re-signed", lambda g: g["params"].update(extra=1), "field")
gen_neg("genesis_batch_cap_4097", "params.batch_cap 4097, re-signed", lambda g: g["params"].update(batch_cap=4097), "field")
gen_neg("genesis_created_by_with_username", 'created_by "alice@example", re-signed', lambda g: g.update(created_by="alice@example"), "field")
gen_neg("genesis_contract_version_blank", 'contract_version "" with a registry, re-signed', lambda g: g.update(contract_version=""), "field")
gen_neg("genesis_created_at_differs", "created_at != header.occurred_at, re-signed", lambda g: g.update(created_at=g["created_at"] + 1), "field")
gen_neg("genesis_member_kid_null", "member_kid null with anchoring, re-signed", lambda g: g.update(member_kid=None), "field")
gen_neg("genesis_params_hash_sha1", 'params.hash "sha-1", re-signed', lambda g: g["params"].update(hash="sha-1"), "field")
gen_neg("genesis_params_merkle_other", 'params.merkle "rfc9162", re-signed', lambda g: g["params"].update(merkle="rfc9162"), "field")
gen_neg("genesis_params_finality_latest", 'params.finality "latest", re-signed', lambda g: g["params"].update(finality="latest"), "field")
# evm_chain_id "84532" with a ZERO_ADDR registry, in the context whose trail is exactly that pair: the trail reproduces and the signature is valid
CW = CONTEXTS["chain_without_registry"]
_gh = header("author_a", "d5d5d5d5d5d5d5d5", 0, ZERO, "deployment_genesis", 12, CW)
_gc, _gd = genesis_body(12, CW, occurred=_gh["occurred_at"])
_g = resign({"header": _gh, "body_hash": ZERO, "sig": ZERO, "body": {"core": _gc, "detail": _gd}}, "author_a")
_gs = f.seal_entry(_g, SECRET, CW.genesis, h("nonce chain without registry").hex()[:24])  # sealed: the plain form of this trail is stored_form (C-35 b)
case("genesis_chain_id_without_registry", "verify_entry", "chain_without_registry", {"stored": _gs, "audit_secret_hex": SECRET.hex(), "secret_configured": True}, "field",
     base="entry_pre_genesis", mutation='evm_chain_id "84532" with a ZERO_ADDR registry, in the context whose trail is that pair, re-signed, sealed')
PRE_SEALED = f.seal_entry(ENTRIES["pre_genesis"], SECRET, U.genesis, h("nonce pre").hex()[:24])
case("entry_pre_genesis_sealed", "verify_entry", "unanchored", {"stored": PRE_SEALED},
     result={"entry_hash": ehash(ENTRIES["pre_genesis"]), "body_hash": ENTRIES["pre_genesis"]["body_hash"]})
case("entry_sealed_trail0_genesis_under_the_anchored_trail", "verify_entry", "anchored", {"stored": PRE_SEALED}, "binding", base="entry_pre_genesis_sealed",
     mutation="header-only check of a trail0 genesis against the anchored trail")
case("entry_pre_genesis_on_the_unanchored_trail_not_under_the_anchored_one", "verify_entry", "anchored", {"stored": ENTRIES["pre_genesis"], "secret_configured": False},
     "binding", base="entry_pre_genesis", mutation="a trail0 genesis verified against the anchored trail")

# ------------------------------------------------------------------------------------------------------------ batches ---

LEAF = lambda name: (ehash(ENTRIES[name]), ENTRIES[name]["sig"])
E_BY = lambda who, ep, names: (ADDR[who], ep, names)


def rng(who, epoch, names_by_pos):
  positions = sorted(names_by_pos)
  return {"author": ADDR[who], "epoch": epoch, "seq_from": positions[0], "seq_to": positions[-1],
          "head_entry_hash": ehash(ENTRIES[names_by_pos[positions[-1]]])}


STREAMS = [(("author_a", EA), {0: "genesis", 1: "a_opened", 2: "a_action", 3: "a_failure", 4: "a_member_added"}),
           (("author_b", EB1), {1: "b_opened", 2: "b_action"}), (("author_b", EB2), {1: "b_opened2", 2: "b_carried", 3: "b_conflict"})]
STREAMS.sort(key=lambda s: (ADDR[s[0][0]], s[0][1]))
RANGES1 = [rng(w, e, names) for (w, e), names in STREAMS]
LEAVES1 = [LEAF(names[p]) for _, names in STREAMS for p in sorted(names)]
BATCH1 = f.build_batch(trail=A.trail, committer=ADDR["committer_c"], committer_member_id=mid("committer_c"), epoch="c0c0c0c0c0c0c0c0",
                       bseq=1, prev_own=ZERO, ranges=RANGES1, leaves=LEAVES1, cut_at=1_780_000_100_000, private_key=KEYS["committer_c"])
BH = lambda b: f.batch_hash(f.batch_digest(b["core"]))
RANGES2 = [rng("author_b", EB3, {1: "pre_opened"})]
BATCH2 = f.build_batch(trail=A.trail, committer=ADDR["committer_c"], committer_member_id=mid("committer_c"), epoch="c0c0c0c0c0c0c0c0",
                       bseq=2, prev_own=BH(BATCH1), ranges=RANGES2, leaves=[LEAF("pre_opened")], cut_at=1_780_000_200_000, private_key=KEYS["committer_c"])
RANGES3 = [rng("author_b", EB2, {2: "b_carried", 3: "b_conflict"})]
BATCH3 = f.build_batch(trail=A.trail, committer=ADDR["node_d"], committer_member_id=mid("node_d"), epoch="d0d0d0d0d0d0d0d0",
                       bseq=1, prev_own=ZERO, ranges=RANGES3, leaves=[LEAF("b_carried"), LEAF("b_conflict")], cut_at=1_780_000_300_000, private_key=KEYS["node_d"])
BATCHES = {"batch1": BATCH1, "batch2_single_leaf": BATCH2, "batch3": BATCH3}
for name, b in BATCHES.items():
  leaves = {"batch1": LEAVES1, "batch2_single_leaf": [LEAF("pre_opened")], "batch3": [LEAF("b_carried"), LEAF("b_conflict")]}[name]
  case("batch_" + name, "verify_batch", "anchored", {"stored": b, "member_key_hex": MKEY.hex(), "leaves": leaves},
       result={"batch_hash": BH(b), "merkle_root": b["core"]["merkle_root"], "tree_size": b["core"]["tree_size"]})
case("batch_batch1_without_leaves", "verify_batch", "anchored", {"stored": BATCH1},
     result={"batch_hash": BH(BATCH1), "merkle_root": BATCH1["core"]["merkle_root"], "tree_size": BATCH1["core"]["tree_size"]})


def batch_neg(name, mutation, stored, expect, ctx="anchored", drop=(), **extra):
  """A rejected `verify_batch`. `drop` names inputs of the base case left out because they would add a second violation."""
  args = {"stored": stored, "leaves": LEAVES1, **extra}
  bad("batch_" + name, "batch_batch1", mutation, "verify_batch", ctx, {key: value for key, value in args.items() if key not in drop}, expect)


def rebatch(fn, who="committer_c", ranges=None):
  """BATCH1 after `fn(core, ranges)`, `ranges_hash` recomputed and signed again: only the rule `fn` breaks is broken."""
  core = copy.deepcopy(BATCH1["core"]); rs = copy.deepcopy(ranges if ranges is not None else RANGES1)
  fn(core, rs)
  core["ranges_hash"] = f.ranges_hash(rs)
  return f.sign_batch(core, rs, KEYS[who])


ROOT_OF = lambda leaves: to_text(f.audit_merkle.root([f.leaf(*pair) for pair in leaves]))
# core field rules (re-signed)
batch_neg("unknown_core_field", "core.extra added, re-signed", rebatch(lambda c, r: c.update(extra=1)), "field")
batch_neg("tree_size_text", 'core.tree_size "10", re-signed', rebatch(lambda c, r: c.update(tree_size="10")), "field")
batch_neg("bseq_0", "core.bseq 0 with a non-zero prev_own, re-signed", rebatch(lambda c, r: c.update(bseq=0, prev_own=BH(BATCH2))), "range")
batch_neg("prev_own_not_zero_at_bseq_1", "core.prev_own set at bseq 1, re-signed", rebatch(lambda c, r: c.update(prev_own=BH(BATCH2))), "field")
# signature binding
batch_neg("core_changed_after_signing", "cut_at changed, sig kept", {**BATCH1, "core": {**BATCH1["core"], "cut_at": 1}}, "signature")
batch_neg("high_s", "s replaced by n - s, v flipped", {**BATCH1, "sig": k.sig_text(*(lambda r, s, v: (r, k.SECP256K1_N - s, 55 - v))(*k.parse_sig(BATCH1["sig"])))}, "signature")
batch_neg("signed_by_another_key", "signed by the outsider", f.sign_batch(BATCH1["core"], RANGES1, KEYS["outsider"]), "signature")
batch_neg("another_registry", "verified against another registry", BATCH1, "binding", ctx="other_registry")
batch_neg("another_chain_id", "verified against another chain id", BATCH1, "binding", ctx="other_chain")
batch_neg("committer_member_id_of_another_node", "committer_member_id of node_d, re-signed", rebatch(lambda c, r: c.update(committer_member_id=mid("node_d"))), "binding", member_key_hex=MKEY.hex())
batch_neg("null_member_id_on_the_anchored_trail", "committer_member_id null, re-signed", rebatch(lambda c, r: c.update(committer_member_id=None)), "field")  # C-37 (a)
# ranges: the leaves are left out of the rules 1 to 3 negatives, they would only add a second violation
tampered_ranges = copy.deepcopy(RANGES1); tampered_ranges[0]["head_entry_hash"] = ZERO
batch_neg("ranges_do_not_match_ranges_hash", "a head_entry_hash altered in ranges, core and sig kept", {**BATCH1, "ranges": tampered_ranges}, "ranges_bytes")
batch_neg("ranges_empty", "ranges [] and tree_size 0, re-signed", rebatch(lambda c, r: (r.clear(), c.update(tree_size=0))), "ranges_invalid", drop=("leaves",))
batch_neg("ranges_unsorted", "first two ranges swapped, re-signed", rebatch(lambda c, r: r.reverse()), "ranges_invalid", drop=("leaves",))
batch_neg("ranges_overlap", "a second range of the first stream overlaps the first, tree_size adjusted, re-signed", rebatch(
  lambda c, r: (r.insert(1, {**r[0], "seq_from": 3, "seq_to": 6}), c.update(tree_size=c["tree_size"] + 4))), "ranges_invalid", drop=("leaves",))
batch_neg("ranges_touch", "the first range split in two touching ranges, same size, re-signed", rebatch(
  lambda c, r: r.__setitem__(0, {**r[0], "seq_to": r[0]["seq_from"]}) or r.insert(1, {**r[0], "seq_from": r[0]["seq_from"] + 1, "seq_to": RANGES1[0]["seq_to"]})), "ranges_invalid", drop=("leaves",))
batch_neg("tree_size_one_too_many", "tree_size + 1, re-signed", rebatch(lambda c, r: c.update(tree_size=c["tree_size"] + 1)), "ranges_invalid", drop=("leaves",))
batch_neg("tree_size_zero", "tree_size 0, re-signed", rebatch(lambda c, r: c.update(tree_size=0)), "ranges_invalid", drop=("leaves",))
big = [{"author": ADDR["author_a"], "epoch": EA, "seq_from": 1, "seq_to": 4097, "head_entry_hash": ZERO}]
bad("batch_4097_leaves", "batch_batch1", "one range of 4097 positions, tree_size 4097, re-signed", "verify_batch", "anchored",
    {"stored": rebatch(lambda c, r: c.update(tree_size=4097), ranges=big)}, "ranges_invalid")
batch_neg("seq_from_after_seq_to", "the first range empty (seq_from = seq_to + 1), tree_size adjusted, re-signed", rebatch(
  lambda c, r: c.update(tree_size=c["tree_size"] - (r[0]["seq_to"] - r[0]["seq_from"] + 1)) or r[0].update(seq_from=r[0]["seq_to"] + 1)), "ranges_invalid", drop=("leaves",))
# leaves: the core is signed over the leaves that are given, so only the leaf rule is broken
DUP = LEAVES1[:-1] + [LEAVES1[0]]
batch_neg("duplicate_entry_hash_in_leaves", "the first leaf repeated in place of the last, merkle_root over them, re-signed", rebatch(lambda c, r: c.update(merkle_root=ROOT_OF(DUP))), "ranges_invalid", leaves=DUP)
batch_neg("leaves_do_not_reproduce_root", "the last leaf's sig replaced", BATCH1, "merkle", leaves=LEAVES1[:-1] + [(LEAVES1[-1][0], ENTRIES["b_action"]["sig"])])
batch_neg("leaves_fewer_than_tree_size", "one leaf missing, merkle_root over the rest, re-signed", rebatch(lambda c, r: c.update(merkle_root=ROOT_OF(LEAVES1[:-1]))), "ranges_invalid", leaves=LEAVES1[:-1])

# C-6: the format layer accepts `seq_from` 0 in any range (it cannot know the stream); a reader that knows the stream applies the rule
_zero_from = rebatch(lambda c, r: (next(x for x in r if x["epoch"] == EB1).update(seq_from=0), c.update(tree_size=c["tree_size"] + 1)))
case("batch_seq_from_0_in_a_stream_without_genesis", "verify_batch", "anchored", {"stored": _zero_from},
     result={"batch_hash": BH(_zero_from), "merkle_root": _zero_from["core"]["merkle_root"], "tree_size": _zero_from["core"]["tree_size"]})

# -------------------------------------------------------------------------------------------------------- anchor records ---

PAIRS3 = [(BH(b), b["sig"]) for b in (BATCH1, BATCH2, BATCH3)]
BATCH_SIGS3 = dict(PAIRS3)
REC1 = f.build_anchor_record(trail=A.trail, seq="1", committer=mid("committer_c"), batches=PAIRS3, private_key=KEYS["committer_c"])
REC2 = f.build_anchor_record(trail=A.trail, seq="2", committer=mid("node_d"), batches=[(BH(BATCH3), BATCH3["sig"])], private_key=KEYS["node_d"])
RECORDS = {"record_three_batches": REC1, "record_single_batch": REC2}
ROOT = lambda r: f.anchor_root(f.anchor_digest(r["core"]), r["sig"])
case("anchor_three_batches", "verify_anchor", "anchored", {"stored": REC1, "member_key_hex": MKEY.hex(), "batch_sigs": BATCH_SIGS3, "chain_seq": "1", "chain_root": ROOT(REC1)},
     result={"root": ROOT(REC1), "batches_root": REC1["core"]["batches_root"]})
case("anchor_single_batch", "verify_anchor", "anchored", {"stored": REC2, "member_key_hex": MKEY.hex(), "batch_sigs": {BH(BATCH3): BATCH3["sig"]}, "chain_seq": "2", "chain_root": ROOT(REC2)},
     result={"root": ROOT(REC2), "batches_root": REC2["core"]["batches_root"]})
# C-7: a listed batch whose sig the verifier does not hold is missing bytes, never a rejection
case("anchor_a_batch_sig_not_held", "verify_anchor", "anchored", {"stored": REC1, "member_key_hex": MKEY.hex(), "batch_sigs": {x: y for x, y in BATCH_SIGS3.items() if x != BH(BATCH3)},
                                                                    "chain_seq": "1", "chain_root": ROOT(REC1)}, result={"root": ROOT(REC1), "batches_root": None})  # C-45 (e), changed case: it was the signed root; a root that was not reproduced is null
case("anchor_r3_batches_listed_and_no_batch_sigs_given", "verify_anchor", "anchored", {"stored": REC1, "member_key_hex": MKEY.hex(), "chain_seq": "1", "chain_root": ROOT(REC1)},
     result={"root": ROOT(REC1), "batches_root": None})
ROUND3.append(CASES.pop())


def anchor_neg(name, mutation, stored, expect, ctx="anchored", drop=(), **extra):
  """A rejected `verify_anchor`. The chain's seq and root are those of the record given (so a re-signed record is not also
  'not the root on chain'); `drop` names inputs left out because they would add a second violation."""
  args = {"stored": stored, "member_key_hex": MKEY.hex(), "batch_sigs": BATCH_SIGS3}
  if type(stored["core"].get("seq")) is str:
    args["chain_seq"] = stored["core"]["seq"]
  try:
    args["chain_root"] = ROOT(stored)
  except Exception:
    pass  # a sig that is not even well formed has no root
  bad("anchor_" + name, "anchor_three_batches", mutation, "verify_anchor", ctx, {key: value for key, value in {**args, **extra}.items() if key not in drop and value is not None}, expect)


def reanchor(fn, who="committer_c"):
  """REC1 after `fn(core, batches)`, signed again: only the rule `fn` breaks is broken."""
  core = copy.deepcopy(REC1["core"]); bs = copy.deepcopy(REC1["batches"])
  fn(core, bs)
  return f.sign_anchor(core, bs, KEYS[who])


def root_of_listed(bs):
  return f.batches_root_of([(x, BATCH_SIGS3[x]) for x in bs])


anchor_neg("batches_one_short", "last batch removed from batches, batches_root over the two left, batch_count 3 kept, re-signed",
           reanchor(lambda c, b: (b.pop(), c.update(batches_root=root_of_listed(b)))), "field")
anchor_neg("batch_count_wrong", "batch_count 2, re-signed", reanchor(lambda c, b: c.update(batch_count=2)), "field")
anchor_neg("batch_count_zero", "batch_count 0, batches [], batches_root of no leaves, re-signed", reanchor(lambda c, b: (b.clear(), c.update(batch_count=0, batches_root=to_text(hashlib.sha256(b"").digest())))), "range")
BIG = ["0x%064x" % (i + 1) for i in range(4097)]
anchor_neg("batch_count_4097", "4097 listed batches, batch_count 4097, batches_root over them (no sigs given), re-signed",
           reanchor(lambda c, b: (b.clear(), b.extend(BIG), c.update(batch_count=4097, batches_root=f.batches_root_of([(x, BATCH1["sig"]) for x in BIG])))), "range", drop=("batch_sigs",))
anchor_neg("batches_unsorted", "first two batches swapped, batches_root over that order, re-signed", reanchor(lambda c, b: (b.reverse(), c.update(batches_root=root_of_listed(b)))), "order")
anchor_neg("batches_duplicated", "first batch twice, batches_root over that list, re-signed", reanchor(lambda c, b: (b.__setitem__(1, b[0]), c.update(batches_root=root_of_listed(b)))), "order")
anchor_neg("batches_uppercase", "a batch hash in uppercase, re-signed", reanchor(lambda c, b: b.__setitem__(0, "0x" + b[0][2:].upper())), "field")
anchor_neg("batches_swapped_for_other_batches_same_count", "a listed batch replaced by an unrelated hash (its sig given), core and root unchanged", reanchor(lambda c, b: b.__setitem__(2, "0x" + "ff" * 32)), "merkle",
           batch_sigs={**BATCH_SIGS3, "0x" + "ff" * 32: BATCH1["sig"]})
anchor_neg("seq_as_number", "core.seq as an integer, re-signed", reanchor(lambda c, b: c.update(seq=1)), "field")
anchor_neg("seq_leading_zero", 'core.seq "01", re-signed', reanchor(lambda c, b: c.update(seq="01")), "field")
anchor_neg("seq_above_u64", "core.seq 2^64, re-signed", reanchor(lambda c, b: c.update(seq=str(2 ** 64))), "range")
anchor_neg("seq_other_than_its_slot", "stored under chain seq 2", REC1, "binding", chain_seq="2")
anchor_neg("another_registry", "verified against another registry", REC1, "binding", ctx="other_registry", drop=("member_key_hex",))
anchor_neg("another_chain_id", "verified against another chain id", REC1, "binding", ctx="other_chain", drop=("member_key_hex",))
anchor_neg("another_namespace", "verified against another namespace", REC1, "binding", ctx="other_namespace", drop=("member_key_hex",))
anchor_neg("committer_id_is_not_the_signer", "core.committer is node_d's id, signed by committer_c, re-signed", reanchor(lambda c, b: c.update(committer=mid("node_d"))), "binding")
anchor_neg("signed_by_another_key", "signed by the outsider", reanchor(lambda c, b: None, who="outsider"), "binding")
anchor_neg("high_s", "s replaced by n - s, v flipped", {**REC1, "sig": k.sig_text(*(lambda r, s, v: (r, k.SECP256K1_N - s, 55 - v))(*k.parse_sig(REC1["sig"])))}, "signature")
anchor_neg("root_not_the_one_on_chain", "chain holds another root", REC1, "hash", chain_root=ZERO.replace("00", "11"))
anchor_neg("unknown_field", "core.cut_at (removed in Revision 8) added, re-signed", reanchor(lambda c, b: c.update(cut_at=1)), "field")

# ------------------------------------------------------------------------------------------ marker, inventory, drain ---

MARKER = f.build_marker(trail=A.trail, author=ADDR["author_a"], epochs=[EA, "a2a2a2a2a2a2a2a2"], private_key=KEYS["author_a"])
pairs = sorted([[ADDR["author_a"], EA], [ADDR["author_b"], EB1], [ADDR["author_b"], EB2]])
INVENTORY = f.build_inventory(trail=A.trail, node=ADDR["node_d"], pairs=pairs, private_key=KEYS["node_d"])
DRAIN = f.build_drain(trail=A.trail, node=ADDR["author_b"], member_id=mid("author_b"), heads=[
  {"epoch": EB1, "head_nseq": 2, "head_entry_hash": ehash(ENTRIES["b_action"])}, {"epoch": EB2, "head_nseq": 3, "head_entry_hash": ehash(ENTRIES["b_conflict"])}], private_key=KEYS["author_b"])
DRAIN_GENESIS_ONLY = f.build_drain(trail=A.trail, node=ADDR["author_a"], member_id=mid("author_a"), heads=[
  {"epoch": EA, "head_nseq": 0, "head_entry_hash": GENESIS_HASH}], private_key=KEYS["author_a"], genesis_entry=GENESIS_HASH)
case("marker", "verify_marker", "anchored", {"value": MARKER})
case("inventory", "verify_inventory", "anchored", {"value": INVENTORY})
case("drain", "verify_drain", "anchored", {"value": DRAIN, "member_key_hex": MKEY.hex(), "genesis_entry": GENESIS_HASH})
case("drain_genesis_stream_only", "verify_drain", "anchored", {"value": DRAIN_GENESIS_ONLY, "member_key_hex": MKEY.hex(), "genesis_entry": GENESIS_HASH})


def flat_neg(prefix, op, base, mutation, name, value, expect, ctx="anchored", drop=(), **extra):
  args = {"value": value, **extra}
  bad("%s_%s" % (prefix, name), base, mutation, op, ctx, {key: item for key, item in args.items() if key not in drop}, expect)


def resign_flat(tag, value, who):
  body = {x: y for x, y in value.items() if x != "sig"}
  return {**body, "sig": k.sign_digest(KEYS[who], f._signed_digest(tag + "/2", body))}


# the content that `content_changed_after_signing` changes: a field that no rule but the signature reads
CHANGED = {"marker": {**MARKER, "epochs": [EA, "a2a2a2a2a2a2a2a3"]},
           "inventory": {**INVENTORY, "pairs": pairs[:-1] + [[pairs[-1][0], "ffffffffffffffff"]]},
           "drain": {**DRAIN, "heads": [DRAIN["heads"][0], {**DRAIN["heads"][1], "head_nseq": 4}]}}
for prefix, op, obj, tag, who in (("marker", "verify_marker", MARKER, "marker", "author_a"), ("inventory", "verify_inventory", INVENTORY, "inventory", "node_d"),
                                  ("drain", "verify_drain", DRAIN, "drain", "author_b")):
  extra = {"member_key_hex": MKEY.hex(), "genesis_entry": GENESIS_HASH} if prefix == "drain" else {}
  context_drop = ("member_key_hex",) if prefix == "drain" else ()  # the member id is computed under the context's trail
  flat_neg(prefix, op, prefix, "verified against another registry", "another_registry", obj, "binding", ctx="other_registry", drop=context_drop, **extra)
  flat_neg(prefix, op, prefix, "verified against another chain id", "another_chain_id", obj, "binding", ctx="other_chain", drop=context_drop, **extra)
  flat_neg(prefix, op, prefix, "signed by the outsider", "signed_by_another_key", resign_flat(tag, obj, "outsider"), "signature", **extra)
  flat_neg(prefix, op, prefix, "unknown field added, re-signed", "unknown_field", resign_flat(tag, {**obj, "extra": 1}, who), "field", **extra)
  flat_neg(prefix, op, prefix, "v 3, re-signed", "version_3", resign_flat(tag, {**obj, "v": 3}, who), "field", **extra)
  flat_neg(prefix, op, prefix, "content changed, sig kept", "content_changed_after_signing", CHANGED[prefix], "signature", **extra)
  flat_neg(prefix, op, prefix, "s replaced by n - s, v flipped", "high_s", {**obj, "sig": k.sig_text(*(lambda r, s, v: (r, k.SECP256K1_N - s, 55 - v))(*k.parse_sig(obj["sig"])))}, "signature", **extra)
flat_neg("marker", "verify_marker", "marker", "epochs descending, re-signed", "epochs_unsorted", resign_flat("marker", {**MARKER, "epochs": MARKER["epochs"][::-1]}, "author_a"), "order")
flat_neg("marker", "verify_marker", "marker", "an epoch twice, re-signed", "epochs_duplicate", resign_flat("marker", {**MARKER, "epochs": [EA, EA]}, "author_a"), "order")
flat_neg("inventory", "verify_inventory", "inventory", "pairs descending, re-signed", "pairs_unsorted", resign_flat("inventory", {**INVENTORY, "pairs": pairs[::-1]}, "node_d"), "order")
flat_neg("inventory", "verify_inventory", "inventory", "a pair of three elements, re-signed", "pair_of_three", resign_flat("inventory", {**INVENTORY, "pairs": [pairs[0] + ["x"]]}, "node_d"), "field")
flat_neg("drain", "verify_drain", "drain", "member_id of another registration, re-signed", "member_id_of_another_node", resign_flat("drain", {**DRAIN, "member_id": mid("node_d")}, "author_b"), "binding", member_key_hex=MKEY.hex(), genesis_entry=GENESIS_HASH)
flat_neg("drain", "verify_drain", "drain", "head_nseq 0 for a stream that is not the genesis stream, re-signed", "head_zero_without_genesis", resign_flat("drain", {**DRAIN, "heads": [{**DRAIN["heads"][0], "head_nseq": 0}, DRAIN["heads"][1]]}, "author_b"), "range", member_key_hex=MKEY.hex(), genesis_entry=GENESIS_HASH)
flat_neg("drain", "verify_drain", "drain", "heads descending, re-signed", "heads_unsorted", resign_flat("drain", {**DRAIN, "heads": DRAIN["heads"][::-1]}, "author_b"), "order", member_key_hex=MKEY.hex(), genesis_entry=GENESIS_HASH)
flat_neg("drain", "verify_drain", "drain", "head_nseq above 12 digits, re-signed", "head_nseq_too_large", resign_flat("drain", {**DRAIN, "heads": [{**DRAIN["heads"][0], "head_nseq": 10 ** 12}, DRAIN["heads"][1]]}, "author_b"), "range", member_key_hex=MKEY.hex(), genesis_entry=GENESIS_HASH)

# -------------------------------------------------------------------------------------------------- inclusion proofs ---

I = 3
PROOF_PLAIN = f.build_inclusion_proof(f.receipt_of(ENTRIES["a_failure"]), LEAVES1.index(LEAF("a_failure")), [f.leaf(*p) for p in LEAVES1], BATCH1)
anchor_input = {"core": REC1["core"], "sig": REC1["sig"], "leaf_index": REC1["batches"].index(BH(BATCH1)), "batch_leaves": [f.leaf(*p) for p in sorted(PAIRS3)],
                "tx_hash": "0x" + "ab" * 32, "block": "1234567", "block_time_s": "1780000400"}
PROOF_ANCHORED = f.build_inclusion_proof(f.receipt_of(ENTRIES["a_failure"]), LEAVES1.index(LEAF("a_failure")), [f.leaf(*p) for p in LEAVES1], BATCH1, anchor_input)
PROOF_SINGLE = f.build_inclusion_proof(f.receipt_of(ENTRIES["pre_opened"]), 0, [f.leaf(*LEAF("pre_opened"))], BATCH2)
PROOF_KEYS = ("result", "entry_hash", "batch_hash", "seq", "root")
case("proof_batch_only", "verify_inclusion_proof", "anchored", {"proof": PROOF_PLAIN, "member_key_hex": MKEY.hex()},
     result={"result": "included", "entry_hash": ehash(ENTRIES["a_failure"]), "batch_hash": BH(BATCH1), "seq": None, "root": None})
case("proof_anchored", "verify_inclusion_proof", "anchored", {"proof": PROOF_ANCHORED, "member_key_hex": MKEY.hex()},
     result={"result": "included", "entry_hash": ehash(ENTRIES["a_failure"]), "batch_hash": BH(BATCH1), "seq": "1", "root": ROOT(REC1)})
case("proof_single_leaf", "verify_inclusion_proof", "anchored", {"proof": PROOF_SINGLE, "member_key_hex": MKEY.hex()},
     result={"result": "included", "entry_hash": ehash(ENTRIES["pre_opened"]), "batch_hash": BH(BATCH2), "seq": None, "root": None})


def proof_neg(name, mutation, proof, expect, base="proof_anchored", ctx="anchored", drop=()):
  args = {"proof": proof, "member_key_hex": MKEY.hex()}
  bad("proof_" + name, base, mutation, "verify_inclusion_proof", ctx, {key: item for key, item in args.items() if key not in drop}, expect)


def _cs(batch):
  return {"core": batch["core"], "sig": batch["sig"]}


def mproof(fn, src=PROOF_ANCHORED):
  out = copy.deepcopy(src); fn(out); return out


# a receipt whose sig is by another key, with a batch built over that very leaf, so the Merkle path is right and only the signer is wrong
_forged = f.receipt_of(ENTRIES["pre_opened"])
_forged["sig"] = k.sign_digest(KEYS["outsider"], f.entry_digest(_forged["header"], _forged["body_hash"]))
_forged_batch = f.build_batch(trail=A.trail, committer=ADDR["committer_c"], committer_member_id=mid("committer_c"), epoch="c0c0c0c0c0c0c0c0", bseq=2,
                              prev_own=BH(BATCH1), ranges=RANGES2, leaves=[(ehash(ENTRIES["pre_opened"]), _forged["sig"])], cut_at=1_780_000_200_000, private_key=KEYS["committer_c"])
proof_neg("receipt_with_a_body", "receipt carries the entry body", mproof(lambda p: p["receipt"].update(body=ENTRIES["a_failure"]["body"])), "field")
proof_neg("receipt_replaced_by_another_entry", "receipt of a_action, path and batch of a_failure", mproof(lambda p: p.update(receipt=f.receipt_of(ENTRIES["a_action"]))), "merkle")
proof_neg("receipt_replaced_by_an_entry_of_another_batch", "receipt of pre_opened", mproof(lambda p: p.update(receipt=f.receipt_of(ENTRIES["pre_opened"]))), "merkle")
proof_neg("receipt_signed_by_another_key", "receipt.sig by the outsider, the batch built over that leaf", f.build_inclusion_proof(_forged, 0, [f.leaf(ehash(ENTRIES["pre_opened"]), _forged["sig"])], _forged_batch),
          "signature", base="proof_single_leaf")
proof_neg("wrong_leaf_index", "leaf_index + 1", mproof(lambda p: p.update(leaf_index=p["leaf_index"] + 1)), "merkle")
proof_neg("path_one_short", "last path node removed", mproof(lambda p: p["path"].pop()), "merkle")
proof_neg("path_one_long", "a node appended to the path", mproof(lambda p: p["path"].append(ZERO)), "merkle")
proof_neg("path_of_13_hashes", "path of 13 hashes", mproof(lambda p: p.update(path=[ZERO] * 13)), "merkle")
proof_neg("path_of_13_garbage_entries_refused_before_parsing", "13 path entries that are not hashes", mproof(lambda p: p.update(path=["zz"] * 13)), "merkle")
proof_neg("path_node_bit_flipped", "first path node altered", mproof(lambda p: p["path"].__setitem__(0, "0x" + "00" * 31 + "01")), "merkle")
proof_neg("path_node_uppercase", "first path node uppercase", mproof(lambda p: p["path"].__setitem__(0, "0x" + p["path"][0][2:].upper())), "field")
# a batch that changes is no longer the leaf of the anchor record: these mutate the batch of the proof without an anchor
proof_neg("tree_size_one_larger_signed", "batch tree_size + 1, re-signed by the committer", mproof(lambda p: p["batch"].update(
  _cs(f.sign_batch({**p["batch"]["core"], "tree_size": p["batch"]["core"]["tree_size"] + 1}, [], KEYS["committer_c"]))), PROOF_PLAIN), "merkle", base="proof_batch_only")
proof_neg("batch_changed_after_signing", "batch cut_at changed, sig kept", mproof(lambda p: p["batch"]["core"].update(cut_at=1), PROOF_PLAIN), "signature", base="proof_batch_only")
proof_neg("tree_size_4097", "batch tree_size 4097, re-signed", mproof(lambda p: p["batch"].update(
  _cs(f.sign_batch({**p["batch"]["core"], "tree_size": 4097}, [], KEYS["committer_c"]))), PROOF_PLAIN), "ranges_invalid", base="proof_batch_only")
proof_neg("anchor_for_another_registry", "verified against another registry", PROOF_ANCHORED, "binding", ctx="other_registry", drop=("member_key_hex",))
proof_neg("anchor_seq_changed_unsigned", "anchor.core.seq changed, sig kept", mproof(lambda p: p["anchor"]["core"].update(seq="2")), "binding")
proof_neg("anchor_path_one_short", "anchor path emptied", mproof(lambda p: p["anchor"].update(path=[])), "merkle")
proof_neg("anchor_leaf_of_another_batch", "anchor.leaf_index + 1", mproof(lambda p: p["anchor"].update(leaf_index=p["anchor"]["leaf_index"] + 1)), "merkle")
proof_neg("anchor_block_as_number", "anchor.block as an integer", mproof(lambda p: p["anchor"].update(block=1234567)), "field")
proof_neg("unknown_field", "extra top field", mproof(lambda p: p.update(seq="1")), "field")

# --------------------------------------------------------------------------------------------- member ids, signatures ---

MEMBER_IDS = [{"node": name, "address": ADDR[name], "member_id": mid(name)} for name in ("author_a", "author_b", "committer_c", "node_d")]
for item in MEMBER_IDS[:2]:
  case("member_id_" + item["node"], "check_member_id", "anchored", {"member_key_hex": MKEY.hex(), "node": item["address"], "member_id": item["member_id"]})
case("member_id_wrong_member_key", "check_member_id", "anchored", {"member_key_hex": h("wrong key").hex(), "node": ADDR["author_a"], "member_id": mid("author_a")}, "binding", base="member_id_author_a", mutation="another member key")
case("member_id_other_node", "check_member_id", "anchored", {"member_key_hex": MKEY.hex(), "node": ADDR["author_b"], "member_id": mid("author_a")}, "binding", base="member_id_author_a", mutation="the id of another node")
case("member_id_under_another_trail", "check_member_id", "other_registry", {"member_key_hex": MKEY.hex(), "node": ADDR["author_a"], "member_id": mid("author_a")}, "binding", base="member_id_author_a", mutation="the same node under another registry has another id")
case("member_id_uppercase", "check_member_id", "anchored", {"member_key_hex": MKEY.hex(), "node": ADDR["author_a"], "member_id": "0x" + mid("author_a")[2:].upper()}, "binding", base="member_id_author_a", mutation="uppercase hex")

SIG_DIGEST = hashlib.sha256(b"redmesh audit-v2 signature vector").digest()
SIG = k.sign_digest(KEYS["author_a"], SIG_DIGEST)
case("signature_valid", "verify_signature", "anchored", {"sig": SIG, "digest_hex": SIG_DIGEST.hex(), "signer": ADDR["author_a"]}, result={"message_hex": k.signing_message(SIG_DIGEST).hex()})
r0, s0, v0 = k.parse_sig(SIG)
for name, mut, text in (("high_s", "s = n - s, v flipped", k.sig_text(r0, k.SECP256K1_N - s0, 55 - v0)), ("v_0", "v 00", SIG[:-2] + "00"), ("v_1", "v 01", SIG[:-2] + "01"),
                        ("v_35", "v 0x23", SIG[:-2] + "23"), ("uppercase", "uppercase hex", "0x" + SIG[2:].upper()), ("compact_64_bytes", "64 bytes", SIG[:130]),
                        ("no_prefix", "no 0x", SIG[2:]), ("s_zero", "s = 0", SIG[:66] + "00" * 32 + SIG[-2:]), ("r_equals_n", "r = n", "0x" + "%064x" % k.SECP256K1_N + SIG[66:]),
                        ("s_just_above_half_n", "s = n/2 + 1", k.sig_text(r0, k.HALF_N + 1, v0)), ("trailing_space", "a trailing space", SIG + " ")):
  case("signature_" + name, "verify_signature", "anchored", {"sig": text, "digest_hex": SIG_DIGEST.hex(), "signer": ADDR["author_a"]}, "signature", base="signature_valid", mutation=mut)
case("signature_other_signer", "verify_signature", "anchored", {"sig": SIG, "digest_hex": SIG_DIGEST.hex(), "signer": ADDR["author_b"]}, "signature", base="signature_valid", mutation="expected signer is another address")
case("signature_other_digest", "verify_signature", "anchored", {"sig": SIG, "digest_hex": hashlib.sha256(b"x").hexdigest(), "signer": ADDR["author_a"]}, "signature", base="signature_valid", mutation="another digest")
case("signature_same_digest_signed_twice_one_signature", "verify_signature", "anchored", {"sig": k.sign_digest(KEYS["author_a"], SIG_DIGEST), "digest_hex": SIG_DIGEST.hex(), "signer": ADDR["author_a"]},
     result={"message_hex": k.signing_message(SIG_DIGEST).hex()})

# ------------------------------------------------------------------------------------------------ canonical encoding ---

CANON_OK = [{"j": {"b": 2, "a": [True, None, "xé\n\"\\\u007f "], "c": {"z": 0, "y": 9007199254740991}}},
            {"j": {"k": "\U0001f600 \u0001 \u001f"}}, {"j": []}, {"j": {}}, {"j": "0x" + "ab" * 32}]
for i, item in enumerate(CANON_OK):
  case("canonical_%d" % i, "loads_canonical", "anchored", {"raw_hex": canonical(item["j"]).hex()}, result={"canonical_hex": canonical(item["j"]).hex()})
RAW = lambda text: text.encode("utf-8").hex()
for name, mut, raw in (("whitespace", "a space after the colon", RAW('{"a": 1}')), ("keys_unsorted", "keys not sorted", RAW('{"b":1,"a":2}')), ("duplicate_key", "a key twice", RAW('{"a":1,"a":2}')),
                       ("float", "1.5", RAW('{"a":1.5}')), ("float_whole", "1.0", RAW('{"a":1.0}')), ("exponent", "1e3", RAW('{"a":1e3}')), ("negative_zero", "-0", RAW('{"a":-0}')),
                       ("leading_zero", "01", RAW('{"a":01}')), ("nan", "NaN", RAW('{"a":NaN}')), ("negative_integer", "-1", RAW('{"a":-1}')),
                       ("integer_2_53", "9007199254740992", RAW('{"a":9007199254740992}')), ("escaped_non_ascii", "\\u00e9 for é", RAW('{"a":"\\u00e9"}')),
                       ("uppercase_escape", "\\u001F", RAW('{"a":"\\u001F"}')), ("lone_surrogate", "\\ud800", RAW('{"a":"\\ud800"}')), ("bom", "UTF-8 BOM", "efbbbf" + RAW('{"a":1}')),
                       ("invalid_utf8", "byte 0xff", "7b2261223a22ff227d"), ("trailing_newline", "a newline at the end", RAW('{"a":1}\n')), ("escaped_slash", "\\/", RAW('{"a":"\\/"}')),
                       ("not_json", "plain text", RAW("hello"))):
  # C-57 (lane-0 g2b): a minus sign in a number token is P2 `encoding`; `canonical_negative_integer` moved from `range` to `encoding` by ruling, not by a weaker test
  expect = "range" if name == "integer_2_53" else "encoding"
  case("canonical_" + name, "loads_canonical", "anchored", {"raw_hex": raw}, expect, base="canonical_0", mutation=mut)

# ------------------------------------------------------------------------------------------------------------ replies ---

from extensions.business.cybersec.red_mesh.tests import audit_v2_reply_vectors as reply_vectors  # noqa: E402

ROUND2 = []  # the verifier-reply cases of lane-0 round 2 (C-36): they come after every list and detail case
LATER = []  # the cases of the lane-0 review that are new: they come after the 448 older ones, in the order below
CASES.extend(reply_vectors.reply_cases(
  hh=h, addr=ADDR, member_id=mid, registry=REGISTRY, other_registry=OTHER_REGISTRY, genesis_entry=GENESIS_HASH, contexts=CONTEXTS,
  receipt=f.receipt_of(ENTRIES["a_action"]), pre_receipt=f.receipt_of(ENTRIES["pre_genesis"]), later=LATER, round2=ROUND2, round3=ROUND3))

# ---------------------------------------------------------------------------------------------- size bound (rule 40) ---

from extensions.business.cybersec.red_mesh.tests import audit_v2_size_vectors as size_vectors  # noqa: E402

CASES.extend(size_vectors.size_cases(keys=KEYS, addr=ADDR, member_id=mid, leaf_sig=ENTRIES["genesis"]["sig"], entry=ENTRIES["a_action"], trail0=A.trail0))

# ------------------------------------------------------------------------------------ lane-0 review (design C-28 to C-35) ---
# Every case below is new: it comes after the 448 cases that were frozen before the review, in this order. The older cases that a
# ruling made wrong are changed in place (listed in the commit message).

CASES.extend(LATER)

# C-28: keys are ASCII, at most 64 nested containers, integer tokens of at most 16 digits
_nest = lambda n: "[" * n + "]" * n
case("canonical_depth_64", "loads_canonical", "anchored", {"raw_hex": RAW(_nest(64))}, result={"canonical_hex": RAW(_nest(64))})
for name, mut, raw, expect in (
    ("non_ascii_key", "a key with é", RAW('{"é":1}'), "encoding"),
    ("control_character_key", "a key with the control character U+0001", RAW('{"\\u0001":1}'), "encoding"),
    ("delete_character_key", "a key with U+007F", RAW('{"\u007f":1}'), "encoding"),
    ("depth_65", "65 nested arrays", RAW(_nest(65)), "encoding"),
    ("depth_2000", "2000 nested arrays: refused before any recursion", RAW(_nest(2000)), "encoding"),
    ("depth_65_in_objects", "64 nested objects around one more array", RAW('{"a":' * 64 + "[]" + "}" * 64), "encoding"),
    ("integer_17_digits", "an integer token of 17 digits", RAW('{"a":12345678901234567}'), "range"),
    ("integer_5000_digits", "an integer token of 5000 digits", RAW('{"a":' + "9" * 5000 + "}"), "range")):
  case("canonical_" + name, "loads_canonical", "anchored", {"raw_hex": raw}, expect, base="canonical_0", mutation=mut)

# C-31: detail.actor_signature, a hash, only with kind entry and type action
_wallet = to_text(hashlib.sha256(b"65 raw bytes of a wallet signature").digest())
_with_sig = lambda o: o["body"]["detail"].update(actor_signature=_wallet)
_with_sig_plain = forged_plain(b_, _with_sig)
case("entry_a_action_actor_signature", "verify_entry", "anchored", {"stored": forged("actor signature", b_, _with_sig), **SEC},
     result={"entry_hash": ehash(_with_sig_plain), "body_hash": _with_sig_plain["body_hash"]})
body_neg("entry_actor_signature_on_a_failure", "a_failure", "detail.actor_signature on type failure, re-signed", _with_sig, "field")
body_neg("entry_actor_signature_on_an_event", "a_member_added", "detail.actor_signature on type event, re-signed", _with_sig, "field")
body_neg("entry_actor_signature_on_stream_opened", "a_opened", "detail.actor_signature on a stream_opened entry, re-signed", _with_sig, "field")
body_neg("entry_actor_signature_null", b_, "detail.actor_signature null, re-signed", lambda o: o["body"]["detail"].update(actor_signature=None), "field")
body_neg("entry_actor_signature_uppercase", b_, "detail.actor_signature in upper case, re-signed",
         lambda o: o["body"]["detail"].update(actor_signature="0x" + _wallet[2:].upper()), "field")
body_neg("entry_actor_signature_without_0x", b_, "detail.actor_signature without 0x (the V1 sha256: prefix is not a V2 hash), re-signed",
         lambda o: o["body"]["detail"].update(actor_signature=_wallet[2:]), "field")

# C-35 (d): prev_hash is ZERO only at the first position of an epoch, prev_own only at bseq 1
ent_mut("entry_prev_hash_zero_at_position_2", b_, "header.prev_hash ZERO at nseq 2, re-signed", header_edit(prev_hash=ZERO), "field")
_zero_prev = {**BATCH2["core"], "prev_own": ZERO}
bad("batch_prev_own_zero_at_bseq_2", "batch_batch2_single_leaf", "core.prev_own ZERO at bseq 2, re-signed", "verify_batch", "anchored",
    {"stored": f.sign_batch(_zero_prev, RANGES2, KEYS["committer_c"]), "member_key_hex": MKEY.hex(), "leaves": [LEAF("pre_opened")]}, "field")

# C-35 (d): a member id the body names reproduces from the node beside it, with the member key
body_neg("entry_member_id_of_another_node_in_detail_member", "a_member_added", "detail.member.member_id of author_b beside the node of node_d, re-signed",
         lambda o: o["body"]["detail"]["member"].update(member_id=mid("author_b")), "binding")

# C-35 (c): `ranges` is hashed before it is read: a copy that is not the signed bytes is missing bytes, whatever its shape
for name, mut, junk in (("empty_object_in_a_list", "ranges [{}]", [{}]), ("text", 'ranges "junk"', "junk"), ("number", "ranges 7", 7), ("null", "ranges null", None),
                         ("float_in_a_list", "ranges [1.5], not canonical", [1.5]), ("list_nested_70_deep", "ranges nested 70 deep, not canonical", __import__("functools").reduce(lambda inner, _: [inner], range(70), None))):
  # C-45 (d), changed old case: 70 levels is `encoding` (depth is the first check), no longer `ranges_bytes`; the missing bytes also fail stage 3 (coupled)
  batch_neg("ranges_replaced_by_" + name, mut + ", core and sig kept", {**BATCH1, "ranges": junk}, "encoding" if "70_deep" in name else "ranges_bytes", drop=("leaves",))

# C-35 (e): an anchor record whose batch list is not held, `{ core, sig }`
_core_only = lambda rec: {"core": rec["core"], "sig": rec["sig"]}
_core_args = lambda rec, **kw: {"stored": _core_only(rec), "member_key_hex": MKEY.hex(), "chain_seq": rec["core"]["seq"], "chain_root": ROOT(rec), **kw}
case("anchor_core_only", "verify_anchor", "anchored", _core_args(REC1), result={"root": ROOT(REC1), "batches_root": None})
case("anchor_core_only_another_chain_slot", "verify_anchor", "anchored", _core_args(REC1, chain_seq="2"), "binding", base="anchor_core_only", mutation="the chain slot 2 holds this record")
case("anchor_core_only_another_root_on_chain", "verify_anchor", "anchored", _core_args(REC1, chain_root=ROOT(REC2)), "hash", base="anchor_core_only", mutation="another root on chain")
_core_forged = {"core": {**REC1["core"], "batch_count": 3, "seq": "1"}, "sig": REC2["sig"]}
case("anchor_core_only_signed_by_another_key", "verify_anchor", "anchored", {**_core_args(_core_forged), "stored": _core_forged}, "binding",  # C-37 (d): both chain pins are given, the case still breaks one rule
     base="anchor_core_only", mutation="the sig of another record: its signer is not the member that core.committer names")
case("anchor_core_only_another_registry", "verify_anchor", "anchored", {k_: v_ for k_, v_ in _core_args(REC1).items() if k_ != "member_key_hex"}, "binding", base="anchor_core_only", mutation="verified against another registry")
CASES[-1]["context"] = "other_registry"
case("anchor_core_only_a_member_that_left", "verify_anchor", "anchored", _core_args(REC1, member_key_hex=h("another member key").hex()), "binding",
     base="anchor_core_only", mutation="a member key under which the committer is no member: a void anchor")

# R7 (coordinator): a drain head at head_nseq 0 with no pinned genesis entry is range
case("drain_genesis_stream_without_the_pin", "verify_drain", "anchored", {"value": DRAIN_GENESIS_ONLY, "member_key_hex": MKEY.hex()}, "range",
     base="drain_genesis_stream_only", mutation="genesis_entry not supplied")

# R3 and C-35 (a): the inclusion proof checks the receipt and the batch as a standalone entry and batch do
def _receipt_leaf(header_edit_, who="author_a"):
  entry = resign_header({**ENTRIES["a_failure"], "header": {**ENTRIES["a_failure"]["header"], **header_edit_}}, who)
  receipt = f.receipt_of(entry)
  leaf = (ehash(entry), entry["sig"])
  rng_ = [{"author": ADDR[who], "epoch": EA, "seq_from": 3, "seq_to": 3, "head_entry_hash": leaf[0]}]
  batch = f.build_batch(trail=A.trail, committer=ADDR["committer_c"], committer_member_id=mid("committer_c"), epoch="c0c0c0c0c0c0c0c0", bseq=1, prev_own=ZERO,
                        ranges=rng_, leaves=[leaf], cut_at=1_780_000_100_000, private_key=KEYS["committer_c"])
  return f.build_inclusion_proof(receipt, 0, [f.leaf(*leaf)], batch)


proof_neg("receipt_member_id_of_another_node", "receipt.header.author_member_id of node_d, re-signed by author_a, the batch built over it",
          _receipt_leaf({"author_member_id": mid("node_d")}), "binding", base="proof_batch_only")
proof_neg("receipt_null_member_id_on_the_anchored_trail", "receipt.header.author_member_id null on the anchored trail, re-signed",
          _receipt_leaf({"author_member_id": None}), "field", base="proof_batch_only", drop=("member_key_hex",))
proof_neg("batch_committer_member_id_of_another_node", "batch.core.committer_member_id of node_d, re-signed",
          mproof(lambda p: p["batch"].update(_cs(rebatch(lambda c, r: c.update(committer_member_id=mid("node_d"))))), PROOF_PLAIN), "binding", base="proof_batch_only")
proof_neg("batch_null_committer_member_id_on_the_anchored_trail", "batch.core.committer_member_id null, re-signed",
          mproof(lambda p: p["batch"].update(_cs(rebatch(lambda c, r: c.update(committer_member_id=None)))), PROOF_PLAIN), "field", base="proof_batch_only", drop=("member_key_hex",))
_bad_anchor_sig = lambda p: p["anchor"].update(sig=PROOF_ANCHORED["anchor"]["sig"][:-2] + "00")
proof_neg("anchor_sig_not_recoverable_without_the_member_key", "anchor.sig with v 00, no member key given", mproof(_bad_anchor_sig), "signature", drop=("member_key_hex",))
proof_neg("leaf_index_4096", "leaf_index 4096 (a batch has at most 4096 leaves)", mproof(lambda p: p.update(leaf_index=4096), PROOF_PLAIN), "range", base="proof_batch_only")
proof_neg("anchor_leaf_index_4096", "anchor.leaf_index 4096 (an anchor record lists at most 4096 batches)", mproof(lambda p: p["anchor"].update(leaf_index=4096)), "range")

# finding 8: payload_hash takes all 32 bytes of the salt. The expected value is computed here with hashlib and json, not by the code under test
for name, salt, payload in (("payload_hash_flat", "ab" * 32, {"name": "Acme", "limit": 5}), ("payload_hash_nested_empty", "00" * 31 + "01", {"a": {"b": [1, 2, {"c": None}]}, "z": ""})):
  _expected = hashlib.sha256(b"redmesh.audit-payload/2" + bytes.fromhex(salt) + json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
  case(name, "payload_hash", "anchored", {"salt": salt, "payload": payload}, result={"payload_hash": "0x" + _expected})
case("payload_hash_salt_with_0x", "payload_hash", "anchored", {"salt": "0x" + "ab" * 31, "payload": {}}, "field", base="payload_hash_flat", mutation="the salt written like a hash (0x + 62 hex)")
case("payload_hash_salt_uppercase", "payload_hash", "anchored", {"salt": "AB" * 32, "payload": {}}, "field", base="payload_hash_flat", mutation="the salt in upper case")

# ------------------------------------------------------------------------------- list reply and detail reply (C-27, C-31 to C-33) ---
# Every case below is new: it comes after the 505 cases that were frozen before it.

from extensions.business.cybersec.red_mesh.tests import audit_v2_list_vectors as list_vectors  # noqa: E402

CASES.extend(list_vectors.list_detail_cases(hh=h, addr=ADDR, member_id=mid, round2=ROUND2))

# ------------------------------------------------------------------------------------ lane-0 round 2 (C-36 to C-42) ---
# Every case below is new again: the 677 before it keep their positions (the ones the round corrected are named in the tests).
CASES.extend(ROUND2)


def _nested(levels):
  """`levels` objects inside each other: `detail.node` of that depth."""
  node = deepest = {}
  for _ in range(levels - 1):
    deepest["n"] = {}
    deepest = deepest["n"]
  return node


# C-37 (b): the depth of the stored object, envelope included. A clear entry (trail0): stored, body, detail, then the node's objects, 64 levels in all.
_clear = lambda n, levels: make("author_b", EB3, 2, ehash(ENTRIES["pre_opened"]), "entry", n, general(n, node=_nested(levels)), ctx=U, member=False)
_clear64, _clear65 = _clear(30, 61), _clear(31, 62)
case("entry_r2_depth_64_clear_entry_of_trail0", "verify_entry", "anchored", {"stored": _clear64, "secret_configured": False},
     result={"entry_hash": ehash(_clear64), "body_hash": _clear64["body_hash"]})
case("entry_r2_depth_65_clear_entry_of_trail0", "verify_entry", "anchored", {"stored": _clear65, "secret_configured": False}, "encoding",
     base="entry_r2_depth_64_clear_entry_of_trail0", mutation="detail.node one level deeper: 65 levels from the stored object")
# an enc entry: the plaintext `{ core, detail }` as it would sit in the envelope, 63 levels by itself at most
_sealed = lambda n, levels: f.seal_entry(make("author_a", EA, 5, ehash(ENTRIES["a_member_added"]), "entry", n, general(n, node=_nested(levels))), SECRET, A.genesis, h("nonce depth %d" % n).hex()[:24])
_sealed63, _sealed64 = _sealed(32, 61), _sealed(33, 62)
case("entry_r2_depth_63_plaintext_of_an_enc_entry", "verify_entry", "anchored", {"stored": _sealed63, **SEC},
     result={"entry_hash": ehash(_sealed63), "body_hash": _sealed63["body_hash"]})
case("entry_r2_depth_64_plaintext_of_an_enc_entry", "verify_entry", "anchored", {"stored": _sealed64, **SEC}, "encoding",
     base="entry_r2_depth_63_plaintext_of_an_enc_entry", mutation="detail.node one level deeper: a plaintext of 64 levels")
# C-37 (c): a builder given no audit secret for an entry of an anchored trail refuses before it signs
case("build_r2_entry_of_an_anchored_trail_with_no_secret", "build_entry", "anchored", {
    "header": ENTRIES["a_action"]["header"], "core": ENTRIES["a_action"]["body"]["core"], "detail": ENTRIES["a_action"]["body"]["detail"], "private_key": KEYS["author_a"],
    "reason_len": 0, "secret_configured": False}, "stored_form", base="size_entry_sealed_at_record_max", mutation="no audit secret: the clear form of an anchored trail is not built")
# C-37 (d): the core-only anchor check takes both chain values
case("anchor_r2_core_only_without_chain_seq", "verify_anchor", "anchored", {k_: v_ for k_, v_ in _core_args(REC1).items() if k_ != "chain_seq"}, "field",
     base="anchor_core_only", mutation="chain_seq omitted")
case("anchor_r2_core_only_without_chain_root", "verify_anchor", "anchored", {k_: v_ for k_, v_ in _core_args(REC1).items() if k_ != "chain_root"}, "field",
     base="anchor_core_only", mutation="chain_root omitted")
# C-37 (f): a stored batch whose ranges are absent is missing bytes
batch_neg("r2_ranges_absent", "the ranges key removed, core and sig kept", {key: value for key, value in BATCH1.items() if key != "ranges"}, "ranges_bytes")
# C-45 (a): a null `ranges` is an absent `ranges` and is never hashed: a core that signs the hash of the text `null` is still missing its bytes
_NULL_HASH = "0x76be6ecd82e4580259a7cb4ff09836503496005e005239e2b99bb82833105d57"  # SHA-256 of the batch ranges tag and "null"
assert f.ranges_hash(None) == _NULL_HASH
_null_core = {**BATCH1["core"], "ranges_hash": _NULL_HASH}
_null_signed = f.sign_batch(_null_core, None, KEYS["committer_c"])
batch_neg("r3_ranges_null_under_the_hash_of_null", "core.ranges_hash is the hash of null, re-signed; ranges null", _null_signed, "ranges_bytes", drop=("leaves",))
batch_neg("r3_ranges_absent_under_the_hash_of_null", "core.ranges_hash is the hash of null, re-signed; no ranges key", {k_: v_ for k_, v_ in _null_signed.items() if k_ != "ranges"}, "ranges_bytes", drop=("leaves",))
ROUND3.extend(CASES[-2:]); del CASES[-2:]

# ------------------------------------------------------------------------------------------ lane-0 round 3 (C-43 to C-48) ---
CASES.extend(ROUND3)

# C-45 (d): depth is the first check of every reader. A value deeper than 64 anywhere is `encoding`, whatever else is wrong with it (these
# cases break the depth rule and, as a result of the deep extra key, a later one too: named in COUPLED, the first stage is the one expected).
def _deep(levels):
  out = []
  for _ in range(levels - 1):
    out = [out]
  return out


def _case_named(name):
  return next(item for item in CASES if item["name"] == name)


def depth_first(name, base, argument, **extra_args):
  """The accepted case `base` with a 64-deep array under a new key `zz` of its object argument (65 levels with the object): `encoding`."""
  args = copy.deepcopy(_case_named(base)["args"])
  args[argument] = {**args[argument], "zz": _deep(64)}
  args.update(extra_args)
  item = _case_named(base)
  case(name, item["op"], item["context"], args, "encoding", base=base, mutation="a key zz with 64 nested arrays: 65 levels from the object")
  COUPLED[name] = {0, 1, 2, 3}


DEPTH_BASES = (("entry_r3_depth_first_enc", "entry_a_action", "stored"), ("entry_r3_depth_first_body", "entry_a_opened", "stored"), ("batch_r3_depth_first", "batch_batch1", "stored"),
               ("anchor_r3_depth_first", "anchor_three_batches", "stored"), ("marker_r3_depth_first", "marker", "value"), ("inventory_r3_depth_first", "inventory", "value"),
               ("drain_r3_depth_first", "drain", "value"), ("proof_r3_depth_first", "proof_anchored", "proof"), ("write_reply_r3_depth_first", "write_reply_executed", "value"),
               ("verifier_reply_r3_depth_first", "reply_verified", "value"), ("list_reply_r3_depth_first", "list_empty", "value"),
               ("detail_reply_r3_depth_first", "detail_anchored_proof_anchored", "value"))
for name_, base_, argument_ in DEPTH_BASES:
  depth_first(name_, base_, argument_)

# C-48 (found by the differential corpus): a Merkle path that is not a list is a value of the wrong JSON type, `field` (C-6); only a list of more than 12 is `merkle`
for name_, base_, edit_ in (("proof_r3_path_not_a_list", "proof_batch_only", lambda p: p.update(path=True)),
                            ("proof_r3_path_null", "proof_batch_only", lambda p: p.update(path=None)),
                            ("proof_r3_anchor_path_not_a_list", "proof_anchored", lambda p: p["anchor"].update(path=7))):
  proof_ = copy.deepcopy(_case_named(base_)["args"]["proof"])
  edit_(proof_)
  case(name_, "verify_inclusion_proof", "anchored", {**{k_: v_ for k_, v_ in _case_named(base_)["args"].items() if k_ != "proof"}, "proof": proof_}, "field",
       base=base_, mutation="a Merkle path that is not a list")

# C-45 (d): the plaintext of an enc entry. (i) 65 or more open containers outside strings is `encoding`, whatever the bytes are; (ii) any other parse failure,
# or a top level that is not exactly { core, detail }, is `stored_copy_corrupt`. A string full of brackets is not depth.
_plain_a = STORED["a_action"]
_enc_of = lambda plaintext, base_=_plain_a: {**base_, "enc": k.encrypt_body(plaintext, SECRET, A.genesis, f.entry_digest(base_["header"], base_["body_hash"]), "00" * 12)}
_enc_case = lambda name, plaintext, expect, mutation: case(name, "verify_entry", "anchored", {"stored": _enc_of(plaintext), **SEC}, expect, base="entry_a_action", mutation=mutation)
_enc_case("entry_r3_plaintext_64_open_containers_that_do_not_parse", b"[" * 64, "encoding", "a plaintext of 64 open brackets, no closing: the depth scan runs first (top level 63 allowed)")
ENC_PLAIN = canonical(ENTRIES["a_action"]["body"])
_enc_case("entry_r3_plaintext_70_open_containers_are_encoding_not_corrupt", b"[" * 70 + b"x", "encoding", "70 open brackets then junk: encoding, never stored_copy_corrupt")
_enc_case("entry_r3_plaintext_junk_is_corrupt", b"[[[x", "stored_copy_corrupt", "a short plaintext that does not parse")
_enc_case("entry_r3_plaintext_with_a_third_key_is_corrupt", canonical({**ENTRIES["a_action"]["body"], "extra": 1}), "stored_copy_corrupt", "a plaintext { core, detail, extra }")
_enc_case("entry_r3_plaintext_not_an_object_is_corrupt", b"[]", "stored_copy_corrupt", "a plaintext that is an array")
_strings = general(12, reason="[" * 200 + '\\"' + "{" * 200 + "\\u005b")
_str_entry = f.seal_entry(make("author_a", EA, 5, ehash(ENTRIES["a_member_added"]), "entry", 12, _strings), SECRET, A.genesis, h("nonce strings").hex()[:24])
case("entry_r3_brackets_inside_strings_are_not_depth", "verify_entry", "anchored", {"stored": _str_entry, **SEC}, result={"entry_hash": ehash(_str_entry), "body_hash": _str_entry["body_hash"]})
# a clear entry deeper than 64 with a wrong signature is `encoding`: depth before any signer recovery
_bad_sig = {**_clear65, "sig": ENTRIES["a_action"]["sig"]}
case("entry_r3_depth_65_with_a_wrong_signature_is_encoding", "verify_entry", "anchored", {"stored": _bad_sig, "secret_configured": False}, "encoding",
     base="entry_r2_depth_64_clear_entry_of_trail0", mutation="detail.node one level deeper, sig of another entry: encoding before the signature")
COUPLED["entry_r3_depth_65_with_a_wrong_signature_is_encoding"] = {0, 1, 2, 3}

# C-45 (b), (c): the form is chosen by kind, never by the seal; the nonce is exactly 12 bytes (24 lowercase hex), tested before the cipher and the signer
def _form_args(who, **extra):
  e = ENTRIES[who]
  return {"header": e["header"], "core": e["body"]["core"], "detail": e["body"]["detail"], "private_key": KEYS["author_a"], **extra}


for who_, secret_, form_ in (("a_action", True, "enc"), ("genesis", True, "enc"), ("a_opened", True, "body"), ("b_conflict", True, "body"), ("a_opened", False, "body"), ("b_conflict", False, "body")):
  case("build_form_%s_%s" % (who_, "with_secret" if secret_ else "no_secret"), "build_entry_form", "anchored", _form_args(who_, secret_configured=secret_), result={"form": form_})
for name_, nonce_, mut_ in (("nonce_11_bytes", "00" * 11, "a nonce of 11 bytes"), ("nonce_13_bytes", "00" * 13, "a nonce of 13 bytes"), ("nonce_empty", "", "an empty nonce")):  # a nonce is bytes: its length is the rule shared by both languages (the text form is the Python test's)
  case("build_form_a_action_" + name_, "build_entry_form", "anchored", _form_args("a_action", secret_configured=True, nonce_hex=nonce_), "field",
       base="build_form_a_action_with_secret", mutation=mut_)

# C-45 (c): a reply is read from received bytes by one entry point; a number is a canonical uint token, judged on its text
_REPLY_BYTES = (("verify_write_reply_bytes", "write_reply_executed"), ("verify_verifier_reply_bytes", "reply_verified"), ("parse_list_reply_bytes", "list_empty"),
                ("parse_detail_reply_bytes", "detail_anchored_proof_anchored"))
for op_, base_ in _REPLY_BYTES:
  src_ = _case_named(base_)
  text_ = canonical(src_["args"]["value"]).decode()
  token_ = re.search(r'(?<=":)\d+(?=[,}])', text_)
  assert token_, base_
  extra_ = {"caller_scope": src_["args"]["caller_scope"]} if "caller_scope" in src_["args"] else {}
  bytes_name = op_.replace("_reply_bytes", "") + "_reply_bytes"
  case(bytes_name, op_, src_["context"], {"raw_hex": text_.encode().hex(), **extra_}, result=None)
  for form_, expect_ in (("0.0", "encoding"), ("1.0", "encoding"), ("1e0", "encoding"), ("1.5", "encoding"), ("-0", "encoding"), ("-1", "encoding"), ("01", "encoding"), ("12345678901234567", "range")):  # "-1": C-57
    mutated_ = text_[:token_.start()] + form_ + text_[token_.end():]
    case("%s_number_%s" % (bytes_name, form_.replace(".", "_").replace("-", "minus_")), op_, src_["context"], {"raw_hex": mutated_.encode().hex(), **extra_}, expect_,
         base=bytes_name, mutation="the integer token %s read as %s" % (token_.group(), form_))

# C-49: inside the fields stage the count rule comes before the order rule. One listed batch twice breaks both (`batch_count` 3 against 4 listed,
# and not strictly ascending): the class is `field`. This case breaks two rules on purpose; `anchor_batches_duplicated` keeps the count and is `order`.
anchor_neg("c49_batches_element_twice_count_before_order", "first batch listed twice in a row (4 listed), core unchanged (batch_count 3), re-signed",
           reanchor(lambda c, b: b.insert(1, b[0])), "field")

# ---------------------------------------------------------------------------------- lane-0 g2 (C-50 to C-53) ---

# C-50 (step 4a d): position 0 is in one stream per trail. Among the streams of one `pre_anchoring` value at most one has head 0 or verified_through 0.
def _reply_streams(base_, edit_):
  value_ = copy.deepcopy(_case_named(base_)["args"]["value"])
  edit_(value_["streams"])
  return {"value": value_}


_stream_of = lambda streams_, epoch_: next(s_ for s_ in streams_ if s_["epoch"] == epoch_)
for name_, edit_, mut_ in (
    ("reply_g2_two_streams_show_position_0", lambda st: _stream_of(st, "b1b1b1b1b1b1b1b1").update(head=0, verified_through=0),
     "worked rejection 10: a second stream (same pre_anchoring) with head 0 and verified_through 0 beside the genesis stream"),
    ("reply_g2_two_streams_show_position_0_head_only", lambda st: _stream_of(st, "b1b1b1b1b1b1b1b1").update(head=0, verified_through=None),
     "a second stream (same pre_anchoring) with head 0 and verified_through null beside the genesis stream")):
  case(name_, "verify_verifier_reply", "anchored", _reply_streams("reply_verified", edit_), "field", base="reply_verified", mutation=mut_)
  COUPLED[name_] = {3}
case("reply_g2_pre_anchoring_stream_at_position_0_beside_genesis", "verify_verifier_reply", "anchored",
     _reply_streams("reply_verified", lambda st: _stream_of(st, "b2b2b2b2b2b2b2b2").update(head=0, verified_through=0)),
     base="reply_verified", mutation="the pre_anchoring stream b2 at head 0 and verified_through 0 beside the genesis stream (another pre_anchoring value): accepted")

# C-51: the two-fault vectors (a separate named group: each breaks two rules on purpose, the earlier of the two decides). Raw bytes as raw_hex.
_row1_value = copy.deepcopy(_case_named("reply_verified")["args"]["value"])
_row1_value["anchors"][0]["time_s"] = 4444444444444444
_row1_value["anchors"][0]["batches"] = [_row1_value["anchors"][0]["batches"][0]] * 2 if _row1_value["anchors"][0]["batches"] else []
_row1_text = canonical(_row1_value).decode()
assert '"time_s":4444444444444444' in _row1_text
_two_fault = [
  ("c51_row1_duplicate_batch_then_time_s_2_64", "verify_verifier_reply_bytes", "anchored",
   {"raw_hex": _row1_text.replace('"time_s":4444444444444444', '"time_s":18446744073709551616', 1).encode().hex()}, "range",
   "a batch listed twice in one anchor (field) and a time_s of 2^64 (range): the integer token is judged first"),
  ("c51_row2_depth_65_then_17_digit_token", "loads_canonical", "anchored",
   {"raw_hex": (b'{"a":' + b"[" * 65 + b"]" * 65 + b',"b":12345678901234567}').hex()}, "encoding",
   "65 nested arrays (encoding, P1) before a 17-digit token (range, P3)"),
  ("c51_row5_17_digit_token_then_float_form", "loads_canonical", "anchored", {"raw_hex": b"[12345678901234567,0.0]".hex()}, "encoding",
   "a 17-digit token (range, deferred) before the form 0.0 (encoding, P2): encoding"),
]
for name_, op_, ctx_, args_, expect_, mut_ in _two_fault:
  case(name_, op_, ctx_, args_, expect_, base="reply_verified" if "reply" in op_ else "canonical_0", mutation=mut_)
  COUPLED[name_] = {0, 1, 2, 3}
# row 3: the plaintext of an enc entry: a closer with nothing open, then 64 nested arrays: the depth scan sees 64 (limit 63) -> encoding
_enc_case("c51_row3_plaintext_closer_then_64_nested_arrays", b"]" + b"[" * 64 + b"]" * 64, "encoding", "a plaintext that starts with a closer and holds 64 nested arrays: encoding, not stored_copy_corrupt")
# C-51 (a) P1: a closer with nothing open leaves the counter at 0
case("c51_closers_with_nothing_open_do_not_go_below_0", "loads_canonical", "anchored", {"raw_hex": (b"]]]" + b"[" * 65).hex()}, "encoding",
     base="canonical_0", mutation="three closers with nothing open, then 65 open brackets")
# C-52 (a): open_entry measures the whole envelope first, before body_hash, the digest and the decryption
case("open_entry_depth_65_clear_envelope_with_matching_body_hash", "open_entry", "anchored", {"stored": _clear65, "secret_configured": False}, "encoding",
     base="entry_r2_depth_64_clear_entry_of_trail0", mutation="detail.node one level deeper, body_hash matching: open_entry measures the envelope first")
COUPLED["open_entry_depth_65_clear_envelope_with_matching_body_hash"] = {0, 1, 2, 3}
case("open_entry_clear_entry_of_trail0", "open_entry", "anchored", {"stored": _clear64, "secret_configured": False}, result={"body_hash": _clear64["body_hash"]},
     base=None, mutation=None)

# C-52 (b): a null optional argument is an absent one; a wrong type is `field`, tested before the object is read
_three = _case_named("anchor_three_batches")
case("anchor_three_batches_batch_sigs_null", "verify_anchor", "anchored", {**_three["args"], "batch_sigs": None}, result={"root": _three["result"]["root"], "batches_root": None},
     base="anchor_three_batches", mutation="batch_sigs null is absent: the root is not judged")
for name_, base_, edits_ in (
    ("entry_audit_secret_not_hex", "entry_a_action", {"audit_secret_hex": "zz"}), ("entry_audit_secret_a_number", "entry_a_action", {"audit_secret_hex": 5}),
    ("entry_member_key_a_list", "entry_a_action", {"member_key_hex": [1]}), ("entry_secret_configured_text", "entry_a_action", {"secret_configured": "yes"}),
    ("batch_member_key_a_number", "batch_batch1", {"member_key_hex": 7}), ("batch_leaves_text", "batch_batch1", {"leaves": "x"}),
    ("anchor_batch_sigs_a_list", "anchor_three_batches", {"batch_sigs": []}), ("anchor_chain_seq_a_number", "anchor_three_batches", {"chain_seq": 1}),
    ("anchor_chain_root_a_number", "anchor_three_batches", {"chain_root": 1}), ("anchor_member_key_text", "anchor_three_batches", {"member_key_hex": "not hex"}),
    ("drain_genesis_entry_a_number", "drain", {"genesis_entry": 5}), ("drain_member_key_a_list", "drain", {"member_key_hex": []}),
    ("proof_member_key_a_number", "proof_anchored", {"member_key_hex": 3})):
  src_ = _case_named(base_)
  case("aux_wrong_type_" + name_, src_["op"], src_["context"], {**src_["args"], **edits_}, "field", base=base_, mutation="optional argument of the wrong type: " + json.dumps(edits_))
  COUPLED["aux_wrong_type_" + name_] = {0, 1, 2, 3}

# Found by the differential corpus of C-53 (the `resigned` and `aux_arg` classes). C-9 stage 2: with the member key given, a signed member id of another type is not
# the member id of the signer: `binding`, never `field`. C-51 (b): the pairs of a `leaves` argument are read, in index order, before their count is compared with
# tree_size: a pair that is not [entry_hash, sig] is `field`, not `ranges_invalid`.
_opened_ = copy.deepcopy(_case_named("entry_a_opened")["args"])
_opened_["stored"]["header"]["author_member_id"] = 7
_opened_["stored"] = resign_header(_opened_["stored"], "author_a")
case("c53_entry_author_member_id_a_number_is_binding", "verify_entry", "anchored", _opened_, "binding", base="entry_a_opened",
     mutation="author_member_id 7 (a number), signed again, member key given: stage 2 is binding")
_drain_ = copy.deepcopy(_case_named("drain")["args"])
_drain_["value"] = resign_flat("drain", {**_drain_["value"], "member_id": 7}, "author_b")
case("c53_drain_member_id_a_number_is_binding", "verify_drain", "anchored", _drain_, "binding", base="drain", mutation="member_id 7 (a number), signed again, member key given")
_drain2_ = copy.deepcopy(_case_named("drain")["args"])
_drain2_["value"] = resign_flat("drain", {**_drain2_["value"], "member_id": None}, "author_b")
case("c53_drain_member_id_null_is_binding", "verify_drain", "anchored", _drain2_, "binding", base="drain", mutation="member_id null, signed again, member key given")
for name_, leaves_ in (("one_number", [1]), ("one_empty_pair", [[]])):
  args_ = {**copy.deepcopy(_case_named("batch_batch3")["args"]), "leaves": leaves_}
  case("c53_batch_leaves_%s_is_field" % name_, "verify_batch", "anchored", args_, "field", base="batch_batch3",
       mutation="leaves %s: a pair that is not [entry_hash, sig] is read before the count is compared with tree_size" % json.dumps(leaves_))
  COUPLED["c53_batch_leaves_%s_is_field" % name_] = {3}

# the member id of another type breaks stage 2 (binding) and the field rule of stage 3 on purpose: the first stage is the expected class
COUPLED.update({"c53_entry_author_member_id_a_number_is_binding": {2, 3}, "c53_drain_member_id_a_number_is_binding": {2, 3}, "c53_drain_member_id_null_is_binding": {2, 3}})

# ------------------------------------------------------------------------------------------------ lane-0 g2b (C-54 to C-60) ---

# C-54 (finding 1 NOT adopted): `verified_through` is inclusive and position 0 adds nothing to `counts.verified`. Codex's input (counts.verified 4 over the
# streams a1 at 4 and c0 at 0) is accepted on purpose: the sum 4 is the count. One below it (3) is `field`.
_g2b_value = lambda verified: {**copy.deepcopy(_case_named("reply_verified")["args"]["value"]),
                               "counts": {**_case_named("reply_verified")["args"]["value"]["counts"], "verified": verified}}
case("reply_g2b_prefix_sum_equals_verified_genesis_adds_nothing", "verify_verifier_reply", "anchored", {"value": _g2b_value(4)},
     base="reply_verified", mutation="counts.verified 4: Codex's g2b finding 1 input, accepted (C-54: position 0 adds nothing to the sum)")
case("reply_g2b_prefix_sum_one_above_verified", "verify_verifier_reply", "anchored", {"value": _g2b_value(3)}, "field",
     base="reply_verified", mutation="counts.verified 3 below the prefix sum 4 (C-54)")
COUPLED["reply_g2b_prefix_sum_one_above_verified"] = {3}

# C-57: the canonical bytes of reply_verified with counts.verified as the token -1: P2 `encoding`, never `range`
_verified_text = canonical(_case_named("reply_verified")["args"]["value"]).decode()
assert '"verified":9' in _verified_text
case("reply_bytes_counts_verified_minus_1", "verify_verifier_reply_bytes", "anchored", {"raw_hex": _verified_text.replace('"verified":9', '"verified":-1', 1).encode().hex()}, "encoding",
     base="verify_verifier_reply_bytes", mutation="counts.verified written as the token -1 (C-45 c, C-57)")
case("c57_row6_17_digit_token_then_minus_1", "loads_canonical", "anchored", {"raw_hex": b"[12345678901234567,-1]".hex()}, "encoding",
     base="canonical_0", mutation="a 17-digit token (range, P3) before the token -1 (encoding, P2): encoding (C-57 row 6)")
COUPLED["c57_row6_17_digit_token_then_minus_1"] = {0, 1, 2, 3}

# C-55: `open_entry` called directly: argument types in the order of the signature, then the depth of the whole value
_open_base = "open_entry_clear_entry_of_trail0"
for name_, stored_, mut_ in (("open_entry_stored_null", None, "stored null"), ("open_entry_stored_array", [], "stored an array"), ("open_entry_stored_string", "x", "stored a string")):
  case(name_, "open_entry", "anchored", {"stored": stored_, "secret_configured": False}, "field", base=_open_base, mutation=mut_ + " (C-55 1)")
case("open_entry_clear_secret_boolean", "open_entry", "anchored", {"stored": _clear64, "audit_secret_hex": True, "secret_configured": False}, "field",
     base=_open_base, mutation="a Boolean audit secret with a clear envelope that needs none (C-55 2)")
case("open_entry_clear_secret_null", "open_entry", "anchored", {"stored": _clear64, "audit_secret_hex": None, "secret_configured": False}, result={"body_hash": _clear64["body_hash"]},
     base=_open_base, mutation="a null audit secret is absent (C-52 b, C-55 2)")
case("open_entry_clear_genesis_number", "open_entry", "anchored", {"stored": _clear64, "genesis": 5, "secret_configured": False}, "field",
     base=_open_base, mutation="genesis the number 5 (C-55 3)")
case("open_entry_clear_genesis_not_a_hash", "open_entry", "anchored", {"stored": _clear64, "genesis": "x", "secret_configured": False}, "field",
     base=_open_base, mutation="genesis a text that is not a hash (C-55 3): the type is right, the form is not")
case("open_entry_secret_boolean_and_depth_65", "open_entry", "anchored", {"stored": _clear65, "audit_secret_hex": True, "secret_configured": False}, "field",
     base=_open_base, mutation="a Boolean secret and a clear envelope of depth 65: the argument types come before the depth (C-55 4)")
case("open_entry_enc_entry_with_secret", "open_entry", "anchored", {"stored": STORED["a_action"], "audit_secret_hex": SECRET.hex()}, result={"body_hash": ENTRIES["a_action"]["body_hash"]})
case("open_entry_enc_entry_without_secret", "open_entry", "anchored", {"stored": STORED["a_action"]}, "stored_copy_corrupt", base="open_entry_enc_entry_with_secret",
     mutation="an enc entry and no audit secret: the body cannot be opened (C-55: a needed secret that is absent keeps Python's result, in both languages)")

# C-56 (a): the inclusion proof is read in schema order and a path cap is tested when its field is reached
proof_neg("g2b_v3_with_path_13", "v 3 and a path of 13 hashes: v is read first", mproof(lambda p: p.update(v=3, path=[ZERO] * 13), PROOF_PLAIN), "field", base="proof_batch_only")
proof_neg("g2b_path_13_alone", "a path of 13 hashes alone", mproof(lambda p: p.update(path=[ZERO] * 13), PROOF_PLAIN), "merkle", base="proof_batch_only")
proof_neg("g2b_anchor_leaf_index_range_before_path_13", "anchor.leaf_index 4096 and anchor.path of 13 hashes: leaf_index is read first",
          mproof(lambda p: p["anchor"].update(leaf_index=4096, path=[ZERO] * 13)), "range")
# C-56 (b): detail.member is read whole before the tenant pairing
body_neg("entry_g2b_member_seq_2_64_with_tenant_set", "a_member_added", "core.tenant_id set and detail.member.seq 2^64, re-signed: the value's own range comes before the pairing",
         lambda o: (o["body"]["core"].update(tenant_id="tenant"), o["body"]["detail"]["member"].update(seq=str(2 ** 64))), "range")

# C-58: known_bound null is absent
_marker_pages = [MARKER, None, None]
case("union_pages_marker", "union_pages", "anchored", {"pages": _marker_pages, "address": ADDR["author_a"], "kind": "marker"}, result={"elements": MARKER["epochs"]})
case("union_pages_known_bound_null_equals_omitted", "union_pages", "anchored", {"pages": _marker_pages, "address": ADDR["author_a"], "kind": "marker", "known_bound": None},
     result={"elements": MARKER["epochs"]}, base="union_pages_marker", mutation="known_bound null is the omitted argument (C-58)")
case("union_pages_inventory", "union_pages", "anchored", {"pages": [INVENTORY], "address": ADDR["node_d"], "kind": "inventory"}, result={"elements": INVENTORY["pairs"]})
for name_, bound_, expect_ in (("negative", -1, "range"), ("text", "1", "field"), ("boolean", True, "field")):
  case("union_pages_known_bound_" + name_, "union_pages", "anchored", {"pages": _marker_pages, "address": ADDR["author_a"], "kind": "marker", "known_bound": bound_}, expect_,
       base="union_pages_marker", mutation="known_bound %s" % json.dumps(bound_))

# found by the differential corpus of C-59 (aux_arg, `leaves`): the sig of a leaf is read for its shape only (C-51 b), so a leaf with the zero sig (r = 0, which C.0 check 3 refuses
# for a real signature) is a leaf whose root does not reproduce `merkle_root`: `merkle`, not `signature`. TypeScript read it so; Python called the strict leaf builder.
_one_leaf = copy.deepcopy(_case_named("batch_batch2_single_leaf")["args"])
_one_leaf["leaves"] = [[ZERO, "0x" + "00" * 65]]
case("batch_g2b_leaf_with_the_zero_sig_is_merkle", "verify_batch", "anchored", _one_leaf, "merkle", base="batch_batch2_single_leaf",
     mutation="the leaf pair [ZERO hash, zero sig]: the sig is read for its shape only, so the root differs (C-51 b)")
COUPLED["batch_g2b_leaf_with_the_zero_sig_is_merkle"] = {3}

# C-60 (4): the writing layer of member_added and member_removed also stores detail.node = { address: detail.member.node } (C-2 takes any canonical object)
_node_address = lambda o: o["body"]["detail"].update(node={"address": o["body"]["detail"]["member"]["node"]})
case("entry_c60_member_added_detail_node_address", "verify_entry", "anchored", {"stored": forged("c60 node address", "a_member_added", _node_address), **SEC},
     result={"entry_hash": ehash(forged_plain("a_member_added", _node_address)), "body_hash": forged_plain("a_member_added", _node_address)["body_hash"]},
     base="entry_a_member_added", mutation="detail.node { address } beside detail.member, re-signed: accepted (C-60 4)")

# --------------------------------------------------------------------------------------------------------- the file ---

OPS = {
  "loads_canonical": "args { raw_hex }: parse bytes, require them to be the RFC 8785 form of what they hold",
  "verify_entry": "args { stored, audit_secret_hex?, secret_configured?, member_key_hex? }: parse, bind to the context, check the signer, then the body",
  "verify_batch": "args { stored, member_key_hex?, leaves? }: leaves is a list of [entry_hash, sig]",
  "verify_anchor": "args { stored, member_key_hex?, batch_sigs?, chain_seq?, chain_root? }: batch_sigs maps batch_hash to sig; a stored record with no `batches` is { core, sig } (C-35 e), judged against chain_seq and chain_root, both required (C-37 d), and its result has batches_root null",
  "verify_marker": "args { value }", "verify_inventory": "args { value }",
  "verify_drain": "args { value, member_key_hex?, genesis_entry? }",
  "verify_inclusion_proof": "args { proof, member_key_hex? }",
  "payload_hash": "args { salt, payload }: SHA-256('redmesh.audit-payload/2' || the 32 salt bytes || canonical(payload)) as a hash; result { payload_hash }",
  "check_member_id": "args { member_key_hex, node, member_id }: member_id(member_key, context.trail, node) == member_id",
  "verify_signature": "args { sig, digest_hex, signer }: C.0 checks 1 to 4",
  "verify_write_reply": "args { value }: the write reply of 3.15 D; its receipt is checked as an entry header against the context",
  "parse_list_reply": "args { value, caller_scope }: the list reply of 3.15 D (C-27) for caller_scope admin or reader (C-38 d): shape, row rules, state pairings (C-35 f), node fields by scope (C-32), cursor, no duplicate row; no context is read",
  "parse_detail_reply": "args { value, caller_scope }: the detail reply of 3.15 D (C-27): its entry as a row, then epoch, nseq, request_id, actor_signature, batch_hash, anchor, node_facts by kind and by scope (C-38 b, d) and the pairings with the state; no context is read",
  "verify_verifier_reply": "args { value }: the verifier output schema 3 of 3.15 D (shape, orders, cross-field rules, the derivation chain of C-36 in its 8 steps, the trail verdict of its own facts), then ns, genesis_hash, trail_id and chain against the context",
  "trail_verdict": "args { facts: { anchoring, chain_read, membership_check, disputed, last_seq, genesis_state, anchor_gap, settled_conflict } }: the trail table of 3.15 D in its order (C-15); result { trail }",
  "page_field": "args { addr, page }: the store field `<addr>.<page, 6 digits>` of area m or i (C-18); page 0 to 999999; result { field }",
  "parse_page_field": "args { field }: the strict inverse, `<0x + 40 lowercase hex>.<exactly 6 ASCII digits>`; result { addr, page }",
  "build_marker": "args { author, private_key, count }: a writer signs a marker of `count` epochs 1, 2, ... as %016x; result { elements }; count above 1024 is page_cap (rule 40a). A reader checks no count",
  "build_inventory": "args { node, private_key, count }: the same with pairs [ node, %016x ]; result { elements }; above 1024 is page_cap",
  "build_batch": "args { committer, committer_member_id, private_key, leaf_sig, count }: a committer cuts `count` ranges of one leaf each (range i = 1..count: author = committer, epoch %016x of i, seq 1 to 1, head_entry_hash 0x%064x, leaf hash 0x%064x of i) as bseq 1 of the context's trail; result { ranges }; above 1024 is ranges_cap (rule 40b, C-19)",
  "drain_storable": "args { node, private_key, count }: a drain statement of `count` heads is always signed; result { storable } is whether it may be written to area d: at most 2048 heads (C-19)",
  "verify_write_reply_bytes": "args { raw_hex }: the write reply read from received bytes by the canonical parser (C-45 c), then verify_write_reply",
  "verify_verifier_reply_bytes": "args { raw_hex }: the same for the verifier reply",
  "parse_list_reply_bytes": "args { raw_hex, caller_scope }: the same for the list reply",
  "parse_detail_reply_bytes": "args { raw_hex, caller_scope }: the same for the detail reply",
  "open_entry": "args { stored, audit_secret_hex?, genesis?, secret_configured? }: the plain body of a stored copy opened directly (C-52 a, C-55): `stored` is an object, the secret is bytes or null, genesis (default: the context's) is a hash text or null (else field, in that order), then it measures the whole envelope (encoding), then body_hash, the digest and the decryption; an enc entry with no secret is stored_copy_corrupt; result { body_hash } of the body it holds",
  "union_pages": "args { pages, address, kind, known_bound? }: the union of the pages of a marker or inventory field (C-34, C-40); known_bound null is the omitted argument (C-58); result { elements } ascending (inventory pairs as [node, epoch])",
  "build_entry_form": "args { header, core, detail, private_key, secret_configured, nonce_hex? }: result { form } is `enc` or `body`; the form is chosen by kind (entry, deployment_genesis: enc), not by the seal; a nonce that is not 24 lowercase hex is field (C-45 b)",
  "build_entry": "args { header, core, detail, private_key, reason_len, secret_configured }: signs the entry whose detail also has reason = 'x' * reason_len. The form is chosen first: a kind entry or deployment_genesis off trail0 with secret_configured false is stored_form and nothing is signed (C-37 c). Then the depth (C-37 b) and unless its stored form (enc when secret_configured, else body) is above 393,216 bytes of canonical JSON, then record_too_large (rule 40c, C-20); result { stored_size } the canonical bytes of that stored form"
}


def steps():
  """Every hash of every positive object with its exact preimage bytes: a second implementation checks each step."""
  out = []
  for name, stored in ENTRIES.items():
    header_, core, detail = stored["header"], stored["body"]["core"], stored["body"]["detail"]
    dh, bh = f.detail_hash(detail), stored["body_hash"]
    digest = f.entry_digest(header_, bh)
    out.append({"name": name, "kind": "entry", "author": next(x for x in ADDR if ADDR[x] == header_["author"]),
                "detail_preimage_hex": canonical(detail).hex(), "detail_hash": dh,
                "body_preimage_hex": canonical({"core": core, "detail_hash": dh}).hex(), "body_hash": bh,
                "digest_preimage_hex": canonical({**header_, "body_hash": bh}).hex(), "digest": to_text(digest),
                "message": to_text(k.signing_message(digest)), "sig": stored["sig"], "entry_hash": ehash(stored),
                "leaf_hex": f.leaf(ehash(stored), stored["sig"]).hex(), "stored": STORED[name], "stored_form": "enc" if "enc" in STORED[name] else "body"})
  for name, b in BATCHES.items():
    d = f.batch_digest(b["core"])
    out.append({"name": name, "kind": "batch", "committer": next(x for x in ADDR if ADDR[x] == b["core"]["committer"]), "ranges_preimage_hex": canonical(b["ranges"]).hex(),
                "ranges_hash": f.ranges_hash(b["ranges"]), "digest_preimage_hex": canonical(b["core"]).hex(), "digest": to_text(d),
                "message": to_text(k.signing_message(d)), "sig": b["sig"], "batch_hash": BH(b), "batch_leaf_hex": f.leaf(BH(b), b["sig"]).hex(), "stored": b})
  for name, r in RECORDS.items():
    d = f.anchor_digest(r["core"])
    out.append({"name": name, "kind": "anchor_record", "committer": next(x for x in ADDR if mid(x) == r["core"]["committer"]), "digest_preimage_hex": canonical(r["core"]).hex(),
                "digest": to_text(d), "message": to_text(k.signing_message(d)), "sig": r["sig"], "root_preimage_hex": (d + bytes.fromhex(r["sig"][2:])).hex(),
                "root": ROOT(r), "stored": r})
  for name, obj, tag, who in (("marker", MARKER, "marker", "author_a"), ("inventory", INVENTORY, "inventory", "node_d"), ("drain", DRAIN, "drain", "author_b"),
                              ("drain_genesis_stream_only", DRAIN_GENESIS_ONLY, "drain", "author_a")):
    body = {x: y for x, y in obj.items() if x != "sig"}
    d = f._signed_digest(tag + "/2", body)
    out.append({"name": name, "kind": tag, "signer": who, "digest_preimage_hex": canonical(body).hex(), "digest": to_text(d), "message": to_text(k.signing_message(d)),
                "sig": obj["sig"], "value": obj})
  return out


# Rejections that cannot break one stage only: name -> the stages allowed to fail (the first one reports).
# A negative `occurred_at` has no canonical form, so the digest step (stage 2) and the field rule (stage 3) both report `range`.
COUPLED.update({"entry_occurred_at_negative": {2, 3}, "batch_ranges_replaced_by_list_nested_70_deep": {0, 3}})


def trail_specs():
  return {name: {"ns": c.ns, "evm_chain_id": c.evm_chain_id, "registry": c.registry, "genesis": c.genesis, "trail": c.trail, "trail0": c.trail0,
                   "genesis_preimage_hex": c.ns.encode().hex(), "trail_preimage_hex": canonical({"evm_chain_id": c.evm_chain_id, "genesis": c.genesis, "registry": c.registry}).hex()}
          for name, c in CONTEXTS.items()}


def assert_vectors_are_isolated(trails):
  """Proves what the file claims. Every accepted case gives exactly its recorded result (a fixed key set per operation, C-11).
  Every rejection breaks the rules of exactly one stage of C-9 (trail binding, signature binding, field rules), and the
  error class of that stage is the one expected: a rejection with a second violation, or one that hides it behind the
  first, fails here, not in a consumer."""
  from extensions.business.cybersec.red_mesh.tests import audit_v2_vector_ops as ops
  for item in CASES:
    if item["expect"] == "ok":
      assert ops.run_case(item, trails) == item.get("result"), item["name"]
      continue
    checks = ops.case_checks(item, trails)
    if checks is None:
      continue
    failed = f.stages_failed(checks)
    assert failed and set(failed) <= COUPLED.get(item["name"], {min(failed, default=0)}), (item["name"], failed)
    assert failed[min(failed)] == item["expect"], (item["name"], failed, item["expect"])


def flag_schema_rejections():
  """Every accepted object must satisfy the JSON Schema; a rejected one that the schema also refuses is flagged `schema_rejects`.
  The rest of the rejections break a rule a schema cannot state (an order, a cross-field rule, a hash, a signature)."""
  from extensions.business.cybersec.red_mesh.tests import audit_v2_vector_ops as ops
  for item in CASES:
    errors = ops.schema_errors(item)
    assert not (errors and item["expect"] == "ok"), (item["name"], errors[:2])
    if errors and item["expect"] != "ok":
      item["schema_rejects"] = True


def build():
  trails = trail_specs()
  assert_vectors_are_isolated(trails)
  flag_schema_rejections()
  return {
    "description": "Audit Trail v2 format vectors (design 3.15, Revision 8, fields frozen). Language neutral: every object, preimage, hash and signature is "
                   "given as text or hex; cases[] are runnable in any language by the op named in ops. Written by tests/audit_v2_vectors_build.py from the Python "
                   "implementation; not yet cross-checked by a second implementation (TypeScript and Solidity consume this file later).",
    "TEST_ONLY": "Every private key, the audit secret and the member key below are derived from public labels (sha256 of 'redmesh audit-v2 TEST-ONLY vector ' + name). "
                 "They protect nothing. Never use one outside a vector or a test.",
    "scheme": {
      "canonical": "RFC 8785 over objects, arrays, strings, integers 0..2^53-1, booleans, null; ASCII keys; UTF-8",
      "tags": "ASCII 'redmesh.audit-<name>/2', no terminator; hash(tag || parts)",
      "signature": "message = keccak256('\\x19Ethereum Signed Message:\\n32' || digest); secp256k1 RFC 6979; sig = r||s||v, v in {27,28}, s <= n/2; lowercase hex with 0x",
      "leaf": "32 raw hash bytes || 65 raw sig bytes (97 bytes); Merkle = RFC 6962 (audit_merkle_vectors.json)",
      "member_key": "HKDF-SHA256(ikm = audit secret, salt = empty, info = 'redmesh.audit-member-key/2', 32)",
      "member_id": "HMAC-SHA256(member_key, 'redmesh.audit-member/2' || trail(32) || address(20))",
      "kid": "first 8 bytes of SHA-256('redmesh.audit-kid/2' || key bytes), 16 hex; enc.kid takes the audit secret, member_kid the member key",
      "enc": "AES-256-GCM; key = HKDF-SHA256(audit secret, salt empty, info = 'redmesh.audit-body/2|' || genesis text (66 chars), 32); nonce 12 bytes (24 hex); aad = entry digest (32 bytes); ct = ciphertext || 16-byte tag, base64; plaintext = canonical({core, detail})",
      "check_order": "C-9: (1) trail binding, (2) signature binding (C.0 checks 1 to 4, then the signed member id when the member key is given), (3) every other rule; the first failing step reports its class. Every rejection breaks exactly one rule: a case that changes signed content is signed again, except the cases about the signature",
      "results": "C-11: an accepted case's result has the fixed key set of its operation, and a value not established is null. verify_entry { entry_hash, body_hash }; verify_batch { batch_hash, merkle_root, tree_size }; verify_anchor { root, batches_root }; verify_inclusion_proof { result, entry_hash, batch_hash, seq, root } (seq and root null without an anchor); verify_signature { message_hex }; loads_canonical { canonical_hex }; trail_verdict { trail }; the other operations have no result",
      "schema": "schemas/audit_v2.schema.json (draft 7, shape only: key sets, text forms, enums, bounds). Every accepted object satisfies it; a rejected case with schema_rejects true is also refused by it, a rejected case without the flag breaks a rule a schema cannot state (an order, a cross-field rule, a hash, a signature)",
      "errors": "expect is one of ok, encoding, field, range, signature, binding, hash, order, ranges_invalid, ranges_bytes, merkle, stored_copy_corrupt, stored_form, page_cap, ranges_cap, record_too_large",
    },
    "test_only": {"keys": {name: {"private_key": key, "address": ADDR[name]} for name, key in KEYS.items()}, "audit_secret_hex": SECRET.hex(), "member_key_hex": MKEY.hex(),
                  "audit_kid": k.key_id(SECRET), "member_kid": k.key_id(MKEY), "genesis_entry": GENESIS_HASH, "owner": "0x" + "0a" * 20},
    "contexts": trails,
    "member_ids": MEMBER_IDS,
    "ops": OPS,
    "steps": steps(),
    "cases": CASES,
  }


def dump(data):
  """One top-level key per block and one list item per line: a vector is a line, a diff reads."""
  lines = ["{"]
  keys = list(data)
  for i, key in enumerate(keys):
    value, comma = data[key], "," if i < len(keys) - 1 else ""
    if isinstance(value, list):
      lines.append(" %s: [" % json.dumps(key))
      lines.extend("  " + json.dumps(item, separators=(",", ":"), ensure_ascii=False) + ("," if j < len(value) - 1 else "") for j, item in enumerate(value))
      lines.append(" ]" + comma)
    else:
      lines.append(" %s: %s%s" % (json.dumps(key), json.dumps(value, separators=(",", ":"), ensure_ascii=False), comma))
  lines.append("}")
  return "\n".join(lines) + "\n"


if __name__ == "__main__":
  text = dump(build())
  if "--check" in sys.argv:
    sys.exit(0 if open(PATH).read() == text else "audit_v2_vectors.json is stale: rerun the builder")
  with open(PATH, "w") as handle:
    handle.write(text)
  print("wrote", PATH, len(text.splitlines()), "lines,", len(CASES), "cases")
