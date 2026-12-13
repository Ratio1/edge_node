"""Audit Trail v2 formats: the signed objects of design 3.15 C, built, hashed, signed, parsed and verified.

Entry (header, body, stored forms, receipt, genesis entry), batch record, anchor record, marker, epoch inventory, drain
statement and inclusion proof. Pure and deterministic: a caller draws every random value (salt, ids, epochs, nonce).
`parse_*` checks structure, types, ranges, ordering and the signature *form* (C.0 checks 1 to 3); `verify_*` also
recomputes every hash and checks the signer (C.0 check 4), the trail binding and, when given the member key, member ids.
The Merkle tree is `audit_merkle` (opaque leaves, explicit size); the 4096 cap and the unique-leaf rule live here.

Names that tie the code to the spec: tags are `redmesh.audit-<name>/2`; an `*_hash` is the hash of a digest, never of
signature bytes; a commitment leaf (`leaf`) is the 32 hash bytes followed by the 65 signature bytes.
"""
import re

from . import audit_merkle
from .audit_v2_encoding import (BATCH_CAP, BINDING, CORRUPT, FIELD, HASH, MAX_SEQ12, MERKLE, RANGE, RANGES_BYTES,
                                RANGES_INVALID, STORED_FORM, TAG_PREFIX, ZERO, ZERO_ADDR, AuditFormatError, canonical,
                                check, check_ascending, check_bool, check_enum, check_list, check_object,
                                check_request_id, check_str, check_uint, from_text, genesis_hash_of, loads_canonical,
                                tagged, to_text, trail_id_of)
from .audit_v2_keys import (check_member_id, check_signer, decrypt_body, encrypt_body, parse_sig, recover_signer,
                            sign_digest)

VERSION = 2
KINDS = ("entry", "stream_opened", "conflict_observed", "deployment_genesis")
OUTCOMES = ("allowed", "denied", "failed")
DETAIL_TYPES = ("action", "event", "failure")
MAX_PATH = 12  # a tree of 4096 leaves has paths of 12 hashes; a longer path is refused before it is parsed
_CREATED_BY = re.compile(r"[A-Za-z0-9]{6,8}")

_HEADER = ("v", "trail", "author", "author_member_id", "epoch", "nseq", "prev_hash", "entry_id", "kind", "occurred_at")
_CORE = ("tenant_id", "action", "object_kind", "outcome")
_DETAIL_REQUIRED = ("type", "salt", "actor", "object_id", "payload_hash", "request_id")
_DETAIL_OPTIONAL = ("reason", "ref", "decision", "node", "member")
_PARAM_UINTS = ("term_ms", "cadence_ms", "anchor_interval_ms", "takeover_ticks", "drain_window", "time_slack_ms")
_GENESIS_FIELDS = ("format", "evm_chain_id", "registry", "contract_version", "deployment_id", "tenant_id", "owner", "node_count",
                   "members", "params", "versions", "created_at", "created_by", "audit_kid", "member_kid")
_PROTOCOL_CORE = {
  "stream_opened": {"tenant_id": "", "action": "stream_opened", "object_kind": "stream", "outcome": "allowed"},
  "conflict_observed": {"tenant_id": "", "action": "conflict_observed", "object_kind": "stream", "outcome": "allowed"},
  "deployment_genesis": {"tenant_id": "", "action": "deployment_genesis", "object_kind": "deployment", "outcome": "allowed"},
}
_MEMBER_ACTIONS = ("member_added", "member_removed")


def leaf(hash_text, sig):
  """A commitment leaf (C.1, C.2, C.3): the 32 raw bytes of the hash, then the 65 bytes of its `sig`: 97 bytes."""
  parse_sig(sig)
  return from_text(hash_text) + bytes.fromhex(sig[2:])


def _signed_digest(tag, value):
  return tagged(TAG_PREFIX + tag, canonical(value))


def _unsigned(value, field="sig"):
  return {key: item for key, item in value.items() if key != field}


# =============================================================================================================== entry ===

def payload_hash(salt, payload):
  """`SHA-256("redmesh.audit-payload/2" || salt bytes || canonical(payload))` as text. Compare a retry with the stored
  entry's own salt."""
  return to_text(tagged(TAG_PREFIX + "payload/2", from_text(salt, "salt", "salt"), canonical(payload)))


def detail_hash(detail):
  return to_text(tagged(TAG_PREFIX + "detail/2", canonical(detail)))


def body_hash(core, detail):
  return to_text(tagged(TAG_PREFIX + "body-hash/2", canonical({"core": core, "detail_hash": detail_hash(detail)})))


def entry_digest(header, body_hash_text):
  """32 raw bytes: `SHA-256("redmesh.audit-entry-digest/2" || canonical({ ...header, body_hash }))`."""
  return _signed_digest("entry-digest/2", {**header, "body_hash": body_hash_text})


def entry_hash(digest):
  return to_text(tagged(TAG_PREFIX + "entry/2", digest))


def stored_form(kind, secret_configured):
  """Which of `body` and `enc` a stored entry of this kind has (C.1 "Stored form")."""
  if kind in ("stream_opened", "conflict_observed"):
    return "body"
  return "enc" if secret_configured else "body"


def parse_header(header):
  check_object(header, _HEADER, where="header")
  if type(header["v"]) is not int or header["v"] != VERSION:
    raise AuditFormatError(FIELD, "header.v: must be the integer 2")
  check("hash", header["trail"], "header.trail")
  check("addr", header["author"], "header.author")
  if header["author_member_id"] is not None:
    check("member_id", header["author_member_id"], "header.author_member_id")
  check("epoch", header["epoch"], "header.epoch")
  nseq = check_uint(header["nseq"], "header.nseq", 0, MAX_SEQ12)
  check("hash", header["prev_hash"], "header.prev_hash")
  check("id128", header["entry_id"], "header.entry_id")
  kind = check_enum(header["kind"], KINDS, "header.kind")
  check_uint(header["occurred_at"], "header.occurred_at")
  if (kind == "deployment_genesis") != (nseq == 0):
    raise AuditFormatError(FIELD, "header.nseq: position 0 is the genesis entry and only it")
  if nseq == 1 and kind != "stream_opened":
    raise AuditFormatError(FIELD, "header.kind: position 1 is always stream_opened")
  if (nseq == 0) != (header["prev_hash"] == ZERO) and nseq != 1:
    raise AuditFormatError(FIELD, "header.prev_hash: ZERO exactly at the first position of an epoch")
  return header


def _parse_ref(ref, where):
  check_object(ref, ("author", "entry_id"), where=where)
  check("addr", ref["author"], where + ".author")
  check("id128", ref["entry_id"], where + ".entry_id")


def _parse_general_body(core, detail, header):
  check_object(core, _CORE, where="core")
  for name in ("tenant_id", "action", "object_kind"):
    check_str(core[name], "core." + name)
  check_enum(core["outcome"], OUTCOMES, "core.outcome")
  check_object(detail, _DETAIL_REQUIRED, _DETAIL_OPTIONAL, "detail")
  kind = check_enum(detail["type"], DETAIL_TYPES, "detail.type")
  check("salt", detail["salt"], "detail.salt")
  check_object(detail["actor"], ("id", "role", "source"), where="detail.actor")
  for name in ("id", "role", "source"):
    check_str(detail["actor"][name], "detail.actor." + name)
  check_str(detail["object_id"], "detail.object_id")
  check("hash", detail["payload_hash"], "detail.payload_hash")
  check_request_id(detail["request_id"], "detail.request_id", allow_empty=kind == "event")
  if "reason" in detail:
    check_str(detail["reason"], "detail.reason")
  if "decision" in detail:
    check_bool(detail["decision"], "detail.decision")
  if "node" in detail:
    if type(detail["node"]) is not dict:
      raise AuditFormatError(FIELD, "detail.node: an object is required")
    canonical(detail["node"])  # typed node facts (3.2) are not in 3.15: any canonical object is accepted
  if kind == "failure":
    if "ref" not in detail or core["outcome"] != "failed":
      raise AuditFormatError(FIELD, "detail.ref: a failure names its parent, and its outcome is failed")
  elif "ref" in detail:
    raise AuditFormatError(FIELD, "detail.ref: only a failure has one")
  if "ref" in detail:
    _parse_ref(detail["ref"], "detail.ref")
  if "member" in detail:
    member = check_object(detail["member"], ("member_id", "node", "seq"), where="detail.member")
    check("member_id", member["member_id"], "detail.member.member_id")
    if member["node"] is not None:
      check("addr", member["node"], "detail.member.node")
    check("u64", member["seq"], "detail.member.seq")
    if (core["action"] not in _MEMBER_ACTIONS or header["kind"] != "entry" or kind != "event"
        or core["object_kind"] != "member" or core["tenant_id"] != ""):
      raise AuditFormatError(FIELD, "detail.member: only a member_added or member_removed event entry has one")


def _parse_params(params):
  check_object(params, ("hash", "merkle", "batch_cap", *_PARAM_UINTS, "finality"), where="genesis.params")
  for name, value in (("hash", "sha-256"), ("merkle", "rfc6962"), ("finality", "finalized")):
    if params[name] != value:
      raise AuditFormatError(FIELD, f"genesis.params.{name}: must be {value!r}")
  if type(params["batch_cap"]) is not int or params["batch_cap"] != BATCH_CAP:
    raise AuditFormatError(FIELD, "genesis.params.batch_cap: must be 4096")
  for name in _PARAM_UINTS:
    check_uint(params[name], "genesis.params." + name)


def _parse_genesis(genesis, header):
  check_object(genesis, _GENESIS_FIELDS, where="genesis")
  if type(genesis["format"]) is not int or genesis["format"] != 2:
    raise AuditFormatError(FIELD, "genesis.format: a format this verifier does not know")
  check("u64", genesis["evm_chain_id"], "genesis.evm_chain_id")
  check("addr", genesis["registry"], "genesis.registry")
  anchored = genesis["registry"] != ZERO_ADDR
  if (genesis["evm_chain_id"] != "0") != anchored:
    raise AuditFormatError(FIELD, "genesis.evm_chain_id: 0 exactly when there is no registry")
  if genesis["contract_version"] != ("2" if anchored else ""):
    raise AuditFormatError(FIELD, 'genesis.contract_version: "2" with anchoring, "" without')
  check_str(genesis["deployment_id"], "genesis.deployment_id")
  check_str(genesis["tenant_id"], "genesis.tenant_id")
  check("addr", genesis["owner"], "genesis.owner")
  if not anchored and genesis["owner"] != ZERO_ADDR:
    raise AuditFormatError(FIELD, "genesis.owner: ZERO_ADDR without anchoring")
  members = check_list(genesis["members"], "genesis.members")
  if check_uint(genesis["node_count"], "genesis.node_count") != len(members):
    raise AuditFormatError(FIELD, "genesis.node_count: must equal len(members)")
  for member in members:
    check_object(member, ("member_id", "node"), where="genesis.members[]")
    check("addr", member["node"], "genesis.members[].node")
    if member["member_id"] is None:
      if anchored:
        raise AuditFormatError(FIELD, "genesis.members[].member_id: null only without anchoring")
    else:
      check("member_id", member["member_id"], "genesis.members[].member_id")
      if not anchored:
        raise AuditFormatError(FIELD, "genesis.members[].member_id: null without anchoring (there is no member key)")
  _parse_params(genesis["params"])
  check_object(genesis["versions"], ("edge", "navigator"), where="genesis.versions")
  check_str(genesis["versions"]["edge"], "genesis.versions.edge")
  check_str(genesis["versions"]["navigator"], "genesis.versions.navigator")
  if check_uint(genesis["created_at"], "genesis.created_at") != header["occurred_at"]:
    raise AuditFormatError(FIELD, "genesis.created_at: must equal header.occurred_at")
  if genesis["created_by"] != "node" and not (type(genesis["created_by"]) is str and _CREATED_BY.fullmatch(genesis["created_by"])):
    raise AuditFormatError(FIELD, 'genesis.created_by: 6 to 8 letters or digits, or "node"')
  for name in ("audit_kid", "member_kid"):
    if genesis[name] is not None:
      check("kid", genesis[name], "genesis." + name)
  if anchored and genesis["member_kid"] is None:
    raise AuditFormatError(FIELD, "genesis.member_kid: required with anchoring")
  if not anchored and genesis["member_kid"] is not None:
    raise AuditFormatError(FIELD, "genesis.member_kid: null without anchoring")
  # I7, rule 37: the namespace, chain id and registry in the body reproduce the trail in the header
  if trail_id_of(genesis_hash_of(genesis["deployment_id"]), genesis["evm_chain_id"], genesis["registry"]) != header["trail"]:
    raise AuditFormatError(BINDING, "genesis: deployment_id, evm_chain_id and registry do not reproduce header.trail")


def parse_body(header, core, detail):
  """Structure of the body that belongs to `header.kind`. A protocol kind has a fixed `core` and a short `detail`."""
  kind = header["kind"]
  if kind == "entry":
    return _parse_general_body(core, detail, header)
  if core != _PROTOCOL_CORE[kind] or type(core) is not dict:
    raise AuditFormatError(FIELD, f"core: not the fixed core of a {kind} entry")
  if kind == "stream_opened":
    check_object(detail, ("type", "salt", "prev_epoch", "prev_head_nseq"), where="detail")
    if detail["prev_epoch"] is not None:
      check("epoch", detail["prev_epoch"], "detail.prev_epoch")
    check_uint(detail["prev_head_nseq"], "detail.prev_head_nseq")
  elif kind == "conflict_observed":
    check_object(detail, ("type", "salt", "author", "epoch", "nseq", "observed", "entry_hash_a", "entry_hash_b"), where="detail")
    check("addr", detail["author"], "detail.author")
    check("epoch", detail["epoch"], "detail.epoch")
    check_uint(detail["nseq"], "detail.nseq", 0, MAX_SEQ12)
    observed = check_enum(detail["observed"], ("two_entries", "two_bodies", "disappeared"), "detail.observed")
    check("hash", detail["entry_hash_a"], "detail.entry_hash_a")
    if (detail["entry_hash_b"] is None) != (observed == "disappeared"):
      raise AuditFormatError(FIELD, "detail.entry_hash_b: null exactly for disappeared")
    if detail["entry_hash_b"] is not None:
      check("hash", detail["entry_hash_b"], "detail.entry_hash_b")
  else:
    check_object(detail, ("type", "salt", "genesis"), where="detail")
  if detail["type"] != "event":
    raise AuditFormatError(FIELD, "detail.type: a protocol entry is an event")
  check("salt", detail["salt"], "detail.salt")
  if kind == "deployment_genesis":
    _parse_genesis(detail["genesis"], header)


def parse_stored(stored, secret_configured=None):
  """Structure of a stored entry or a receipt (no `body` and no `enc`). With `secret_configured` a bool, also the table
  "Stored form" of C.1. Returns `(header, body_hash, sig)`."""
  if type(stored) is dict and "body" not in stored and "enc" not in stored:
    check_object(stored, ("header", "body_hash", "sig"), where="receipt")
  else:
    check_object(stored, ("header", "body_hash", "sig"), ("body", "enc"), "stored entry")
    if ("body" in stored) == ("enc" in stored):
      raise AuditFormatError(STORED_FORM, "exactly one of body and enc")
  header = parse_header(stored["header"])
  check("hash", stored["body_hash"], "body_hash")
  parse_sig(stored["sig"])
  if "body" in stored:
    check_object(stored["body"], ("core", "detail"), where="body")
    parse_body(header, stored["body"]["core"], stored["body"]["detail"])
  if "enc" in stored:
    enc = check_object(stored["enc"], ("kid", "nonce", "ct"), where="enc")
    check("kid", enc["kid"], "enc.kid")
    check("nonce", enc["nonce"], "enc.nonce")
    check("b64", enc["ct"], "enc.ct")
  if secret_configured is not None and ("body" in stored or "enc" in stored):
    form = "body" if "body" in stored else "enc"
    if form != stored_form(header["kind"], secret_configured):
      raise AuditFormatError(STORED_FORM, f"a {header['kind']} entry is stored as {stored_form(header['kind'], secret_configured)}")
  return header, stored["body_hash"], stored["sig"]


def build_entry(header, core, detail, private_key):
  """The plain stored form `{ header, body_hash, sig, body }`, signed by the key of `header.author`."""
  parse_header(header)
  parse_body(header, core, detail)
  digest = entry_digest(header, body_hash(core, detail))
  return {"header": header, "body_hash": body_hash(core, detail), "sig": sign_digest(private_key, digest),
          "body": {"core": core, "detail": detail}}


def receipt_of(stored):
  return {"header": stored["header"], "body_hash": stored["body_hash"], "sig": stored["sig"]}


def seal_entry(stored, audit_secret, genesis, nonce):
  """The `enc` form of a plain stored entry: plaintext `canonical({ core, detail })`, associated data the digest."""
  digest = entry_digest(stored["header"], stored["body_hash"])
  enc = encrypt_body(canonical(stored["body"]), audit_secret, genesis, digest, nonce)
  return {"header": stored["header"], "body_hash": stored["body_hash"], "sig": stored["sig"], "enc": enc}


def open_entry(stored, audit_secret, genesis):
  """The plain body of a stored copy (`body` as is, or `enc` decrypted), checked against the signed `body_hash`."""
  body = stored["body"] if "body" in stored else loads_canonical(
    decrypt_body(stored["enc"], audit_secret, genesis, entry_digest(stored["header"], stored["body_hash"])))
  check_object(body, ("core", "detail"), where="body")
  if body_hash(body["core"], body["detail"]) != stored["body_hash"]:
    raise AuditFormatError(CORRUPT, "the body does not reproduce the signed body_hash")
  parse_body(stored["header"], body["core"], body["detail"])
  return body


def verify_entry(stored, ctx, audit_secret=None, secret_configured=None, member_key=None):
  """Full check of one stored entry against its trail. Returns `{ entry_hash, digest, author, entry_id, body_hash, body }`
  (`body` is None when it is encrypted and no `audit_secret` was given). A genesis entry carries exactly the trail's id;
  any other entry may also carry `trail0` of the same namespace (written before anchoring was configured)."""
  header, claimed_hash, sig = parse_stored(stored, secret_configured)
  genesis_entry = header["kind"] == "deployment_genesis"
  ctx.require_trail(header["trail"], "header.trail", allow_trail0=not genesis_entry)
  digest = entry_digest(header, claimed_hash)
  check_signer(sig, digest, header["author"])
  if header["author_member_id"] is None and header["trail"] != ctx.trail0:
    raise AuditFormatError(BINDING, "header.author_member_id: null only in an entry of trail0")
  if member_key is not None and header["author_member_id"] is not None:
    check_member_id(member_key, ctx.trail, header["author"], header["author_member_id"], "header.author_member_id")
  body = None
  if "body" in stored or audit_secret is not None:
    body = open_entry(stored, audit_secret, ctx.genesis)
    if genesis_entry and member_key is not None:
      # the body's namespace, chain id and registry already reproduce header.trail (parse_body), which is ctx.trail
      for member in body["detail"]["genesis"]["members"]:
        check_member_id(member_key, ctx.trail, member["node"], member["member_id"], "genesis.members[]")
  return {"entry_hash": entry_hash(digest), "digest": digest, "author": header["author"], "entry_id": header["entry_id"],
          "body_hash": claimed_hash, "body": body}


# ============================================================================================================== batch ===

_BATCH_CORE = ("v", "trail", "committer", "committer_member_id", "epoch", "bseq", "prev_own", "ranges_hash", "merkle_root",
               "tree_size", "cut_at")


def ranges_hash(ranges):
  return to_text(tagged(TAG_PREFIX + "ranges/2", canonical(ranges)))


def batch_digest(core):
  return _signed_digest("batch-digest/2", core)


def batch_hash(digest):
  return to_text(tagged(TAG_PREFIX + "batch/2", digest))


def parse_ranges(ranges):
  check_list(ranges, "ranges")
  for item in ranges:
    check_object(item, ("author", "epoch", "seq_from", "seq_to", "head_entry_hash"), where="ranges[]")
    check("addr", item["author"], "ranges[].author")
    check("epoch", item["epoch"], "ranges[].epoch")
    check_uint(item["seq_from"], "ranges[].seq_from", 0, MAX_SEQ12)
    check_uint(item["seq_to"], "ranges[].seq_to", 0, MAX_SEQ12)
    check("hash", item["head_entry_hash"], "ranges[].head_entry_hash")


def parse_batch_core(core):
  check_object(core, _BATCH_CORE, where="batch core")
  if type(core["v"]) is not int or core["v"] != VERSION:
    raise AuditFormatError(FIELD, "core.v: must be the integer 2")
  check("hash", core["trail"], "core.trail")
  check("addr", core["committer"], "core.committer")
  if core["committer_member_id"] is not None:
    check("member_id", core["committer_member_id"], "core.committer_member_id")
  check("epoch", core["epoch"], "core.epoch")
  bseq = check_uint(core["bseq"], "core.bseq", 1, MAX_SEQ12)
  check("hash", core["prev_own"], "core.prev_own")
  if (bseq == 1) != (core["prev_own"] == ZERO):
    raise AuditFormatError(FIELD, "core.prev_own: ZERO exactly at bseq 1")
  check("hash", core["ranges_hash"], "core.ranges_hash")
  check("hash", core["merkle_root"], "core.merkle_root")
  check_uint(core["tree_size"], "core.tree_size")
  check_uint(core["cut_at"], "core.cut_at")


def check_batch_rules(core, ranges, leaves=None):
  """Batch rules 1 to 4 (rule 33). A violation is `ranges_invalid`: the committer signed `ranges_hash` and `tree_size`.
  `leaves` (a list of `(entry_hash, sig)` in resolution order) adds rule 4 and the size and root checks."""
  # rule 1's "not empty" is rule 3's `1 <= tree_size` (an empty list sums to 0)
  keys = [(item["author"], item["epoch"], item["seq_from"]) for item in ranges]
  if any(not a < b for a, b in zip(keys, keys[1:])):
    raise AuditFormatError(RANGES_INVALID, "ranges are not sorted ascending by (author, epoch, seq_from)")
  for item in ranges:
    if item["seq_from"] > item["seq_to"]:
      raise AuditFormatError(RANGES_INVALID, "a range ends before it starts")
  for a, b in zip(ranges, ranges[1:]):
    if (a["author"], a["epoch"]) == (b["author"], b["epoch"]) and b["seq_from"] <= a["seq_to"] + 1:
      raise AuditFormatError(RANGES_INVALID, "two ranges of one stream overlap or touch")
  size = sum(item["seq_to"] - item["seq_from"] + 1 for item in ranges)
  if core["tree_size"] != size or not 1 <= size <= BATCH_CAP:
    raise AuditFormatError(RANGES_INVALID, "tree_size is not the sum of the range sizes, or is outside 1..4096")
  if leaves is not None:
    if len(leaves) != size:
      raise AuditFormatError(RANGES_INVALID, "the resolved leaves are not as many as the ranges name")
    if len({entry for entry, _ in leaves}) != len(leaves):
      raise AuditFormatError(RANGES_INVALID, "one entry_hash appears twice in the batch")


def sign_batch(core, ranges, private_key):
  """Sign a batch core as given (no rule checks): the fixture builder uses it to make a signed bad batch."""
  return {"core": core, "sig": sign_digest(private_key, batch_digest(core)), "ranges": ranges}


def build_batch(*, trail, committer, committer_member_id, epoch, bseq, prev_own, ranges, leaves, cut_at, private_key):
  """A stored batch over `leaves`, a list of `(entry_hash, sig)` in the order of `ranges`; every rule is checked first."""
  core = {"v": VERSION, "trail": trail, "committer": committer, "committer_member_id": committer_member_id, "epoch": epoch,
          "bseq": bseq, "prev_own": prev_own, "ranges_hash": ranges_hash(ranges),
          "merkle_root": to_text(audit_merkle.root([leaf(*pair) for pair in leaves])) if leaves else ZERO,
          "tree_size": len(leaves), "cut_at": cut_at}
  parse_batch_core(core)
  parse_ranges(ranges)
  check_batch_rules(core, ranges, leaves)
  return sign_batch(core, ranges, private_key)


def parse_batch(stored):
  check_object(stored, ("core", "sig", "ranges"), where="stored batch")
  parse_batch_core(stored["core"])
  parse_sig(stored["sig"])
  parse_ranges(stored["ranges"])


def verify_batch(stored, ctx, member_key=None, leaves=None):
  """Parse, bind to the trail, check the signer, then `ranges` against the signed `ranges_hash` (a copy that does not
  match is `ranges_bytes`: no blame), then rules 1 to 4, then the root over `leaves` when they are given."""
  parse_batch(stored)
  core, ranges = stored["core"], stored["ranges"]
  ctx.require_trail(core["trail"], "core.trail")
  digest = batch_digest(core)
  check_signer(stored["sig"], digest, core["committer"])
  if core["committer_member_id"] is None and core["trail"] != ctx.trail0:
    raise AuditFormatError(BINDING, "core.committer_member_id: null only in a batch of trail0")
  if member_key is not None and core["committer_member_id"] is not None:
    check_member_id(member_key, ctx.trail, core["committer"], core["committer_member_id"], "core.committer_member_id")
  if ranges_hash(ranges) != core["ranges_hash"]:
    raise AuditFormatError(RANGES_BYTES, "ranges does not reproduce the signed ranges_hash")
  check_batch_rules(core, ranges, leaves)
  if leaves is not None and to_text(audit_merkle.root([leaf(*pair) for pair in leaves])) != core["merkle_root"]:
    raise AuditFormatError(MERKLE, "the leaves do not reproduce merkle_root")
  return {"batch_hash": batch_hash(digest), "digest": digest, "committer": core["committer"]}


# ===================================================================================================== anchor record ===

_ANCHOR_CORE = ("v", "trail", "seq", "committer", "batches_root", "batch_count")


def anchor_digest(core):
  return _signed_digest("root-digest/2", core)


def anchor_root(digest, sig):
  """The `bytes32` sent to `anchor()`: `SHA-256("redmesh.audit-root/2" || record_digest || sig bytes)`, text form."""
  parse_sig(sig)
  return to_text(tagged(TAG_PREFIX + "root/2", digest, bytes.fromhex(sig[2:])))


def batches_root_of(pairs):
  """RFC 6962 root over one 97-byte leaf per `(batch_hash, sig)`, in array order."""
  return to_text(audit_merkle.root([leaf(*pair) for pair in pairs]))


def parse_anchor_core(core):
  check_object(core, _ANCHOR_CORE, where="anchor core")
  if type(core["v"]) is not int or core["v"] != VERSION:
    raise AuditFormatError(FIELD, "core.v: must be the integer 2")
  check("hash", core["trail"], "core.trail")
  check("u64", core["seq"], "core.seq")
  check("member_id", core["committer"], "core.committer")
  check("hash", core["batches_root"], "core.batches_root")
  check_uint(core["batch_count"], "core.batch_count", 1, BATCH_CAP)


def sign_anchor(core, batches, private_key):
  """Sign an anchor core as given (no checks): used to make a signed bad record."""
  return {"core": core, "sig": sign_digest(private_key, anchor_digest(core)), "batches": batches}


def build_anchor_record(*, trail, seq, committer, batches, private_key):
  """`batches` is a list of `(batch_hash, sig)`; the stored array is the hashes in strictly ascending order."""
  pairs = sorted(batches)
  hashes = [item[0] for item in pairs]
  for item in hashes:
    check("hash", item, "batches[]")
  check_ascending(hashes, "batches")
  core = {"v": VERSION, "trail": trail, "seq": seq, "committer": committer, "batches_root": batches_root_of(pairs),
          "batch_count": len(pairs)}
  parse_anchor_core(core)
  return sign_anchor(core, hashes, private_key)


def parse_anchor(stored):
  check_object(stored, ("core", "sig", "batches"), where="anchor record")
  parse_anchor_core(stored["core"])
  parse_sig(stored["sig"])
  hashes = [check("hash", item, "batches[]") for item in check_list(stored["batches"], "batches")]
  check_ascending(hashes, "batches")
  if stored["core"]["batch_count"] != len(hashes):
    raise AuditFormatError(FIELD, "core.batch_count: must equal len(batches)")


def verify_anchor_record(stored, ctx, member_key=None, batch_sigs=None, chain_seq=None, chain_root=None):
  """Parse and bind. The signer is recovered and, with `member_key`, must be the member id `core.committer` (C.0 check 4:
  a valid signature by a non-member is a void anchor, decided by the caller from the chain). `batch_sigs` (batch hash to
  `sig`) lets the batches array be checked against `batches_root`. `chain_seq` and `chain_root` are what the chain holds."""
  parse_anchor(stored)
  core = stored["core"]
  ctx.require_trail(core["trail"], "core.trail")
  digest = anchor_digest(core)
  signer = recover_signer(stored["sig"], digest)
  if member_key is not None:
    check_member_id(member_key, ctx.trail, signer, core["committer"], "core.committer")
  if batch_sigs is not None and (any(item not in batch_sigs for item in stored["batches"])
                                 or batches_root_of([(item, batch_sigs[item]) for item in stored["batches"]]) != core["batches_root"]):
    raise AuditFormatError(MERKLE, "batches does not reproduce batches_root (or a listed batch has no sig to commit)")
  root = anchor_root(digest, stored["sig"])
  if chain_seq is not None and core["seq"] != chain_seq:
    raise AuditFormatError(BINDING, "core.seq: not the seq the root is stored under")
  if chain_root is not None and root != chain_root:
    raise AuditFormatError(HASH, "the record does not hash to the root on chain")
  return {"root": root, "digest": digest, "signer": signer, "committer_checked": member_key is not None,
          "batches_root_checked": batch_sigs is not None}


# ============================================================================== marker, inventory, drain statement ===

def _flat_signed(value, tag, signer_field, shape, ctx, check_extra=None):
  check_object(value, ("v", "trail", signer_field, *shape, "sig"), where=tag)
  if type(value["v"]) is not int or value["v"] != VERSION:
    raise AuditFormatError(FIELD, "v: must be the integer 2")
  check("hash", value["trail"], "trail")
  check("addr", value[signer_field], signer_field)
  parse_sig(value["sig"])
  if check_extra:
    check_extra(value)
  ctx.require_trail(value["trail"], "trail")
  digest = _signed_digest(tag + "/2", _unsigned(value))
  check_signer(value["sig"], digest, value[signer_field])
  return digest


def _sign_flat(tag, value, private_key):
  return {**value, "sig": sign_digest(private_key, _signed_digest(tag + "/2", value))}


def _marker_extra(value):
  check_ascending([check("epoch", item, "epochs[]") for item in check_list(value["epochs"], "epochs")], "epochs")


def build_marker(*, trail, author, epochs, private_key):
  return _sign_flat("marker", {"v": VERSION, "trail": trail, "author": author, "epochs": epochs}, private_key)


def verify_marker(marker, ctx):
  _flat_signed(marker, "marker", "author", ("epochs",), ctx, _marker_extra)


def _inventory_extra(value):
  pairs = []
  for item in check_list(value["pairs"], "pairs"):
    if type(item) is not list or len(item) != 2:
      raise AuditFormatError(FIELD, "pairs[]: a two-element array [ author, epoch ]")
    pairs.append((check("addr", item[0], "pairs[][0]"), check("epoch", item[1], "pairs[][1]")))
  check_ascending(pairs, "pairs")


def build_inventory(*, trail, node, pairs, private_key):
  return _sign_flat("inventory", {"v": VERSION, "trail": trail, "node": node, "pairs": pairs}, private_key)


def verify_inventory(inventory, ctx):
  _flat_signed(inventory, "inventory", "node", ("pairs",), ctx, _inventory_extra)


def build_drain(*, trail, node, member_id, heads, private_key):
  return _sign_flat("drain", {"v": VERSION, "trail": trail, "node": node, "member_id": member_id, "heads": heads}, private_key)


def verify_drain(drain, ctx, member_key=None, genesis_entry=None):
  """`genesis_entry` is the registry's `genesisEntry()`: the only `head_entry_hash` a head at `head_nseq` 0 may have."""
  def extra(value):
    check("member_id", value["member_id"], "member_id")
    epochs = []
    for head in check_list(value["heads"], "heads"):
      check_object(head, ("epoch", "head_nseq", "head_entry_hash"), where="heads[]")
      epochs.append(check("epoch", head["epoch"], "heads[].epoch"))
      check_uint(head["head_nseq"], "heads[].head_nseq", 0, MAX_SEQ12)
      check("hash", head["head_entry_hash"], "heads[].head_entry_hash")
      if head["head_nseq"] == 0 and head["head_entry_hash"] != genesis_entry:
        raise AuditFormatError(RANGE, "heads[].head_nseq: 0 only for the genesis stream, with head_entry_hash == genesisEntry()")
    check_ascending(epochs, "heads")
  _flat_signed(drain, "drain", "node", ("member_id", "heads"), ctx, extra)
  if member_key is not None:
    check_member_id(member_key, ctx.trail, drain["node"], drain["member_id"], "member_id")


# ============================================================================================== inclusion proof (3.15 D) ===

def build_inclusion_proof(receipt, leaf_index, entry_leaves, batch, anchor=None):
  """`entry_leaves`: the 97-byte leaves of the batch. `anchor`, when anchored: `{ core, sig, leaf_index, batch_leaves,
  tx_hash, block, block_time_s }` with the 97-byte leaves of the record."""
  proof = {"v": VERSION, "receipt": receipt, "leaf_index": leaf_index,
           "path": [to_text(node) for node in audit_merkle.inclusion_proof(leaf_index, entry_leaves)],
           "batch": {"core": batch["core"], "sig": batch["sig"]}}
  if anchor is not None:
    proof["anchor"] = {"core": anchor["core"], "sig": anchor["sig"], "leaf_index": anchor["leaf_index"],
                       "path": [to_text(node) for node in audit_merkle.inclusion_proof(anchor["leaf_index"], anchor["batch_leaves"])],
                       "tx_hash": anchor["tx_hash"], "block": anchor["block"], "block_time_s": anchor["block_time_s"]}
  return proof


def _check_path(path, where):
  if type(path) is not list or len(path) > MAX_PATH:  # before any element is parsed
    raise AuditFormatError(MERKLE, f"{where}: a list of at most {MAX_PATH} hashes")
  return [from_text(node, "hash", where + "[]") for node in path]


def verify_inclusion_proof(proof, ctx, member_key=None):
  """Everything is derived from signed parts: the entry hash from `receipt`, the sizes from the signed cores. The result
  proves inclusion only, never that the batch counts (rule 13 needs data a proof does not carry)."""
  check_object(proof, ("v", "receipt", "leaf_index", "path", "batch"), ("anchor",), "inclusion proof")
  if type(proof["v"]) is not int or proof["v"] != VERSION:
    raise AuditFormatError(FIELD, "v: must be the integer 2")
  header, _, sig = parse_stored(proof["receipt"])
  ctx.require_trail(header["trail"], "receipt.header.trail", allow_trail0=header["kind"] != "deployment_genesis")
  digest = entry_digest(header, proof["receipt"]["body_hash"])
  check_signer(sig, digest, header["author"])
  index = check_uint(proof["leaf_index"], "leaf_index", 0, BATCH_CAP - 1)
  path = _check_path(proof["path"], "path")
  batch = check_object(proof["batch"], ("core", "sig"), where="batch")
  parse_batch_core(batch["core"])
  parse_sig(batch["sig"])
  ctx.require_trail(batch["core"]["trail"], "batch.core.trail")
  batch_digest_bytes = batch_digest(batch["core"])
  check_signer(batch["sig"], batch_digest_bytes, batch["core"]["committer"])
  if member_key is not None and batch["core"]["committer_member_id"] is not None:
    check_member_id(member_key, ctx.trail, batch["core"]["committer"], batch["core"]["committer_member_id"], "batch.core.committer_member_id")
  if not 1 <= batch["core"]["tree_size"] <= BATCH_CAP:
    raise AuditFormatError(RANGES_INVALID, "batch.core.tree_size: outside 1..4096")
  if not audit_merkle.verify_inclusion(leaf(entry_hash(digest), sig), index, batch["core"]["tree_size"], path,
                                       from_text(batch["core"]["merkle_root"])):
    raise AuditFormatError(MERKLE, "the receipt is not leaf leaf_index of the batch")
  result = {"result": "included", "entry_hash": entry_hash(digest), "batch_hash": batch_hash(batch_digest_bytes), "seq": None}
  if "anchor" in proof:
    anchor = check_object(proof["anchor"], ("core", "sig", "leaf_index", "path", "tx_hash", "block", "block_time_s"), where="anchor")
    parse_anchor_core(anchor["core"])
    parse_sig(anchor["sig"])
    ctx.require_trail(anchor["core"]["trail"], "anchor.core.trail")
    check("hash", anchor["tx_hash"], "anchor.tx_hash")
    check("u64", anchor["block"], "anchor.block")
    check("u64", anchor["block_time_s"], "anchor.block_time_s")
    anchor_path = _check_path(anchor["path"], "anchor.path")
    anchor_digest_bytes = anchor_digest(anchor["core"])
    signer = recover_signer(anchor["sig"], anchor_digest_bytes)
    if member_key is not None:
      check_member_id(member_key, ctx.trail, signer, anchor["core"]["committer"], "anchor.core.committer")
    if not audit_merkle.verify_inclusion(leaf(result["batch_hash"], batch["sig"]),
                                         check_uint(anchor["leaf_index"], "anchor.leaf_index", 0, BATCH_CAP - 1),
                                         anchor["core"]["batch_count"], anchor_path, from_text(anchor["core"]["batches_root"])):
      raise AuditFormatError(MERKLE, "the batch is not leaf anchor.leaf_index of the anchor record")
    result["seq"] = anchor["core"]["seq"]
    result["root"] = anchor_root(anchor_digest_bytes, anchor["sig"])
  return result
