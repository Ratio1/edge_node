"""Audit Trail v2 formats: the signed objects of design 3.15 C, built, hashed, signed, parsed and verified.

Entry (header, body, stored forms, receipt, genesis entry), batch record, anchor record, marker, epoch inventory, drain
statement and inclusion proof. Pure and deterministic: a caller draws every random value (salt, ids, epochs, nonce).
`verify_*` runs the checks of one object in the order of C-9: the trail binding, then the signature binding (C.0 checks
1 to 4, then the signed member id when the member key is given), then every other rule (structure, types, ranges,
ordering, recomputed hashes, Merkle roots). An object that breaks several rules reports the first of that order.
The Merkle tree is `audit_merkle` (opaque leaves, explicit size); the 4096 cap and the unique-leaf rule live here.

Names that tie the code to the spec: tags are `redmesh.audit-<name>/2`; an `*_hash` is the hash of a digest, never of
signature bytes; a commitment leaf (`leaf`) is the 32 hash bytes followed by the 65 signature bytes.
"""
import re

from . import audit_merkle
from .audit_v2_encoding import (BATCH_CAP, BINDING, CORRUPT, DRAIN_STORE_HEADS_MAX, FIELD, HASH, MAX_SEQ12, MERKLE, PAGE_CAP,
                                PAGE_DIGITS, PAGE_MAX, RANGE, RANGES_BYTES, RANGES_CAP, RANGES_INVALID, RANGES_MAX, RECORD_MAX,
                                STORED_FORM, TAG_PREFIX, TOO_LARGE, ZERO, ZERO_ADDR, AuditFormatError, canonical,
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


def check_record_size(size):
  """Rule 40c, C-20: a writer signs nothing whose canonical stored form is above `RECORD_MAX` bytes (the store refuses 524,288).
  A writer-side rule only: no `verify_*` calls it (readers and the format layer do not check the size; the store does)."""
  if size > RECORD_MAX:
    raise AuditFormatError(TOO_LARGE, f"the stored form is {size} bytes, above {RECORD_MAX}")


def leaf(hash_text, sig):
  """A commitment leaf (C.1, C.2, C.3): the 32 raw bytes of the hash, then the 65 bytes of its `sig`: 97 bytes."""
  parse_sig(sig)
  return from_text(hash_text) + bytes.fromhex(sig[2:])


def _signed_digest(tag, value):
  return tagged(TAG_PREFIX + tag, canonical(value))


def _unsigned(value, field="sig"):
  return {key: item for key, item in value.items() if key != field}


# Check order (C-9). Every `verify_*` is a list of `(stage, check)` run in order and stopping at the first failure:
# stage 1 the trail binding, stage 2 the signature binding (C.0 checks 1 to 4, then the signed member id), stage 3 every
# other rule. A check reads only the raw object, so the fixture builder can also run all of them (`stages_failed`) and
# prove that a rejection vector breaks the rules of exactly one stage.
TRAIL, SIGNATURE_STAGE, FIELD_STAGE = 1, 2, 3


def _need(value, key, where):
  """A member a step needs: a missing one fails that step with `field`."""
  if type(value) is not dict:
    raise AuditFormatError(FIELD, f"{where}: an object is required")
  if key not in value:
    raise AuditFormatError(FIELD, f"{where}: missing field {key!r}")
  return value[key]


def _run(checks):
  for _, check_fn in checks:
    try:
      check_fn()
    except AuditFormatError:
      raise
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
      raise AuditFormatError(FIELD, "malformed object") from None


def stages_failed(checks):
  """`{stage: code of its first failing check}` when every check is run on its own. For the fixture builder."""
  out = {}
  for stage, check_fn in checks:
    try:
      check_fn()
    except AuditFormatError as error:
      out.setdefault(stage, error.code)
    except (KeyError, TypeError, ValueError, IndexError, AttributeError):
      pass  # a check that needs what an earlier check refused cannot run: not a second violation
  return out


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
  if kind == "stream_opened" and nseq != 1:
    raise AuditFormatError(FIELD, "header.kind: stream_opened only at position 1 (C-5)")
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
  if ("member" in detail) != (core["action"] in _MEMBER_ACTIONS):
    raise AuditFormatError(FIELD, "detail.member: present if and only if core.action is member_added or member_removed (C-3)")
  if "member" in detail:
    member = check_object(detail["member"], ("member_id", "node", "seq"), where="detail.member")
    check("member_id", member["member_id"], "detail.member.member_id")
    if member["node"] is not None:
      check("addr", member["node"], "detail.member.node")
    check("u64", member["seq"], "detail.member.seq")
    if header["kind"] != "entry" or kind != "event" or core["object_kind"] != "member" or core["tenant_id"] != "":
      raise AuditFormatError(FIELD, "detail.member: a member entry is kind entry, type event, object_kind member, tenant_id empty")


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


def check_stored_structure(stored, secret_configured=None, receipt=False):
  """A receipt is exactly `{ header, body_hash, sig }`. A stored entry adds exactly one of `body` and `enc` (C.1), the shape of
  `enc`, and with `secret_configured` a bool the table "Stored form" of C.1."""
  if receipt:
    check_object(stored, ("header", "body_hash", "sig"), where="receipt")
    return
  check_object(stored, ("header", "body_hash", "sig"), ("body", "enc"), "stored entry")
  if ("body" in stored) == ("enc" in stored):
    raise AuditFormatError(STORED_FORM, "exactly one of body and enc")
  if "body" in stored:
    check_object(stored["body"], ("core", "detail"), where="body")
  if "enc" in stored:
    enc = check_object(stored["enc"], ("kid", "nonce", "ct"), where="enc")
    check("kid", enc["kid"], "enc.kid")
    check("nonce", enc["nonce"], "enc.nonce")
    check("b64", enc["ct"], "enc.ct")
  if secret_configured is not None:
    form = "body" if "body" in stored else "enc"
    kind = stored["header"]["kind"] if type(stored["header"]) is dict and "kind" in stored["header"] else None
    if kind in KINDS and form != stored_form(kind, secret_configured):
      raise AuditFormatError(STORED_FORM, f"a {kind} entry is stored as {stored_form(kind, secret_configured)}")


def entry_stored_size(stored, secret_configured=None):
  """Bytes of `canonical(stored form)` of an entry given in its plain form: the plain form, or the `enc` form it is sealed to
  when `stored_form(kind, secret_configured)` is `enc` (C-20). The sealed size needs no key: the ciphertext is the plaintext
  `canonical(body)` plus the 16-byte tag, in base64 (`kid` is 16 characters, `nonce` 24)."""
  if stored_form(stored["header"]["kind"], secret_configured) == "body":
    return len(canonical(stored))
  ct = "A" * (4 * -(-(len(canonical(stored["body"])) + 16) // 3))
  return len(canonical({"header": stored["header"], "body_hash": stored["body_hash"], "sig": stored["sig"],
                        "enc": {"kid": "0" * 16, "nonce": "0" * 24, "ct": ct}}))


def build_entry(header, core, detail, private_key, secret_configured=None):
  """The plain stored form `{ header, body_hash, sig, body }`, signed by the key of `header.author`. Signs nothing whose stored
  form is above `RECORD_MAX`: `secret_configured` says whether it will be stored as `enc` (larger than `body`), as in `stored_form`."""
  parse_header(header)
  parse_body(header, core, detail)
  digest = entry_digest(header, body_hash(core, detail))
  stored = {"header": header, "body_hash": body_hash(core, detail), "sig": sign_digest(private_key, digest),
            "body": {"core": core, "detail": detail}}
  check_record_size(entry_stored_size(stored, secret_configured))
  return stored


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


def _digest_of_stored(stored):
  header = _need(stored, "header", "stored entry")
  if type(header) is not dict:
    raise AuditFormatError(FIELD, "header: an object is required")
  return entry_digest(header, _need(stored, "body_hash", "stored entry"))


def entry_checks(stored, ctx, audit_secret=None, secret_configured=None, member_key=None, receipt=False):
  """The checks of `verify_entry` in C-9 order, as `(stage, check)` pairs. `receipt`: the object is a receipt, not a stored entry."""
  header = lambda: _need(stored, "header", "stored entry")
  genesis_entry = lambda: type(header()) is dict and header().get("kind") == "deployment_genesis"

  def trail():
    ctx.require_trail(_need(header(), "trail", "header"), "header.trail", allow_trail0=not genesis_entry())

  def signature():
    sig = _need(stored, "sig", "stored entry")
    check_signer(sig, _digest_of_stored(stored), _need(header(), "author", "header"))

  def member_binding():
    member_id_ = _need(header(), "author_member_id", "header")
    if member_id_ is None and header()["trail"] != ctx.trail0:
      raise AuditFormatError(BINDING, "header.author_member_id: null only in an entry of trail0")
    if member_key is not None and member_id_ is not None:
      check_member_id(member_key, ctx.trail, header()["author"], member_id_, "header.author_member_id")

  def structure():
    check_stored_structure(stored, secret_configured, receipt)

  def header_rules():
    parse_header(header())
    check("hash", stored["body_hash"], "body_hash")

  def body_rules():
    if "body" in stored or audit_secret is not None:
      open_entry(stored, audit_secret, ctx.genesis)

  def genesis_members():
    if genesis_entry() and member_key is not None and ("body" in stored or audit_secret is not None):
      # the body's namespace, chain id and registry already reproduce header.trail (parse_body), which is ctx.trail
      for member in open_entry(stored, audit_secret, ctx.genesis)["detail"]["genesis"]["members"]:
        check_member_id(member_key, ctx.trail, member["node"], member["member_id"], "genesis.members[]")

  return [(TRAIL, trail), (SIGNATURE_STAGE, signature), (SIGNATURE_STAGE, member_binding), (FIELD_STAGE, structure),
          (FIELD_STAGE, header_rules), (FIELD_STAGE, body_rules), (FIELD_STAGE, genesis_members)]


def verify_entry(stored, ctx, audit_secret=None, secret_configured=None, member_key=None, receipt=False):
  """Full check of one stored entry against its trail, in the order of C-9. Returns `{ entry_hash, digest, author,
  entry_id, body_hash, body }` (`body` is None when it is encrypted and no `audit_secret` was given). A genesis entry
  carries exactly the trail's id; any other entry may also carry `trail0` of the same namespace (written before
  anchoring was configured)."""
  _run(entry_checks(stored, ctx, audit_secret, secret_configured, member_key, receipt))
  header = stored["header"]
  digest = _digest_of_stored(stored)
  body = open_entry(stored, audit_secret, ctx.genesis) if "body" in stored or audit_secret is not None else None
  return {"entry_hash": entry_hash(digest), "digest": digest, "author": header["author"], "entry_id": header["entry_id"],
          "body_hash": stored["body_hash"], "body": body}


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


def cut_batch_ranges(ranges, leaves):
  """Rule 40b, C-19: a committer cuts at most `RANGES_MAX` ranges into one batch and the next batch takes the rest. `leaves` is
  in the order of `ranges`. Returns `(ranges, leaves, rest_ranges, rest_leaves)`; the first two are what `build_batch` signs."""
  cut = ranges[:RANGES_MAX]
  taken = sum(item["seq_to"] - item["seq_from"] + 1 for item in cut)
  return cut, leaves[:taken], ranges[RANGES_MAX:], leaves[taken:]


def sign_batch(core, ranges, private_key):
  """Sign a batch core as given (no rule checks): the fixture builder uses it to make a signed bad batch."""
  return {"core": core, "sig": sign_digest(private_key, batch_digest(core)), "ranges": ranges}


def build_batch(*, trail, committer, committer_member_id, epoch, bseq, prev_own, ranges, leaves, cut_at, private_key):
  """A stored batch over `leaves`, a list of `(entry_hash, sig)` in the order of `ranges`; every rule is checked first.
  More than `RANGES_MAX` ranges are refused (`cut_batch_ranges` cuts them); a reader does not check the count."""
  if len(ranges) > RANGES_MAX:
    raise AuditFormatError(RANGES_CAP, f"ranges: at most {RANGES_MAX} in one batch")
  core = {"v": VERSION, "trail": trail, "committer": committer, "committer_member_id": committer_member_id, "epoch": epoch,
          "bseq": bseq, "prev_own": prev_own, "ranges_hash": ranges_hash(ranges),
          "merkle_root": to_text(audit_merkle.root([leaf(*pair) for pair in leaves])) if leaves else ZERO,
          "tree_size": len(leaves), "cut_at": cut_at}
  parse_batch_core(core)
  parse_ranges(ranges)
  check_batch_rules(core, ranges, leaves)
  stored = sign_batch(core, ranges, private_key)
  check_record_size(len(canonical(stored)))
  return stored


def batch_checks(stored, ctx, member_key=None, leaves=None):
  """The checks of `verify_batch` in C-9 order, as `(stage, check)` pairs."""
  core = lambda: _need(stored, "core", "stored batch")

  def trail():
    ctx.require_trail(_need(core(), "trail", "core"), "core.trail")

  def signature():
    check_signer(_need(stored, "sig", "stored batch"), batch_digest(core()), _need(core(), "committer", "core"))

  def member_binding():
    member_id_ = _need(core(), "committer_member_id", "core")
    if member_id_ is None and core()["trail"] != ctx.trail0:
      raise AuditFormatError(BINDING, "core.committer_member_id: null only in a batch of trail0")
    if member_key is not None and member_id_ is not None:
      check_member_id(member_key, ctx.trail, core()["committer"], member_id_, "core.committer_member_id")

  def structure():
    check_object(stored, ("core", "sig", "ranges"), where="stored batch")
    parse_batch_core(core())
    parse_ranges(stored["ranges"])

  def ranges_bytes():
    if ranges_hash(stored["ranges"]) != core()["ranges_hash"]:
      raise AuditFormatError(RANGES_BYTES, "ranges does not reproduce the signed ranges_hash")

  def rules():
    check_batch_rules(core(), stored["ranges"], leaves)

  def merkle_root():
    if leaves is not None and to_text(audit_merkle.root([leaf(*pair) for pair in leaves])) != core()["merkle_root"]:
      raise AuditFormatError(MERKLE, "the leaves do not reproduce merkle_root")

  return [(TRAIL, trail), (SIGNATURE_STAGE, signature), (SIGNATURE_STAGE, member_binding), (FIELD_STAGE, structure),
          (FIELD_STAGE, ranges_bytes), (FIELD_STAGE, rules), (FIELD_STAGE, merkle_root)]


def verify_batch(stored, ctx, member_key=None, leaves=None):
  """Bind to the trail, check the signer (C-9), then parse, `ranges` against the signed `ranges_hash` (a copy that does
  not match is `ranges_bytes`: no blame), then rules 1 to 4, then the root over `leaves` when they are given. Returns
  `{ batch_hash, digest, committer, merkle_root, tree_size }`."""
  _run(batch_checks(stored, ctx, member_key, leaves))
  core = stored["core"]
  digest = batch_digest(core)
  return {"batch_hash": batch_hash(digest), "digest": digest, "committer": core["committer"], "merkle_root": core["merkle_root"],
          "tree_size": core["tree_size"]}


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
  stored = sign_anchor(core, hashes, private_key)
  check_record_size(len(canonical(stored)))
  return stored


def parse_anchor(stored):
  check_object(stored, ("core", "sig", "batches"), where="anchor record")
  parse_anchor_core(stored["core"])
  hashes = [check("hash", item, "batches[]") for item in check_list(stored["batches"], "batches")]
  check_ascending(hashes, "batches")
  if stored["core"]["batch_count"] != len(hashes):
    raise AuditFormatError(FIELD, "core.batch_count: must equal len(batches)")


def anchor_checks(stored, ctx, member_key=None, batch_sigs=None, chain_seq=None, chain_root=None):
  """The checks of `verify_anchor_record` in C-9 order, as `(stage, check)` pairs."""
  core = lambda: _need(stored, "core", "anchor record")

  def trail():
    ctx.require_trail(_need(core(), "trail", "core"), "core.trail")

  def signer():
    return recover_signer(_need(stored, "sig", "anchor record"), anchor_digest(core()))

  def signature():
    signer()

  def member_binding():
    if member_key is not None:
      check_member_id(member_key, ctx.trail, signer(), _need(core(), "committer", "core"), "core.committer")

  def structure():
    parse_anchor(stored)

  def batches_root():
    # C-7: a listed batch whose sig the verifier does not hold is missing bytes, never a rejection: the root is not judged
    if batch_sigs is not None and all(item in batch_sigs for item in stored["batches"]) and \
       batches_root_of([(item, batch_sigs[item]) for item in stored["batches"]]) != core()["batches_root"]:
      raise AuditFormatError(MERKLE, "batches does not reproduce batches_root")

  def slot():
    if chain_seq is not None and core()["seq"] != chain_seq:
      raise AuditFormatError(BINDING, "core.seq: not the seq the root is stored under")

  def chain():
    if chain_root is not None and anchor_root(anchor_digest(core()), stored["sig"]) != chain_root:
      raise AuditFormatError(HASH, "the record does not hash to the root on chain")

  return [(TRAIL, trail), (SIGNATURE_STAGE, signature), (SIGNATURE_STAGE, member_binding), (FIELD_STAGE, structure),
          (FIELD_STAGE, batches_root), (FIELD_STAGE, slot), (FIELD_STAGE, chain)]


def verify_anchor_record(stored, ctx, member_key=None, batch_sigs=None, chain_seq=None, chain_root=None):
  """Bind to the trail, recover the signer (with `member_key` it must be the member id `core.committer`, C.0 check 4:
  a valid signature by a non-member is a void anchor, decided by the caller from the chain), then the fields.
  `batch_sigs` (batch hash to `sig`) lets the batches array be checked against `batches_root`; with a listed batch
  missing from it the root is not judged (C-7). `chain_seq` and `chain_root` are what the chain holds."""
  _run(anchor_checks(stored, ctx, member_key, batch_sigs, chain_seq, chain_root))
  core = stored["core"]
  digest = anchor_digest(core)
  complete = batch_sigs is not None and all(item in batch_sigs for item in stored["batches"])
  return {"root": anchor_root(digest, stored["sig"]), "digest": digest, "signer": recover_signer(stored["sig"], digest),
          "committer_checked": member_key is not None, "batches_root_checked": complete}


# ============================================================================== marker, inventory, drain statement ===

def _flat_checks(value, tag, signer_field, shape, ctx, check_extra=None, bind_extra=None):
  """Marker, inventory and drain statement: trail, then the signature by `signer_field`, then the fields."""
  def trail():
    ctx.require_trail(_need(value, "trail", tag), "trail")

  def signature():
    check_signer(_need(value, "sig", tag), _signed_digest(tag + "/2", _unsigned(value)), _need(value, signer_field, tag))

  def fields():
    check_object(value, ("v", "trail", signer_field, *shape, "sig"), where=tag)
    if type(value["v"]) is not int or value["v"] != VERSION:
      raise AuditFormatError(FIELD, "v: must be the integer 2")
    check("hash", value["trail"], "trail")
    check("addr", value[signer_field], signer_field)
    if check_extra:
      check_extra(value)

  checks = [(TRAIL, trail), (SIGNATURE_STAGE, signature)]
  if bind_extra:
    checks.append((SIGNATURE_STAGE, lambda: bind_extra(value)))
  return checks + [(FIELD_STAGE, fields)]


def _sign_flat(tag, value, private_key):
  return {**value, "sig": sign_digest(private_key, _signed_digest(tag + "/2", value))}


def _marker_extra(value):
  check_ascending([check("epoch", item, "epochs[]") for item in check_list(value["epochs"], "epochs")], "epochs")


def _sign_page(tag, value, count, private_key):
  """A marker or inventory page: at most `PAGE_MAX` elements (rule 40a), and not above `RECORD_MAX` bytes."""
  if count > PAGE_MAX:
    raise AuditFormatError(PAGE_CAP, f"a {tag} page holds at most {PAGE_MAX} elements")
  stored = _sign_flat(tag, value, private_key)
  check_record_size(len(canonical(stored)))
  return stored


def build_marker(*, trail, author, epochs, private_key):
  return _sign_page("marker", {"v": VERSION, "trail": trail, "author": author, "epochs": epochs}, len(epochs), private_key)


def marker_checks(marker, ctx):
  return _flat_checks(marker, "marker", "author", ("epochs",), ctx, _marker_extra)


def verify_marker(marker, ctx):
  _run(marker_checks(marker, ctx))


def _inventory_extra(value):
  pairs = []
  for item in check_list(value["pairs"], "pairs"):
    if type(item) is not list or len(item) != 2:
      raise AuditFormatError(FIELD, "pairs[]: a two-element array [ author, epoch ]")
    pairs.append((check("addr", item[0], "pairs[][0]"), check("epoch", item[1], "pairs[][1]")))
  check_ascending(pairs, "pairs")


def build_inventory(*, trail, node, pairs, private_key):
  return _sign_page("inventory", {"v": VERSION, "trail": trail, "node": node, "pairs": pairs}, len(pairs), private_key)


def inventory_checks(inventory, ctx):
  return _flat_checks(inventory, "inventory", "node", ("pairs",), ctx, _inventory_extra)


def verify_inventory(inventory, ctx):
  _run(inventory_checks(inventory, ctx))


def build_drain(*, trail, node, member_id, heads, private_key):
  return _sign_flat("drain", {"v": VERSION, "trail": trail, "node": node, "member_id": member_id, "heads": heads}, private_key)


def drain_storable(drain):
  """C-19: a drain statement is written to area `d` only with at most `DRAIN_STORE_HEADS_MAX` heads. `build_drain` signs any
  number (the drain call always returns the statement, and the removal tool pins it); this says whether the store may hold it."""
  return len(drain["heads"]) <= DRAIN_STORE_HEADS_MAX


def drain_checks(drain, ctx, member_key=None, genesis_entry=None):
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

  def bind(value):
    if member_key is not None:
      check_member_id(member_key, ctx.trail, _need(value, "node", "drain"), _need(value, "member_id", "drain"), "member_id")
  return _flat_checks(drain, "drain", "node", ("member_id", "heads"), ctx, extra, bind)


def verify_drain(drain, ctx, member_key=None, genesis_entry=None):
  _run(drain_checks(drain, ctx, member_key, genesis_entry))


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


def proof_checks(proof, ctx, member_key=None):
  """The checks of `verify_inclusion_proof` in C-9 order, as `(stage, check)` pairs: every trail binding, then every
  signature binding, then the fields and the two Merkle paths."""
  receipt = lambda: _need(proof, "receipt", "inclusion proof")
  batch = lambda: _need(proof, "batch", "inclusion proof")
  anchor = lambda: proof["anchor"]
  receipt_header = lambda: _need(receipt(), "header", "receipt")
  batch_core = lambda: _need(batch(), "core", "batch")

  def trail():
    ctx.require_trail(_need(receipt_header(), "trail", "receipt.header"), "receipt.header.trail",
                      allow_trail0=receipt_header().get("kind") != "deployment_genesis")
    ctx.require_trail(_need(batch_core(), "trail", "batch.core"), "batch.core.trail")
    if "anchor" in proof:
      ctx.require_trail(_need(_need(anchor(), "core", "anchor"), "trail", "anchor.core"), "anchor.core.trail")

  def signatures():
    check_signer(_need(receipt(), "sig", "receipt"), _digest_of_stored(receipt()), _need(receipt_header(), "author", "receipt.header"))
    check_signer(_need(batch(), "sig", "batch"), batch_digest(batch_core()), _need(batch_core(), "committer", "batch.core"))
    if member_key is not None and _need(batch_core(), "committer_member_id", "batch.core") is not None:
      check_member_id(member_key, ctx.trail, batch_core()["committer"], batch_core()["committer_member_id"], "batch.core.committer_member_id")
    if member_key is not None and "anchor" in proof:
      core = _need(anchor(), "core", "anchor")
      signer = recover_signer(_need(anchor(), "sig", "anchor"), anchor_digest(core))
      check_member_id(member_key, ctx.trail, signer, _need(core, "committer", "anchor.core"), "anchor.core.committer")

  def shape():
    check_object(proof, ("v", "receipt", "leaf_index", "path", "batch"), ("anchor",), "inclusion proof")
    if type(proof["v"]) is not int or proof["v"] != VERSION:
      raise AuditFormatError(FIELD, "v: must be the integer 2")
    check_stored_structure(receipt(), receipt=True)
    parse_header(receipt_header())
    check("hash", receipt()["body_hash"], "receipt.body_hash")
    check_uint(proof["leaf_index"], "leaf_index", 0, BATCH_CAP - 1)
    _check_path(proof["path"], "path")
    check_object(batch(), ("core", "sig"), where="batch")
    parse_batch_core(batch_core())
    if not 1 <= batch_core()["tree_size"] <= BATCH_CAP:
      raise AuditFormatError(RANGES_INVALID, "batch.core.tree_size: outside 1..4096")
    if "anchor" in proof:
      check_object(anchor(), ("core", "sig", "leaf_index", "path", "tx_hash", "block", "block_time_s"), where="anchor")
      parse_anchor_core(anchor()["core"])
      check("hash", anchor()["tx_hash"], "anchor.tx_hash")
      check("u64", anchor()["block"], "anchor.block")
      check("u64", anchor()["block_time_s"], "anchor.block_time_s")
      _check_path(anchor()["path"], "anchor.path")
      check_uint(anchor()["leaf_index"], "anchor.leaf_index", 0, BATCH_CAP - 1)

  def entry_in_batch():
    if not audit_merkle.verify_inclusion(leaf(entry_hash(_digest_of_stored(receipt())), receipt()["sig"]), proof["leaf_index"],
                                         batch_core()["tree_size"], _check_path(proof["path"], "path"), from_text(batch_core()["merkle_root"])):
      raise AuditFormatError(MERKLE, "the receipt is not leaf leaf_index of the batch")

  def batch_in_record():
    if "anchor" in proof and not audit_merkle.verify_inclusion(
        leaf(batch_hash(batch_digest(batch_core())), batch()["sig"]), anchor()["leaf_index"], anchor()["core"]["batch_count"],
        _check_path(anchor()["path"], "anchor.path"), from_text(anchor()["core"]["batches_root"])):
      raise AuditFormatError(MERKLE, "the batch is not leaf anchor.leaf_index of the anchor record")

  return [(TRAIL, trail), (SIGNATURE_STAGE, signatures), (FIELD_STAGE, shape), (FIELD_STAGE, entry_in_batch), (FIELD_STAGE, batch_in_record)]


def verify_inclusion_proof(proof, ctx, member_key=None):
  """Everything is derived from signed parts: the entry hash from `receipt`, the sizes from the signed cores. The result
  proves inclusion only, never that the batch counts (rule 13 needs data a proof does not carry). Returns
  `{ result, entry_hash, batch_hash, seq, root }`; `seq` and `root` are None without `anchor`."""
  _run(proof_checks(proof, ctx, member_key))
  digest = _digest_of_stored(proof["receipt"])
  result = {"result": "included", "entry_hash": entry_hash(digest), "batch_hash": batch_hash(batch_digest(proof["batch"]["core"])),
            "seq": None, "root": None}
  if "anchor" in proof:
    result["seq"] = proof["anchor"]["core"]["seq"]
    result["root"] = anchor_root(anchor_digest(proof["anchor"]["core"]), proof["anchor"]["sig"])
  return result


# ================================================================================ store field names and pages (3.15 B, C.4) ===

_PAGE_FIELD = re.compile(r"(0x[0-9a-f]{40})\.([0-9]{%d})" % PAGE_DIGITS)


def page_field(addr, page):
  """The store field of page `page` of the marker (area `m`) or inventory (area `i`) of node `addr`: `<addr>.<6 digits>`."""
  check("addr", addr, "addr")
  if type(page) is not int:
    raise AuditFormatError(FIELD, "page: an integer is required")
  if not 0 <= page < 10 ** PAGE_DIGITS:
    raise AuditFormatError(RANGE, f"page: 0 to {10 ** PAGE_DIGITS - 1}")
  return f"{addr}.{page:0{PAGE_DIGITS}d}"


def parse_page_field(field):
  """`(addr, page)` of a store field of area `m` or `i`; anything but `<lowercase 0x addr>.<exactly 6 ASCII digits>` is `field`."""
  match = _PAGE_FIELD.fullmatch(field) if type(field) is str else None
  if not match:
    raise AuditFormatError(FIELD, f"a page field is <addr>.<{PAGE_DIGITS} digits>")
  return match.group(1), int(match.group(2))


def locate(index):
  """`(page, offset)` of the element at `index` (0-based, in writing order) when pages hold `PAGE_MAX` elements."""
  page, offset = divmod(index, PAGE_MAX)
  if index < 0 or page >= 10 ** PAGE_DIGITS:
    raise AuditFormatError(RANGE, "index: outside the pages a field name can hold")
  return page, offset


def page_count(count):
  """Pages that hold `count` elements."""
  return -(-count // PAGE_MAX)


def append_to_pages(pages, items):
  """Rule 40a, writer: a new element goes to the last page, or to a new page when the last holds `PAGE_MAX`; a full page never
  changes. `pages` is a list of lists (pairs as tuples or two-element lists); an item already held is skipped. Returns new
  pages, each ascending (the order a signed page needs); the caller republishes the pages that differ from the stored ones."""
  pages = [[_hashable(x) for x in page] for page in pages]
  held = {x for page in pages for x in page}
  for item in sorted({_hashable(x) for x in items} - held):
    if not pages or len(pages[-1]) >= PAGE_MAX:
      pages.append([])
    pages[-1].append(item)
  return [sorted(page) for page in pages]


def _hashable(item):
  return tuple(item) if type(item) is list else item


def union_pages(pages, elements_of):
  """Rule 40a, reader (rule 8): `pages` is what the store holds at page 0, 1, 2, ... (`None` for an absent field). Read upward from
  page 0, stop at the first absent page, skip a page for which `elements_of(page)` raises `AuditFormatError` (not validly signed
  by that node: the caller checks signer and name there), and return the ascending union. The page number carries no meaning."""
  out = set()
  for page in pages:
    if page is None:
      break
    try:
      out.update(_hashable(x) for x in elements_of(page))
    except AuditFormatError:
      continue
  return sorted(out)
