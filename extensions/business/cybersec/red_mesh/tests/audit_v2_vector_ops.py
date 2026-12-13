"""Runs one case of `fixtures/audit_v2_vectors.json` against the Python implementation: the `ops` table of the file."""
import json
import os
import re

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_replies as r
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import ZERO, TrailContext, canonical, loads_canonical
from extensions.business.cybersec.red_mesh.tests import audit_reply_schema as schema_check

with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schemas", "audit_v2.schema.json"), encoding="utf-8") as _handle:
  SCHEMA = json.load(_handle)
# the operations that take one schema object: op -> (argument, definition of the schema)
SCHEMA_OBJECTS = {"verify_entry": ("stored", "stored_entry"), "verify_batch": ("stored", "batch"), "verify_anchor": ("stored", "anchor_record"),
                  "verify_marker": ("value", "marker"), "verify_inventory": ("value", "inventory"), "verify_drain": ("value", "drain"),
                  "verify_inclusion_proof": ("proof", "inclusion_proof"), "verify_write_reply": ("value", "write_reply"),
                  "verify_verifier_reply": ("value", "verifier_reply"), "parse_list_reply": ("value", "list_reply"), "parse_detail_reply": ("value", "detail_reply")}


def context(spec):
  return TrailContext(spec["ns"], spec["evm_chain_id"], spec["registry"])


def _bytes(args, name):
  """An optional hex argument as the bytes the library takes. Null and absent are one (C-52 (b)); a value that is not a text of whole bytes (a
  number, a list, `x`) is handed on as it is, so the library judges its type (`field`)."""
  value = args.get(name)
  return bytes.fromhex(value) if type(value) is str and re.fullmatch(r"([0-9a-f]{2})*", value) else value


def _key(args):
  return _bytes(args, "member_key_hex")


def _pairs(items):
  return [tuple(item) if type(item) is list else item for item in items] if type(items) is list else items


def _entry(args, ctx):
  out = f.verify_entry(args["stored"], ctx, _bytes(args, "audit_secret_hex"), args.get("secret_configured"), _key(args))
  return {"entry_hash": out["entry_hash"], "body_hash": out["body_hash"]}


def _open_entry(args, ctx):
  """The body of a stored copy opened directly (C-52 (a)): `{ body_hash }` of what was read."""
  body = f.open_entry(args["stored"], _bytes(args, "audit_secret_hex"), args["genesis"] if "genesis" in args else ctx.genesis)
  return {"body_hash": f.body_hash(body["core"], body["detail"])}


def _union_pages(args, ctx):
  """C-58: `known_bound` null or absent is the omitted argument. Inventory pairs are lists in the result, as in JSON."""
  out = f.union_pages(args["pages"], ctx, args["address"], args["kind"], args.get("known_bound"))
  return {"elements": [list(item) if type(item) is tuple else item for item in out]}


def _batch(args, ctx):
  out = f.verify_batch(args["stored"], ctx, _key(args), _pairs(args.get("leaves")))
  return {"batch_hash": out["batch_hash"], "merkle_root": out["merkle_root"], "tree_size": out["tree_size"]}


def _anchor(args, ctx):
  out = f.verify_anchor_record(args["stored"], ctx, _key(args), args.get("batch_sigs"), args.get("chain_seq"), args.get("chain_root"))
  return {"root": out["root"], "batches_root": out["batches_root"]}  # C-45 (e): the runner derives nothing


def _signature(args, ctx):
  digest = bytes.fromhex(args["digest_hex"])
  k.check_signer(args["sig"], digest, args["signer"])
  return {"message_hex": k.signing_message(digest).hex()}


def _no_result(verify, *args):
  """C-11: an operation that only accepts or rejects has no result object."""
  verify(*args)


def _epochs(count):
  return ["%016x" % (i + 1) for i in range(count)]


def _build_marker(args, ctx):
  out = f.build_marker(trail=ctx.trail, author=args["author"], epochs=_epochs(args["count"]), private_key=args["private_key"])
  return {"elements": len(out["epochs"])}


def _build_inventory(args, ctx):
  out = f.build_inventory(trail=ctx.trail, node=args["node"], pairs=[[args["node"], epoch] for epoch in _epochs(args["count"])], private_key=args["private_key"])
  return {"elements": len(out["pairs"])}


def _build_batch(args, ctx):
  count, author = args["count"], args["committer"]
  ranges = [{"author": author, "epoch": epoch, "seq_from": 1, "seq_to": 1, "head_entry_hash": "0x%064x" % (i + 1)} for i, epoch in enumerate(_epochs(count))]
  leaves = [("0x%064x" % (i + 1), args["leaf_sig"]) for i in range(count)]
  out = f.build_batch(trail=ctx.trail, committer=author, committer_member_id=args["committer_member_id"], epoch="%016x" % 1, bseq=1,
                      prev_own=ZERO, ranges=ranges, leaves=leaves, cut_at=1, private_key=args["private_key"])
  return {"ranges": len(out["ranges"])}


def _drain_storable(args, ctx):
  heads = [{"epoch": epoch, "head_nseq": 1, "head_entry_hash": ZERO} for epoch in _epochs(args["count"])]
  drain = f.build_drain(trail=ctx.trail, node=args["node"], member_id=ZERO, heads=heads, private_key=args["private_key"])
  return {"storable": f.drain_storable(drain)}


def _build_entry(args, ctx):
  detail = {**args["detail"], "reason": "x" * args["reason_len"]}
  sealed = {"audit_secret": bytes(32), "nonce": "00" * 12} if args["secret_configured"] else {}  # the form is the builder's choice (C-37 (c))
  out = f.build_entry(args["header"], args["core"], detail, args["private_key"], ctx=ctx, **sealed)
  return {"stored_size": len(canonical(out))}


def _build_entry_form(args, ctx):
  nonce = "00" * 12 if args.get("nonce_hex") is None else args["nonce_hex"]  # null is absent (C-52 (b)); the library judges any other value
  sealed = {"audit_secret": bytes(32), "nonce": nonce} if args["secret_configured"] else {}
  out = f.build_entry(args["header"], args["core"], args["detail"], args["private_key"], ctx=ctx, **sealed)
  return {"form": "enc" if "enc" in out else "body"}


OPS = {
  "page_field": lambda args, ctx: {"field": f.page_field(args["addr"], args["page"])},
  "parse_page_field": lambda args, ctx: dict(zip(("addr", "page"), f.parse_page_field(args["field"]))),
  "build_marker": _build_marker, "build_inventory": _build_inventory, "build_batch": _build_batch,
  "drain_storable": _drain_storable, "build_entry": _build_entry,
  "loads_canonical": lambda args, ctx: {"canonical_hex": canonical(loads_canonical(bytes.fromhex(args["raw_hex"]))).hex()},
  "union_pages": _union_pages, "verify_entry": _entry, "open_entry": _open_entry, "verify_batch": _batch, "verify_anchor": _anchor,
  "verify_marker": lambda args, ctx: f.verify_marker(args["value"], ctx),
  "verify_inventory": lambda args, ctx: f.verify_inventory(args["value"], ctx),
  "verify_drain": lambda args, ctx: f.verify_drain(args["value"], ctx, _key(args), args.get("genesis_entry")),
  "verify_inclusion_proof": lambda args, ctx: f.verify_inclusion_proof(args["proof"], ctx, _key(args)),
  "check_member_id": lambda args, ctx: k.check_member_id(_key(args), ctx.trail, args["node"], args["member_id"], "member_id"),
  "verify_signature": _signature,
  "payload_hash": lambda args, ctx: {"payload_hash": f.payload_hash(args["salt"], args["payload"])},
  "verify_write_reply": lambda args, ctx: _no_result(r.verify_write_reply, args["value"], ctx),
  "verify_verifier_reply": lambda args, ctx: _no_result(r.verify_verifier_reply, args["value"], ctx),
  "parse_list_reply": lambda args, ctx: _no_result(r.parse_list_reply, args["value"], args["caller_scope"]),
  "parse_detail_reply": lambda args, ctx: _no_result(r.parse_detail_reply, args["value"], args["caller_scope"]),
  "verify_write_reply_bytes": lambda args, ctx: _no_result(r.verify_write_reply_bytes, bytes.fromhex(args["raw_hex"]), ctx),
  "verify_verifier_reply_bytes": lambda args, ctx: _no_result(r.verify_verifier_reply_bytes, bytes.fromhex(args["raw_hex"]), ctx),
  "parse_list_reply_bytes": lambda args, ctx: _no_result(r.parse_list_reply_bytes, bytes.fromhex(args["raw_hex"]), args["caller_scope"]),
  "parse_detail_reply_bytes": lambda args, ctx: _no_result(r.parse_detail_reply_bytes, bytes.fromhex(args["raw_hex"]), args["caller_scope"]),
  "build_entry_form": _build_entry_form,
  "trail_verdict": lambda args, ctx: {"trail": r.trail_verdict(args["facts"])},
}


def run_case(case, contexts):
  """The result dict (or None) of an accepted case; an `AuditFormatError` for a rejected one."""
  return OPS[case["op"]](case["args"], context(contexts[case["context"]]))


def case_checks(case, contexts):
  """The `(stage, check)` pairs the verifier runs for one case (design C-9), or None for an operation of one rule only.
  The fixture builder runs them all to prove that a rejection breaks the rules of exactly one stage."""
  args, ctx = case["args"], context(contexts[case["context"]])
  op = case["op"]
  if op == "verify_entry":
    return f.entry_checks(args["stored"], ctx, _bytes(args, "audit_secret_hex"), args.get("secret_configured"), _key(args))
  if op == "verify_batch":
    return f.batch_checks(args["stored"], ctx, _key(args), _pairs(args.get("leaves")))
  if op == "verify_anchor":
    return f.anchor_checks(args["stored"], ctx, _key(args), args.get("batch_sigs"), args.get("chain_seq"), args.get("chain_root"))
  if op == "verify_marker":
    return f.marker_checks(args["value"], ctx)
  if op == "verify_inventory":
    return f.inventory_checks(args["value"], ctx)
  if op == "verify_drain":
    return f.drain_checks(args["value"], ctx, _key(args), args.get("genesis_entry"))
  if op == "verify_inclusion_proof":
    return f.proof_checks(args["proof"], ctx, _key(args))
  return None


def schema_errors(case):
  """The violations of the JSON Schema (`schemas/audit_v2.schema.json`) by the object of a case; None for an operation with no object."""
  if case["op"] not in SCHEMA_OBJECTS:
    return None
  argument, definition = SCHEMA_OBJECTS[case["op"]]
  return schema_check.errors(case["args"][argument], {"$ref": "#/definitions/" + definition}, SCHEMA)
