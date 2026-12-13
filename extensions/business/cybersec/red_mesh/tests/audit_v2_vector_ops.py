"""Runs one case of `fixtures/audit_v2_vectors.json` against the Python implementation: the `ops` table of the file."""
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import TrailContext, canonical, loads_canonical


def context(spec):
  return TrailContext(spec["ns"], spec["evm_chain_id"], spec["registry"])


def _key(args):
  return bytes.fromhex(args["member_key_hex"]) if "member_key_hex" in args else None


def _pairs(items):
  return None if items is None else [tuple(item) for item in items]


def _entry(args, ctx):
  out = f.verify_entry(args["stored"], ctx, bytes.fromhex(args["audit_secret_hex"]) if "audit_secret_hex" in args else None,
                       args.get("secret_configured"), _key(args))
  return {"entry_hash": out["entry_hash"], "body_hash": out["body_hash"]}


def _batch(args, ctx):
  out = f.verify_batch(args["stored"], ctx, _key(args), _pairs(args.get("leaves")))
  return {"batch_hash": out["batch_hash"], "merkle_root": out["merkle_root"], "tree_size": out["tree_size"]}


def _anchor(args, ctx):
  out = f.verify_anchor_record(args["stored"], ctx, _key(args), args.get("batch_sigs"), args.get("chain_seq"), args.get("chain_root"))
  return {"root": out["root"], "batches_root": args["stored"]["core"]["batches_root"]}


def _signature(args, ctx):
  digest = bytes.fromhex(args["digest_hex"])
  k.check_signer(args["sig"], digest, args["signer"])
  return {"message_hex": k.signing_message(digest).hex()}


OPS = {
  "loads_canonical": lambda args, ctx: {"canonical_hex": canonical(loads_canonical(bytes.fromhex(args["raw_hex"]))).hex()},
  "verify_entry": _entry, "verify_batch": _batch, "verify_anchor": _anchor,
  "verify_marker": lambda args, ctx: f.verify_marker(args["value"], ctx),
  "verify_inventory": lambda args, ctx: f.verify_inventory(args["value"], ctx),
  "verify_drain": lambda args, ctx: f.verify_drain(args["value"], ctx, _key(args), args.get("genesis_entry")),
  "verify_inclusion_proof": lambda args, ctx: f.verify_inclusion_proof(args["proof"], ctx, _key(args)),
  "check_member_id": lambda args, ctx: k.check_member_id(_key(args), ctx.trail, args["node"], args["member_id"], "member_id"),
  "verify_signature": _signature,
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
    return f.entry_checks(args["stored"], ctx, bytes.fromhex(args["audit_secret_hex"]) if "audit_secret_hex" in args else None,
                          args.get("secret_configured"), _key(args))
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
