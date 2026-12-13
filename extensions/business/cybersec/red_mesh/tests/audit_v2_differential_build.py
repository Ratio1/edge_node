"""Builds `fixtures/audit_v2_differential.json`, the cross-language differential corpus of the Audit Trail v2 readers (design 3.15 C-48).

Run from the repository root with the signature and cipher libraries installed:

    python3 -m extensions.business.cybersec.red_mesh.tests.audit_v2_differential_build [--check]

A mutant is one splice of the canonical text of one argument of one accepted vector case: its bytes are `text[:start] + repl + text[end:]`.
Both languages rebuild the same bytes by that splice, read them with the strict canonical parser (so a number form, a duplicate key or a depth is
decided on the token text) and run the operation of the case on the value. The fixture stores what the Python reader gave: the error class, or `ok:` and 16 hex
chars of the sha256 of the canonical result. The TypeScript side must give the same, mutant by mutant. `--check` rebuilds in memory and fails when
the committed file differs. The generator is seeded and deterministic: the same vectors file gives the same corpus, byte for byte.
"""
import hashlib
import json
import os
import random
import sys

from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import AuditFormatError, canonical, loads_canonical
from extensions.business.cybersec.red_mesh.tests import audit_v2_vector_ops as ops

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "fixtures", "audit_v2_vectors.json")
PATH = os.path.join(HERE, "fixtures", "audit_v2_differential.json")
SEED = 20261213
PER_CLASS = 70  # mutants wanted per operation and mutation class (the floor is 25, C-48)

# the operation to the argument that is mutated: every other argument of the case is kept as it is
MUTATED = {"verify_entry": "stored", "verify_batch": "stored", "verify_anchor": "stored", "verify_marker": "value", "verify_inventory": "value", "verify_drain": "value",
           "verify_inclusion_proof": "proof", "verify_write_reply": "value", "verify_verifier_reply": "value", "parse_list_reply": "value", "parse_detail_reply": "value",
           "trail_verdict": "facts"}
CLASSES = ("type_swap", "number_form", "null_vs_absent", "dup_element", "dup_key", "boundary", "depth")
LITERALS = {"str": b'"x"', "num": b"7", "bool": b"true", "null": b"null", "arr": b"[]", "obj": b"{}"}
NUMBER_FORMS = (b"0.0", b"1.0", b"1e0", b"01", b"-0", b"1.5", b"2.0", b"1E0", b"1e+0", b"1e-0", b"00", b"001", b"-1", b"+1", b".5", b"1.", b"0e0", b"0x10", b"10e-1", b"1e2",
                b"4e0", b"1e16", b"1.0e0", b"NaN", b"Infinity", b"0.0000", b"-9007199254740991", b"1234567890123456", b"12345678901234567", b"99999999999999999999")
BOUNDARIES = (b"0", b"1", b"2", b"3", b"63", b"64", b"65", b"255", b"256", b"1023", b"1024", b"1025", b"2047", b"2048", b"2049", b"4095", b"4096", b"4097", b"65535", b"65536",
              b"2147483647", b"2147483648", b"4294967296", b"9007199254740990", b"9007199254740991", b"9007199254740992")
MAX_BASE_BYTES = 30_000  # a base case whose argument is larger is left out: it would make the run slow for no new class


def walk(value):
  """The canonical bytes of `value` and its nodes: each a dict with the byte span of the value, its kind, the containers above it and, for a member of an
  object, the span of the whole member and the span from this member to the next one (what removing it takes)."""
  nodes = []

  def emit(item, depth, member=None):
    start = len(out)
    here = {"start": start, "kind": None, "depth": depth, "member": member}
    nodes.append(here)
    if isinstance(item, dict):
      here["kind"] = "obj"
      out.extend(b"{")
      keys = sorted(item)
      here["members"] = []
      for i, key in enumerate(keys):
        if i:
          out.extend(b",")
        mstart = len(out)
        out.extend(canonical(key))
        out.extend(b":")
        child = emit(item[key], depth + 1, {"key": key})
        child["member"].update(start=mstart, end=len(out))
        here["members"].append(child)
    elif isinstance(item, list):
      here["kind"] = "arr"
      out.extend(b"[")
      here["items"] = []
      for i, element in enumerate(item):
        if i:
          out.extend(b",")
        here["items"].append(emit(element, depth + 1))
      out.extend(b"]")
    else:
      here["kind"] = "null" if item is None else "bool" if isinstance(item, bool) else "num" if isinstance(item, int) else "str"
      out.extend(canonical(item))
    here["end"] = len(out)
    if here["kind"] == "obj":
      out.extend(b"}")
      here["end"] = len(out)
    return here

  out = bytearray()
  emit(value, 1)
  return bytes(out), nodes


def removal(parent, child):
  """The byte span that removes the member `child` of the object node `parent` with its comma."""
  members = parent["members"]
  i = members.index(child)
  if len(members) == 1:
    return child["member"]["start"], child["member"]["end"]
  if i < len(members) - 1:
    return child["member"]["start"], members[i + 1]["member"]["start"]
  return members[i - 1]["member"]["end"], child["member"]["end"]


# Named exclusions (C-48: a case the spec does not decide is left out, named and counted). Each is `(operation, class)` and a test of the node's parent.
# anchor.batches_twice: an element of the `batches` array of an anchor record twice. It breaks two field rules at once, `batches` strictly ascending (`order`)
# and `batch_count == len(batches)` (`field`); design 3.15 C-9 orders the stages, not the field rules inside one, so the class does not decide which comes first.
EXCLUSIONS = {"anchor_batches_element_twice": 0}


def excluded(op, klass, node, parent):
  if op == "verify_anchor" and klass == "dup_element" and parent is not None and parent["kind"] == "arr" and parent["member"] and parent["member"]["key"] == "batches":
    EXCLUSIONS["anchor_batches_element_twice"] += 1
    return True
  return False


def mutations(text, nodes, klass, rng, op=None):
  """Every mutant of `text` of one class that the nodes allow: (start, end, replacement) triples."""
  out = []
  parents = {id(c): n for n in nodes for c in (n.get("members") or []) + (n.get("items") or [])}
  for node in nodes:
    kind = node["kind"]
    if klass == "type_swap":
      out += [(node["start"], node["end"], lit) for k, lit in LITERALS.items() if k != kind and node["depth"] > 1]
    elif klass == "number_form" and kind == "num":
      out += [(node["start"], node["end"], form) for form in NUMBER_FORMS]
    elif klass == "boundary" and kind == "num":
      out += [(node["start"], node["end"], value) for value in BOUNDARIES if value != text[node["start"]:node["end"]]]
    elif klass == "null_vs_absent" and node["member"] is not None:
      parent = parents[id(node)]
      if kind != "null":
        out.append((node["start"], node["end"], b"null"))
      out.append(removal(parent, node) + (b"",))
    elif klass == "null_vs_absent" and node["depth"] > 1 and kind != "null" and id(node) in parents and parents[id(node)]["kind"] == "arr":
      out.append((node["start"], node["end"], b"null"))  # null where an element is required
    elif klass == "dup_element" and node["depth"] > 1:
      piece = text[node["start"]:node["end"]]
      if id(node) in parents and parents[id(node)]["kind"] == "arr":
        if excluded(op, klass, node, parents[id(node)]):
          continue
        out.append((node["start"], node["end"], piece + b"," + piece))  # one element of an array twice in a row
      elif kind != "arr":
        out.append((node["start"], node["end"], b"[" + piece + b"," + piece + b"]"))  # a value that is an array of the same element twice
    elif klass == "dup_key" and node["member"] is not None:
      member = text[node["member"]["start"]:node["member"]["end"]]
      out.append((node["member"]["start"], node["member"]["end"], member + b"," + member))
      out.append((node["member"]["start"], node["member"]["end"], member + b"," + member[: member.index(b":") + 1] + b"null"))
    elif klass == "depth":
      for total in (64, 65):
        levels = total - node["depth"] + 1
        if levels >= 1:
          out.append((node["start"], node["end"], b"[" * levels + b"]" * levels))
  return out


def generated_bases(vectors):
  """Accepted bases of the pages that the vector file holds one of: the same object signed over 0, 1, 2, 3, 5 and 8 elements, so a mutation class has
  sites enough to give 25 mutants. They travel in the corpus, so the other side builds nothing."""
  from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
  keys = vectors["test_only"]["keys"]
  trail = vectors["contexts"]["anchored"]["trail"]
  by_name = {case["name"]: case for case in vectors["cases"]}
  out = {}
  for count in (0, 1, 2, 3, 5, 8):
    epochs = ["%016x" % (i + 1) for i in range(count)]
    marker = f.build_marker(trail=trail, author=keys["author_a"]["address"], epochs=epochs, private_key=keys["author_a"]["private_key"])
    out["gen_marker_%d" % count] = {"op": "verify_marker", "context": "anchored", "args": {"value": marker}}
    pairs = [[keys["author_a"]["address"], epoch] for epoch in epochs]
    inventory = f.build_inventory(trail=trail, node=keys["node_d"]["address"], pairs=pairs, private_key=keys["node_d"]["private_key"])
    out["gen_inventory_%d" % count] = {"op": "verify_inventory", "context": "anchored", "args": {"value": inventory}}
    base = by_name["drain"]["args"]
    heads = [{"epoch": epoch, "head_nseq": i + 2, "head_entry_hash": "0x%064x" % (i + 1)} for i, epoch in enumerate(epochs)]
    drain = f.build_drain(trail=trail, node=base["value"]["node"], member_id=base["value"]["member_id"], heads=heads,
                          private_key=next(k["private_key"] for k in keys.values() if k["address"] == base["value"]["node"]))
    out["gen_drain_%d" % count] = {"op": "verify_drain", "context": "anchored", "args": {**base, "value": drain}}
  return out


def outcome(op, base_args, key, raw, contexts, context):
  """What the Python reader gives for the mutant bytes: an error class, or `ok:` and a digest of the canonical result."""
  try:
    value = loads_canonical(raw)
    result = ops.run_case({"op": op, "context": context, "args": {**base_args, key: value}}, contexts)
    return "ok:" + hashlib.sha256(canonical(result)).hexdigest()[:16]
  except AuditFormatError as error:
    return error.code
  except Exception as error:  # noqa: BLE001 - a crash is a finding: the corpus records it so the other side can be compared
    return "crash:" + type(error).__name__


def build():
  with open(VECTORS) as handle:
    vectors = json.load(handle)
  contexts = vectors["contexts"]
  rng = random.Random(SEED)
  bases = {}
  generated = generated_bases(vectors)
  for name, case in generated.items():
    case["expect"] = "ok"
    case["name"] = name
  for case in vectors["cases"] + list(generated.values()):
    if case["op"] in MUTATED and case["expect"] == "ok":
      key = MUTATED[case["op"]]
      text, nodes = walk(case["args"][key])
      assert text == canonical(case["args"][key]), case["name"]
      if len(text) <= MAX_BASE_BYTES:
        bases.setdefault(case["op"], []).append((case, key, text, nodes))
  EXCLUSIONS["anchor_batches_element_twice"] = 0
  names, mutants, absent = [], [], {}
  for op in MUTATED:
    for klass in CLASSES:
      pool = []
      for case, key, text, nodes in bases.get(op, []):
        pool += [(case, key, text) + m for m in mutations(text, nodes, klass, rng, op)]
      if not pool:
        absent[op + "/" + klass] = 0
        continue
      rng.shuffle(pool)
      seen, chosen = set(), []
      for item in pool:
        identity = (item[0]["name"], item[3], item[4], item[5])
        if identity not in seen:
          seen.add(identity)
          chosen.append(item)
        if len(chosen) == PER_CLASS:
          break
      for case, key, text, start, end, repl in chosen:
        if case["name"] not in names:
          names.append(case["name"])
        raw = text[:start] + repl + text[end:]
        mutants.append([op, klass, names.index(case["name"]), start, end, repl.decode(), outcome(op, case["args"], key, raw, contexts, case["context"])])
  vectors_sha = hashlib.sha256(open(VECTORS, "rb").read()).hexdigest()
  for name, case in generated.items():
    case["outcome"] = outcome(case["op"], case["args"], MUTATED[case["op"]], canonical(case["args"][MUTATED[case["op"]]]), contexts, case["context"])
    assert case["outcome"].startswith("ok:"), (name, case["outcome"])
    del case["name"], case["expect"]
  return {"description": "Cross-language differential corpus (design 3.15 C-48): a mutant is the canonical text of argument `mutated[op]` of the accepted vector case `names[case]`, "
                         "with bytes [start, end) replaced by `repl`; the Python reader's outcome is the last element.",
          "seed": SEED, "vectors_sha256": vectors_sha, "mutated": MUTATED, "classes": list(CLASSES), "names": names, "generated": generated, "absent_classes": sorted(absent), "exclusions": EXCLUSIONS,
          "columns": ["op", "class", "case", "start", "end", "repl", "outcome"], "mutants": mutants}


def dump(data):
  head = {k: v for k, v in data.items() if k != "mutants"}
  lines = ["{"]
  for key, value in head.items():
    lines.append(" %s: %s," % (json.dumps(key), json.dumps(value, separators=(",", ":"))))
  lines.append(' "mutants": [')
  lines.extend("  " + json.dumps(m, separators=(",", ":")) + ("," if i < len(data["mutants"]) - 1 else "") for i, m in enumerate(data["mutants"]))
  lines.append(" ]")
  lines.append("}")
  return "\n".join(lines) + "\n"


if __name__ == "__main__":
  text = dump(build())
  if "--check" in sys.argv:
    sys.exit(0 if open(PATH).read() == text else "audit_v2_differential.json is stale: rerun the generator")
  with open(PATH, "w") as handle:
    handle.write(text)
  print("wrote", PATH, len(text.splitlines()), "lines")
