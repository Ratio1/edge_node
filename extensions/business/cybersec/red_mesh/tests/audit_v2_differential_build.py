"""Builds `fixtures/audit_v2_differential.json`, the cross-language differential corpus of the Audit Trail v2 readers (design 3.15 C-48).

Run from the repository root with the signature and cipher libraries installed:

    python3 -m extensions.business.cybersec.red_mesh.tests.audit_v2_differential_build [--check]

A mutant is one splice of the canonical text of one argument of one accepted vector case: its bytes are `text[:start] + repl + text[end:]`.
Both languages rebuild the same bytes by that splice, read them with the strict canonical parser (so a number form, a duplicate key or a depth is
decided on the token text) and run the operation of the case on the value. The fixture stores what the Python reader gave: the error class, or `ok:` and 16 hex
chars of the sha256 of the canonical result. The TypeScript side must give the same, mutant by mutant. `--check` rebuilds in memory and fails when
the committed file differs. The generator is seeded and deterministic: the same vectors file gives the same corpus, byte for byte.
"""
import collections
import hashlib
import json
import os
import random
import sys

import copy
import re

from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_keys as k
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
# C-53, the classes the g2 review added. Each is a mutant of one accepted vector case, decided by the same two readers:
#   compound   two splices of two different classes on one argument (the earlier rule of C-51 decides)
#   resigned   one splice of a class that keeps the text canonical, then the signature (and body_hash, ranges_hash) made valid again, so the mutation
#              reaches the stages after the signature; stored as one splice of the final bytes, `resigned/<class>`
#   wire_text  one text-level fault in the bytes of a reply read from received bytes (spacing, escapes, BOM, truncation, token forms, depth, key order)
#   plaintext  one splice in the plaintext of an enc entry, sealed again under the same key and nonce, so the plaintext reader is reached
#   aux_arg    one optional argument (key, secret, leaves, batch_sigs, chain_seq, ...) of the operation replaced by a value of another type, or taken away
#   cap_cross  a capped list made as long as its cap and one longer: a compact recipe (case, path, count), the same in both languages
NEW_CLASSES = ("compound", "resigned", "wire_text", "plaintext", "aux_arg", "cap_cross")
RESIGNED_CLASSES = ("type_swap", "null_vs_absent", "dup_element", "boundary")
WIRE = {"verify_write_reply_bytes": "write_reply", "verify_verifier_reply_bytes": "verifier_reply", "parse_list_reply_bytes": "list_reply", "parse_detail_reply_bytes": "detail_reply",
        "loads_canonical": "canonical"}  # C-59 (1): five readers; the canonical parser reads the same bytes as the four reply readers and the accepted loads_canonical cases
AUX = {"verify_entry": ("audit_secret_hex", "secret_configured", "member_key_hex"), "verify_batch": ("member_key_hex", "leaves"),
       "verify_anchor": ("member_key_hex", "batch_sigs", "chain_seq", "chain_root"), "verify_drain": ("member_key_hex", "genesis_entry"), "verify_inclusion_proof": ("member_key_hex",)}
AUX_VALUES = (None, True, False, 0, 1, 7, "", "zz", "00", "ab" * 16, "AB" * 32, "0x" + "00" * 32, [], [1], [[]], {}, {"a": 1}, "abc", "0x", [["0x" + "00" * 32, "0x" + "00" * 65]])
# (operation, accepted case, path in its arguments, the list as long as the cap and one longer): the cap of 3.15 C (4096; 1024 ranges, epochs, pairs; 2048 heads) or D (200 rows)
CAP_CROSS = (("verify_anchor", "anchor_three_batches", ("stored", "batches"), (4096, 4097)),
             ("verify_batch", "batch_batch1", ("leaves",), (4096, 4097)), ("verify_batch", "batch_batch1", ("stored", "ranges"), (1024, 1025)),
             ("verify_marker", "marker", ("value", "epochs"), (1024, 1025)), ("verify_inventory", "inventory", ("value", "pairs"), (1024, 1025)),
             ("verify_drain", "drain", ("value", "heads"), (2048, 2049)),
             ("verify_verifier_reply", "reply_verified", ("value", "anchors", 0, "batches"), (4096, 4097)),
             ("parse_list_reply", "list_full_page_with_cursor", ("value", "entries"), (200, 201)))
# C-59 (2): every optional argument of every operation, with the values absent and the six type-swap literals (null among them), on a designated accepted case, so a triple
# of (operation, argument, value) is made once and counted: a missing one fails the test of both languages. `open_entry` takes `stored` (null and the five other literals: it is
# required, so never absent) and the secret, each on a clear and on an enc entry (C-55); `union_pages` takes `known_bound` (null must equal the omitted call, C-58).
AUX_REQUIRED = (("verify_entry", "entry_a_action", ("audit_secret_hex", "secret_configured", "member_key_hex")),
                ("verify_batch", "batch_batch3", ("member_key_hex", "leaves")),
                ("verify_anchor", "anchor_three_batches", ("member_key_hex", "batch_sigs", "chain_seq", "chain_root")),
                ("verify_drain", "drain", ("member_key_hex", "genesis_entry")),
                ("verify_inclusion_proof", "proof_anchored", ("member_key_hex",)),
                ("open_entry", "open_entry_clear_entry_of_trail0", ("audit_secret_hex", "stored")),
                ("open_entry", "open_entry_enc_entry_with_secret", ("audit_secret_hex", "stored")),
                ("union_pages", "union_pages_marker", ("known_bound",)))
AUX_TRIPLE_VALUES = ("absent", None, "x", 7, True, [], {})
REQUIRED_ARGUMENTS = {"stored"}  # an argument the operation cannot run without: never taken away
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


# Named exclusions (C-48: a case the spec does not decide is left out, named and counted). None: design 3.15 C-49 orders the field rules of one object
# (the count rule before the order rule), so a `batches` element twice in an anchor record is decided (`field`) and is in the corpus.
EXCLUSIONS = {}


def mutations(text, nodes, klass, rng):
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


def run_outcome(op, args, contexts, context):
  """The outcome of `op` on `args` as given: an error class, `ok:` and a digest of the canonical result, or a crash."""
  try:
    result = ops.run_case({"op": op, "context": context, "args": args}, contexts)
    return "ok:" + hashlib.sha256(canonical(result)).hexdigest()[:16]
  except AuditFormatError as error:
    return error.code
  except Exception as error:  # noqa: BLE001 - a crash is a finding
    return "crash:" + type(error).__name__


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


# ------------------------------------------------------------------------------------------------ the g2 classes (C-53) ---

PER_COMPOUND, PER_RESIGNED, PER_WIRE, PER_PLAINTEXT_BUCKET, PER_AUX = 90, 50, 135, 45, 50
PER_PLAINTEXT_II = 60  # C-59 (3): per mutation class, the plaintext mutated, body_hash made over the new body and the header signed again
RESIGNED_OPS = ("verify_entry", "verify_batch", "verify_anchor", "verify_marker", "verify_inventory", "verify_drain")
SIGNED_TAG = {"verify_marker": "marker", "verify_inventory": "inventory", "verify_drain": "drain"}


def splice_diff(old, new):
  """The one splice (start, end, repl) that turns the bytes `old` into `new`, on character boundaries so `repl` is text."""
  limit = min(len(old), len(new))
  start = 0
  while start < limit and old[start] == new[start]:
    start += 1
  end_old, end_new = len(old), len(new)
  while end_old > start and end_new > start and old[end_old - 1] == new[end_new - 1]:
    end_old -= 1
    end_new -= 1
  while start > 0 and ((old[start] if start < len(old) else 0) & 0xC0 == 0x80 or (new[start] if start < len(new) else 0) & 0xC0 == 0x80):
    start -= 1
  while (end_old < len(old) and old[end_old] & 0xC0 == 0x80) or (end_new < len(new) and new[end_new] & 0xC0 == 0x80):
    end_old += 1
    end_new += 1
  repl = new[start:end_new]
  assert old[:start] + repl + old[end_old:] == new
  return start, end_old, repl.decode()


def private_key_of(keys, address, fallback):
  return next((item["private_key"] for item in keys.values() if item["address"] == address), fallback)


def resign(op, value, base_value, keys):
  """`value`, a mutated accepted object, with its hashes and signature made valid again: the mutation then reaches the stages after the signature.
  None when the mutated object cannot be hashed or signed (that mutant is not in the class)."""
  try:
    out = copy.deepcopy(value)
    if op == "verify_entry":
      signer = private_key_of(keys, out["header"].get("author"), private_key_of(keys, base_value["header"]["author"], None))
      if type(out.get("body")) is dict:
        out["body_hash"] = f.body_hash(out["body"]["core"], out["body"]["detail"])
      out["sig"] = k.sign_digest(signer, f.entry_digest(out["header"], out["body_hash"]))
    elif op == "verify_batch":
      signer = private_key_of(keys, out["core"].get("committer"), private_key_of(keys, base_value["core"]["committer"], None))
      if type(out.get("ranges")) is list:
        try:
          out["core"]["ranges_hash"] = f.ranges_hash(out["ranges"])
        except Exception:  # noqa: BLE001 - ranges that cannot be hashed keep the old hash
          pass
      out["sig"] = k.sign_digest(signer, f.batch_digest(out["core"]))
    elif op == "verify_anchor":
      out["sig"] = k.sign_digest(keys["committer_c"]["private_key"], f.anchor_digest(out["core"]))
    else:
      field = "author" if op == "verify_marker" else "node"
      signer = private_key_of(keys, out.get(field), private_key_of(keys, base_value[field], None))
      out["sig"] = k.sign_digest(signer, f._signed_digest(SIGNED_TAG[op] + "/2", {x: y for x, y in out.items() if x != "sig"}))
    canonical(out)
    return out
  except Exception:  # noqa: BLE001
    return None


def overlap(a, b):
  return not (a[1] <= b[0] and (a[0] < a[1] or a[0] != b[0])) and not (b[1] <= a[0] and (b[0] < b[1] or b[0] != a[0]))


def apply_splices(text, splices):
  for start, end, repl in sorted(splices, reverse=True):
    text = text[:start] + repl + text[end:]
  return text


def wire_sites(text):
  """The spans of the strings, the integer tokens and the structural characters of canonical JSON text."""
  structural, strings, numbers = [], [], []
  i = 0
  while i < len(text):
    c = text[i]
    if c == 0x22:
      j = i + 1
      while text[j] != 0x22:
        j += 2 if text[j] == 0x5C else 1
      strings.append((i, j + 1))
      i = j + 1
    elif c in b"{}[],:":
      structural.append(i)
      i += 1
    elif c in b"-0123456789":
      j = i
      while j < len(text) and text[j] in b"-0123456789":
        j += 1
      numbers.append((i, j))
      i = j
    else:
      i += 1
  return structural, strings, numbers


def wire_mutations(text, rng):
  """Text-level faults of the bytes of a reply: spacing, escapes, a BOM, trailing bytes, truncation, token forms, a depth, a closer first."""
  structural, strings, numbers = wire_sites(text)
  out = []
  for p in structural:
    out += [(p, p, b" "), (p, p, b"\n"), (p + 1, p + 1, b" "), (p, p, b"\t")]
  for a, b in strings:
    if b - a > 2:
      code = text[a + 1]
      out += [(a + 1, a + 2, b"\\u%04x" % code), (a + 1, a + 2, b"\\u%04X" % code), (a + 1, a + 1, b"\\ud800"), (a + 1, a + 1, b"\x01"), (a + 1, a + 1, b"\\/"),
              (b - 1, b - 1, b"\\u00e9"), (b - 1, b - 1, "\u00e9".encode()), (a, a + 1, b"'")]
  for a, b in numbers:
    out += [(a, b, form) for form in rng.sample(NUMBER_FORMS, 4)]
    out += [(a, b, n) for n in (b"[" * rng.randint(40, 66) + b"]" * 0, b"[" * 64 + b"]" * 64, b"[" * 65 + b"]" * 65)]
  for match in re.finditer(rb"true|false|null", text):
    out += [(match.start(), match.end(), lit) for lit in (b"tru", b"True", b"nul", b"NULL", b"FALSE")]
  end = len(text)
  out += [(0, 0, "\ufeff".encode()), (0, 0, b" "), (0, 0, b"]"), (0, 0, b"]]]"), (end, end, b"\n"), (end, end, b" "), (end, end, b"\x00"), (end, end, b","), (end, end, b"{}"),
          (0, 0, b"[" * 64), (0, 0, b"[" * 65), (end, end, b"]")]
  out += [(cut, end, b"") for cut in rng.sample(range(1, end), min(12, end - 1))]
  return out


def key_pool(vectors, op):
  return [case for case in vectors["cases"] if case["op"] == op and case["expect"] == "ok"]


def expand_cap(args, path, count):
  """`args` with the list at `path` made `count` copies of its first element: the same in both languages."""
  out = copy.deepcopy(args)
  parent = out
  for step in path[:-1]:
    parent = parent[step]
  parent[path[-1]] = [copy.deepcopy(parent[path[-1]][0]) for _ in range(count)]
  return out


def build_new_classes(vectors, bases, generated, contexts, rng, names, mutants):
  """Appends the mutants of the g2 classes of C-53 to `mutants`; `names` is the shared list of base case names."""
  keys = vectors["test_only"]["keys"]
  secret = bytes.fromhex(vectors["test_only"]["audit_secret_hex"])
  by_name = {case["name"]: case for case in vectors["cases"]}
  index = lambda case: names.index(case["name"]) if case["name"] in names else (names.append(case["name"]), len(names) - 1)[1]
  cache = {}

  def muts(case, key, text, nodes, klass):
    if (case["name"], klass) not in cache:
      cache[(case["name"], klass)] = mutations(text, nodes, klass, rng)
    return cache[(case["name"], klass)]

  # compound: two splices of two classes on one argument
  for op in MUTATED:
    pool = bases.get(op, [])
    chosen, seen, tries = [], set(), 0
    while len(chosen) < PER_COMPOUND and tries < PER_COMPOUND * 200:
      tries += 1
      case, key, text, nodes = rng.choice(pool)
      first, second = rng.sample(CLASSES, 2)
      one, two = muts(case, key, text, nodes, first), muts(case, key, text, nodes, second)
      if not one or not two:
        continue
      a, b = rng.choice(one), rng.choice(two)
      if overlap(a[:2], b[:2]) or (a[0], a[1]) == (b[0], b[1]):
        continue
      splices = sorted([a, b])
      identity = (case["name"], tuple(splices))
      if identity in seen:
        continue
      seen.add(identity)
      chosen.append((case, key, text, splices))
    for case, key, text, splices in chosen:
      raw = apply_splices(text, splices)
      mutants.append([op, "compound", index(case), [[s_, e_, r_.decode()] for s_, e_, r_ in splices], 0, "", outcome(op, case["args"], key, raw, contexts, case["context"])])

  # resigned: one canonical-keeping splice, the signature made valid again
  for op in RESIGNED_OPS:
    for klass in RESIGNED_CLASSES:
      pool = []
      for case, key, text, nodes in bases.get(op, []):
        pool += [(case, key, text) + m for m in muts(case, key, text, nodes, klass)]
      rng.shuffle(pool)
      seen, count = set(), 0
      for case, key, text, start, end, repl in pool:
        try:
          value = loads_canonical(text[:start] + repl + text[end:])
        except AuditFormatError:
          continue
        resigned = resign(op, value, case["args"][key], keys)
        if resigned is None:
          continue
        final = canonical(resigned)
        if final == text or (case["name"], final) in seen:
          continue
        seen.add((case["name"], final))
        s_, e_, r_ = splice_diff(text, final)
        mutants.append([op, "resigned/" + klass, index(case), s_, e_, r_, outcome(op, case["args"], key, final, contexts, case["context"])])
        count += 1
        if count == PER_RESIGNED:
          break

  # wire_text: faults of the bytes of a reply read from received bytes
  for op in WIRE:
    pool = []
    # the canonical parser reads the bytes of every reply case too: its bases are its own accepted cases and the bytes of the four reply readers
    bases_of_op = key_pool(vectors, op) + ([case for other in WIRE if other != op for case in key_pool(vectors, other)] if op == "loads_canonical" else [])
    for case in bases_of_op:
      text = bytes.fromhex(case["args"]["raw_hex"])
      sub = loads_canonical(text)
      pool += [(case, text) + m for m in wire_mutations(text, rng) + mutations(text, walk(sub)[1], rng.choice(CLASSES), rng)]
    rng.shuffle(pool)
    seen, count = set(), 0
    for case, text, start, end, repl in pool:
      if (start, end, repl) in seen:
        continue
      seen.add((start, end, repl))
      raw = text[:start] + repl + text[end:]
      mutants.append([op, "wire_text", index(case), start, end, repl.decode(), run_outcome(op, {**case["args"], "raw_hex": raw.hex()}, contexts, case["context"])])
      count += 1
      if count == PER_WIRE:
        break

  # plaintext: a splice in the plaintext of an enc entry, sealed again under the same key
  sealed_cases = [c for c in key_pool(vectors, "verify_entry") if "enc" in c["args"]["stored"] and c["args"].get("audit_secret_hex")]
  buckets = {klass: [] for klass in CLASSES}
  buckets["shape"] = []
  for case in sealed_cases:
    stored = case["args"]["stored"]
    digest = f.entry_digest(stored["header"], stored["body_hash"])
    plain = k.decrypt_body(stored["enc"], secret, contexts[case["context"]]["genesis"], digest)
    nodes = walk(loads_canonical(plain))[1]
    for klass in CLASSES:
      buckets[klass] += [(case, plain) + m for m in mutations(plain, nodes, klass, rng)]
    end = len(plain)
    buckets["shape"] += [(case, plain, 0, 0, b"]"), (case, plain, 0, 0, b"]]"), (case, plain, 0, 0, b"["), (case, plain, end, end, b" "), (case, plain, end, end, b"\n"),
                         (case, plain, 0, end, b"[]"), (case, plain, 0, end, b"{}"), (case, plain, 0, end, b"junk"), (case, plain, 0, end, b"")]
    buckets["shape"] += [(case, plain, 0, end, b"[" * n + plain + b"]" * n) for n in range(58, 68)]
    buckets["shape"] += [(case, plain, 0, end, b"]" + b"[" * n + b"]" * n) for n in range(58, 68)] + [(case, plain, 0, end, b"[" * n + b"]" * n) for n in range(58, 68)]
  for bucket in buckets.values():
    rng.shuffle(bucket)
    seen, count = set(), 0
    for case, plain, start, end, repl in bucket:
      stored = case["args"]["stored"]
      mutated = plain[:start] + repl + plain[end:]
      if mutated == plain or (case["name"], mutated) in seen:
        continue
      seen.add((case["name"], mutated))
      digest = f.entry_digest(stored["header"], stored["body_hash"])
      sealed = {**stored, "enc": k.encrypt_body(mutated, secret, contexts[case["context"]]["genesis"], digest, "00" * 12)}
      old, new = canonical(stored), canonical(sealed)
      s_, e_, r_ = splice_diff(old, new)
      mutants.append(["verify_entry", "plaintext/i", index(case), s_, e_, r_, run_outcome("verify_entry", {**case["args"], "stored": sealed}, contexts, case["context"])])
      count += 1
      if count == PER_PLAINTEXT_BUCKET:
        break

  # plaintext, form (ii) (C-59 3): the plaintext mutated, `body_hash` made over the new body, the header signed again by its author and the plaintext sealed under the new digest, so
  # the authenticated decryption, the digest and the signature pass and the body rules of the fields stage are reached. A mutation the canonical encoder refuses stays in form (i).
  for klass in CLASSES:
    bucket = [item for item in buckets[klass]]
    rng.shuffle(bucket)
    seen, count = set(), 0
    for case, plain, start, end, repl in bucket:
      mutated = plain[:start] + repl + plain[end:]
      try:
        body = loads_canonical(mutated)
        if type(body) is not dict or set(body) != {"core", "detail"}:
          continue
        body_hash = f.body_hash(body["core"], body["detail"])
      except Exception:  # noqa: BLE001 - not canonical, or no hash: form (i) holds it
        continue
      stored = case["args"]["stored"]
      signer = private_key_of(keys, stored["header"]["author"], None)
      new_digest = f.entry_digest(stored["header"], body_hash)
      sealed = {**stored, "body_hash": body_hash, "sig": k.sign_digest(signer, new_digest),
                "enc": k.encrypt_body(mutated, secret, contexts[case["context"]]["genesis"], new_digest, "00" * 12)}
      if (case["name"], mutated) in seen or sealed == stored:
        continue
      seen.add((case["name"], mutated))
      s_, e_, r_ = splice_diff(canonical(stored), canonical(sealed))
      mutants.append(["verify_entry", "plaintext/ii", index(case), s_, e_, r_, run_outcome("verify_entry", {**case["args"], "stored": sealed}, contexts, case["context"])])
      count += 1
      if count == PER_PLAINTEXT_II:
        break

  # aux_arg, the required triples of C-59 (2): every optional argument of every operation with the values of AUX_TRIPLE_VALUES, once each, on a designated accepted case
  for op, case_name, arguments in AUX_REQUIRED:
    case = by_name[case_name]
    for name in arguments:
      for value in AUX_TRIPLE_VALUES:
        if value == "absent" and name in REQUIRED_ARGUMENTS:
          continue
        args = {x: y for x, y in case["args"].items() if x != name}
        if value != "absent":
          args[name] = copy.deepcopy(value)
        mutants.append([op, "aux_arg", index(case), name, 0, "" if value == "absent" else json.dumps(value, separators=(",", ":")), run_outcome(op, args, contexts, case["context"])])

  # aux_arg: an optional argument of another type, or taken away
  for op, arguments in AUX.items():
    pool = [(case, name, value) for case in key_pool(vectors, op) for name in arguments for value in AUX_VALUES + ("absent",) if case["args"].get(name, "absent") != value]
    rng.shuffle(pool)
    for case, name, value in pool[:PER_AUX]:
      args = {x: y for x, y in case["args"].items() if x != name}
      if value != "absent":
        args[name] = copy.deepcopy(value)
      mutants.append([op, "aux_arg", index(case), name, 0, "" if value == "absent" else json.dumps(value, separators=(",", ":")), run_outcome(op, args, contexts, case["context"])])

  # cap_cross: a capped list at its cap and one longer
  for op, case_name, path, counts in CAP_CROSS:
    case = by_name[case_name]
    for count in counts:
      args = expand_cap(case["args"], path, count)
      signed = op in RESIGNED_OPS and path[0] == MUTATED[op]
      value = resign(op, args[path[0]], case["args"][path[0]], keys) if signed else None
      if value is None:
        # a recipe: both languages make the same list from the case, its path and the count (no signature stands over it)
        mutants.append([op, "cap_cross", index(case), list(path), count, "", run_outcome(op, args, contexts, case["context"])])
      else:
        # a signed object is signed again over the longer list, so the cap is what is read next: stored as the splice of the final bytes
        text, final = canonical(case["args"][path[0]]), canonical(value)
        s_, e_, r_ = splice_diff(text, final)
        mutants.append([op, "cap_cross", index(case), s_, e_, r_, outcome(op, case["args"], path[0], final, contexts, case["context"])])


def class_table(mutants):
  """C-59 (4): the fixture's own count of what it holds, so that a class with no mutant is a number in the file and a test can fail on it. Recounted from the mutants by both tests."""
  count = lambda pick, where=lambda m: True: dict(sorted(collections.Counter(pick(m) for m in mutants if where(m)).items()))
  return {"by_class": count(lambda m: m[1].split("/")[0]),
          "by_class_and_operation": count(lambda m: m[1] + "|" + m[0]),
          "wire_text_by_reader": count(lambda m: m[0], lambda m: m[1] == "wire_text"),
          "aux_arg_triples": count(lambda m: "%s|%s|%s" % (m[0], m[3], m[5] if m[5] else "absent"), lambda m: m[1] == "aux_arg"),
          "plaintext_forms": count(lambda m: m[1].split("/")[1], lambda m: m[1].startswith("plaintext/"))}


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
  names, mutants, absent = [], [], {}
  for op in MUTATED:
    for klass in CLASSES:
      pool = []
      for case, key, text, nodes in bases.get(op, []):
        pool += [(case, key, text) + m for m in mutations(text, nodes, klass, rng)]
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
  build_new_classes(vectors, bases, generated, contexts, rng, names, mutants)
  vectors_sha = hashlib.sha256(open(VECTORS, "rb").read()).hexdigest()
  for name, case in generated.items():
    case["outcome"] = outcome(case["op"], case["args"], MUTATED[case["op"]], canonical(case["args"][MUTATED[case["op"]]]), contexts, case["context"])
    assert case["outcome"].startswith("ok:"), (name, case["outcome"])
    del case["name"], case["expect"]
  return {"description": "Cross-language differential corpus (design 3.15 C-48): a mutant is the canonical text of argument `mutated[op]` of the accepted vector case `names[case]`, "
                         "with bytes [start, end) replaced by `repl`; the Python reader's outcome is the last element.",
          "seed": SEED, "vectors_sha256": vectors_sha, "mutated": MUTATED, "wire_ops": WIRE, "classes": list(CLASSES), "new_classes": list(NEW_CLASSES), "names": names, "generated": generated, "absent_classes": sorted(absent), "exclusions": EXCLUSIONS, "class_table": class_table(mutants),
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
