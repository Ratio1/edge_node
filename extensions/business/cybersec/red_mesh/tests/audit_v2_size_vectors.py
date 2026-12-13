"""Vector cases `size_*` of the store's size bound (design 3.14 rule 40, 3.15 B, C-18 to C-20), written into
`fixtures/audit_v2_vectors.json` by `audit_v2_vectors_build.py` after every older case, so no older case changes. Format layer only:
the field name of a page, and the limits a writer's builder keeps. Readers check none of the counts, so no case here is a verifier
rejection. A builder case names the element count; the consumer generates the elements (see `ops` in the file)."""
from extensions.business.cybersec.red_mesh.tenancy import audit_v2_formats as f
from extensions.business.cybersec.red_mesh.tenancy.audit_v2_encoding import RECORD_MAX


def size_cases(*, keys, addr, member_id, leaf_sig, entry, trail0):
  """`keys[name]`, `addr[name]` and `member_id(name)` of the test keys; `leaf_sig` any valid signature; `entry` the plain stored
  entry (`header`, `core`, `detail`) that the entry cases pad with a `detail.reason` of `reason_len` characters."""
  out = []

  def case(name, op, args, expect="ok", base=None, mutation=None, result=None):
    out.append({"name": name, "op": op, "context": "anchored", "args": args, "expect": expect,
                **({"base": base, "mutation": mutation} if base else {}), **({"result": result} if result is not None else {})})

  a = addr["author_a"]
  # ---------------------------------------------------------------------------------------------- page field names ---
  for page in (0, 1, 41, 999999):
    case("size_page_field_%06d" % page, "page_field", {"addr": a, "page": page}, result={"field": "%s.%06d" % (a, page)})
  base = "size_page_field_000000"
  case("size_page_field_page_negative", "page_field", {"addr": a, "page": -1}, "range", base, "page -1")
  case("size_page_field_page_one_million", "page_field", {"addr": a, "page": 1_000_000}, "range", base, "page 1,000,000 has seven digits")
  case("size_page_field_uppercase_addr", "page_field", {"addr": a.upper().replace("0X", "0x"), "page": 0}, "field", base, "uppercase address")
  for page in (0, 1024, 999999):
    case("size_parse_page_field_%06d" % page, "parse_page_field", {"field": "%s.%06d" % (a, page)}, result={"addr": a, "page": page})
  base = "size_parse_page_field_000000"
  for name, mutation, field in (
      ("bare_address", "the old field name, no page", a), ("empty_page", "a dot and no digits", a + "."), ("five_digits", "5 digits", a + ".00001"),
      ("seven_digits", "7 digits", a + ".0000001"), ("hex_digit", "a letter in the page", a + ".00000a"), ("plus_sign", "a sign", a + ".+00001"),
      ("minus_sign", "a sign", a + ".-00001"), ("trailing_newline", "a newline at the end", a + ".000001\n"), ("leading_space", "a space in front", " " + a + ".000001"),
      ("two_pages", "two page suffixes", a + ".000001.000002"), ("non_ascii_digits", "Arabic-Indic digits", a + ".٠٠٠٠٠١"),
      ("uppercase_addr", "uppercase address", a.upper().replace("0X", "0x") + ".000001"), ("no_0x", "no 0x", a[2:] + ".000001"),
      ("short_addr", "39 hex digits", a[:-1] + ".000001"), ("no_addr", "no address", ".000001"), ("empty", "empty text", "")):
    case("size_parse_page_field_" + name, "parse_page_field", {"field": field}, "field", base, mutation)
  # --------------------------------------------------------------------------------------------- writer limits ---
  for name, op, who, key, extra in (("marker", "build_marker", "author_a", "author", {}), ("inventory", "build_inventory", "node_d", "node", {}),
                                    ("batch", "build_batch", "committer_c", "committer", {"leaf_sig": leaf_sig})):
    base_args = {key: addr[who], "private_key": keys[who], **extra, **({"committer_member_id": member_id(who)} if name == "batch" else {})}
    unit = "ranges" if name == "batch" else "elements"
    code = "ranges_cap" if name == "batch" else "page_cap"
    case("size_%s_1024" % name, op, {**base_args, "count": 1024}, result={unit: 1024})
    case("size_%s_1025" % name, op, {**base_args, "count": 1025}, code, "size_%s_1024" % name, "1025 %s" % unit)
  drain_args = {"node": addr["author_b"], "private_key": keys["author_b"]}
  case("size_drain_2048_heads_is_storable", "drain_storable", {**drain_args, "count": 2048}, result={"storable": True})
  case("size_drain_2049_heads_is_not_storable", "drain_storable", {**drain_args, "count": 2049}, result={"storable": False})
  # one entry, plain and sealed: the largest padding that fits, and one more
  # the clear form exists only on trail0 (C-35 b, C-37 c): the plain cases pad an entry of trail0, which has no member id
  clear = {**entry, "header": {**entry["header"], "trail": trail0, "author_member_id": None}}
  padded = lambda n, secret: {"header": (entry if secret else clear)["header"], "core": entry["body"]["core"], "detail": entry["body"]["detail"], "private_key": keys["author_a"],
                              "reason_len": n, "secret_configured": secret}
  size = lambda n, secret: f.entry_stored_size({**(entry if secret else clear), "body": {**entry["body"], "detail": {**entry["body"]["detail"], "reason": "x" * n}}}, secret)
  for secret in (False, True):
    low, high = 0, RECORD_MAX  # the largest padding that fits (the size grows with the padding)
    while low < high:
      middle = (low + high + 1) // 2
      low, high = (middle, high) if size(middle, secret) <= RECORD_MAX else (low, middle - 1)
    n = low
    assert size(n + 1, secret) > RECORD_MAX
    label = "sealed" if secret else "plain"
    case("size_entry_%s_at_record_max" % label, "build_entry", padded(n, secret), result={"stored_size": size(n, secret)})
    case("size_entry_%s_over_record_max" % label, "build_entry", padded(n + 1, secret), "record_too_large", "size_entry_%s_at_record_max" % label,
         "one more padding character: the stored form is above %d bytes" % RECORD_MAX)
  assert out[-4]["result"]["stored_size"] == RECORD_MAX  # a plain entry reaches the bound to the byte
  return out
