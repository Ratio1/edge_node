"""Audit Trail v2 encodings: the types, canonical JSON, tagged hashes and trail id of design 3.15 "Types and encodings".

Pure: standard library only, no I/O, no randomness. Everything random (salts, ids, epochs, nonces) is drawn by the caller
and passed in, so every function is deterministic and a vector file can pin its bytes. Keys, signatures and
encryption are in `audit_v2_keys`, the signed objects in `audit_v2_formats`.

Every rejection is an `AuditFormatError` with a `code`, so a vector file (language neutral) can name the expected
error class. The codes are the module constants below.
"""
import base64
import hashlib
import json
import re

# error classes (the `expect` of a negative vector)
ENCODING = "encoding"              # not JSON, not canonical, duplicate key, float, bad UTF-8
FIELD = "field"                    # unknown, missing or wrong-typed field, wrong text form, wrong enum or version
RANGE = "range"                    # an integer out of its range
SIGNATURE = "signature"            # malformed, high s, wrong v, or not by the named signer (C.0 checks 1 to 4)
BINDING = "binding"                # wrong trail, chain id, registry, namespace or member id
HASH = "hash"                      # a recomputed hash differs from the signed or named one
ORDER = "order"                    # an array that must be strictly ascending is not
RANGES_INVALID = "ranges_invalid"  # batch rules 1 to 4 (rule 33): an authenticated verdict on the committer
RANGES_BYTES = "ranges_bytes"      # `ranges` does not reproduce the signed `ranges_hash`: missing bytes, no blame
MERKLE = "merkle"                  # a root or an inclusion path does not reproduce
CORRUPT = "stored_copy_corrupt"    # a stored body does not decrypt or does not reproduce `body_hash`: that copy only
STORED_FORM = "stored_form"        # body/enc not as the table of C.1 "Stored form" allows
PAGE_CAP = "page_cap"              # a writer's marker or inventory with more than PAGE_MAX elements (rule 40a); never a reader's verdict
RANGES_CAP = "ranges_cap"          # a committer's batch with more than RANGES_MAX ranges (rule 40b); never a reader's verdict
TOO_LARGE = "record_too_large"     # a stored form above RECORD_MAX: the writer signs nothing (rule 40c, C-20); never a reader's verdict

MAX_UINT = 2 ** 53 - 1
MAX_DEPTH = 64                    # nested objects and arrays of a canonical value, the root counting 1: the store's own limit (rule 1 of R1)
MAX_U64 = 2 ** 64 - 1
MAX_SEQ12 = 999_999_999_999       # `nseq`, `bseq`: 12 decimal digits in a field name
BATCH_CAP = 4096
PAGE_MAX = 1024                   # elements in one marker or inventory page (rule 40a, C-18)
RANGES_MAX = 1024                 # ranges in one batch a committer cuts (rule 40b, C-19); a reader does not check it
DRAIN_STORE_HEADS_MAX = 2048      # a drain statement with more heads is returned by the drain call and not written to area `d` (C-19)
RECORD_MAX = 393_216              # bytes of canonical(stored form) that a writer signs at most (rule 40c, C-20); the store refuses 524,288
PAGE_DIGITS = 6                   # a page number in a store field name of `m` and `i`
ZERO = "0x" + "00" * 32
ZERO_ADDR = "0x" + "00" * 20
TAG_PREFIX = "redmesh.audit-"


class AuditFormatError(ValueError):
  def __init__(self, code, message):
    super().__init__(f"{code}: {message}")
    self.code = code


_PATTERNS = {
  "hash": re.compile(r"0x[0-9a-f]{64}"), "member_id": re.compile(r"0x[0-9a-f]{64}"), "addr": re.compile(r"0x[0-9a-f]{40}"),
  "epoch": re.compile(r"[0-9a-f]{16}"), "kid": re.compile(r"[0-9a-f]{16}"), "id128": re.compile(r"[0-9a-f]{32}"),
  "salt": re.compile(r"[0-9a-f]{64}"), "nonce": re.compile(r"[0-9a-f]{24}"),
}
_U64 = re.compile(r"0|[1-9][0-9]{0,19}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_ADDR_IN_TEXT = re.compile(r"0[xX][0-9a-fA-F]{40}")  # a node address anywhere in a text, whatever follows it (C-39 (3))


def check(kind, value, where):
  """Return `value` when it has the text form `kind` (a key of `_PATTERNS`, or `u64`, `b64`); else raise."""
  if type(value) is not str:
    raise AuditFormatError(FIELD, f"{where}: a string is required")
  if kind == "u64":
    if not _U64.fullmatch(value):
      raise AuditFormatError(FIELD, f"{where}: not a decimal u64 string")
    if int(value) > MAX_U64:
      raise AuditFormatError(RANGE, f"{where}: above 2^64 - 1")
  elif kind == "b64":
    try:
      ok = base64.b64encode(base64.b64decode(value, validate=True)).decode("ascii") == value
    except ValueError:
      ok = False
    if not ok:
      raise AuditFormatError(FIELD, f"{where}: not strict base64 with padding")
  elif not _PATTERNS[kind].fullmatch(value):
    raise AuditFormatError(FIELD, f"{where}: not a {kind} (lowercase hex, exact length, 0x where the type has it)")
  return value


def check_uint(value, where, low=0, high=MAX_UINT):
  if type(value) is not int:
    raise AuditFormatError(FIELD, f"{where}: an integer is required")
  if not low <= value <= high:
    raise AuditFormatError(RANGE, f"{where}: {value} is outside {low}..{high}")
  return value


def check_str(value, where):
  if type(value) is not str:
    raise AuditFormatError(FIELD, f"{where}: a string is required")
  return value


def check_enum(value, allowed, where):
  if type(value) is not str or value not in allowed:
    raise AuditFormatError(FIELD, f"{where}: must be one of {sorted(allowed)}")
  return value


def check_bool(value, where):
  if type(value) is not bool:
    raise AuditFormatError(FIELD, f"{where}: a boolean is required")
  return value


def check_request_id(value, type_, where):
  """The one `request_id` rule (C-39), shared by the builder, the body reader, the projection and `duplicate_requests[]`:
  `""` exactly for `type` event (the protocol kinds included); `[A-Za-z0-9._:-]{1,128}` for action and failure; and never a node
  address (`0x` and 40 hex digits) anywhere in the text."""
  check_str(value, where)
  if type_ == "event":
    if value != "":
      raise AuditFormatError(FIELD, f"{where}: empty for an event")
  elif not _REQUEST_ID.fullmatch(value):
    raise AuditFormatError(FIELD, f"{where}: 1 to 128 characters of [A-Za-z0-9._:-]")
  if _ADDR_IN_TEXT.search(value):
    raise AuditFormatError(FIELD, f"{where}: never holds a node address (C-32 b)")
  return value


def check_depth(value, limit=MAX_DEPTH):
  """C-37 (b): the nesting of `value` is at most `limit` objects and arrays, counted without recursion, so a hostile depth is an
  `encoding` error before anything is hashed."""
  stack = [(value, 1)]
  while stack:
    item, depth = stack.pop()
    if type(item) in (dict, list, tuple):
      if depth > limit:
        raise AuditFormatError(ENCODING, f"more than {limit} nested objects and arrays")
      stack.extend((child, depth + 1) for child in (item.values() if type(item) is dict else item))


def scan_depth(raw, limit):
  """C-45 (d) (i): the open containers of JSON `raw` outside string literals, read left to right, without parsing: more than `limit`
  at any point is `encoding`, whatever else is wrong with the bytes. Used on the authenticated plaintext of an `enc` entry."""
  depth, in_string, escaped = 0, False, False
  for byte in raw:
    if in_string:
      if escaped:
        escaped = False
      elif byte == 0x5C:
        escaped = True
      elif byte == 0x22:
        in_string = False
    elif byte == 0x22:
      in_string = True
    elif byte in (0x7B, 0x5B):
      depth += 1
      if depth > limit:
        raise AuditFormatError(ENCODING, f"more than {limit} nested objects and arrays")
    elif byte in (0x7D, 0x5D):
      depth -= 1


def check_object(value, required, optional=(), where="object"):
  """An object with exactly the required keys and some of the optional ones: an unknown or missing key is invalid."""
  if type(value) is not dict:
    raise AuditFormatError(FIELD, f"{where}: an object is required")
  unknown = set(value) - set(required) - set(optional)
  if unknown:
    raise AuditFormatError(FIELD, f"{where}: unknown field {sorted(unknown)[0]!r}")
  missing = set(required) - set(value)
  if missing:
    raise AuditFormatError(FIELD, f"{where}: missing field {sorted(missing)[0]!r}")
  return value


def check_list(value, where):
  if type(value) is not list:
    raise AuditFormatError(FIELD, f"{where}: an array is required")
  return value


def check_ascending(items, where):
  """Strictly ascending (so no duplicates); `items` are strings or tuples already comparable."""
  if any(not a < b for a, b in zip(items, items[1:])):
    raise AuditFormatError(ORDER, f"{where}: must be strictly ascending")


# --- canonical JSON (RFC 8785 restricted to objects, arrays, strings, uint integers, booleans, null) -----------------

def canonical(value):
  """UTF-8 bytes of the JCS form of `value`. Keys are ASCII (so the UTF-16 order is the code point order). A float, a
  negative or too large integer, a non-string key, a lone surrogate or more than `MAX_DEPTH` nested containers is refused,
  never rounded or replaced. The depth is checked before the recursion goes down, so no input reaches the interpreter limit."""
  try:
    return _canonical(value, 0).encode("utf-8")
  except UnicodeEncodeError:
    raise AuditFormatError(ENCODING, "a string is not valid Unicode") from None


def _canonical(value, depth):
  if type(value) in (dict, list, tuple) and depth >= MAX_DEPTH:
    raise AuditFormatError(ENCODING, f"more than {MAX_DEPTH} nested objects and arrays")
  if type(value) is dict:
    if any(type(key) is not str or not all(" " <= char <= "~" for char in key) for key in value):
      raise AuditFormatError(ENCODING, "every key is made of printable ASCII characters (0x20 to 0x7e)")
    return "{" + ",".join(_canonical(key, depth + 1) + ":" + _canonical(value[key], depth + 1) for key in sorted(value)) + "}"
  if type(value) in (list, tuple):
    return "[" + ",".join(_canonical(item, depth + 1) for item in value) + "]"
  if type(value) is str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
  if value is None or type(value) is bool:
    return json.dumps(value)
  if type(value) is int:
    if not 0 <= value <= MAX_UINT:
      raise AuditFormatError(RANGE, f"integer {value} is outside 0..2^53 - 1 (larger chain values are u64 strings)")
    return str(value)
  raise AuditFormatError(ENCODING, f"{type(value).__name__} has no canonical form")


def _no_float(text):
  raise AuditFormatError(ENCODING, f"number {text!r} is not an integer")


def _parse_int(text):
  """The parser's integer hook: a token of more than 16 digits is out of range whatever the interpreter's digit limit is, and is
  never converted (so a hostile 5,000-digit integer is `range` here as in the other language)."""
  if len(text.lstrip("-")) > 16:
    raise AuditFormatError(RANGE, "an integer far outside 0..2^53 - 1")
  return int(text)


def loads_canonical(raw):
  """Parse `raw` bytes and accept them only when they are exactly the canonical form of what they hold. That one rule
  refuses whitespace, unsorted keys, a duplicate key (the parser keeps one, so the canonical form is shorter), `-0` and
  escapes the canonical form would not use; floats and NaN are refused by the parser hooks."""
  if type(raw) is not bytes:
    raise AuditFormatError(ENCODING, "bytes are required")
  try:
    value = json.loads(raw.decode("utf-8"), parse_float=_no_float, parse_constant=_no_float, parse_int=_parse_int)
  except AuditFormatError:
    raise
  except (ValueError, RecursionError) as error:  # UnicodeDecodeError and JSONDecodeError are ValueErrors
    raise AuditFormatError(ENCODING, f"not JSON: {error}") from None
  if canonical(value) != raw:
    raise AuditFormatError(ENCODING, "not the canonical (RFC 8785) form of its own content")
  return value


# --- hashes -------------------------------------------------------------------------------------------------------------

def tagged(tag, *parts):
  """SHA-256 of the ASCII tag (no terminator) followed by raw byte parts."""
  return hashlib.sha256(tag.encode("ascii") + b"".join(parts)).digest()


def to_text(raw):
  return "0x" + raw.hex()


def from_text(text, kind="hash", where="value"):
  """Raw bytes of a checked `hash`, `member_id`, `addr`, ... text: the `0x` types without their prefix, `salt`, `epoch`, `kid`,
  `id128` and `nonce` whole."""
  text = check(kind, text, where)
  return bytes.fromhex(text[2:] if text.startswith("0x") else text)


def trail_id_of(genesis, evm_chain_id, registry):
  """`trail = SHA-256("redmesh.audit-trail/2" || canonical({ evm_chain_id, genesis, registry }))` as `0x` text."""
  body = canonical({"evm_chain_id": check("u64", evm_chain_id, "evm_chain_id"), "genesis": check("hash", genesis, "genesis"),
                    "registry": check("addr", registry, "registry")})
  return to_text(tagged(TAG_PREFIX + "trail/2", body))


def genesis_hash_of(ns):
  """The namespace hash inside `trail` (3.15: `genesis = SHA-256("redmesh.audit-genesis/2" || ns)`)."""
  return to_text(tagged(TAG_PREFIX + "genesis/2", check_str(ns, "ns").encode("utf-8")))


class TrailContext:
  """What a reader derives from its own configuration (a node) or from the pinned inputs (the offline verifier):
  `trail` for a registry on a chain, and `trail0` for the same namespace without anchoring."""

  def __init__(self, ns, evm_chain_id="0", registry=ZERO_ADDR):
    self.ns = ns
    self.evm_chain_id = check("u64", evm_chain_id, "evm_chain_id")
    self.registry = check("addr", registry, "registry")
    self.genesis = genesis_hash_of(ns)
    self.trail = trail_id_of(self.genesis, self.evm_chain_id, self.registry)
    self.trail0 = trail_id_of(self.genesis, "0", ZERO_ADDR)

  def require_trail(self, value, where, allow_trail0=False):
    """An object of another trail is unsigned bytes here. `allow_trail0` is the one exception: an entry stream written
    before anchoring was configured."""
    if value != self.trail and not (allow_trail0 and value == self.trail0):
      raise AuditFormatError(BINDING, f"{where}: belongs to another trail")
