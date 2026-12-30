"""RM-410: may the bytes after a PDF's last signature be delivered with it? They are stored, hashed and served as
they came, so every one of them has to be explained, or the upload is refused.

What follows the signed part may hold only white space and incremental updates, each made of indirect objects, one
cross-reference section listing exactly those, `startxref` and `%%EOF`: no comment, no other byte, no second reading
of any object. An update may carry validation data (`/DSS` with VRI, certificates, CRLs and OCSP answers, the
`/Extensions` entry that announces it) and verified document timestamps that show nothing on a page. It may not
redefine anything else, fill a number the signed part already refers to, or change `/Root`, `/Encrypt` or the
first `/ID`. `/Info` may move, and its `/ModDate` may be set to another date (writing validation data does that in
common signing libraries); nothing else in it may change.

`_Parser` reads the bytes itself, strictly; pyHanko reads them too, and any difference between the two refuses the
file. Runs inside the signature check's child process, which has the time and memory limits. This file is loaded by
path there, so it imports nothing from the package.
"""
import re
from decimal import Decimal

MAX_UPDATES = 10
MAX_OBJECTS = 5000
MAX_DEPTH = 16

WHITESPACE = b"\x00\t\n\x0c\r "
_WS = re.compile(rb"[\x00\t\n\x0c\r ]*")
_REGULAR = rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]"
_TOKEN = re.compile(rb"<<|>>|\[|\]|\(|<[0-9A-Fa-f\x00\t\n\x0c\r ]*>|/" + _REGULAR + rb"*|" + _REGULAR + rb"+")
_HEADER = re.compile(rb"([1-9]\d{0,9}) (0|[1-9]\d{0,4}) obj(?!" + _REGULAR + rb")")
_REF_TAIL = re.compile(rb"[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+R(?!" + _REGULAR + rb")")
_NUMBER = re.compile(rb"[+-]?(\d+(\.\d*)?|\.\d+)\Z")
# What a reader that rebuilds a broken file searches for. Each hit in an update must be one the parser read.
_ANY_HEADER = re.compile(rb"\d+[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]*obj")
_MARKERS = (b"trailer", b"startxref", b"%%EOF", b"%PDF-")
_EOL = rb"(?:\r\n|\r|\n)"
_PDF_DATE = re.compile(rb"D:\d{14}(Z(00'00'?)?|[+-]\d{2}'\d{2}'?)?\Z")
_XREF = re.compile(rb"xref ?" + _EOL)
_SUBSECTION = re.compile(rb"(\d{1,10}) (\d{1,6}) ?" + _EOL)
_ENTRY = re.compile(rb"(\d{10}) (\d{5}) ([nf])(?: \r| \n|\r\n)")
_STARTXREF = re.compile(rb"startxref ?" + _EOL + rb"(\d{1,10}) ?" + _EOL + rb"%%EOF" + _EOL + rb"?")
_LAST_STARTXREF = re.compile(rb"startxref[\x00\t\n\x0c\r ]+(\d{1,10})[\x00\t\n\x0c\r ]+%%EOF[\x00\t\n\x0c\r ]*\Z")

_CATALOG_MAY_CHANGE = {"/DSS", "/Extensions", "/AcroForm", "/Version"}
_VERSIONS = ("/1.5", "/1.6", "/1.7", "/2.0")
# `/TU` is the tooltip pyHanko gives a timestamp field; a field with no area shows none.
_FIELD_KEYS = {"/FT", "/T", "/TU", "/V", "/Ff", "/Kids"}
_WIDGET_KEYS = {"/Type", "/Subtype", "/Rect", "/P", "/F", "/AP", "/Parent"}
# Invisible, Hidden, Print, Locked, LockedContents. NoZoom and NoRotate change how an appearance is placed.
_WIDGET_FLAGS = 1 | 2 | 4 | 128 | 512
_TIMESTAMP_KEYS = {"/Type", "/Filter", "/SubFilter", "/ByteRange", "/Contents", "/V", "/M", "/Name", "/Prop_Build",
                   "/Reason", "/Location", "/ContactInfo"}
_APPEARANCE_KEYS = {"/Type", "/Subtype", "/BBox", "/Resources", "/Filter", "/FormType", "/Matrix"}


class TailRefused(Exception):
  """`cause` is a check name, never document content."""

  def __init__(self, cause):
    super().__init__(cause)
    self.cause = cause


def _require(condition, cause):
  if not condition:
    raise TailRefused(cause)


# -- syntax ------------------------------------------------------------------------------------

class Name(str):
  pass


class Ref(tuple):
  def __new__(cls, number, generation):
    return super().__new__(cls, (number, generation))


class Stream:
  def __init__(self, head, data):
    self.head, self.data = head, data

  def __eq__(self, other):
    return isinstance(other, Stream) and self.head == other.head and self.data == other.data


class _Bool:
  """`true` and `false`, which Python would otherwise hold equal to 1 and 0."""

  def __init__(self, value):
    self.value = value

  def __eq__(self, other):
    return isinstance(other, _Bool) and self.value == other.value


class _Parser:
  """A strict PDF object reader over `data`: no comments, no repeated dictionary key, direct stream lengths only."""

  def __init__(self, data, at=0):
    self.data, self.at = data, at

  def skip(self):
    self.at = _WS.match(self.data, self.at).end()

  def match(self, pattern, cause):
    found = pattern.match(self.data, self.at)
    _require(found, cause)
    self.at = found.end()
    return found

  def token(self):
    self.skip()
    return self.match(_TOKEN, "syntax").group()

  def value(self, depth=0):
    _require(depth < MAX_DEPTH, "nesting")
    token = self.token()
    if token == b"<<":
      result = {}
      while True:
        key = self.token()
        if key == b">>":
          return result
        _require(key[:1] == b"/", "syntax")
        name = self._name(key)
        _require(name not in result, "duplicate_key")
        result[name] = self.value(depth + 1)
    if token == b"[":
      items = []
      while True:
        self.skip()
        if self.data[self.at:self.at + 1] == b"]":
          self.at += 1
          return items
        items.append(self.value(depth + 1))
        _require(len(items) <= MAX_OBJECTS, "too_large")
    if token == b"(":
      return self._literal()
    if token[:1] == b"<":
      digits = re.sub(rb"[\x00\t\n\x0c\r ]", b"", token[1:-1])
      return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii"))
    if token[:1] == b"/":
      return self._name(token)
    if token in (b"true", b"false"):
      return _Bool(token == b"true")
    if token == b"null":
      return None
    _require(_NUMBER.match(token), "syntax")
    if b"." in token:
      return Decimal(token.decode("ascii"))
    reference = _REF_TAIL.match(self.data, self.at) if token.isdigit() else None
    if reference:
      self.at = reference.end()
      return Ref(int(token), int(reference.group(1)))
    return int(token)

  @staticmethod
  def _name(token):
    raw = re.sub(rb"#([0-9A-Fa-f]{2})", lambda found: bytes([int(found.group(1), 16)]), token)
    _require(b"\x00" not in raw, "syntax")
    return Name(raw.decode("utf-8"))

  def _literal(self):
    out, depth = bytearray(), 1
    escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
    data, at = self.data, self.at
    while True:
      _require(at < len(data), "syntax")
      byte = data[at]
      at += 1
      if byte == ord("\\"):
        _require(at < len(data), "syntax")
        byte = data[at]
        at += 1
        octal = re.compile(rb"[0-7]{1,3}").match(data, at - 1)
        if octal:
          out.append(int(octal.group(), 8) & 255)
          at = octal.end()
        elif byte in (10, 13):
          at += 1 if byte == 13 and data[at:at + 1] == b"\n" else 0
        else:
          out.append(escapes.get(byte, byte))
        continue
      if byte == ord("("):
        depth += 1
      elif byte == ord(")"):
        depth -= 1
        if not depth:
          self.at = at
          return bytes(out)
      out.append(byte)

  def indirect_object(self):
    """`(number, generation, value)` of the `N G obj ... endobj` here."""
    header = self.match(_HEADER, "syntax")
    value = self.value()
    self.skip()
    if self.data.startswith(b"stream", self.at):
      _require(isinstance(value, dict), "syntax")
      self.match(re.compile(rb"stream(?:\r\n|\n)"), "syntax")
      length = value.get("/Length")
      _require(type(length) is int and 0 <= length <= len(self.data) - self.at, "stream_length")
      body = self.data[self.at:self.at + length]
      self.at += length
      self.match(re.compile(_EOL + rb"?endstream"), "stream_length")
      value = Stream(value, body)
    _require(self.token() == b"endobj", "syntax")
    return int(header.group(1)), int(header.group(2)), value


class _Update:
  """One incremental update: `objects` `{number: (generation, offset, value)}`, `entries` of its cross-reference
  section `{number: (type, offset or container, generation or index)}`, its `trailer`, and `end`."""

  def __init__(self, data, start):
    parser = _Parser(data, start)
    self.objects, self.entries, self.xref_number, self.trailer = {}, {}, None, None
    while self.trailer is None:
      parser.skip()
      offset = parser.at
      if data.startswith(b"xref", offset):
        self.xref_offset = offset
        self._table(parser)
      else:
        number, generation, value = parser.indirect_object()
        _require(number not in self.objects, "duplicate_object")
        self.objects[number] = (generation, offset, value)
        _require(len(self.objects) <= MAX_OBJECTS, "too_large")
        if isinstance(value, Stream) and value.head.get("/Type") == "/XRef":
          self.xref_offset, self.xref_number = offset, number
          self._stream(value)
    parser.skip()
    found = parser.match(_STARTXREF, "startxref")
    _require(int(found.group(1)) == self.xref_offset, "startxref")
    self.end = parser.at
    self.eof = data.rindex(b"%%EOF", start, self.end) + len(b"%%EOF")
    _require(self.end == len(data) or data[self.end] in WHITESPACE or data[self.end - 1] in b"\r\n", "after_eof")
    self._check_entries()
    self._check_no_hidden_reading(data, start)

  def _add(self, number, entry):
    _require(number not in self.entries, "duplicate_entry")
    self.entries[number] = entry
    _require(len(self.entries) <= MAX_OBJECTS, "too_large")

  def _table(self, parser):
    parser.match(_XREF, "xref")
    while True:
      found = _SUBSECTION.match(parser.data, parser.at)
      if not found:
        break
      parser.at = found.end()
      first, count = int(found.group(1)), int(found.group(2))
      _require(count <= MAX_OBJECTS, "too_large")
      for number in range(first, first + count):
        entry = parser.match(_ENTRY, "xref")
        self._add(number, (1 if entry.group(3) == b"n" else 0, int(entry.group(1)), int(entry.group(2))))
    _require(parser.token() == b"trailer", "xref")
    self.trailer = parser.value()
    _require(isinstance(self.trailer, dict) and set(self.trailer) <= {"/Size", "/Root", "/Info", "/ID", "/Prev",
                                                                      "/Encrypt"}, "trailer")

  def _stream(self, stream):
    head = stream.head
    _require(set(head) <= {"/Type", "/Size", "/Root", "/Info", "/ID", "/Prev", "/Encrypt", "/W", "/Index", "/Filter",
                           "/DecodeParms", "/Length"}, "trailer")
    widths, size = head.get("/W"), head.get("/Size")
    _require(isinstance(widths, list) and len(widths) == 3 and all(type(w) is int and 0 <= w <= 8 for w in widths)
             and widths[1] and type(size) is int, "xref")
    index = head.get("/Index", [0, size])
    _require(isinstance(index, list) and len(index) % 2 == 0 and all(type(v) is int and v >= 0 for v in index), "xref")
    total, row = sum(index[1::2]), sum(widths)
    _require(total <= MAX_OBJECTS, "too_large")
    data = stream.data
    if "/Filter" in head:
      _require(head["/Filter"] in ("/FlateDecode", ["/FlateDecode"]), "xref")
      parms = head.get("/DecodeParms")
      parms = parms[0] if isinstance(parms, list) and len(parms) == 1 else parms
      predicted = bool(parms) and parms.get("/Predictor", 1) != 1
      if parms is not None:
        _require(isinstance(parms, dict) and set(parms) <= {"/Predictor", "/Columns"}
                 and (not predicted or (parms["/Predictor"] in range(10, 16) and parms.get("/Columns") == row)), "xref")
      data = inflate(data, total * (row + 1))
      if predicted:
        data = _unpredict(data, row)
    else:
      _require("/DecodeParms" not in head, "xref")
    _require(len(data) == total * row, "xref")
    at = 0
    for first, count in zip(index[::2], index[1::2]):
      for number in range(first, first + count):
        fields = []
        for width in widths:
          fields.append(int.from_bytes(data[at:at + width], "big"))
          at += width
        kind = fields[0] if widths[0] else 1
        _require(kind in (0, 1, 2), "xref")
        self._add(number, (kind, fields[1], fields[2]))
    self.trailer = {key: head[key] for key in ("/Size", "/Root", "/Info", "/ID", "/Prev", "/Encrypt") if key in head}

  def _check_entries(self):
    listed = set()
    for number, (kind, where, extra) in self.entries.items():
      if kind == 0:
        _require(number == 0, "freed_object")
      elif kind == 1:
        _require(number in self.objects and self.objects[number][:2] == (extra, where), "xref_mismatch")
        listed.add(number)
      else:
        _require(number not in self.objects and where in self.objects, "xref_mismatch")
    unlisted = set(self.objects) - listed
    _require(unlisted <= {self.xref_number}, "unlisted_object")
    size = self.trailer.get("/Size")
    _require(type(size) is int and size > max([*self.objects, *self.entries, 0]), "trailer")

  def _check_no_hidden_reading(self, data, start):
    part = data[start:self.end]
    headers = [start + found.start() for found in _ANY_HEADER.finditer(part)]
    _require(headers == sorted(offset for _, offset, _ in self.objects.values()), "hidden_object")
    expected = (0 if self.xref_number is not None else 1, 1, 1, 0)
    _require(tuple(part.count(marker) for marker in _MARKERS) == expected, "hidden_marker")


def inflate(data, limit):
  """The whole of one zlib stream, at most `limit` bytes, with nothing before its end left over or after it."""
  import zlib
  engine = zlib.decompressobj()
  out = engine.decompress(data, limit + 1)
  _require(engine.eof and not engine.unused_data.strip(WHITESPACE) and len(out) <= limit, "compressed_data")
  return out


def _unpredict(data, row):
  """PNG row filters, one byte per pixel (what cross-reference streams use)."""
  _require(len(data) % (row + 1) == 0, "xref")
  out, above = bytearray(), bytes(row)
  for at in range(0, len(data), row + 1):
    kind, line = data[at], bytearray(data[at + 1:at + 1 + row])
    _require(kind <= 4, "xref")
    for i in range(row):
      left, up, corner = (line[i - 1] if i else 0), above[i], (above[i - 1] if i else 0)
      if kind == 4:
        guess = left + up - corner
        paeth = min((abs(guess - left), 0, left), (abs(guess - up), 1, up), (abs(guess - corner), 2, corner))[2]
      else:
        paeth = 0
      line[i] = (line[i] + (0, left, up, (left + up) // 2, paeth)[kind]) & 255
    out += line
    above = bytes(line)
  return bytes(out)


def _compressed_objects(data, count, first):
  """`[(number, value)]` of a decoded object stream, every byte of it read."""
  _require(type(count) is int and type(first) is int and 0 < count <= MAX_OBJECTS and 0 <= first <= len(data),
           "object_stream")
  head = data[:first].split()
  _require(len(head) == 2 * count and all(part.isdigit() for part in head), "object_stream")
  objects, parser = [], _Parser(data, first)
  for number, offset in zip(head[::2], head[1::2]):
    parser.skip()
    _require(parser.at == first + int(offset) or objects == [] and first + int(offset) <= parser.at, "object_stream")
    objects.append((int(number), parser.value()))
  parser.skip()
  _require(parser.at == len(data), "object_stream")
  return objects


# -- meaning -----------------------------------------------------------------------------------

def _from_library(value, depth=0):
  """A pyHanko object in this parser's terms, so the two readings, and two revisions, compare."""
  from pyhanko.pdf_utils import generic
  _require(depth < MAX_DEPTH, "nesting")
  if isinstance(value, generic.IndirectObject):
    return Ref(value.idnum, value.generation)
  if isinstance(value, generic.StreamObject):
    head = {str(k): _from_library(v, depth + 1) for k, v in dict.items(value) if k != "/Length"}
    return Stream(head, bytes(value.encoded_data))
  if isinstance(value, dict):
    return {str(k): _from_library(v, depth + 1) for k, v in dict.items(value)}
  if isinstance(value, list):
    return [_from_library(v, depth + 1) for v in list.__iter__(value)]
  if isinstance(value, generic.BooleanObject):
    return _Bool(bool(value.value))
  if isinstance(value, generic.NullObject):
    return None
  if isinstance(value, generic.NameObject):
    return Name(value)
  if isinstance(value, (generic.TextStringObject, generic.ByteStringObject)):
    return bytes(value.original_bytes)
  if isinstance(value, int):
    return int(value)
  _require(isinstance(value, Decimal), "unknown_object")
  return Decimal(value)


def _comparable(value, mask):
  """`value` without its stream `/Length`; with `mask` (an encrypted file, where this parser sees the cipher text)
  also without the contents of strings and streams."""
  if isinstance(value, Stream):
    head = {k: _comparable(v, mask) for k, v in value.head.items() if k != "/Length"}
    return Stream(head, None if mask else value.data)
  if isinstance(value, dict):
    return {k: _comparable(v, mask) for k, v in value.items()}
  if isinstance(value, list):
    return [_comparable(v, mask) for v in value]
  return b"" if mask and isinstance(value, bytes) else value


def _references(value):
  if isinstance(value, Ref):
    yield value
  elif isinstance(value, Stream):
    yield from _references(value.head)
  elif isinstance(value, (dict, list)):
    for item in (value.values() if isinstance(value, dict) else value):
      yield from _references(item)


class _State:
  """One revision as pyHanko reads it: the signed part, or the signed part and the updates up to one of them."""

  def __init__(self, reader):
    self.reader, self._read = reader, {}
    self.trailer = {str(k): _from_library(v) for k, v in dict(reader.trailer.flatten()).items()}
    root = self.trailer.get("/Root")
    _require(isinstance(root, Ref), "trailer")
    self.root = root

  def get(self, ref):
    if ref not in self._read:
      from pyhanko.pdf_utils import generic
      _require(len(self._read) < 20 * MAX_OBJECTS, "too_large")
      self._read[ref] = _from_library(self.reader.get_object(generic.Reference(ref[0], ref[1], self.reader)))
    return self._read[ref]

  def resolve(self, value):
    for _ in range(MAX_DEPTH):
      if not isinstance(value, Ref):
        return value
      value = self.get(value)
    raise TailRefused("nesting")

  def catalog(self):
    catalog = self.get(self.root)
    _require(isinstance(catalog, dict), "catalog")
    return catalog

  def reachable(self, without=()):
    """Numbers reachable from the trailer, not following the catalog keys `without`."""
    seen, queue = set(), list(_references(self.trailer))
    while queue:
      ref = queue.pop()
      if ref[0] in seen:
        continue
      seen.add(ref[0])
      value = self.get(ref)
      if ref == self.root and isinstance(value, dict):
        value = {k: v for k, v in value.items() if k not in without}
      queue.extend(_references(value))
    return seen

  def pages(self):
    """`(ref, dict)` of every page of the page tree."""
    seen, queue = set(), [self.catalog().get("/Pages")]
    while queue:
      ref = queue.pop()
      _require(isinstance(ref, Ref) and ref not in seen, "page_tree")
      seen.add(ref)
      node = self.get(ref)
      _require(isinstance(node, dict), "page_tree")
      if node.get("/Type") == "/Pages":
        queue.extend(self.resolve(node.get("/Kids")) or [])
      else:
        yield ref, node


def _check_locations(state, signed_length):
  """No object the signed part refers to may be read from beyond it: its signer would have left a hole for a later
  update to fill."""
  from pyhanko.pdf_utils import generic
  for number in state.reachable():
    for ref in [ref for ref in state._read if ref[0] == number]:
      where = state.reader.xrefs[generic.Reference(ref[0], ref[1], state.reader)]
      if where is not None and not isinstance(where, int):
        where = state.reader.xrefs[generic.Reference(where.obj_stream_id, 0, state.reader)]
      _require(where is None or (isinstance(where, int) and where < signed_length), "offset_past_signature")


class _Change:
  """One update against the revision before it. `defined` `{number: ref}` are the objects it writes."""

  def __init__(self, before, after, update, referenced, ever_used, encrypted):
    self.before, self.after = before, after
    self.new, self.changed, self.used, self.containers = {}, {}, set(), set()
    defined = self._defined(update, encrypted)
    for number, ref in defined.items():
      if number in self.containers:
        reused = number in ever_used
        # A writer may reuse the number of an older cross-reference stream, which nothing refers to.
        _require(number not in referenced and (not reused or self._is_xref_stream(before.get(ref))), "redefined_object")
        continue
      if number not in ever_used:
        _require(number not in referenced, "fills_a_reference")
        self.new[number] = ref
        continue
      old = before.get(ref)
      _require(old is not None, "redefined_object")
      if _comparable(old, False) != _comparable(after.get(ref), False):
        self.changed[number] = ref
    self.defined = defined

  @staticmethod
  def _is_xref_stream(value):
    return isinstance(value, Stream) and value.head.get("/Type") == "/XRef"

  def _defined(self, update, encrypted):
    """`{number: ref}` of every object the update writes, each checked to read the same with this parser and with
    pyHanko."""
    reader = self.after.reader
    last = reader.xrefs.total_revisions - 1
    _require(reader.last_startxref == update.xref_offset, "parser_disagrees")
    defined, compressed = {}, {}
    for number, (kind, where, index) in update.entries.items():
      if kind == 2:
        compressed.setdefault(where, {})[index] = number
    for number, (generation, _, value) in update.objects.items():
      ref = defined[number] = Ref(number, generation)
      if number == update.xref_number:
        self.containers.add(number)
        continue
      _require(number in update.entries, "unlisted_object")
      seen = self.after.get(ref)
      _require(_comparable(seen, encrypted) == _comparable(value, encrypted), "parser_disagrees")
      if isinstance(value, Stream) and value.head.get("/Type") == "/ObjStm":
        self.containers.add(number)
        self._object_stream(ref, seen, compressed.pop(number, {}), defined)
    _require(not compressed, "object_stream")
    explicit = {(ref.idnum, ref.generation) for ref in reader.xrefs.explicit_refs_in_revision(last)}
    mine = {tuple(ref) for ref in defined.values()}
    own = {tuple(ref) for number, ref in defined.items() if number == update.xref_number}
    _require(explicit - own == mine - own, "parser_disagrees")
    _require(all(ref.idnum == 0 for ref in reader.xrefs.refs_freed_in_revision(last)), "freed_object")
    return defined

  def _object_stream(self, ref, stream, listed, defined):
    """The objects packed in the object stream `ref` are exactly the ones the cross-reference section lists there."""
    head = stream.head
    _require(set(head) <= {"/Type", "/N", "/First", "/Filter"}
             and head.get("/Filter") in (None, "/FlateDecode", ["/FlateDecode"]), "object_stream")
    data = stream.data if head.get("/Filter") is None else inflate(stream.data, 4 * 1024 * 1024)
    objects = _compressed_objects(data, head.get("/N"), head.get("/First"))
    _require({index: number for index, (number, _) in enumerate(objects)} == listed, "object_stream")
    for number, value in objects:
      _require(number not in defined, "duplicate_object")
      packed = defined[number] = Ref(number, 0)
      _require(_comparable(self.after.get(packed), False) == _comparable(value, False), "parser_disagrees")

  # -- the roles an update may write ---------------------------------------------------------

  def info(self, signed, current):
    """The document information dictionary reads as the signed one did, apart from a new `/ModDate`."""
    if current is None and signed is None:
      return
    old, new = self.before.resolve(signed), self.use(current)
    _require(isinstance(old, dict) and isinstance(new, dict), "info_changed")
    rest = [_comparable({k: v for k, v in info.items() if k != "/ModDate"}, False) for info in (old, new)]
    _require(rest[0] == rest[1], "info_changed")
    date = new.get("/ModDate")
    _require(date == old.get("/ModDate") or (isinstance(date, bytes) and _PDF_DATE.match(date)), "info_changed")

  def use(self, value, private_from=()):
    """Follow `value` to its object and count it as explained. A changed object must have been reachable only
    through the catalog keys `private_from` before."""
    while isinstance(value, Ref):
      number = value[0]
      if number in self.changed and private_from:
        _require(number not in self.before.reachable(private_from), "redefined_object")
      _require(number not in self.containers, "redefined_object")
      self.used.add(number)
      value = self.after.get(value)
    return value

  def catalog(self, header_version):
    old, new = self.before.catalog(), self.after.catalog()
    differs = {k for k in set(old) | set(new) if _comparable(old.get(k), False) != _comparable(new.get(k), False)
               or (k in old) != (k in new)}
    _require(differs <= _CATALOG_MAY_CHANGE, "catalog_changed")
    _require(differs <= set(new), "catalog_changed")
    if "/Version" in differs:
      _require(new["/Version"] in _VERSIONS and new["/Version"] >= old.get("/Version", header_version),
               "catalog_changed")
    self.used.add(self.after.root[0])
    return old, new

  def validation_data(self, store):
    store = self.use(store, ("/DSS",))
    _require(isinstance(store, dict) and set(store) <= {"/Type", "/Certs", "/CRLs", "/OCSPs", "/VRI"}
             and store.get("/Type", "/DSS") == "/DSS", "validation_data")
    for key, kind in (("/Certs", "certificate"), ("/CRLs", "crl"), ("/OCSPs", "ocsp")):
      if key in store:
        self._der_list(store[key], kind)
    records = self.use(store.get("/VRI", {}), ("/DSS",))
    _require(isinstance(records, dict) and all(re.fullmatch(r"/[0-9A-Fa-f]{40}", name) or name == "/Type"
                                               for name in records), "validation_data")
    for name, record in records.items():
      if name == "/Type":
        _require(record == "/VRI", "validation_data")
        continue
      record = self.use(record, ("/DSS",))
      _require(isinstance(record, dict) and set(record) <= {"/Type", "/Cert", "/CRL", "/OCSP", "/TU", "/TS"}
               and record.get("/Type", "/VRI") == "/VRI", "validation_data")
      for key, kind in (("/Cert", "certificate"), ("/CRL", "crl"), ("/OCSP", "ocsp")):
        if key in record:
          self._der_list(record[key], kind)
      if "/TU" in record:
        _require(isinstance(self.use(record["/TU"], ("/DSS",)), bytes), "validation_data")
      if "/TS" in record:
        self._der(record["/TS"], "timestamp")

  def _der_list(self, value, kind):
    items = self.use(value, ("/DSS",))
    _require(isinstance(items, list) and all(isinstance(item, Ref) for item in items), "validation_data")
    for item in items:
      self._der(item, kind)

  def _der(self, ref, kind):
    """A stream that is one DER structure of its kind and nothing else."""
    _require(isinstance(ref, Ref), "validation_data")
    stream = self.use(ref, ("/DSS",))
    _require(isinstance(stream, Stream) and set(stream.head) <= {"/Filter"}
             and stream.head.get("/Filter") in (None, "/FlateDecode", ["/FlateDecode"]), "validation_data")
    if ref[0] not in self.new and ref[0] not in self.changed:
      return
    from asn1crypto import cms, crl, ocsp, x509
    data = stream.data if stream.head.get("/Filter") is None else inflate(stream.data, 16 * 1024 * 1024)
    model, parts = {"certificate": (x509.Certificate, ("tbs_certificate", "signature_value")),
                    "crl": (crl.CertificateList, ("tbs_cert_list", "signature")),
                    "ocsp": (ocsp.OCSPResponse, ("response_status",)),
                    "timestamp": (cms.ContentInfo, ("content_type", "content"))}[kind]
    try:
      loaded = model.load(data, strict=True)
      for part in parts:
        loaded[part].contents  # noqa: B018 - loading is lazy: touch what makes it this structure
    except (ValueError, TypeError, KeyError) as exc:
      raise TailRefused("validation_data") from exc

  def extensions(self, old, new):
    if "/Extensions" not in new:
      return
    before = self.before.resolve(old.get("/Extensions", {}))
    after = self.use(new["/Extensions"], ("/Extensions",))
    _require(isinstance(before, dict) and isinstance(after, dict) and set(before) <= set(after), "catalog_changed")
    for name, entry in after.items():
      entry = self.use(entry, ("/Extensions",))
      if name == "/Type":
        _require(entry == "/Extensions", "catalog_changed")
        continue
      if name in before and _comparable(entry, False) == _comparable(self.before.resolve(before[name]), False):
        continue
      _require(name in ("/ADBE", "/ESIC") and isinstance(entry, dict)
               and set(entry) <= {"/Type", "/BaseVersion", "/ExtensionLevel"}
               and isinstance(entry.get("/BaseVersion"), Name) and type(entry.get("/ExtensionLevel")) is int,
               "catalog_changed")

  def form(self, old, new):
    """The new signature fields: `(widgets, timestamps)`, refs and dictionaries of the document timestamps."""
    if "/AcroForm" not in new:
      return set(), []
    _require("/AcroForm" in old, "form_changed")
    if isinstance(old["/AcroForm"], Ref) or isinstance(new["/AcroForm"], Ref):
      _require(old["/AcroForm"] == new["/AcroForm"], "form_changed")
    before, after = self.before.resolve(old["/AcroForm"]), self.use(new["/AcroForm"])
    _require(isinstance(before, dict) and isinstance(after, dict), "form_changed")
    for key in set(before) | set(after):
      if key not in ("/Fields", "/SigFlags"):
        _require(key in before and key in after
                 and _comparable(before[key], False) == _comparable(after[key], False), "form_changed")
    _require(after.get("/SigFlags") == before.get("/SigFlags") or after.get("/SigFlags") in (1, 3), "form_changed")
    fields = self.before.resolve(before.get("/Fields", []))
    every = self.use(after.get("/Fields", []))
    _require(isinstance(every, list) and every[:len(fields)] == fields, "form_changed")
    names = {self.before.resolve(self.before.resolve(field).get("/T")) for field in fields}
    widgets, timestamps = set(), []
    for ref in every[len(fields):]:
      _require(isinstance(ref, Ref) and ref[0] in self.new, "form_changed")
      field = self.use(ref)
      _require(isinstance(field, dict) and field.get("/FT") == "/Sig" and isinstance(field.get("/T"), bytes)
               and field["/T"] not in names, "form_field")
      names.add(field["/T"])
      if "/Kids" in field:
        _require(set(field) <= _FIELD_KEYS and isinstance(field["/Kids"], list), "form_field")
        for kid in field["/Kids"]:
          _require(isinstance(kid, Ref) and kid[0] in self.new, "form_field")
          widget = self.use(kid)
          _require(isinstance(widget, dict) and widget.get("/Parent") == ref, "form_field")
          self._widget(widget)
          widgets.add(kid)
      else:
        self._widget({k: v for k, v in field.items() if k not in _FIELD_KEYS})
        widgets.add(ref)
      timestamps.append(self._timestamp(field.get("/V")))
    return widgets, timestamps

  def _widget(self, widget):
    _require(set(widget) <= _WIDGET_KEYS and widget.get("/Subtype", "/Widget") == "/Widget"
             and widget.get("/Type", "/Annot") == "/Annot", "form_field")
    self._no_area(widget.get("/Rect"))
    flags = widget.get("/F", 0)
    _require(type(flags) is int and not flags & ~_WIDGET_FLAGS, "form_field")
    if "/P" in widget:
      _require(widget["/P"] in {ref for ref, _ in self.before.pages()}, "form_field")
    if "/AP" in widget:
      appearance = self.use(widget["/AP"])
      _require(isinstance(appearance, dict) and set(appearance) == {"/N"}, "appearance")
      drawn = self.use(appearance["/N"])
      _require(isinstance(drawn, Stream) and set(drawn.head) <= _APPEARANCE_KEYS
               and drawn.head.get("/Subtype") == "/Form", "appearance")
      self._no_area(drawn.head.get("/BBox"))
      data = drawn.data
      if "/Filter" in drawn.head:
        _require(drawn.head["/Filter"] in ("/FlateDecode", ["/FlateDecode"]), "appearance")
        data = inflate(data, 1024)
      _require(not data.strip(WHITESPACE), "appearance")
      resources = self.use(drawn.head.get("/Resources", {}))
      _require(isinstance(resources, dict) and set(resources) <= {"/ProcSet"}, "appearance")

  @staticmethod
  def _no_area(rect):
    _require(isinstance(rect, list) and len(rect) == 4 and all(isinstance(v, (int, Decimal)) for v in rect)
             and (rect[0] == rect[2] or rect[1] == rect[3]), "visible_field")

  def _timestamp(self, ref):
    _require(isinstance(ref, Ref) and ref[0] in self.new, "form_field")
    value = self.use(ref)
    _require(isinstance(value, dict) and set(value) <= _TIMESTAMP_KEYS and value.get("/Type") == "/DocTimeStamp"
             and value.get("/SubFilter") == "/ETSI.RFC3161" and not any(_references(value)), "timestamp")
    return ref

  def annotations(self, widgets):
    """A page may gain the new widgets at the end of its `/Annots`, and nothing else."""
    for ref, old in self.before.pages():
      new = self.after.get(ref)
      _require(isinstance(new, dict), "page_changed")
      before = self.before.resolve(old.get("/Annots", []))
      after = self.after.resolve(new.get("/Annots", []))
      if ref[0] in self.changed:
        rest = [{k: _comparable(v, False) for k, v in page.items() if k != "/Annots"} for page in (old, new)]
        _require(rest[0] == rest[1], "page_changed")
        self.used.add(ref[0])
      if before == after and ref[0] not in self.changed:
        continue
      _require(isinstance(after, list) and after[:len(before)] == before and set(after[len(before):]) <= widgets,
               "page_changed")
      self.use(new.get("/Annots", []))


def check(data, signed_end, open_reader, verify_timestamp):
  """Explain every byte of `data` after `signed_end`, or raise `TailRefused`. `open_reader(bytes)` is the check's
  decode-limited pyHanko reader; `verify_timestamp(reader, ref, prefix, ends)` refuses a document timestamp that
  does not verify over `prefix` up to one of `ends`. Returns the number of document timestamps found."""
  if not data[signed_end:].strip(WHITESPACE):
    return 0
  signed = data[:signed_end]
  found = _LAST_STARTXREF.search(signed, max(0, signed_end - 1024))
  _require(found, "signed_part_end")
  _require(signed[-1] in WHITESPACE or data[signed_end] in WHITESPACE, "after_eof")
  before = _State(open_reader(signed))
  _require(before.reader.last_startxref == int(found.group(1)), "parser_disagrees")
  encrypted = before.reader.encrypted
  referenced = before.reachable()
  _check_locations(before, signed_end)
  ever_used = {0}
  for revision in range(before.reader.xrefs.total_revisions):
    ever_used.update(ref.idnum for ref in before.reader.xrefs.explicit_refs_in_revision(revision))
    ever_used.update(ref.idnum for ref in before.reader.xrefs.refs_freed_in_revision(revision))
  header = "/" + signed[5:8].decode("ascii", "replace")
  previous, at, updates, stamps = int(found.group(1)), signed_end, 0, 0
  while data[at:].strip(WHITESPACE):
    updates += 1
    _require(updates <= MAX_UPDATES, "too_many_updates")
    at = _WS.match(data, at).end()
    update = _Update(data, at)
    at = update.end
    prefix = data[:at]
    after = _State(open_reader(prefix))
    _check_trailer(update.trailer, previous, before, encrypted)
    change = _Change(before, after, update, referenced, ever_used, encrypted)
    old, new = change.catalog(header)
    change.info(before.trailer.get("/Info"), update.trailer.get("/Info"))
    if "/DSS" in new:
      change.validation_data(new["/DSS"])
    change.extensions(old, new)
    widgets, timestamps = change.form(old, new)
    if widgets:
      change.annotations(widgets)
    _require(set(change.changed) <= change.used, "redefined_object")
    _require(set(change.new) <= change.used, "unexplained_object")
    for ref in timestamps:
      verify_timestamp(after.reader, ref, prefix, {update.eof, update.end})
    stamps += len(timestamps)
    for ref in change.defined.values():
      if ref[0] not in change.containers:
        referenced.update(target[0] for target in _references(after.get(ref)))
    ever_used.update(change.defined)
    before, previous = after, update.xref_offset
  return stamps


def _check_trailer(trailer, previous, before, encrypted):
  signed = before.trailer
  _require(trailer.get("/Prev") == previous, "prev_chain")
  _require(("/Info" in trailer) == ("/Info" in signed), "trailer_changed")
  for key in ("/Root", "/Encrypt"):
    _require(_comparable(trailer.get(key), False) == _comparable(signed.get(key), False), "trailer_changed")
  if "/ID" in signed:
    _require(isinstance(trailer.get("/ID"), list) and len(trailer["/ID"]) == 2
             and trailer["/ID"][0] == signed["/ID"][0], "trailer_changed")
  else:
    _require(not encrypted or "/ID" not in trailer, "trailer_changed")
