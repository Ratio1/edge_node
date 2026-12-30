"""RM-410: may the bytes after a PDF's last signature be delivered with it? They are stored, hashed and served as
they came, so every one of them has to be explained, or the upload is refused.

What follows the signed part may hold only white space and incremental updates, each made of indirect objects, its
cross-reference section listing exactly those, `startxref` and `%%EOF`: no other byte, no second reading of any
object. An update may carry validation data (`/DSS` with VRI, certificates, CRLs and OCSP answers, the `/Extensions`
entry that announces it) and verified document timestamps that show nothing on a page and carry no free text. It may
not redefine anything else, fill a number the signed bytes already refer to, lower `/Size`, or change `/Root`,
`/Encrypt` or the first `/ID`.

So that nothing hidden at signing can be filled in or brought out later, a file with such a tail is refused when its
signed part repeats a dictionary key, lists an object number at or above its own `/Size`, or holds after the listed
copy of an object a further `N G obj` header of the same number (a reader that rebuilds the file would take that one).

Real signing libraries do a little more, and exactly this much of it is allowed, each form fixed:
- one version comment of iText before `startxref` (`_WRITER_MARK`);
- `/Info`: a new direct `/ModDate`, and one iText version line appended to `/Producer` (`_PRODUCER_MARK`);
- the XMP packet: the write dates, instance ID, toolkit and the same producer line, nothing else;
- leftover objects of three shapes that draw nothing and that nothing in the file refers to (`_Change.orphans`);
- an empty direct `/DR` or `/MK` on a new timestamp field, and `/DA` and `/DR` defaults for text fields a form and
  its pages do not have;
- the newest signed trailer's `/AdditionalStreams` and `/DocChecksum` repeated unchanged;
- a cross-reference stream followed by a table listing the same objects at the same places;
- a stream `/Length` held by a new integer object of the same update, used for nothing else;
- an object of the signed part written again with the same content, never a signature value.

`_Parser` reads the bytes itself, strictly; pyHanko reads them too, and any difference between the two refuses the
file. Runs inside the signature check's child process, which has the time and memory limits. This file is loaded by
path there, so it imports nothing from the package.
"""
import re
from decimal import Decimal

MAX_UPDATES = 10
MAX_OBJECTS = 5000
MAX_DEPTH = 16
MAX_SIGNED_OBJECTS = 200000
MAX_INFLATES = 2000
MAX_INFLATED_BYTES = 64 * 1024 * 1024
MAX_INDIRECT_LENGTHS = 32

WHITESPACE = b"\x00\t\n\x0c\r "
_WS = re.compile(rb"[\x00\t\n\x0c\r ]*")
_REGULAR = rb"[^\x00\t\n\x0c\r ()<>\[\]{}/%]"
_TOKEN = re.compile(rb"<<|>>|\[|\]|\(|<[0-9A-Fa-f\x00\t\n\x0c\r ]*>|/" + _REGULAR + rb"*|" + _REGULAR + rb"+")
_HEADER = re.compile(rb"([1-9]\d{0,9}) (0|[1-9]\d{0,4}) obj(?!" + _REGULAR + rb")")
_REF_TAIL = re.compile(rb"[\x00\t\n\x0c\r ]+(\d{1,5})[\x00\t\n\x0c\r ]+R(?!" + _REGULAR + rb")")
_NUMBER = re.compile(rb"[+-]?(\d+(\.\d*)?|\.\d+)\Z")
# What a reader that rebuilds a broken file searches for. Each hit in an update must be one the parser read.
# Both scans start only at the first digit of a run, so they stay linear.
_ANY_HEADER = re.compile(rb"(?<!\d)\d+[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]*obj")
_ANY_REFERENCE = re.compile(rb"(?<!\d)(\d{1,10})[\x00\t\n\x0c\r ]+\d{1,5}[\x00\t\n\x0c\r ]+R(?!" + _REGULAR + rb")")
_COMMENT = re.compile(rb"%[^\r\n]*")
_MARKERS = (b"trailer", b"startxref", b"%%EOF", b"%PDF-")
_EOL = rb"(?:\r\n|\r|\n)"
_PDF_DATE = re.compile(rb"D:\d{14}(Z(00'00'?)?|[+-]\d{2}'\d{2}'?)?\Z")
_VERSION = rb"\d{1,3}(\.\d{1,3}){1,3}(-SNAPSHOT)?"
_WRITER_MARK = re.compile(rb"%(iText-(Core-|pdfHTML-)?|[0-9a-f]{5}(-[0-9a-f]{5}){3}-)" + _VERSION
                          + rb"(-no-registered-products)?" + _EOL)  # no letters are free, so no keyword can hide here
_V = r"\d{1,3}(\.\d{1,3}){1,3}(-SNAPSHOT)?"
# The iText version lines seen appended to `/Producer`: only numbers are free, the only bracket text is the AGPL one.
_PRODUCER_MARK = re.compile("(" + "|".join((
  rf"; modified using iText\u00ae Core {_V}( \(AGPL version\))? \u00a92000-20\d\d (iText|Apryse) Group NV",
  rf"; modified using iText\u00ae {_V} \u00a92000-20\d\d iText Group NV( \(AGPL-version\))?",
  r"; modified using iText(Sharp)? [245]\.\d\.\d by 1T3XT")) + r")\Z")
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
_TIMESTAMP_KEYS = {"/Type", "/Filter", "/SubFilter", "/ByteRange", "/Contents", "/V", "/M", "/Prop_Build"}
_BUILD_KEYS = {"/Name", "/R", "/V", "/REx", "/OS", "/Date", "/TrustedMode", "/PreRelease", "/NonEFontNoWarn"}
_LABEL = re.compile(rb"[A-Za-z0-9 .:/_{}-]{0,64}\Z")
_TRAILER_REPEATED = {"/AdditionalStreams", "/DocChecksum"}
_HEADER_NUMBER = re.compile(rb"(?<!\d)(\d+)[\x00\t\n\x0c\r ]+\d+[\x00\t\n\x0c\r ]*obj")
_DEFAULT_FONTS = {
  "/Helv": {"/Type": "/Font", "/Subtype": "/Type1", "/BaseFont": "/Helvetica", "/Encoding": "/WinAnsiEncoding"},
  "/ZaDb": {"/Type": "/Font", "/Subtype": "/Type1", "/BaseFont": "/ZapfDingbats"}}
_APPEARANCE_KEYS = {"/Type", "/Subtype", "/BBox", "/Resources", "/Filter", "/FormType", "/Matrix"}


class TailRefused(Exception):
  """`cause` is a check name, never document content."""

  def __init__(self, cause):
    super().__init__(cause)
    self.cause = cause
    # A limit of the check, not a finding about the file.
    self.unavailable = cause == "too_large"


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

  max_depth, max_items = MAX_DEPTH, MAX_OBJECTS
  lengths = None  # `{number: value}` of the stream lengths read through a reference; None refuses them

  def value(self, depth=0):
    _require(depth < self.max_depth, "nesting")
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
        _require(len(items) <= self.max_items, "too_large")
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

  def _name(self, token):
    raw = re.sub(rb"#([0-9A-Fa-f]{2})", lambda found: bytes([int(found.group(1), 16)]), token)
    _require(b"\x00" not in raw, "syntax")
    return Name(raw.decode(self.name_encoding))

  name_encoding = "utf-8"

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
      if isinstance(length, Ref) and self.lengths is not None:
        _require(value.get("/Type") not in ("/XRef", "/ObjStm"), "stream_length")
        length = self._length_from(length)
      _require(type(length) is int and 0 <= length <= len(self.data) - self.at, "stream_length")
      body = self.data[self.at:self.at + length]
      self.at += length
      self.match(re.compile(_EOL + rb"?endstream"), "stream_length")
      value = Stream(value, body)
    _require(self.token() == b"endobj", "syntax")
    return int(header.group(1)), int(header.group(2)), value


  def _length_from(self, ref):
    """The integer object `ref` further on; `_Update` checks afterwards that this is the object it read."""
    number = ref[0]
    if number not in self.lengths:
      _require(ref[1] == 0 and len(self.lengths) < MAX_INDIRECT_LENGTHS, "stream_length")
      found = re.compile(rb"(?<!\d)%d 0 obj[\x00\t\n\x0c\r ]+(\d{1,10})[\x00\t\n\x0c\r ]+endobj" % number).search(
        self.data, self.at)
      _require(found, "stream_length")
      self.lengths[number] = int(found.group(1))
    return self.lengths[number]


class _SignedParser(_Parser):
  """Reads an object of the signed part as tolerantly as real writers need: comments, deep and long values. Still
  refuses a repeated key."""

  max_depth, max_items, name_encoding = 100, 10 ** 7, "latin-1"
  _BLANK = re.compile(rb"(?:[\x00\t\n\x0c\r ]|%[^\r\n]*)*")

  def skip(self):
    self.at = self._BLANK.match(self.data, self.at).end()


class _Update:
  """One incremental update: `objects` `{number: (generation, offset, value)}`, `entries` of its cross-reference
  section `{number: (type, offset or container, generation or index)}`, its `trailer`, and `end`."""

  def __init__(self, data, start):
    parser = _Parser(data, start)
    parser.lengths = self.lengths = {}
    self.data, self.table = data, False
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
          if data.startswith(b"xref", _WS.match(data, parser.at).end()):
            self._hybrid(parser, offset)
    parser.skip()
    mark = _WRITER_MARK.match(data, parser.at)
    if mark:
      parser.at = mark.end()
    found = parser.match(_STARTXREF, "startxref")
    self.declared = int(found.group(1))  # rule 11 is out: it has to name the section exactly
    _require(self.declared == self.xref_offset, "startxref")
    for number, length in self.lengths.items():
      held = self.objects.get(number)
      _require(held is not None and type(held[2]) is int and held[2] == length, "stream_length")
    self.end = parser.at
    self.eof = data.rindex(b"%%EOF", start, self.end) + len(b"%%EOF")
    _require(self.end == len(data) or data[self.end] in WHITESPACE or data[self.end - 1] in b"\r\n", "after_eof")
    self._check_entries()
    self._check_no_hidden_reading(data, start)

  def _hybrid(self, parser, stream_offset):
    """A table after the cross-reference stream, for readers that cannot read one: both must say the same."""
    entries, trailer = self.entries, self.trailer
    self.entries, self.trailer, self.table = {}, None, True
    parser.skip()
    self.xref_offset = parser.at
    self._table(parser)
    first, second = ({k: v for k, v in section.items() if k != 0} for section in (entries, self.entries))
    _require(first == second and all(kind == 1 for kind, _, _ in first.values()), "hybrid")
    _require(self.trailer.pop("/XRefStm", stream_offset) == stream_offset, "hybrid")
    _require(all(self.trailer.get(k) == trailer.get(k)
                 for k in ("/Root", "/Info", "/ID", "/Prev", "/Encrypt", "/Size", *_TRAILER_REPEATED)), "hybrid")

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
    allowed = {"/Size", "/Root", "/Info", "/ID", "/Prev", "/Encrypt", *_TRAILER_REPEATED}
    if self.table:
      allowed.add("/XRefStm")
    _require(isinstance(self.trailer, dict) and set(self.trailer) <= allowed, "trailer")

  def _stream(self, stream):
    head = stream.head
    _require(set(head) <= {"/Type", "/Size", "/Root", "/Info", "/ID", "/Prev", "/Encrypt", "/W", "/Index", "/Filter",
                           "/DecodeParms", "/Length", *_TRAILER_REPEATED}, "trailer")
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
    self.trailer = {key: head[key] for key in ("/Size", "/Root", "/Info", "/ID", "/Prev", "/Encrypt", *_TRAILER_REPEATED)
                    if key in head}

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
    # A reader that rebuilds a file also reads over comments: `4 %\n0 %\nobj` is a header to it.
    blanked = _COMMENT.sub(lambda found: b" " * len(found.group()), part)
    headers = sorted({start + found.start() for text in (part, blanked) for found in _ANY_HEADER.finditer(text)})
    _require(headers == sorted(offset for _, offset, _ in self.objects.values()), "hidden_object")
    expected = (1 if self.table or self.xref_number is None else 0, 1, 1, 0)
    _require(tuple(part.count(marker) for marker in _MARKERS) == expected, "hidden_marker")


_spent = [0, 0]  # streams inflated and their bytes in this check; `check` resets it


def inflate(data, limit):
  """The whole of one zlib stream, at most `limit` bytes, with nothing before its end left over or after it."""
  import zlib
  _spent[0] += 1
  _require(_spent[0] <= MAX_INFLATES and _spent[1] <= MAX_INFLATED_BYTES, "too_large")
  limit = min(limit, MAX_INFLATED_BYTES - _spent[1])
  engine = zlib.decompressobj()
  out = engine.decompress(data, limit + 1)
  _spent[1] += len(out)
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
    # an indirect `/Length` is a reference like any other: its object is in use
    head = {str(k): _from_library(v, depth + 1) for k, v in dict.items(value)
            if k != "/Length" or isinstance(v, generic.IndirectObject)}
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


def _scan_signed(reader, data):
  """The object numbers the signed bytes refer to anywhere, object streams decoded. Refuses a repeated dictionary key
  (readers differ on which one counts, so one of them may see a reference the check did not) and an object number at
  or above `/Size` (a reader that ignores it shows the page without it until a later `/Size` admits it)."""
  from pyhanko.pdf_utils import generic
  size = int(reader.trailer.flatten()["/Size"])
  offsets, streams, count, listed = set(), {}, 0, {}
  for revision in range(reader.xrefs.total_revisions):
    for ref in reader.xrefs.refs_freed_in_revision(revision):
      listed.pop(ref.idnum, None)
    for ref in reader.xrefs.explicit_refs_in_revision(revision):
      count += 1
      _require(count <= MAX_SIGNED_OBJECTS, "too_large")
      where = reader.xrefs.get_historical_ref(ref, revision)
      listed[ref.idnum] = where
      if where is None:
        continue
      _require(ref.idnum < size, "signed_size")
      if isinstance(where, int):
        offsets.add(where)
      else:
        streams[(revision, where.obj_stream_id)] = None
  last = {}
  for view in (data, _COMMENT.sub(lambda found: b" " * len(found.group()), data)):
    for found in _HEADER_NUMBER.finditer(view):
      number = int(found.group(1))
      last[number] = max(found.start(), last.get(number, 0))
  for number, at in last.items():
    where = listed.get(number)
    _require(isinstance(where, int) and _WS.match(data, where).end() == at, "unlisted_copy")
  header = re.compile(rb"\d{1,10}[\x00\t\n\x0c\r ]+\d{1,5}[\x00\t\n\x0c\r ]+obj(?!" + _REGULAR + rb")")

  def read(text, at, with_header):
    parser = _SignedParser(text, at)
    try:
      parser.skip()
      if with_header:
        parser.match(header, "signed_syntax")
      parser.value()
    except TailRefused as exc:
      raise exc if exc.cause in ("duplicate_key", "too_large") else TailRefused("signed_syntax") from None

  for at in offsets:
    read(data, at, True)
  # Cross-reference streams and trailers need not be listed anywhere.
  for found in re.finditer(rb"startxref[\x00\t\n\x0c\r ]+(\d{1,10})", data):
    at = _WS.match(data, int(found.group(1))).end() if int(found.group(1)) < len(data) else len(data)
    if header.match(data, at):
      read(data, at, True)
  for found in re.finditer(rb"[\r\n]trailer(?=[\x00\t\n\x0c\r ]*<<)", data):
    read(data, found.end(), False)
  texts = [data]
  for revision, number in streams:
    stream = reader.get_historical_resolver(revision).get_object(generic.Reference(number, 0, reader))
    content = stream.data
    texts.append(content)
    first = int(stream["/First"])
    numbers = content[:first].split()
    for held, offset in zip(numbers[::2], numbers[1::2]):
      _require(int(held) < size, "signed_size")
      read(content, first + int(offset), False)
  referenced = set()
  for text in texts:
    for view in (text, _COMMENT.sub(b" ", text)):
      referenced.update(int(found.group(1)) for found in _ANY_REFERENCE.finditer(view))
  return referenced


def _text(value):
  """A PDF text string, decoded; 0x92 is the trade mark sign of PDFDocEncoding."""
  if value.startswith(b"\xfe\xff"):
    return value[2:].decode("utf-16-be")
  return value.decode("latin-1").replace("\x92", "\u2122")


def _mark_appended(old, new):
  """`new` is the text `old` with one known writer mark after it."""
  return new.startswith(old) and bool(_PRODUCER_MARK.match(new, len(old)))


_RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_XAP = "http://ns.adobe.com/xap/1.0/"
_DC = "http://purl.org/dc/elements/1.1/"
_VOLATILE = {f"{{{_XAP}}}ModifyDate": "modified", f"{{{_XAP}}}MetadataDate": "written",
             f"{{{_XAP}mm/}}InstanceID": "instance", "{http://ns.adobe.com/pdf/1.3/}Producer": "producer",
             "{adobe:ns:meta/}xmptk": "toolkit"}
_ISO_DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?(Z|[+-]\d\d:\d\d)\Z")


def _xmp(data):
  """`(tree, volatile, namespaces, instructions)` of an XMP packet: a comparable tree without what every write renews."""
  import io
  import xml.etree.ElementTree as ET
  _require(b"\x00" not in data, "metadata")  # UTF-8 only: a UTF-16 packet hides what is searched for below
  text = data.decode("utf-8")
  _require("<!" not in text, "metadata")  # no DTD, entity, comment or CDATA
  instructions = re.findall(r"<\?.*?\?>", text, re.S)
  _require(len(instructions) <= 2 and all(part.startswith(("<?xpacket begin=", "<?xpacket end=")) for part in instructions)
           and text.count("<?") == len(instructions), "metadata")
  body = text.strip("\ufeff\x00 \r\n\t")
  namespaces = {pair for _, pair in ET.iterparse(io.StringIO(body), events=("start-ns",))}
  volatile = {}

  def keep(name, value):
    _require(name not in volatile, "metadata")
    volatile[name] = value

  def node(element):
    attributes = {}
    for key, value in element.attrib.items():
      if key in _VOLATILE:
        keep(_VOLATILE[key], value)
      else:
        attributes[key] = value
    children = []
    for child in element:
      _require(not (child.tail or "").strip(), "metadata")
      if child.tag in _VOLATILE:
        _require(not len(child) and not child.attrib, "metadata")
        keep(_VOLATILE[child.tag], child.text or "")
      elif child.tag == f"{{{_DC}}}date":
        items = child.findall(f"{{{_RDF}}}Seq/{{{_RDF}}}li")
        _require(len(items) == 1 and len(list(child.iter())) == 3
                 and not any(part.attrib for part in child.iter()), "metadata")
        keep("date", items[0].text or "")
      else:
        children.append(node(child))
    if element.tag == f"{{{_RDF}}}Description":
      children.sort(key=repr)
    return element.tag, sorted(attributes.items()), (element.text or "").strip(), children

  return node(ET.fromstring(body)), volatile, namespaces, instructions


def _only_dated(old, new, mark):
  """The XMP packet `new` is `old` written again: only write dates, instance ID, toolkit and the producer `mark` this
  update added to `/Info` differ."""
  tree, was, known, instructions = _xmp(old)
  other, now, names, after = _xmp(new)
  _require(tree == other and set(was) == set(now) and names == known and after == instructions, "metadata")
  for key, value in now.items():
    if value == was[key]:
      continue
    if key in ("modified", "written"):
      _require(_ISO_DATE.match(value), "metadata")
    elif key == "instance":
      _require(re.fullmatch(r"(uuid:|xmp\.iid:)?[0-9A-Fa-f-]{32,36}", value), "metadata")
    elif key == "toolkit":
      _require(re.fullmatch(
        r"Adobe XMP Core \d\.\d(\.\d)?(-c\d{3} \d\d\.[0-9a-f]{6,7}, \d{4}/\d\d/\d\d-\d\d:\d\d:\d\d *)?", value), "metadata")
    elif key == "date":  # a writer keeps `dc:date` as the modification date
      _require(was["date"] == was.get("modified") and value == now.get("modified"), "metadata")
    else:
      _require(mark is not None and value == was[key] + mark, "metadata")


class _Change:
  """One update against the revision before it. `defined` `{number: ref}` are the objects it writes."""

  def __init__(self, before, after, update, referenced, ever_used, encrypted):
    self.before, self.after, self.data = before, after, update.data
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
      _require(not (isinstance(old, dict) and "/ByteRange" in old), "redefined_object")  # a signature value
      # "Unchanged" is judged by a strict reading of the earlier bytes too, not by the library's alone.
      written = update.objects[number][2] if number in update.objects else after.get(ref)
      if (_comparable(old, False) != _comparable(after.get(ref), False)
          or not self._same_bytes(ref, written, encrypted)):
        self.changed[number] = ref
    self.defined, self.lengths = defined, update.lengths

  def _same_bytes(self, ref, value, encrypted):
    """True when the listed copy of `ref` before this update reads strictly as `value`."""
    from pyhanko.pdf_utils import generic
    reader = self.before.reader
    where = reader.xrefs[generic.Reference(ref[0], ref[1], reader)]
    try:
      if isinstance(where, int):
        parser = _Parser(self.data, where)
        parser.skip()
        old = parser.indirect_object()[2]
      else:
        holder = reader.get_object(generic.Reference(where.obj_stream_id, 0, reader))
        content = holder.data
        packed = content[:int(holder["/First"])].split()
        parser = _Parser(content, int(holder["/First"]) + int(packed[packed.index(b"%d" % ref[0]) + 1]))
        old = parser.value()
        encrypted = False  # pyHanko decrypted the object stream
    except TailRefused:
      return False
    return _comparable(old, encrypted) == _comparable(value, encrypted)

  @staticmethod
  def _is_xref_stream(value):
    return isinstance(value, Stream) and value.head.get("/Type") == "/XRef"

  def _defined(self, update, encrypted):
    """`{number: ref}` of every object the update writes, each checked to read the same with this parser and with
    pyHanko."""
    reader = self.after.reader
    last = reader.xrefs.total_revisions - 1
    _require(reader.last_startxref == update.declared, "parser_disagrees")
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
    """The document information dictionary reads as the signed one did, apart from a new direct `/ModDate` and one
    writer mark appended to `/Producer`."""
    self.mark = None
    if current is None and signed is None:
      return
    old, new = self.before.resolve(signed), self.use(current)
    _require(isinstance(old, dict) and isinstance(new, dict), "info_changed")
    was, now = old.get("/Producer"), new.get("/Producer")
    marked = isinstance(was, bytes) and isinstance(now, bytes) and _mark_appended(_text(was), _text(now))
    if marked:
      self.mark = _text(now)[len(_text(was)):]
    ignored = {"/ModDate", "/Producer"} if marked else {"/ModDate"}
    rest = [_comparable({k: v for k, v in info.items() if k not in ignored}, False) for info in (old, new)]
    _require(rest[0] == rest[1], "info_changed")
    date = new.get("/ModDate")
    _require(date == old.get("/ModDate") or (isinstance(date, bytes) and _PDF_DATE.match(date)), "info_changed")

  def metadata(self, old, new):
    """A changed XMP packet that only the catalog's `/Metadata` leads to."""
    ref = new.get("/Metadata")
    if not isinstance(ref, Ref) or ref != old.get("/Metadata") or ref[0] not in self.changed:
      return
    _require(ref[0] not in self.before.reachable(("/Metadata",)), "metadata")
    was, now = self.before.get(ref), self.use(ref)
    _require(isinstance(was, Stream) and isinstance(now, Stream) and _comparable(was, False).head
             == _comparable(now, False).head and now.head.get("/Type") == "/Metadata"
             and set(now.head) <= {"/Type", "/Subtype", "/Filter", "/Length"}
             and now.head.get("/Filter") in (None, "/FlateDecode", ["/FlateDecode"]), "metadata")
    _only_dated(*(part.data if part.head.get("/Filter") is None else inflate(part.data, 1024 * 1024)
                  for part in (was, now)), self.mark)

  def orphans(self):
    """What iText and others leave behind: new objects nothing refers to, each of a shape that draws nothing: an empty
    font, a widget with no area and no field behind it, a destination on a signed page. Also marks the integer objects
    holding a stream length. `check` then holds both to their one role over the whole file."""
    reachable = self.after.reachable()
    self.leftovers, self.length_numbers = set(), set(self.lengths)
    for number, ref in self.new.items():
      if number in self.length_numbers:
        self.used.add(number)
        continue
      if number in self.used or number in reachable:
        continue
      value = self.after.get(ref)
      if value == {"/Type": "/Font"}:
        pass
      elif isinstance(value, dict) and value.get("/Subtype") == "/Widget" and "/Parent" not in value:
        self._widget(value)  # its keys leave no room for /T, /FT, /V, /A or /AA
      elif not (isinstance(value, list) and len(value) == 5 and value[1] == "/XYZ"
                and all(v is None or type(v) in (int, Decimal) for v in value[2:])
                and value[0] in {page for page, _ in self.before.pages()}):
        continue
      self.used.add(number)
      self.leftovers.add(number)
    _require(self.length_numbers <= set(self.new) and all(self.new[n][1] == 0 for n in self.length_numbers),
             "stream_length")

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
    added = {"/DA", "/DR"} & (set(after) - set(before))
    if added:
      self._default_resources(before, after, added)
    for key in set(before) | set(after):
      if key not in ("/Fields", "/SigFlags") and key not in added:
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
      for key in ("/T", "/TU"):
        if key in field:
          self._label(field[key])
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
        self._widget({k: v for k, v in field.items()
                      if k not in _FIELD_KEYS and not (k in ("/DR", "/MK") and v == {})})
        widgets.add(ref)
      timestamps.append(self._timestamp(field.get("/V")))
    return widgets, timestamps

  def _default_resources(self, before, after, added):
    """Defaults for text fields, in a form that has none: every signed field is a signature."""
    listed = self.before.resolve(before.get("/Fields", []))
    for field in listed:
      field = self.before.resolve(field)
      _require(isinstance(field, dict) and field.get("/FT") == "/Sig" and "/Kids" not in field, "form_changed")
    for _, page in self.before.pages():  # a widget a page shows and the form does not list would take the defaults too
      for ref in self.before.resolve(page.get("/Annots", [])):
        note = self.before.resolve(ref)
        _require(isinstance(note, dict), "form_changed")
        if note.get("/Subtype") == "/FreeText":
          _require("/AP" in note, "form_changed")
        elif note.get("/Subtype") == "/Widget":
          _require(ref in listed, "form_changed")
          if "/AP" not in note:
            self._no_area(self.before.resolve(note.get("/Rect")))
    _require("/NeedAppearances" not in after and "/XFA" not in after, "form_changed")
    if "/DA" in added:
      _require(after["/DA"] == b"/Helv 0 Tf 0 g ", "form_changed")
    if "/DR" in added:
      resources = self.use(after["/DR"])
      _require(isinstance(resources, dict) and set(resources) == {"/Font"}, "form_changed")
      fonts = self.use(resources["/Font"])
      _require(isinstance(fonts, dict) and set(fonts) <= {"/Helv", "/ZaDb"}, "form_changed")
      for name, font in fonts.items():
        _require(self.use(font) == _DEFAULT_FONTS[name], "form_changed")

  @staticmethod
  def _label(value):
    """A short name, not a sentence of free text."""
    _require(isinstance(value, bytes) and len(value) <= 130 and _LABEL.match(_text(value).encode("utf-8")), "free_text")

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
    _require("/M" not in value or (isinstance(value["/M"], bytes) and _PDF_DATE.match(value["/M"])), "free_text")
    for key in ("/Type", "/Filter", "/V"):
      _require(key not in value or type(value[key]) is int or (isinstance(value[key], Name) and len(value[key]) <= 48),
               "free_text")
    build = value.get("/Prop_Build", {})
    _require(isinstance(build, dict) and set(build) <= {"/App", "/Filter", "/PubSec", "/SigQ"}, "free_text")
    for entry in build.values():
      _require(isinstance(entry, dict) and set(entry) <= _BUILD_KEYS, "free_text")
      for item in entry.values():
        for part in item if isinstance(item, list) and len(item) <= 4 else [item]:
          if isinstance(part, Name):
            _require(len(part) <= 48, "free_text")
          elif isinstance(part, bytes):
            self._label(part)
          else:
            _require(type(part) is int or isinstance(part, _Bool), "free_text")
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
  _spent[:] = 0, 0
  found = _LAST_STARTXREF.search(signed, max(0, signed_end - 1024))
  _require(found, "signed_part_end")
  _require(signed[-1] in WHITESPACE or data[signed_end] in WHITESPACE, "after_eof")
  before = _State(open_reader(signed))
  _require(before.reader.last_startxref == int(found.group(1)), "parser_disagrees")
  encrypted = before.reader.encrypted
  signed_references = _scan_signed(before.reader, signed)
  referenced = before.reachable() | signed_references
  _check_locations(before, signed_end)
  ever_used = {0}
  for revision in range(before.reader.xrefs.total_revisions):
    ever_used.update(ref.idnum for ref in before.reader.xrefs.explicit_refs_in_revision(revision))
    ever_used.update(ref.idnum for ref in before.reader.xrefs.refs_freed_in_revision(revision))
  header = "/" + signed[5:8].decode("ascii", "replace")
  previous, at, updates, stamps = int(found.group(1)), signed_end, 0, 0
  latest = before.reader.trailer._trailer_revisions[0]  # private: the newest signed trailer; a missing name refuses
  newest = {key: _from_library(dict.__getitem__(latest, key)) for key in _TRAILER_REPEATED if key in latest}
  kept = {ref[0] for ref in _references(list(newest.values()))}
  _require(kept <= ever_used, "trailer_changed")
  leftovers, length_numbers, parsed = set(), set(), set()
  while data[at:].strip(WHITESPACE):
    updates += 1
    _require(updates <= MAX_UPDATES, "too_many_updates")
    at = _WS.match(data, at).end()
    update = _Update(data, at)
    at = update.end
    prefix = data[:at]
    after = _State(open_reader(prefix))
    _check_trailer(update.trailer, previous, before, encrypted, newest)
    change = _Change(before, after, update, referenced, ever_used, encrypted)
    old, new = change.catalog(header)
    change.info(before.trailer.get("/Info"), update.trailer.get("/Info"))
    if "/DSS" in new:
      change.validation_data(new["/DSS"])
    change.extensions(old, new)
    change.metadata(old, new)
    widgets, timestamps = change.form(old, new)
    if widgets:
      change.annotations(widgets)
    change.orphans()
    # One number, one role: nothing a later update writes may be a leftover, a length or what the trailer names.
    _require(not set(change.defined) & (leftovers | length_numbers | kept), "one_role")
    leftovers |= change.leftovers
    length_numbers |= change.length_numbers
    _require(set(change.changed) <= change.used, "redefined_object")
    _require(set(change.new) <= change.used, "unexplained_object")
    for ref in timestamps:
      verify_timestamp(after.reader, ref, prefix, {update.eof, update.end})
    stamps += len(timestamps)
    for ref in change.defined.values():
      if ref[0] not in change.containers:
        value = after.get(ref)
        referenced.update(target[0] for target in _references(value))
        if isinstance(value, Stream):  # apart from its `/Length`, for the integer objects that hold one
          value = Stream({k: v for k, v in value.head.items() if k != "/Length"}, value.data)
        parsed.update(target[0] for target in _references(value))
    ever_used.update(change.defined)
    before, previous = after, update.declared
  if leftovers or length_numbers:
    _check_single_role(data, leftovers, length_numbers, parsed | signed_references)
  return stamps


def _check_single_role(data, leftovers, length_numbers, parsed):
  """Over the whole file: nothing refers to a leftover, and a length object is referred to as `/Length` alone."""
  _require(not parsed & (leftovers | length_numbers), "one_role")
  views = (data, _COMMENT.sub(b" ", data))
  for view in views:
    for found in _ANY_REFERENCE.finditer(view):
      number = int(found.group(1))
      _require(number not in leftovers, "one_role")
      if number in length_numbers:
        _require(view[max(0, found.start() - 32):found.start()].rstrip(WHITESPACE).endswith(b"/Length"), "one_role")


def _check_trailer(trailer, previous, before, encrypted, newest):
  signed = before.trailer
  _require(type(trailer.get("/Size")) is int and trailer["/Size"] >= signed.get("/Size", 0), "size_lowered")
  for key in set(trailer) & _TRAILER_REPEATED:  # against the newest signed trailer alone, never a merged one
    _require(key in newest and _comparable(trailer[key], False) == _comparable(newest[key], False), "trailer_changed")
  _require(trailer.get("/Prev") == previous, "prev_chain")
  _require(("/Info" in trailer) == ("/Info" in signed), "trailer_changed")
  for key in ("/Root", "/Encrypt"):
    _require(_comparable(trailer.get(key), False) == _comparable(signed.get(key), False), "trailer_changed")
  if "/ID" in signed:
    _require(isinstance(trailer.get("/ID"), list) and len(trailer["/ID"]) == 2
             and trailer["/ID"][0] == signed["/ID"][0], "trailer_changed")
  else:
    _require(not encrypted or "/ID" not in trailer, "trailer_changed")
