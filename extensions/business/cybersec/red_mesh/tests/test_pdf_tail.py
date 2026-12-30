"""RM-410: a signed PDF is stored as uploaded, so every byte after its last signature has to be explained."""
import base64
import hashlib
import importlib.util
import re
import unittest
import zlib
from io import BytesIO

from extensions.business.cybersec.red_mesh.services import pdf_signature
from extensions.business.cybersec.red_mesh.services.authorization_upload import validate_document
from extensions.business.cybersec.red_mesh.services.pdf_signature import verify_signed_document

from . import signed_pdf_fixture as fx

needs_pyhanko = unittest.skipUnless(importlib.util.find_spec("pyhanko"), "pyHanko is not installed")


def _trailer(pdf):
  """`(startxref, size, the trailer entries a later update repeats)` of `pdf`."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  trailer = PdfFileReader(BytesIO(pdf), strict=False).trailer
  kept = b""
  for key in ("/Root", "/Info", "/ID"):
    if key in trailer:
      out = BytesIO()
      trailer.raw_get(key).write_to_stream(out)
      kept += key.encode() + b" " + out.getvalue()
  previous, size = fx._previous(pdf)
  return previous, size, kept


def _source(pdf, number):
  """The body of object `number` as pyHanko writes it, in its newest revision."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.reader import PdfFileReader
  reader = PdfFileReader(BytesIO(pdf), strict=False)
  out = BytesIO()
  reader.get_object(generic.Reference(number, 0, reader)).write_to_stream(out)
  return out.getvalue()


def _root(pdf):
  from pyhanko.pdf_utils.reader import PdfFileReader
  return PdfFileReader(BytesIO(pdf), strict=False).trailer.raw_get("/Root").idnum


def update(pdf, objects, *, gap=b"", entries=None, trailer=None, extra=b"", prev=None, at=None, tail=b""):
  """`pdf` and one classic-table update writing `objects` `{number: body}`; the keywords break it on purpose."""
  previous, size, kept = _trailer(pdf)
  out = bytearray(pdf + b"\n")
  offsets = {}
  for number, body in objects.items():
    out += gap
    offsets[number] = len(out)
    out += fx._object(number, body)
  table = len(out)
  out += b"xref\n"
  listed = list(entries(offsets) if entries else offsets.items())
  for number, offset in listed:
    out += b"%d 1\n%010d 00000 n \n" % (number, offset)
  if not listed:  # a table needs a subsection: the head of the free list
    out += b"0 1\n0000000000 65535 f \n"
  head = trailer if trailer is not None else kept
  out += b"trailer\n<</Size %d%s/Prev %d%s>>\n" % (max([size, *[n + 1 for n in objects]]), head,
                                                   previous if prev is None else prev, extra)
  out += b"startxref\n%d\n%%%%EOF\n" % (table if at is None else at)
  return bytes(out) + tail


def catalog_with(pdf, entry):
  body = _source(pdf, _root(pdf))
  cut = body.rindex(b">>")
  return update(pdf, {_root(pdf): body[:cut] + b" " + entry + b" " + body[cut:]})


@needs_pyhanko
class _Case(unittest.TestCase):

  def cause(self, raw):
    """Why the tail of `raw` is not proven harmless, None when it is."""
    reader = pdf_signature._open(raw)
    end = max(pdf_signature._signed_end(sig) for sig in pdf_signature._signatures(reader))
    return pdf_signature._tail_cause(raw, end)

  def refused(self, raw, cause=None):
    """The tail of `raw` is not proven harmless: the upload is flagged (or develop's own check refuses it)."""
    try:
      found = self.cause(raw)
    except Exception as exc:  # noqa: BLE001 - a file pyHanko cannot open is never accepted as harmless
      found = type(exc).__name__
    self.assertIsNotNone(found, "not flagged")
    if cause:
      self.assertEqual(found, cause)

  def rules_keep(self, raw, signed_size):
    """The tail rules alone: pyHanko's own diff analysis refuses these bare hand-written updates earlier."""
    self.assertIsNone(pdf_signature._tail_cause(raw, signed_size))

  def rules_refuse(self, raw, signed_size, cause):
    self.assertEqual(pdf_signature._tail_cause(raw, signed_size), cause)

  def kept(self, raw, signed_size):
    """Accepted without the flag, and the document is the upload itself."""
    signers, document = verify_signed_document(validate_document("c.pdf", base64.b64encode(raw).decode()))
    self.assertEqual((document.raw, document.size_bytes, document.sha256_hex, document.changed_after_signing),
                     (raw, len(raw), hashlib.sha256(raw).hexdigest(), False))
    self.assertEqual(document.signed_part, raw[:signed_size])
    return signers


class TestAcceptedAdditions(_Case):

  def test_validation_data_timestamps_and_white_space_are_kept_byte_for_byte(self):
    signed = fx.build_signed()
    classic = fx.build_signed(fx.build_classic())
    two = fx.build_signed(signed, common_name="Bob Ionescu", field="Signature2")
    encrypted = fx.build_signed(fx.build_encrypted(), password="")
    for label, base, raw in (
        ("nothing", signed, signed),
        ("trailing newline", signed, signed + b"\r\n"),
        ("trailing white space", signed, signed + b"\x00\x0c \r\n"),
        ("DSS", signed, fx.add_validation_data(signed)),
        ("DSS over a classic table", classic, fx.add_validation_data(classic)),
        ("DSS twice and a timestamp", signed,
         fx.add_validation_data(fx.add_document_timestamp(fx.add_validation_data(signed)))),
        ("document timestamp", classic, fx.add_document_timestamp(classic)),
        ("timestamp in a field with no area", signed, fx.add_field_document_timestamp(signed)),
        ("two signatures and DSS", two, fx.add_validation_data(two))):
      with self.subTest(label):
        self.kept(raw, len(base))
    with self.subTest("encrypted"):  # no trailing byte: its MAC must reach the end of the file (pyHanko's rule)
      self.assertEqual(len(self.kept(encrypted, len(encrypted))), 1)

  def test_an_update_repeating_an_object_or_setting_a_new_modification_date_is_accepted(self):
    signed = fx.build_signed(fx.build_classic())
    info = int(_trailer(signed)[2].split(b"/Info ")[1].split()[0])
    kept, spare = _trailer(signed)[2], fx._previous(signed)[1]
    for label, raw in (
        ("information dictionary moved", update(signed, {spare: _source(signed, info)},
                                                trailer=kept.replace(b"/Info %d 0 R" % info, b"/Info %d 0 R" % spare))),
        ("identical catalog", update(signed, {_root(signed): _source(signed, _root(signed))})),
        ("another date", update(signed, {info: b"<</ModDate(D:20300101000000Z)"
                                               + _without_date(_source(signed, info)) + b">>"}))):
      with self.subTest(label):
        self.kept(raw, len(signed))


def _without_date(body):
  """The entries of an information dictionary body, `/ModDate` left out."""
  import re
  return re.sub(rb"/ModDate\s*\((\\.|[^\\)])*\)", b"", body.strip()[2:-2])


class TestForgedAdditions(_Case):

  @classmethod
  def setUpClass(cls):
    cls.signed = fx.build_signed(fx.build_classic())
    cls.root = _root(cls.signed)
    cls.size = fx._previous(cls.signed)[1]
    cls.info = int(_trailer(cls.signed)[2].split(b"/Info ")[1].split()[0])

  def test_an_object_of_the_signed_part_may_not_be_redefined(self):
    stream = fx._stream(b"", b"0 0 m 190 190 l S")
    page = _source(self.signed, 3).replace(b"200", b"400")
    for label, raw in (("page content", update(self.signed, {4: stream})),
                       ("page object", update(self.signed, {3: page})),
                       ("page tree", update(self.signed, {2: b"<</Type/Pages/Kids[]/Count 0>>"}))):
      with self.subTest(label):
        self.refused(raw, "redefined_object")

  def test_the_catalog_may_gain_only_what_validation_data_needs(self):
    new = self.size
    for label, raw in (
        ("open action", catalog_with(self.signed, b"/OpenAction<</S/JavaScript/JS(app.alert(1))>>")),
        ("names", catalog_with(self.signed, b"/Names<</EmbeddedFiles<</Names[]>>>>")),
        ("additional actions", catalog_with(self.signed, b"/AA<<>>")),
        ("metadata", catalog_with(self.signed, b"/Metadata %d 0 R" % new)),
        ("optional content", catalog_with(self.signed, b"/OCProperties<</OCGs[]/D<<>>>>")),
        ("another version", catalog_with(self.signed, b"/Version/9.9")),
        ("unknown extension", catalog_with(self.signed, b"/Extensions<</ACME<</BaseVersion/1.7/ExtensionLevel 1>>>>"))):
      with self.subTest(label):
        self.refused(raw, "catalog_changed")

  def test_the_form_may_not_change(self):
    body = _source(self.signed, self.root)
    form = int(body.split(b"/AcroForm ")[1].split()[0]) if b"/AcroForm " in body else None
    self.assertIsNotNone(form)
    source = _source(self.signed, form)
    cut = source.rindex(b">>")
    self.refused(update(self.signed, {form: source[:cut] + b"/NeedAppearances true" + source[cut:]}), "form_changed")
    field = self.size
    widget = b"<</FT/Tx/T(amount)/V(1000000)/Type/Annot/Subtype/Widget/Rect[0 0 200 20]>>"
    grown = source.replace(b"/Fields [", b"/Fields [ %d 0 R " % field)
    self.assertNotEqual(grown, source)
    self.refused(update(self.signed, {form: grown, field: widget}), "form_changed")

  def test_a_page_may_not_gain_an_annotation(self):
    note = self.size
    page = _source(self.signed, 3)
    self.assertIn(b"/Annots [", page)
    grown = page.replace(b"/Annots [", b"/Annots [ %d 0 R " % note)
    self.refused(update(self.signed, {3: grown, note: b"<</Type/Annot/Subtype/FreeText/Rect[0 0 200 200]>>"}),
                 "redefined_object")

  def test_the_information_dictionary_and_the_trailer_may_not_change(self):
    kept = _trailer(self.signed)[2]
    titled = b"<</Title(Forged)" + _without_date(_source(self.signed, self.info)) + b">>"
    without_info = kept[:kept.index(b"/Info")] + kept[kept.index(b"/ID"):]
    for label, raw, cause in (
        ("changed in place", update(self.signed, {self.info: titled}), "info_changed"),
        ("moved to a new object", update(self.signed, {self.size: titled},
                                         trailer=kept.replace(b"/Info %d 0 R" % self.info, b"/Info %d 0 R" % self.size)),
         "info_changed"),
        ("a date that is not one", update(self.signed, {self.info: b"<</ModDate(Forged)"
                                                        + _without_date(_source(self.signed, self.info)) + b">>"}),
         "info_changed"),
        ("removed", update(self.signed, {}, trailer=without_info), "trailer_changed"),
        ("another first ID", update(self.signed, {}, trailer=kept.split(b"/ID")[0] + b"/ID[<00><01>]"),
         "trailer_changed"),
        ("another root", update(self.signed, {self.size: _source(self.signed, self.root)},
                                trailer=kept.replace(b"/Root %d 0 R" % self.root, b"/Root %d 0 R" % self.size)), None),
        ("an /Encrypt entry", update(self.signed, {}, extra=b"/Encrypt %d 0 R" % self.info), None),
        ("another /Prev", update(self.signed, {}, prev=9), None)):
      with self.subTest(label):
        self.refused(raw, cause)  # no cause: pyHanko may stop on these before the accounting does

  def test_a_tail_the_library_cannot_read_is_refused(self):
    for label, raw in (("wrong startxref", update(self.signed, {}, at=9)),
                       ("an /XRefStm entry", update(self.signed, {}, extra=b"/XRefStm 9")),
                       ("repeated entry", update(self.signed, {self.size: b"<<>>"},
                                                 entries=lambda offsets: [*offsets.items(), *offsets.items()]))):
      with self.subTest(label):
        self.refused(raw)

  def test_every_byte_has_to_be_explained(self):
    spare = self.size
    content = fx._stream(b"", b"0 0 m 190 190 l S")
    plain = update(self.signed, {})
    self.kept(plain, len(self.signed))  # the base of the cases below is itself accepted
    for label, raw, cause in (
        ("comment", self.signed + b"% appended\n", "syntax"),
        ("text after the end", plain + b"appended", "syntax"),
        ("comment between objects", update(self.signed, {spare: b"<<>>"}, gap=b"%x\n"), "syntax"),
        ("unreferenced object", update(self.signed, {spare: b"<<>>"}), "unexplained_object"),
        ("unlisted object", update(self.signed, {4: content}, entries=lambda offsets: []), "unlisted_object"),
        ("object header inside a string", update(self.signed, {spare: b"(\n4 0 obj)"}), "hidden_object"),
        ("trailer inside a string", update(self.signed, {spare: b"(trailer)"}), "hidden_marker"),
        ("repeated key", update(self.signed, {spare: b"<</A 1/#41 2>>"}), "duplicate_key"),
        ("freed object", self.signed + b"\nxref\n4 1\n0000000000 00001 f \ntrailer\n<</Size %d%s/Prev %d>>\n"
         b"startxref\n%d\n%%%%EOF\n" % (spare, _trailer(self.signed)[2], _trailer(self.signed)[0], len(self.signed) + 1),
         "freed_object")):
      with self.subTest(label):
        self.refused(raw, cause)

  def test_a_number_the_signed_part_refers_to_may_not_be_filled(self):
    out, offsets = fx._base_objects()
    out = out.replace(b"/Contents 4 0 R", b"/Contents[4 0 R 20 0 R]")
    offsets = [out.index(b"%d 0 obj" % number) for number in range(1, 5)]
    table = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
    out += b"trailer\n<</Size 5/Root 1 0 R>>\n"
    signed = fx.build_signed(fx._end(out, table))
    self.assertNotIn(b"\n20 0 obj", signed)
    self.refused(update(signed, {20: fx._stream(b"", b"0 0 m 190 190 l S")}), "fills_a_reference")

  def test_validation_data_holds_only_certificates_and_revocation_answers(self):
    store, item = self.size, self.size + 1
    catalog = _source(self.signed, self.root)
    cut = catalog.rindex(b">>")
    catalog = catalog[:cut] + b"/DSS %d 0 R" % store + catalog[cut:]
    junk = fx._stream(b"", b"not a certificate")
    for label, objects, cause in (
        ("not DER", {self.root: catalog, store: b"<</Certs[%d 0 R]>>" % item, item: junk}, "validation_data"),
        ("another key", {self.root: catalog, store: b"<</Certs[]/JS(x)>>"}, "validation_data"),
        ("a signed object taken as a certificate", {self.root: catalog, store: b"<</Certs[4 0 R]>>",
                                                    4: fx._stream(b"", b"0 0 m 190 190 l S")}, "redefined_object")):
      with self.subTest(label):
        self.refused(update(self.signed, objects), cause)

  def test_an_object_stream_holds_only_what_the_cross_reference_lists(self):
    previous, size, kept = _trailer(self.signed)
    store, container, table = size, size + 1, size + 2

    def packed(listed):
      values = [b"<<>>", b"<</Type/Page>>"]
      head = b"%d 0 %d %d " % (store, size + 5, len(values[0]) + 1)
      data = zlib.compress(head + b" ".join(values))
      out = bytearray(self.signed + b"\n")
      at = len(out)
      out += fx._object(container, fx._stream(b"/Type/ObjStm/N 2/First %d/Filter/FlateDecode" % len(head), data))
      end = len(out)
      rows = {store: (2, container, 0), container: (1, at, 0), table: (1, end, 0), **listed}
      body = b"".join(bytes([kind]) + a.to_bytes(4, "big") + b.to_bytes(2, "big") for kind, a, b in rows.values())
      index = b" ".join(b"%d 1" % number for number in rows)
      out += fx._object(table, fx._stream(b"/Type/XRef/W[1 4 2]/Size %d/Index[%s]/Prev %d%s"
                                          % (size + 6, index, previous, kept), body))
      return bytes(out + b"startxref\n%d\n%%%%EOF\n" % end)

    self.refused(packed({}), "object_stream")

  def test_a_document_timestamp_must_verify_and_show_nothing(self):
    stamped = fx.add_document_timestamp(self.signed)
    for label, raw, cause in (
        ("damaged", fx.damage_last_signature(stamped), "document_timestamp"),
        ("SHA-1", fx.add_document_timestamp(self.signed, md_algorithm="sha1"), "document_timestamp"),
        ("over the page", fx.add_field_document_timestamp(self.signed, box=(0, 0, 200, 200)), "visible_field")):
      with self.subTest(label):
        self.refused(raw, cause)

  def test_an_edit_between_the_signature_and_later_validation_data_is_refused(self):
    edited = update(self.signed, {4: fx._stream(b"", b"0 0 m 190 190 l S")})
    for label, raw in (("then DSS", fx.add_validation_data(edited)),
                       ("then a timestamp", fx.add_document_timestamp(edited))):
      with self.subTest(label):
        self.refused(raw, "redefined_object")

  def test_more_updates_than_the_cap_are_refused(self):
    raw = self.signed
    for _ in range(11):
      raw = update(raw, {})
    self.refused(raw, "too_many_updates")


def before_startxref(raw, line):
  at = raw.rindex(b"startxref")
  return raw[:at] + line + raw[at:]


def with_hidden_copy(number=4, body=None):
  """A signed file whose signed bytes hold, after the listed object `number`, a second copy no cross-reference lists."""
  out, offsets = fx._base_objects()
  out += fx._object(number, body or fx._stream(b"", b"0 0 m 190 190 l S"))
  table = len(out)
  out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
  out += b"trailer\n<</Size 5/Root 1 0 R>>\n"
  return fx.build_signed(fx._end(out, table))


def hybrid_update(pdf, table_offsets=None, table_extra=b"", free=False):
  """`pdf` and an update with a cross-reference stream followed by a table saying the same."""
  previous, size, kept = _trailer(pdf)
  root = _root(pdf)
  out = bytearray(pdf + b"\n")
  offsets = {root: len(out)}
  out += fx._object(root, _source(pdf, root))
  stream, number = len(out), size
  offsets[number] = stream
  rows = b"".join(b"\x01" + at.to_bytes(4, "big") + bytes(2) for at in offsets.values())
  if free:
    rows += bytes(7)
  index = b" ".join(b"%d 1" % key for key in [*offsets, *([number + 1] if free else [])])
  head = b"/Type/XRef/W[1 4 2]/Size %d/Index[%s]/Prev %d%s" % (size + 2, index, previous, kept)
  out += fx._object(number, fx._stream(head, rows))
  table = len(out)
  listed = {**offsets, **(table_offsets or {})}
  out += b"xref\n" + b"".join(b"%d 1\n%010d 00000 n \n" % item for item in listed.items())
  if free:
    out += b"%d 1\n0000000000 00000 f \n" % (number + 1)
  out += b"trailer\n<</Size %d%s/Prev %d/XRefStm %d%s>>\n" % (size + 2, kept, previous, stream, table_extra)
  return bytes(out + b"startxref\n%d\n%%%%EOF\n" % table)


class TestWriterAllowances(_Case):

  @classmethod
  def setUpClass(cls):
    cls.signed = fx.build_signed(fx.build_classic())
    cls.spare = fx._previous(cls.signed)[1]

  def test_one_version_comment_of_the_writer_may_precede_startxref(self):
    plain = update(self.signed, {})
    for line in (b"%iText-Core-9.1.0\n", b"%iText-7.2.1-SNAPSHOT\r\n", b"%2a1f0-9bc3d-00000-abcde-8.0.4\n"):
      with self.subTest(line):
        self.kept(before_startxref(plain, line), len(self.signed))
    for label, line in (("free text", b"% approved by the client\n"), ("a keyword", b"%iText-startxref\n"),
                        ("an object", b"%iText-9.1.0 4 0 obj\n"), ("two lines", b"%iText-9.1.0\n%iText-9.1.0\n")):
      with self.subTest(label):
        self.refused(before_startxref(plain, line), "startxref")

  def test_an_update_may_append_one_writer_line_to_the_producer(self):
    signed = fx.build_signed(fx.add_info(fx.build_classic(), {"Producer": "Acme 1.0"}))
    info = int(_trailer(signed)[2].split(b"/Info ")[1].split()[0])
    body = _source(signed, info).strip()[2:-2]
    line = b"; modified using iText\\256 Core 8.0.4 \\(AGPL version\\) \\2512000-2024 Apryse Group NV"
    held = re.search(rb"/Producer \(((?:\\.|[^\\)])*)\)", body)
    self.assertIsNotNone(held)

    def producer(value):
      return update(signed, {info: b"<<" + body.replace(b"(" + held.group(1) + b")", value) + b">>"})

    was = held.group(1)
    # PDFDocEncoding writes the registered sign as \256 and the copyright sign as \251
    self.kept(producer(b"(" + was + line + b")"), len(signed))
    for label, value in (("free text", b"(" + was + b"; approved by the client)"),
                         ("a licensee", b"(" + was + line.replace(b"AGPL version", b"APPROVED BY THE CLIENT") + b")"),
                         ("another start", b"(Beta 2.0" + line + b")"), ("two lines", b"(" + was + line + line + b")")):
      with self.subTest(label):
        self.refused(producer(value), "info_changed")

  def test_leftover_objects_that_draw_nothing_may_come_along(self):
    spare = self.spare
    widget = b"<</Type/Annot/Subtype/Widget/Rect[0 0 0 0]>>"
    for label, body in (("empty font", b"<</Type/Font>>"), ("widget with no area", widget),
                        ("destination", b"[3 0 R/XYZ 0 200 0]")):
      with self.subTest(label):
        self.kept(update(self.signed, {spare: body}), len(self.signed))
    for label, body, cause in (
        ("a font with more", b"<</Type/Font/Subtype/Type1>>", "unexplained_object"),
        ("a widget with a value", widget[:-2] + b"/V(1000000)>>", "form_field"),
        ("a destination to no page", b"[1 0 R/XYZ 0 200 0]", "unexplained_object"),
        ("a number", b"17", "unexplained_object")):
      with self.subTest(label):
        self.refused(update(self.signed, {spare: body}), cause)
    with self.subTest("written again by a later update"):
      once = update(self.signed, {spare: b"<</Type/Font>>"})
      self.refused(update(once, {spare: b"<</Type/Font>>"}), "one_role")

  def test_a_stream_length_may_be_a_new_integer_object(self):
    signed, packet, rewrite = _with_metadata()
    number = fx._previous(signed)[1]
    length = b"%d" % len(packet)

    def indirect(extra_objects, reference=None):
      body = b"<</Type/Metadata/Subtype/XML/Length %s>>\nstream\n" % (reference or b"%d 0 R" % number)
      return update(signed, {rewrite: body + packet + b"\nendstream", **extra_objects})

    self.rules_keep(indirect({number: length}), len(signed))
    for label, raw, cause in (
        ("another value", indirect({number: b"%d" % (len(packet) - 1)}), "stream_length"),
        ("not a plain integer", indirect({number: b"[%s]" % length}), "stream_length"),
        ("not in this update", indirect({}), "stream_length"),
        ("written again later", update(indirect({number: length}), {number: length}), "one_role")):
      with self.subTest(label):
        self.rules_refuse(raw, len(signed), cause)

  def test_the_metadata_may_be_written_again_with_new_dates(self):
    from pyhanko.pdf_utils.reader import PdfFileReader
    signed, _, _ = _with_metadata()
    reader = PdfFileReader(BytesIO(signed), strict=False)
    number = reader.root.raw_get("/Metadata").idnum
    packet = reader.root["/Metadata"].data  # pyHanko 0.38 writes its own packet when it signs

    def rewritten(data):
      return update(signed, {number: fx._stream(b"/Type/Metadata/Subtype/XML", data)})

    self.kept(rewritten(packet), len(signed))
    self.refused(rewritten(packet.replace(b"</rdf:RDF>", b"<rdf:Description rdf:about=''/></rdf:RDF>")), "metadata")

  def test_only_the_write_dates_of_a_metadata_packet_may_change(self):
    from extensions.business.cybersec.red_mesh.services import pdf_tail
    dated = _XMP.replace(b"2020-01-01T00:00:00Z", b"2030-01-01T00:00:00Z")
    pdf_tail._only_dated(_XMP, dated, None)
    for label, data in (
        ("another title", dated.replace(b"Contract", b"Forgery!")),
        ("a date that is not one", _XMP.replace(b"2020-01-01T00:00:00Z", b"approved")),
        ("a processing instruction", dated.replace(b"<x:xmpmeta", b"<?note Approved?><x:xmpmeta")),
        ("a comment", dated.replace(b"<x:xmpmeta", b"<!--Approved--><x:xmpmeta")),
        ("another namespace", dated.replace(b"<x:xmpmeta", b"<x:xmpmeta xmlns:acme='urn:approved'")),
        ("free text as the toolkit", dated.replace(b"<x:xmpmeta", b"<x:xmpmeta x:xmptk='Adobe XMP Core 5.6 approved'")),
        ("UTF-16", dated.decode().encode("utf-16"))):
      with self.subTest(label), self.assertRaises((pdf_tail.TailRefused, UnicodeDecodeError)):
        pdf_tail._only_dated(_XMP, data, None)

  def test_a_new_timestamp_field_may_carry_empty_resources(self):
    from pyhanko.pdf_utils import generic
    empty = generic.DictionaryObject()
    self.kept(fx.add_field_document_timestamp(self.signed, entries={"/DR": empty, "/MK": empty}), len(self.signed))
    caption = generic.DictionaryObject({generic.NameObject("/CA"): generic.TextStringObject("Approved")})
    self.refused(fx.add_field_document_timestamp(self.signed, entries={"/MK": caption}), "form_field")

  def test_a_form_may_gain_the_default_text_resources(self):
    helv = b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>"

    def defaults(signed, appearance=b"(/Helv 0 Tf 0 g )", font=helv):
      number = int(_source(signed, _root(signed)).split(b"/AcroForm ")[1].split()[0])
      spare = fx._previous(signed)[1]
      body = _source(signed, number)
      cut = body.rindex(b">>")
      added = b"/DA" + appearance + b"/DR<</Font<</Helv %d 0 R>>>>" % spare
      return update(signed, {number: body[:cut] + added + body[cut:], spare: font})

    self.rules_keep(defaults(self.signed), len(self.signed))
    for label, raw in (("another appearance", defaults(self.signed, b"(/Helv 40 Tf 1 0 0 rg )")),
                       ("another font", defaults(self.signed, font=helv.replace(b"Helvetica", b"Wingdings")))):
      with self.subTest(label):
        self.rules_refuse(raw, len(self.signed), "form_changed")

    def unlisted_widget(writer):
      from pyhanko.pdf_utils import generic
      note = writer.add_object(generic.DictionaryObject({
        generic.NameObject("/Type"): generic.NameObject("/Annot"), generic.NameObject("/Subtype"): generic.NameObject("/Widget"),
        generic.NameObject("/FT"): generic.NameObject("/Tx"), generic.NameObject("/V"): generic.TextStringObject("1000000"),
        generic.NameObject("/Rect"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 200, 20)])}))
      page = writer.root["/Pages"]["/Kids"].raw_get(0)
      page.get_object()[generic.NameObject("/Annots")] = generic.ArrayObject([note])
      writer.mark_update(page)

    with self.subTest("a text widget the form does not list"):
      signed = fx.build_signed(fx.build_classic(), change=unlisted_widget)
      self.rules_refuse(defaults(signed), len(signed), "form_changed")

  def test_a_table_may_repeat_a_cross_reference_stream(self):
    self.kept(hybrid_update(self.signed), len(self.signed))
    root = _root(self.signed)
    for label, raw in (("another place", hybrid_update(self.signed, table_offsets={root: self.signed.index(b"3 0 obj")})),
                       ("another entry", hybrid_update(self.signed, table_offsets={4: 9})),
                       ("a free entry", hybrid_update(self.signed, free=True)),
                       ("another trailer", hybrid_update(self.signed, table_extra=b"/DocChecksum/AA"))):
      with self.subTest(label):
        self.rules_refuse(raw, len(self.signed), "hybrid")

  def test_the_trailer_may_repeat_only_what_the_newest_signed_trailer_holds(self):
    signed = _with_checksum()
    self.kept(update(signed, {}, extra=b"/DocChecksum/AAAA"), len(signed))
    for label, raw in (("another value", update(signed, {}, extra=b"/DocChecksum/BBBB")),
                       ("a key it lacks", update(signed, {}, extra=b"/AdditionalStreams[]")),
                       ("only an older trailer has it", update(self.signed, {}, extra=b"/DocChecksum/AAAA"))):
      with self.subTest(label):
        self.refused(raw, "trailer_changed")

  def test_an_early_offset_is_refused(self):
    plain = update(self.signed, {})
    table = plain.rindex(b"xref\n", 0, plain.rindex(b"startxref"))
    self.refused(update(self.signed, {}, at=table - 1), None)
    self.refused(update(self.signed, {self.spare: b"<</Type/Font>>"},
                        entries=lambda offsets: [(n, at - 1) for n, at in offsets.items()]), "xref_mismatch")


class TestHiddenAtSigning(_Case):

  def test_a_second_copy_in_the_signed_bytes_refuses_every_tail(self):
    hidden = with_hidden_copy()
    self.kept(hidden, len(hidden))  # nothing appended: nothing can bring the copy out
    for label, tail in (("white space", hidden + b"\n"), ("validation data", fx.add_validation_data(hidden)),
                        ("timestamp", fx.add_document_timestamp(hidden)),
                        ("writer comment", before_startxref(update(hidden, {}), b"%iText-9.1.0\n"))):
      with self.subTest(label):
        if label == "white space":
          self.kept(tail, len(hidden))  # blank: the file reads as signed
        else:
          self.refused(tail, "unlisted_copy")

  def test_a_header_split_by_comments_counts_as_a_copy(self):
    out, offsets = fx._base_objects()
    out += b"4 %\n0 %\nobj\n<<>>\nendobj\n"
    table = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
    out += b"trailer\n<</Size 5/Root 1 0 R>>\n"
    self.refused(update(fx.build_signed(fx._end(out, table)), {}), "unlisted_copy")

  def test_a_repeated_key_in_the_signed_part_refuses_a_tail(self):
    out, offsets = fx._base_objects()
    out = out.replace(b"/Contents 4 0 R", b"/Contents 20 0 R/Contents 4 0 R")
    offsets = [out.index(b"%d 0 obj" % number) for number in range(1, 5)]
    table = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
    out += b"trailer\n<</Size 5/Root 1 0 R>>\n"
    signed = fx.build_signed(fx._end(out, table))
    self.refused(update(signed, {}), "duplicate_key")

  def test_the_size_of_the_signed_part_holds(self):
    signed = fx.build_signed(fx.build_classic())
    previous, size, kept = _trailer(signed)
    lowered = update(signed, {}).replace(b"<</Size %d" % size, b"<</Size %d" % (size - 1))
    self.refused(lowered, "size_lowered")
    out, offsets = fx._base_objects()
    offsets.append(len(out))
    out += fx._object(30, b"<<>>")
    table = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets[:4])
    out += b"30 1\n%010d 00000 n \ntrailer\n<</Size 5/Root 1 0 R>>\n" % offsets[4]
    self.refused(update(fx.build_signed(fx._end(out, table)), {}), "signed_size")

  def test_a_reference_split_by_comments_is_not_read_past(self):
    out, offsets = fx._base_objects()
    offsets.append(len(out))
    out += fx._object(5, b"[20 %\n0 %\nR]")
    table = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
    out += b"trailer\n<</Size 30/Root 1 0 R>>\n"
    signed = fx.build_signed(fx._end(out, table))
    self.refused(update(signed, {20: fx._stream(b"", b"0 0 m 190 190 l S")}), "signed_syntax")

  def test_a_signature_value_is_never_written_again(self):
    signed = fx.build_signed(fx.build_classic())
    at = signed.rindex(b" 0 obj", 0, signed.index(b"/ByteRange"))
    number = int(signed[:at].split()[-1])
    body = signed[signed.index(b"%d 0 obj" % number):]
    body = body[body.index(b"<<"):body.index(b"endobj")].strip()
    self.rules_refuse(update(signed, {number: body}), len(signed), "redefined_object")

  def test_a_timestamp_carries_no_free_text(self):
    from extensions.business.cybersec.red_mesh.services import pdf_tail
    change = object.__new__(pdf_tail._Change)
    change.lengths, change.changed, change.new, change.used, change.encrypted = {}, {}, {}, set(), False
    base = {"/Type": pdf_tail.Name("/DocTimeStamp"), "/Filter": pdf_tail.Name("/Adobe.PPKLite"),
            "/SubFilter": "/ETSI.RFC3161", "/ByteRange": [0, 1, 2, 3], "/Contents": b"00"}
    def check(value):
      change.new, change.use = {7: None}, lambda ref: value
      change._timestamp(pdf_tail.Ref(7, 0))

    check({**base, "/Prop_Build": {"/App": {"/Name": pdf_tail.Name("/Acrobat"), "/R": 1}}})
    for extra in ({"/Reason": b"Approved"}, {"/Name": b"The Client"}, {"/Location": b"x"}, {"/ContactInfo": b"x"},
                  {"/M": b"Approved"}, {"/Prop_Build": {"/App": {"/Name": b"approved, pay now!"}}},
                  {"/Prop_Build": {"/Note": {}}}):
      with self.subTest(extra), self.assertRaises(pdf_tail.TailRefused):
        check({**base, **extra})

  def test_a_tail_check_that_cannot_finish_flags_and_never_refuses(self):
    from subprocess import TimeoutExpired
    from unittest.mock import patch
    from extensions.business.cybersec.red_mesh import report_identify
    raw = fx.add_validation_data(fx.build_signed(fx.build_classic()))
    real = report_identify.run_child
    for label, failure in (("timeout", TimeoutExpired("child", 1)), ("no process", OSError()), ("no verdict", {})):
      def child(script, data, timeout, *args):
        if not args:
          return real(script, data, timeout)
        if isinstance(failure, Exception):
          raise failure
        return failure

      with self.subTest(label), patch.object(report_identify, "run_child", child), \
           self.assertLogs(pdf_signature.__name__, "WARNING"):
        _, document = verify_signed_document(validate_document("c.pdf", base64.b64encode(raw).decode()))
        self.assertEqual((document.raw, document.changed_after_signing), (raw, True))


_XMP = (b"<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?><x:xmpmeta xmlns:x='adobe:ns:meta/'>"
        b"<rdf:RDF xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#'>"
        b"<rdf:Description rdf:about='' xmlns:xmp='http://ns.adobe.com/xap/1.0/' xmlns:dc='http://purl.org/dc/elements/1.1/'>"
        b"<xmp:ModifyDate>2020-01-01T00:00:00Z</xmp:ModifyDate><dc:format>Contract</dc:format>"
        b"</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end='w'?>")


def _with_metadata():
  """`(signed, packet, object number)`: a signed file whose catalog leads to the XMP packet."""
  holder = {}

  def change(writer):
    from pyhanko.pdf_utils import generic
    stream = generic.StreamObject(stream_data=_XMP, dict_data={
      generic.NameObject("/Type"): generic.NameObject("/Metadata"), generic.NameObject("/Subtype"): generic.NameObject("/XML")})
    holder["ref"] = writer.add_object(stream)
    writer.root[generic.NameObject("/Metadata")] = holder["ref"]
    writer.update_root()

  signed = fx.build_signed(fx.build_classic(), change=change)
  return signed, _XMP, holder["ref"].idnum


def _with_checksum():
  """A signed file whose signed trailer holds `/DocChecksum`."""
  def change(writer):
    from pyhanko.pdf_utils import generic
    writer.trailer[generic.NameObject("/DocChecksum")] = generic.NameObject("/AAAA")

  return fx.build_signed(fx.build_classic(), change=change)


@needs_pyhanko
class TestSignedPart(unittest.TestCase):

  def test_only_the_signed_bytes_speak_for_a_signed_file(self):
    signed = fx.build_signed(fx.build_classic())
    plain = fx.build_classic()
    for label, raw, expected in (("signed", signed, signed), ("with validation data", fx.add_validation_data(signed), signed),
                                 ("unsigned", plain, plain), ("appended text", signed + b"% approved\n", signed),
                                 ("broken signature", fx.damage_last_signature(signed), None)):
      with self.subTest(label):
        if expected is None:
          self.assertIsNone(pdf_signature.signed_part(raw))
        else:
          self.assertEqual(pdf_signature.signed_part(raw), expected)

  def test_the_content_check_reads_the_signed_part(self):
    from types import SimpleNamespace
    from unittest.mock import patch
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh import pentester_api_01 as api
    signed = fx.build_signed(fx.build_classic())
    raw = fx.add_validation_data(signed)
    plugin = api.PentesterApi01Plugin
    with patch.object(plugin, "_document_bytes", return_value=raw), \
         patch.object(api.document_content_check, "run_check", return_value={}) as run_check:
      owner = SimpleNamespace(_call_tenant_administration=lambda *args, **kwargs: None)
      plugin._run_content_check(owner, {}, "tenant", "owner", {"ref": "r", "sha256": "s", "kind": "third_party_consent",
                                                              "baseline": None}, [])
    self.assertEqual(run_check.call_args[0][0], signed)


@needs_pyhanko
class TestLabelledRecords(unittest.TestCase):

  def test_the_label_follows_the_file_into_references_rows_and_views(self):
    from extensions.business.cybersec.red_mesh.services.engagement_documents import (resolve_engagement_document,
                                                                                    store_engagement_document)
    from extensions.business.cybersec.red_mesh.services.tenant_contract import resolve_contract, store_contract
    from extensions.business.cybersec.red_mesh.tenancy import administration, engagements, supporting_documents
    stored = {}

    class Documents:
      name = "r1fs"

      def put(self, envelope):
        ref = f"cid-{len(stored)}"
        stored[ref] = envelope
        return ref

      def get(self, ref):
        return stored.get(ref)

    documents, signed = Documents(), fx.build_signed(fx.build_classic())
    for label, raw, expected in (("clean", signed, {}), ("appended", signed + b"% approved\n",
                                                          {"changed_after_signing": True})):
      with self.subTest(label):
        content = base64.b64encode(raw).decode()
        ref = store_contract(documents, filename="c.pdf", content_b64=content, uploaded_by="a")
        self.assertEqual(stored[ref["ref"]]["changed_after_signing"], bool(expected))
        self.assertEqual(engagements.signed_flag(ref), expected)
        self.assertEqual(resolve_contract(documents, ref["ref"]), ref)
        self.assertTrue(administration._valid_contract(ref))
        added = store_engagement_document(documents, filename="c.pdf", content_b64=content, tenant_id="t",
                                          uploaded_by="a", kind="agreement", title="T", comment="")
        held = resolve_engagement_document(documents, added["ref"], tenant_id="t", uploaded_by="a")
        self.assertEqual(engagements.signed_flag(held), expected)
        self.assertTrue(engagements.valid_doc_ref(held, labels=True))
        row = supporting_documents.new_row("t", "o", "sd_1", {**held, "kind": "other"})
        self.assertEqual(engagements.signed_flag(row), expected)
        self.assertEqual(engagements.signed_flag(supporting_documents.doc_ref(row)), expected)
        self.assertEqual(engagements.signed_flag(supporting_documents.dto(row, True, True)), expected)
