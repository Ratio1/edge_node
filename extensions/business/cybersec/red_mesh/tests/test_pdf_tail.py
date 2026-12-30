"""RM-410: a signed PDF is stored as uploaded, so every byte after its last signature has to be explained."""
import base64
import hashlib
import importlib.util
import unittest
import zlib
from io import BytesIO

from extensions.business.cybersec.red_mesh.services import pdf_signature
from extensions.business.cybersec.red_mesh.services.authorization_upload import validate_document
from extensions.business.cybersec.red_mesh.services.pdf_signature import (
  SignatureRefused, verify_signed_document, verify_signed_pdf)

from . import signed_pdf_fixture as fx

needs_pyhanko = unittest.skipUnless(importlib.util.find_spec("pyhanko"), "pyHanko is not installed")
REFUSED = (400, "document_changed_after_signing")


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

  def refused(self, raw, cause=None):
    with self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
      try:
        verify_signed_pdf(raw)
      except SignatureRefused as exc:
        self.assertEqual((exc.status_code, exc.error), REFUSED, exc.cause)
      else:
        self.fail("accepted")
    if cause:
      self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: " + cause)

  def kept(self, raw, signed_size):
    """Accepted, and the document is the upload itself."""
    signers, document = verify_signed_document(validate_document("c.pdf", base64.b64encode(raw).decode()))
    self.assertEqual((document.raw, document.size_bytes, document.sha256_hex),
                     (raw, len(raw), hashlib.sha256(raw).hexdigest()))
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
        if cause is None:  # pyHanko may stop on these before the accounting does
          with self.assertRaises(SignatureRefused):
            verify_signed_pdf(raw)
        else:
          self.refused(raw, cause)

  def test_a_tail_the_library_cannot_read_is_refused(self):
    for label, raw in (("wrong startxref", update(self.signed, {}, at=9)),
                       ("an /XRefStm entry", update(self.signed, {}, extra=b"/XRefStm 9")),
                       ("repeated entry", update(self.signed, {self.size: b"<<>>"},
                                                 entries=lambda offsets: [*offsets.items(), *offsets.items()]))):
      with self.subTest(label), self.assertRaises(SignatureRefused):
        verify_signed_pdf(raw)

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
