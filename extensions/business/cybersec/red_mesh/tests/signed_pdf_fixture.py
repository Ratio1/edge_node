"""RM-338 test support: real PDFs signed with a throwaway self-signed certificate (needs pyHanko).

`SIGNED_PDF` is the committed `fixtures/signed_contract.pdf`, signed once so the suite reads plain
bytes; `build_*` make the tampered and re-signed variants a test needs. Run this file to rebuild
the committed fixture.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from io import BytesIO
import re
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "signed_contract.pdf"


def _asn1(cert):
  from asn1crypto import x509 as asn1_x509
  from cryptography.hazmat.primitives import serialization
  return asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


@lru_cache(maxsize=None)
def _key(kind):
  from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
  if kind == "ecdsa":
    return ec.generate_private_key(ec.SECP256R1())
  if kind == "ed25519":
    return ed25519.Ed25519PrivateKey.generate()
  return rsa.generate_private_key(65537, 2048)


def _certificate(key, common_name, issuer_key=None, days=(-1, 3650), extensions=()):
  """Self-signed, or issued by the throwaway "Test CA" when `issuer_key` is given."""
  from cryptography import x509
  from cryptography.hazmat.primitives import hashes
  from cryptography.x509.oid import NameOID
  subject = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                                  x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Holdings SRL")])
  name = subject(common_name)
  issuer = subject("Test CA") if issuer_key else name
  signing_key = issuer_key or key
  algorithm = None if type(signing_key).__name__ == "Ed25519PrivateKey" else hashes.SHA256()
  now = datetime.now(timezone.utc)
  builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now + timedelta(days=days[0]))
             .not_valid_after(now + timedelta(days=days[1])))
  for extension in extensions:
    builder = builder.add_extension(extension, True)
  return builder.sign(signing_key, algorithm)


def _private(key):
  from asn1crypto import keys
  from cryptography.hazmat.primitives import serialization
  return keys.PrivateKeyInfo.load(key.private_bytes(
    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def _signer(common_name, kind="rsa", ca=False, days=(-1, 3650), **options):
  from pyhanko.sign import signers
  from pyhanko_certvalidator.registry import SimpleCertificateStore
  key = _key(kind) if kind != "rsa" else _fresh_rsa()
  cert = _certificate(key, common_name, issuer_key=_key("ca") if ca else None, days=days)
  return signers.SimpleSigner(signing_cert=_asn1(cert), signing_key=_private(key),
                              cert_registry=SimpleCertificateStore(), **options)


def _fresh_rsa():
  from cryptography.hazmat.primitives.asymmetric import rsa
  return rsa.generate_private_key(65537, 2048)


def timestamper(**options):
  from cryptography import x509
  from cryptography.x509.oid import ExtendedKeyUsageOID
  from pyhanko.sign import timestamps
  key = _key("tsa")
  cert = _certificate(key, "Test TSA", issuer_key=_key("ca"),
                      extensions=[x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING])])
  return timestamps.DummyTimeStamper(tsa_cert=_asn1(cert), tsa_key=_private(key), **options)


def sha1_mechanism_signer():
  """A signer that signs with SHA-1-with-RSA whatever digest the document uses, which pyHanko's own signer refuses."""
  from asn1crypto import algos
  signer = _signer("Ana Pop", signature_mechanism=algos.SignedDigestAlgorithm({"algorithm": "sha1_rsa"}))

  class Mismatched(type(signer)):
    def _check_digest_algorithm(self, digest_algorithm):
      pass

    async def async_sign_raw(self, data, digest_algorithm, dry_run=False):
      return await super().async_sign_raw(data, "sha1", dry_run)

  signer.__class__ = Mismatched
  return signer


def build_unsigned(label=""):
  """A one-page PDF; `label` goes in its title, so each label gives different bytes (and sha256)."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.writer import PdfFileWriter
  writer = PdfFileWriter()
  writer.insert_page(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/Page"),
    generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 200, 200)]),
    generic.NameObject("/Resources"): generic.DictionaryObject()}))
  if label:
    writer.set_info(generic.DictionaryObject({generic.NameObject("/Title"): generic.TextStringObject(label)}))
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def build_signed(pdf=None, common_name="Ana Pop", field="Signature1", signer=None, timestamp=None, change=None,
                 password=None, **metadata):
  """`pdf` signed once more by `signer` (a fresh self-signed one by default; an incremental revision).
  `change(writer)` edits the document in the same revision; `password` opens an encrypted `pdf`.
  `metadata` goes to pyHanko's signature metadata (subfilter, md_algorithm, certify, ...)."""
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  from pyhanko.sign import fields, signers
  writer = IncrementalPdfFileWriter(BytesIO(pdf if pdf is not None else build_unsigned()), strict=False)
  if password is not None:
    writer.encrypt(password)
  if change is not None:
    change(writer)
  fields.append_signature_field(writer, fields.SigFieldSpec(field))
  return signers.sign_pdf(writer, signers.PdfSignatureMetadata(field_name=field, **metadata),
                          signer=signer or _signer(common_name), timestamper=timestamp).getvalue()


def build_signed_form():
  """A signed PDF holding one empty text field."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.writer import PdfFileWriter
  writer = PdfFileWriter()
  field = writer.add_object(generic.DictionaryObject({
    generic.NameObject("/FT"): generic.NameObject("/Tx"), generic.NameObject("/T"): generic.TextStringObject("amount")}))
  writer.insert_page(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/Page"),
    generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 200, 200)]),
    generic.NameObject("/Resources"): generic.DictionaryObject()}))
  writer.root[generic.NameObject("/AcroForm")] = generic.DictionaryObject({
    generic.NameObject("/Fields"): generic.ArrayObject([field])})
  out = BytesIO()
  writer.write(out)
  return build_signed(out.getvalue())


def fill_form(signed):
  """An update after the signature that only fills the field of `build_signed_form`."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  writer = IncrementalPdfFileWriter(BytesIO(signed), strict=False)
  for reference in writer.root["/AcroForm"]["/Fields"]:
    field = reference.get_object()
    if field.get("/T") == "amount":
      field[generic.NameObject("/V")] = generic.TextStringObject("1000000")
      writer.update_container(field)
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def add_validation_data(signed):
  """`signed` plus a `/DSS` update, as signing services append it for long-term validation."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  from pyhanko.sign.validation.dss import DocumentSecurityStore
  signature = list(PdfFileReader(BytesIO(signed), strict=False).embedded_signatures)[-1]
  out = BytesIO(signed)
  DocumentSecurityStore.add_dss(out, bytes(signature.pkcs7_content), certs=[signature.signer_cert], force_write=True)
  return out.getvalue()


def add_document_timestamp(pdf, md_algorithm="sha256"):
  """A document timestamp whose message imprint uses `md_algorithm`; its own CMS uses SHA-256."""
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  from pyhanko.sign import signers
  from pyhanko_certvalidator import ValidationContext
  out = BytesIO()
  signers.PdfTimeStamper(timestamper(override_md="sha256")).timestamp_pdf(
    IncrementalPdfFileWriter(BytesIO(pdf), strict=False), md_algorithm,
    ValidationContext(trust_roots=[_asn1(_certificate(_key("ca"), "Test CA"))], allow_fetching=False), output=out)
  return out.getvalue()


def build_encrypted(password=""):
  """`build_unsigned` encrypted: `password` opens it, another one lifts the editing limits."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  from pyhanko.pdf_utils.writer import copy_into_new_writer
  writer = copy_into_new_writer(PdfFileReader(BytesIO(build_unsigned())))
  writer.encrypt("owner", user_pass=password)
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def add_encryption_entry(signed, number=None):
  """An unsigned update whose trailer names an `/Encrypt` dictionary (empty password) written as object `number`, a new
  one by default, and names it as `/Info` too, which pyHanko approves unread. A file already encrypted gets a copy of its own dictionary; a plain one gets a new one that leaves
  strings readable and runs every stream through RC4, so the signed page decodes differently."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.crypt import StandardSecurityHandler
  from pyhanko.pdf_utils.reader import PdfFileReader
  reader = PdfFileReader(BytesIO(signed), strict=False)
  previous, size = _previous(signed)
  if reader.encrypted:
    reader.decrypt("")
    entries = reader.trailer["/Encrypt"]
    document_id = reader.trailer["/ID"][0]
  else:
    document_id = generic.ByteStringObject(b"0123456789abcdef")
    entries = StandardSecurityHandler.build_from_pw("owner", "").as_pdf_object()
    entries[generic.NameObject("/StrF")] = generic.NameObject("/Identity")
  body, identifier = BytesIO(), BytesIO()
  entries.write_to_stream(body)
  document_id.write_to_stream(identifier)
  number = number or size
  out = bytearray(signed + b"\n")
  at = len(out)
  out += _object(number, body.getvalue())
  table = len(out)
  out += b"xref\n%d 1\n%010d 00000 n \n" % (number, at)
  root = reader.trailer.raw_get("/Root").reference.idnum
  out += b"trailer\n<</Size %d/Root %d 0 R/Prev %d/Info %d 0 R/Encrypt %d 0 R/ID[%s %s]>>\n" % (
    max(size, number + 1), root, previous, number, number, identifier.getvalue(), identifier.getvalue())
  return _end(out, table)


def encryption_number(pdf):
  """The object number the last `/Encrypt` entry of `pdf` points to."""
  return int(re.findall(rb"/Encrypt (\d+) 0 R", pdf)[-1])


def build_certificate_encrypted():
  """An unsigned PDF encrypted for one certificate, not with a password."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  from pyhanko.pdf_utils.writer import copy_into_new_writer
  writer = copy_into_new_writer(PdfFileReader(BytesIO(build_unsigned())))
  from cryptography import x509
  usage = x509.KeyUsage(False, False, True, False, False, False, False, False, False)  # key encipherment
  writer.encrypt_pubkey([_asn1(_certificate(_fresh_rsa(), "Recipient", extensions=[usage]))])
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def add_field_document_timestamp(pdf, box=(0, 0, 0, 0), entries=None):
  """A document timestamp in a new field with an appearance, as long-term validation tools append it; `box` is the
  field's place on the page, no area by default. `entries` `{key: value}` are added to the field."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  from pyhanko.sign import fields, signers
  from pyhanko_certvalidator import ValidationContext
  writer = IncrementalPdfFileWriter(BytesIO(pdf), strict=False)
  fields.append_signature_field(writer, fields.SigFieldSpec("Stamp", box=box))
  field = writer.root["/AcroForm"]["/Fields"][-1].get_object()
  form = generic.StreamObject(stream_data=b"", dict_data={
    generic.NameObject("/Type"): generic.NameObject("/XObject"), generic.NameObject("/Subtype"): generic.NameObject("/Form"),
    generic.NameObject("/BBox"): generic.ArrayObject([generic.NumberObject(value) for value in box])})
  field[generic.NameObject("/AP")] = generic.DictionaryObject({generic.NameObject("/N"): writer.add_object(form)})
  for key, value in (entries or {}).items():
    field[generic.NameObject(key)] = value
  out = BytesIO()
  signers.PdfTimeStamper(timestamper(), field_name="Stamp").timestamp_pdf(
    writer, "sha256", ValidationContext(trust_roots=[_asn1(_certificate(_key("ca"), "Test CA"))], allow_fetching=False),
    output=out)
  return out.getvalue()


def add_page_tree_key(key="/ITXT", value=None):
  """A `change` for `build_signed`: `key` in the root of the page tree, iText's version string by default."""
  from pyhanko.pdf_utils import generic

  def change(writer):
    pages = writer.root["/Pages"]
    pages[generic.NameObject(key)] = generic.TextStringObject("2.1.7") if value is None else value
    writer.mark_update(writer.root.raw_get("/Pages"))

  return change


def add_unverifiable_signature(pdf, subfilter, kind="Sig"):
  """A filled signature field whose contents nothing could verify, in any `subfilter`."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  writer = IncrementalPdfFileWriter(BytesIO(pdf), strict=False)
  value = writer.add_object(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/" + kind),
    generic.NameObject("/Filter"): generic.NameObject("/Adobe.PPKLite"),
    generic.NameObject("/SubFilter"): generic.NameObject("/" + subfilter),
    generic.NameObject("/ByteRange"): generic.ArrayObject([generic.NumberObject(0)] * 4),
    generic.NameObject("/Contents"): generic.ByteStringObject(b"not a signature")}))
  field = writer.add_object(generic.DictionaryObject({
    generic.NameObject("/FT"): generic.NameObject("/Sig"), generic.NameObject("/T"): generic.TextStringObject("Old"),
    generic.NameObject("/V"): value}))
  writer.root[generic.NameObject("/AcroForm")] = generic.DictionaryObject({
    generic.NameObject("/Fields"): generic.ArrayObject([field])})
  writer.update_root()
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def damage_last_signature(pdf):
  """One hex digit changed near the end of the last signature's DER, outside every signed range."""
  start = pdf.rindex(b"/Contents <") + len(b"/Contents <")
  at = start + 2 * (4 + int(pdf[start + 4:start + 8], 16)) - 10
  return pdf[:at] + (b"0" if pdf[at:at + 1] != b"0" else b"1") + pdf[at + 1:]


def _object(number, body):
  return b"%d 0 obj\n" % number + body + b"\nendobj\n"


def _stream(head, data):
  return b"<<%s/Length %d>>\nstream\n" % (head, len(data)) + data + b"\nendstream"


def _base_objects():
  """A hand-written one-page PDF up to its cross-reference data: `(bytes, offsets)`; page content is object 4."""
  bodies = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 4 0 R>>", _stream(b"", b"0 0 m 10 10 l S")]
  out, offsets = bytearray(b"%PDF-1.7\n"), []
  for number, body in enumerate(bodies, 1):
    offsets.append(len(out))
    out += _object(number, body)
  return out, offsets


def _end(out, table):
  return bytes(out + b"startxref\n%d\n%%%%EOF\n" % table)


def build_classic():
  """`_base_objects` with a cross-reference table."""
  out, offsets = _base_objects()
  table = len(out)
  out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
  out += b"trailer\n<</Size 5/Root 1 0 R>>\n"
  return _end(out, table)


def build_generation_deviation():
  """`_base_objects` with a cross-reference stream giving free object 0 the generation 4294967295, a deviation one
  signing service writes: strict parsers stop on it."""
  out, offsets = _base_objects()
  table = len(out)
  entries = [(0, 0, 0xFFFFFFFF)] + [(1, at, 0) for at in offsets + [table]]
  data = b"".join(bytes([kind]) + at.to_bytes(4, "big") + gen.to_bytes(4, "big") for kind, at, gen in entries)
  out += _object(5, _stream(b"/Type/XRef/Size 6/W[1 4 4]/Root 1 0 R", data))
  return _end(out, table)


def _previous(pdf):
  return int(pdf.rsplit(b"startxref", 1)[1].split()[0]), int(re.findall(rb"/Size (\d+)", pdf)[-1])


def _xref_stream(number, entries):
  """A cross-reference stream object; `entries` maps object numbers to offsets."""
  index = b" ".join(b"%d 1" % key for key in entries)
  data = b"".join(bytes([1]) + at.to_bytes(4, "big") + bytes(2) for at in entries.values())
  return _object(number, _stream(b"/Type/XRef/Size %d/W[1 4 2]/Index[%s]/Root 1 0 R" % (number + 1, index), data))


def _hybrid_end(out, table_entries, size, previous, stream):
  out += b"xref\n0 0\n" if not table_entries else b"xref\n"
  table = out.rindex(b"xref\n")
  for number, offset in table_entries.items():
    out += b"%d 1\n%010d 00000 n \n" % (number, offset)
  out += b"trailer\n<</Size %d/Root 1 0 R/Prev %d/XRefStm %d>>\n" % (size, previous, stream)
  return _end(out, table)


_OTHER_PAGE = b"0 0 m 190 190 l S"


def swap_page_through_xref_stream(signed, table_keeps_page=False):
  """An update after the signature that replaces the page content of a `build_classic` file through `/XRefStm`.
  `table_keeps_page`: the classic table still names the signed content, so only the stream disagrees."""
  previous, size = _previous(signed)
  out = bytearray(signed + b"\n")
  content = len(out)
  out += _object(4, _stream(b"", _OTHER_PAGE))
  stream = len(out)
  out += _xref_stream(size, {4: content, size: stream})
  table = {4: signed.index(b"4 0 obj")} if table_keeps_page else {}
  return _hybrid_end(out, table, size + 1, previous, stream)


def add_hybrid_validation_data(signed):
  """A `/DSS` update in hybrid-reference form: the table names the new catalog, `/XRefStm` names the `/DSS`
  dictionary, and the stream itself is listed nowhere."""
  previous, size = _previous(signed)
  catalog = signed[signed.rindex(b"\n1 0 obj") + 1:]
  catalog = catalog[:catalog.index(b"\nendobj")]
  out = bytearray(signed + b"\n")
  root = len(out)
  at = catalog.rindex(b">>")
  out += catalog[:at] + b"/DSS %d 0 R " % size + catalog[at:] + b"\nendobj\n"
  store = len(out)
  out += _object(size, b"<<>>")
  stream = len(out)
  out += _xref_stream(size + 1, {size: store})
  return _hybrid_end(out, {1: root}, size + 2, previous, stream)


def add_planted_xref_stream(pdf):
  """`(pdf, offset)`: an object and the cross-reference stream naming it, both listed nowhere, then an ordinary empty
  table. Nothing reads the stream until a later table points at `offset` (`point_at_xref_stream`)."""
  previous, size = _previous(pdf)
  out = bytearray(pdf)
  info = len(out)
  out += _object(size, b"<</Producer(hybrid)>>")
  stream = len(out)
  out += _xref_stream(size + 1, {size: info, size + 1: stream})
  table = len(out)
  out += b"xref\n0 0\ntrailer\n<</Size %d/Root 1 0 R/Prev %d>>\n" % (size + 2, previous)
  return _end(out, table), stream


def point_at_xref_stream(pdf, stream):
  """`pdf` plus an empty table whose `/XRefStm` is the stream at `stream`."""
  previous, size = _previous(pdf)
  return _hybrid_end(bytearray(pdf + b"\n"), {}, size, previous, stream)


def build_hybrid():
  """A hybrid-reference file before anyone signs, as Word exports one."""
  return point_at_xref_stream(*add_planted_xref_stream(build_classic()))


def add_unlisted_object(signed):
  """A page content object appended to a `build_classic` file that no cross-reference data lists."""
  previous, _ = _previous(signed)
  return signed + b"\n" + _object(4, _stream(b"", _OTHER_PAGE)) + b"startxref\n%d\n%%%%EOF\n" % previous


def add_rebuild_only_object(signed):
  """Page content under the header `4 +0 obj`, listed nowhere, and a `startxref` one byte off: pyHanko keeps the
  signed table, a reader that rebuilds it shows the new content."""
  previous, size = _previous(signed)
  out = bytearray(signed + b"\n" + _object(4, _stream(b"", _OTHER_PAGE)).replace(b"4 0 obj", b"4 +0 obj", 1))
  table = len(out)
  out += b"xref\n0 0\ntrailer\n<</Size %d/Root 1 0 R/Prev %d>>\n" % (size, previous)
  return _end(out, table + 1)


def _update(signed, objects, trailer=b"", generation=0):
  """A raw incremental update of a hand-written file: `objects` maps numbers to bodies, all listed in its table."""
  previous, size = _previous(signed)
  out, offsets = bytearray(signed + b"\n"), {}
  for number, body in objects.items():
    offsets[number] = len(out)
    out += _object(number, body)
  table = len(out)
  out += b"xref\n" + b"".join(b"%d 1\n%010d %05d n \n" % (n, at, generation) for n, at in offsets.items())
  size = max(size, *(number + 1 for number in objects))
  out += b"trailer\n<</Size %d/Root 1 0 R/Prev %d%s>>\n" % (size, previous, trailer)
  return _end(out, table)


def add_high_generation_entry(signed):
  """An update whose table gives the new page content the generation 70000, which pyHanko ignores."""
  return _update(signed, {4: _stream(b"", _OTHER_PAGE)}, generation=70000)


def add_duplicate_pages_key(signed):
  """An update whose catalog names two page trees, the signed one first: pyHanko reads it, other readers the second."""
  catalog = signed[signed.rindex(b"\n1 0 obj") + 1:]
  catalog = catalog[catalog.index(b"<<"):catalog.index(b"\nendobj")]
  return _update(signed, {
    1: catalog.replace(b"/Pages 2 0 R", b"/Pages 2 0 R/Pages 90 0 R"),
    90: b"<</Type/Pages/Kids[91 0 R]/Count 1>>",
    91: b"<</Type/Page/Parent 90 0 R/MediaBox[0 0 200 200]/Contents 92 0 R>>",
    92: _stream(b"", _OTHER_PAGE)})


def add_info(signed, entries):
  """An update that only adds a document information dictionary holding `entries`."""
  _, size = _previous(signed)
  body = b"".join(b"/%s (%s)" % (key.encode(), value.encode()) for key, value in entries.items())
  return _update(signed, {size: b"<<" + body + b">>"}, trailer=b"/Info %d 0 R" % size)


def add_prev_loop(signed):
  """Two cross-reference sections appended after the signature whose `/Prev` name each other."""
  out = bytearray(signed + b"\n")
  first = len(out)
  section = lambda previous: (b"xref\n0 1\n0000000000 65535 f \ntrailer\n<</Size 6/Root 1 0 R/Prev %010d>>\n" % previous)
  second = first + len(section(0))
  out += section(second) + section(first)
  return _end(out, first)


def add_shared_signature_field(signed):
  """A second signature field, with its own appearance, whose `/V` is the existing signature."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  writer = IncrementalPdfFileWriter(BytesIO(signed), strict=False)
  fields = writer.root["/AcroForm"]["/Fields"]
  fields.append(writer.add_object(generic.DictionaryObject({
    generic.NameObject("/FT"): generic.NameObject("/Sig"), generic.NameObject("/T"): generic.TextStringObject("Copy"),
    generic.NameObject("/V"): fields[0].get_object().raw_get("/V")})))
  writer.update_container(fields)
  writer.update_root()
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def add_fake_signature_field(updated, signed):
  """`updated` plus a `/Sig` field nobody signed with: the signer's CMS copied, and a ByteRange that pyHanko 0.25.1
  counts as covering the whole file and that ends where `updated` ends, so no signature ends there."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  from pyhanko.pdf_utils.reader import PdfFileReader
  name, number = generic.NameObject, generic.NumberObject
  cms = list(PdfFileReader(BytesIO(signed), strict=False).embedded_signatures)[0].pkcs7_content
  end = gap = len(updated)
  while True:  # the gap depends on the size of the file that states it: settles in a few rounds
    writer = IncrementalPdfFileWriter(BytesIO(updated), strict=False)
    value = writer.add_object(generic.DictionaryObject({
      name("/Type"): name("/Sig"), name("/Filter"): name("/Adobe.PPKLite"),
      name("/SubFilter"): name("/adbe.pkcs7.detached"),
      name("/ByteRange"): generic.ArrayObject([number(0), number(gap), number(end - 1), number(1)]),
      name("/Contents"): generic.ByteStringObject(cms)}))
    fields = writer.root["/AcroForm"]["/Fields"]
    fields.append(writer.add_object(generic.DictionaryObject({
      name("/FT"): name("/Sig"), name("/T"): generic.TextStringObject("Fake"), name("/V"): value})))
    writer.update_container(fields)
    writer.update_root()
    out = BytesIO()
    writer.write(out)
    raw = out.getvalue()
    if len(raw) - 2 * len(cms) - 3 == gap:
      return raw
    gap = len(raw) - 2 * len(cms) - 3


def wrap_signature(signed):
  """GHSA-639c-rx63-qgmx on a signed `build_classic` file: a forged signature dictionary whose ByteRange still
  covers the two signed pieces, but whose widened gap holds the CMS as a literal string and a whole forged document
  in place of the `<hex>`."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  reader = PdfFileReader(BytesIO(signed), strict=False)
  signature = list(reader.embedded_signatures)[0]
  _, first, second, length = [int(v) for v in signature.sig_object["/ByteRange"]]
  table_at, cms = reader.last_startxref, signature.pkcs7_content
  escaped = cms.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b"\\r")
  padded = 3 * (second - first) // 2  # longer than the hex it replaces: the freed half is room for the forgery
  moved = first + 2 * padded + 2
  subfilter = signature.sig_object["/SubFilter"].encode()
  bodies = {90: b"<</Type/Catalog/Pages 91 0 R/AcroForm<</Fields[94 0 R]/SigFlags 3>>>>",
            91: b"<</Type/Pages/Kids[92 0 R]/Count 1>>",
            92: b"<</Type/Page/Parent 91 0 R/MediaBox[0 0 200 200]/Contents 93 0 R>>",
            93: _stream(b"", _OTHER_PAGE), 94: b"<</FT/Sig/T(Signature1)/V 95 0 R>>"}
  value = b"<</Type/Sig/Filter/Adobe.PPKLite/SubFilter%s /ByteRange[0 %d %d %d]/Contents (%s)>>" % (
    subfilter, first, moved, length, escaped + bytes(padded - len(cms)))
  head, offsets = bytearray(signed[:first] + b"()>>\nendobj\n"), {}
  for number, body in bodies.items():
    offsets[number] = len(head)
    head += _object(number, body)
  head += b" " * (table_at - len(head) - 1) + b"\n"  # the forged table sits where the signed startxref points
  trailer = b"trailer\n<</Size 96/Root 90 0 R>>\n"
  free = b"xref\n0 1\n0000000000 65535 f \n"
  offsets[95] = table_at + len(free) + 6 * len(b"90 1\n0000000000 00000 n \n") + len(trailer)
  head += free + b"".join(b"%d 1\n%010d 00000 n \n" % item for item in offsets.items()) + trailer
  head += _object(95, value)
  head += b" " * (moved - len(head))
  return bytes(head) + signed[second:second + length]


def build_flate_bomb(objects=25, megabytes=1.5):
  """A signed PDF of under 100 KB whose form fields sit in `objects` compressed object streams that inflate to about
  `2 * megabytes` MiB each: no stream passes pyHanko's own per-stream cap, but together they pass 64 MiB."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.writer import PdfFileWriter
  writer = PdfFileWriter(stream_xrefs=True)
  writer.insert_page(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/Page"),
    generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 200, 200)]),
    generic.NameObject("/Resources"): generic.DictionaryObject()}))
  fields = generic.ArrayObject([writer.add_object(generic.DictionaryObject({
    generic.NameObject("/FT"): generic.NameObject("/Tx"),
    generic.NameObject("/T"): generic.TextStringObject("pad%d" % n),
    generic.NameObject("/Padding"): generic.ByteStringObject(bytes(int(megabytes * 1024 * 1024)))}),
    obj_stream=writer.prepare_object_stream()) for n in range(objects)])
  writer.root[generic.NameObject("/AcroForm")] = generic.DictionaryObject({generic.NameObject("/Fields"): fields})
  out = BytesIO()
  writer.write(out)
  return build_signed(out.getvalue())


def build_with_page_edit(signed):
  """A valid signature followed by an unsigned update that changes the page."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  writer = IncrementalPdfFileWriter(BytesIO(signed), strict=False)
  page_ref = writer.find_page_for_modification(0)[0]
  page_ref.get_object()[generic.NameObject("/MediaBox")] = generic.ArrayObject(
    [generic.NumberObject(n) for n in (0, 0, 100, 100)])
  writer.mark_update(page_ref)
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def build_with_later_revision(signed):
  """A valid signature followed by an unsigned incremental update."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  writer = IncrementalPdfFileWriter(BytesIO(signed))
  writer.root[generic.NameObject("/Lang")] = generic.TextStringObject("en")
  writer.update_root()
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def flip_signed_byte(signed):
  """One content byte changed inside the signed range."""
  at = signed.index(b"/MediaBox") + 3
  return signed[:at] + bytes([signed[at] ^ 1]) + signed[at + 1:]


@lru_cache(maxsize=1)
def _shared_signer():
  return _signer("Ana Pop")


@lru_cache(maxsize=None)
def signed_variant(label):
  """A signed PDF whose bytes differ per `label`, for tests that need several distinct agreements."""
  return build_signed(build_unsigned(label), signer=_shared_signer())


def signed_pdf():
  return FIXTURE.read_bytes()


if __name__ == "__main__":
  FIXTURE.write_bytes(build_signed())
  print(FIXTURE, FIXTURE.stat().st_size)
