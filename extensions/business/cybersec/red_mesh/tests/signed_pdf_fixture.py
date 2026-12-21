"""RM-338 test support: real PDFs signed with a throwaway self-signed certificate (needs pyHanko).

`SIGNED_PDF` is the committed `fixtures/signed_contract.pdf`, signed once so the suite reads plain
bytes; `build_*` make the tampered and re-signed variants a test needs. Run this file to rebuild
the committed fixture.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from io import BytesIO
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "signed_contract.pdf"


def _signer(common_name):
  from asn1crypto import keys, x509 as asn1_x509
  from cryptography import x509
  from cryptography.hazmat.primitives import hashes, serialization
  from cryptography.hazmat.primitives.asymmetric import rsa
  from cryptography.x509.oid import NameOID
  from pyhanko.sign import signers
  from pyhanko_certvalidator.registry import SimpleCertificateStore
  key = rsa.generate_private_key(65537, 2048)
  name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Holdings SRL")])
  now = datetime.now(timezone.utc)
  cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=3650)).sign(key, hashes.SHA256()))
  return signers.SimpleSigner(
    signing_cert=asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER)),
    signing_key=keys.PrivateKeyInfo.load(key.private_bytes(
      serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
    cert_registry=SimpleCertificateStore())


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


def build_signed(pdf=None, common_name="Ana Pop", field="Signature1", signer=None):
  """`pdf` signed once more by `signer` (a fresh self-signed one by default; an incremental revision)."""
  from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
  from pyhanko.sign import fields, signers
  writer = IncrementalPdfFileWriter(BytesIO(pdf if pdf is not None else build_unsigned()))
  fields.append_signature_field(writer, fields.SigFieldSpec(field))
  return signers.sign_pdf(writer, signers.PdfSignatureMetadata(field_name=field),
                          signer=signer or _signer(common_name)).getvalue()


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
