"""RM-338: the signed-and-intact check for an uploaded agreement PDF.

Cryptographic integrity only: no certificate authority, trust-chain, revocation or validity-window
check (a self-signed certificate is accepted; no trust roots are loaded and nothing is fetched).
Every embedded signature must verify over its byte range, cover at least its whole revision and
pass the document-modification check (so a later change cannot hide an earlier signer), and one
must cover the whole file (an incremental update after the last signature is refused). The signers
are recorded for the upload envelope.
"""
import hashlib
import logging
import re
import zlib
from io import BytesIO


NOT_PDF = "document_type_not_pdf"
NOT_SIGNED = "document_not_signed"
INVALID = "document_signature_invalid"
UNAVAILABLE = "signature_check_unavailable"

MAX_PDF_BYTES = 20 * 1024 * 1024
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_SIGNATURES = 10
SUBJECT_MAX = 256
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_STREAM = re.compile(rb"stream\r?\n")


class SignatureRefused(Exception):
  """A refusal with its HTTP status and named code; the upload layer maps it to `SignatureRefused`."""

  def __init__(self, status_code, error):
    self.status_code = status_code
    self.error = error


def _inflates_within_budget(raw):
  """The decode budget for a pyHanko without decode limits (before 0.26): False when one object stream or
  cross-reference stream inflates past `MAX_STREAM_BYTES`, or all of them together past `MAX_DOCUMENT_BYTES` plus
  the file size. Only these two kinds are measured: the reader inflates them to find any object, while the
  signature check leaves page content, fonts and images packed, so a large valid document is not refused.
  Flate only; a stream under another filter is not measured."""
  budget = MAX_DOCUMENT_BYTES + len(raw)
  for found in _STREAM.finditer(raw):
    head = raw[max(0, raw.rfind(b"obj", 0, found.start())):found.start()]
    if b"/ObjStm" not in head and b"/XRef" not in head:
      continue
    end = raw.find(b"endstream", found.end())
    try:
      size = len(zlib.decompressobj().decompress(raw[found.end():end if end >= 0 else len(raw)], MAX_STREAM_BYTES + 1))
    except zlib.error:
      continue
    budget -= size
    if size > MAX_STREAM_BYTES or budget < 0:
      return False
  return True


def verify_signed_pdf(raw):
  """The signer list `[{"fingerprint", "subject"}]` of a signed PDF, one per signature.

  Raises `SignatureRefused`: 400 `document_not_signed` (no signature), 400 `document_signature_invalid`
  (a signature that does not verify, no signature covering the whole file, an encrypted or malformed
  PDF) or 503 `signature_check_unavailable` (pyHanko cannot be imported). Never returns on doubt.
  """
  try:
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.sign.validation.status import SignatureCoverageLevel
    from pyhanko_certvalidator import ValidationContext
    from cryptography import x509
  except Exception:  # noqa: BLE001 - any import failure fails closed, never as a 500
    raise SignatureRefused(503, UNAVAILABLE) from None
  # pyHanko logs a self-signed signer's failed trust path as a warning; trust is not checked here.
  logging.getLogger("pyhanko.sign.validation.generic_cms").setLevel(logging.ERROR)
  try:
    if len(raw) > MAX_PDF_BYTES:
      raise SignatureRefused(400, INVALID)
    try:
      from pyhanko.pdf_utils.decode_limits import DecodeLimits, DocumentDecodeBudget, StreamDecodeLimits
    except ImportError:
      # The image pins pyHanko 0.25.1, the newest that takes the cryptography version naeural-core pins; it has no
      # decode limits, so the budget is checked here first.
      if not _inflates_within_budget(raw):
        raise SignatureRefused(400, INVALID)
      reader = PdfFileReader(BytesIO(raw))
    else:
      # pyHanko's untrusted-input default allows 256 MiB per stream and ~2 GB per document: too loose for a contract.
      limits = DecodeLimits(per_stream=StreamDecodeLimits(max_output_size=MAX_STREAM_BYTES),
                            document_budget=DocumentDecodeBudget(base_allowance=MAX_DOCUMENT_BYTES, max_ratio=1))
      reader = PdfFileReader(BytesIO(raw), decode_limits=limits)
    if reader.encrypted:
      raise SignatureRefused(400, INVALID)
    everything = list(reader.embedded_signatures)
    if len(everything) > MAX_SIGNATURES:  # timestamps count: they must not hide the cap
      raise SignatureRefused(400, INVALID)
    embedded = [sig for sig in everything if sig.sig_object.get("/Type") != "/DocTimeStamp"]
    if not embedded:
      raise SignatureRefused(400, NOT_SIGNED)
    # No trust roots and no fetching: the path-building result is ignored, so nothing touches the OS store or network.
    context = ValidationContext(trust_roots=[], allow_fetching=False)
    signers, whole_file = [], False
    for sig in embedded:
      status = validate_pdf_signature(sig, signer_validation_context=context)
      if not (status.intact and status.valid and status.docmdp_ok is True
              and status.coverage is not None and status.coverage >= SignatureCoverageLevel.ENTIRE_REVISION):
        raise SignatureRefused(400, INVALID)
      whole_file = whole_file or status.coverage == SignatureCoverageLevel.ENTIRE_FILE
      der = status.signing_cert.dump()
      subject = x509.load_der_x509_certificate(der).subject.rfc4514_string()
      signers.append({"fingerprint": hashlib.sha256(der).hexdigest(),
                      "subject": _CONTROL.sub(" ", subject)[:SUBJECT_MAX]})
  except SignatureRefused:
    raise
  except Exception:  # noqa: BLE001 - malformed input of any kind is a refusal, never a 500
    raise SignatureRefused(400, INVALID) from None
  if not whole_file:
    raise SignatureRefused(400, INVALID)
  return signers
