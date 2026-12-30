"""RM-338/RM-351: the signed-and-intact check for an uploaded PDF (agreement, contract or signed report).

Cryptographic integrity only: the certificate issuer, trust chain, revocation and validity dates never decide
the result (no trust roots are loaded and nothing is fetched). The signed part is the upload up to where the last
signature's signed range ends (document timestamps are not signatures). The signature rules below, and identification
by the callers, read only that part. The whole upload is stored, hashed and served unchanged (RM-410), so anyone can
check the published hash against the file they hold. Accepted when:

- every signature and document timestamp in it is intact, valid, covers at least its whole revision, uses neither
  SHA-1 nor MD5, and leaves out of its ByteRange exactly its own `<hex>` signature; every signature other than a
  timestamp also passes the document-modification check, and the last one covers the whole of it;
- its last byte is where a verified signature ends;
- it opens without a password: an encryption that only limits editing (standard handler, empty password) is read,
  any other is refused;
- with two or more signatures it also parses strictly, so a signer cannot slip in content that readers resolve
  differently before signing (free entries for object 0 excepted, and a hybrid-reference section inside the first
  signer's signed range); no two signature fields share a value;
- with two or more signatures, nothing after the first signed revision changes how the file is decrypted;
- the whole upload shows no edit after the last signature beyond validation data and timestamps (pyHanko
  modification level, or only timestamp fields with no area on the page changed).

What follows the signed part is then labelled `changed_after_signing` unless `pdf_tail.py` proves it harmless. The
label never refuses a file: it is decided in a second child, and anything that stops that child sets it.

The check runs in a child process (this file, as a script) with a time and a memory limit, because hostile input
can make the parser loop or grow. Every refusal logs its cause, without document content.
"""
import binascii
import hashlib
import importlib.util
import json
import logging
import re
import subprocess
import sys
import zlib
from dataclasses import replace
from decimal import Decimal
from io import BytesIO
from pathlib import Path


NOT_PDF = "document_type_not_pdf"
NOT_SIGNED = "document_not_signed"
INVALID = "document_signature_invalid"
# RM-404: a second signature on a file whose first one certified it against any change.
CERTIFIED_NO_CHANGES = "document_certified_no_changes"
UNAVAILABLE = "signature_check_unavailable"

MAX_PDF_BYTES = 20 * 1024 * 1024
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_SIGNATURES = 10
SUBJECT_MAX = 256
CHECK_SECONDS = 20
TAIL_SECONDS = 10
CHECK_MEMORY_BYTES = 1536 * 1024 * 1024  # address space of the child
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_STREAM = re.compile(rb"stream\r?\n")
_WEAK_DIGESTS = {"md5", "sha1"}
logger = logging.getLogger(__name__)


class SignatureRefused(Exception):
  """A refusal with its HTTP status and named code; the upload layer maps it to `SignatureRefused`. `cause` is a
  check name or an exception type, never document content."""

  def __init__(self, status_code, error, cause=""):
    self.status_code = status_code
    self.error = error
    self.cause = cause


def _refused(cause, error=INVALID, status_code=400):
  return SignatureRefused(status_code, error, cause)


def log_refusal(cause):
  """The one log line of a refused upload: a check name, never document content."""
  logger.warning("signed PDF refused: %s", cause)


def _weak_digest(sig, status):
  """True for SHA-1 or MD5 in the CMS digest, the signature mechanism, or what the PDF bytes were hashed with (a
  timestamp's message imprint may differ from its CMS digest)."""
  try:
    signature_hash = sig.signer_info["signature_algorithm"].hash_algo
  except ValueError:  # the mechanism names no hash of its own: the digest algorithm decides
    signature_hash = None
  return bool({status.md_algorithm, sig.external_md_algorithm, signature_hash} & _WEAK_DIGESTS)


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


def _open(data, strict=False):
  """A pyHanko reader over `data`, decode-limited; a file that needs a password or a certificate is refused."""
  from pyhanko.pdf_utils.reader import PdfFileReader
  try:
    from pyhanko.pdf_utils.decode_limits import DecodeLimits, DocumentDecodeBudget, StreamDecodeLimits
  except ImportError:
    # The image pins pyHanko 0.25.1, the newest that takes the cryptography version naeural-core pins; it has no
    # decode limits, so the budget is checked here first.
    if not _inflates_within_budget(data):
      raise _refused("decode_budget")
    reader = PdfFileReader(BytesIO(data), strict=strict)
  else:
    # pyHanko's untrusted-input default allows 256 MiB per stream and ~2 GB per document: too loose for a contract.
    limits = DecodeLimits(per_stream=StreamDecodeLimits(max_output_size=MAX_STREAM_BYTES),
                          document_budget=DocumentDecodeBudget(base_allowance=MAX_DOCUMENT_BYTES, max_ratio=1))
    reader = PdfFileReader(BytesIO(data), strict=strict, decode_limits=limits)
  if reader.encrypted:
    # Some signing services encrypt with an empty password, only to limit editing: anyone can open such a file.
    from pyhanko.pdf_utils.crypt import AuthStatus, StandardSecurityHandler
    if (not isinstance(reader.security_handler, StandardSecurityHandler)
        or reader.decrypt(b"").status == AuthStatus.FAILED):
      raise _refused("encrypted")
  return reader


def _signatures(reader):
  """The signatures that are not document timestamps."""
  return [sig for sig in reader.embedded_signatures if sig.sig_object.get("/Type") != "/DocTimeStamp"]


def _byte_range(sig):
  value = sig.sig_object["/ByteRange"]
  return [int(value[index]) for index in range(len(value))]


def _signed_end(sig):
  return sum(_byte_range(sig)[2:4])


def _gap_is_contents(data, sig):
  """True when the ByteRange starts at 0 and leaves out exactly the `<hex>` of the signature that is verified.
  Without this, a widened gap holds unsigned content (GHSA-639c-rx63-qgmx; pyHanko 0.25.1 does not check it)."""
  byte_range = _byte_range(sig)
  if len(byte_range) != 4:
    return False
  start, gap, resume, length = byte_range
  hole = data[gap:resume]
  if not (start == 0 and 0 < gap < resume and 0 <= length <= len(data) - resume and hole[:1] == b"<"
          and hole[-1:] == b">"):
    return False
  try:
    return binascii.unhexlify(hole[1:-1]) == sig.pkcs7_content
  except binascii.Error:  # not hex digits only, whitespace included
    return False


def _tolerate_free_object_zero():
  """Lets the strict parse pass a free entry for object 0 with an illegal generation, which one signing service
  writes and a countersigner keeps. pyHanko ignores every entry for object 0 anyway, but its strict parser rejects
  the generation first. Patches a pyHanko internal for the whole process: call it in the child only."""
  from pyhanko.pdf_utils.xref import XRefSectionData, XRefType
  original = XRefSectionData.process_entries

  def process_entries(self, entries, strict):
    return original(self, (e for e in entries if e.idnum or e.xref_type != XRefType.FREE), strict)

  XRefSectionData.process_entries = process_entries


def _cap_flate_decode():
  """For a pyHanko without decode limits: no Flate stream inflates past `MAX_STREAM_BYTES`. The check of the raw
  bytes (`_inflates_within_budget`) cannot measure an encrypted stream; this one sees it decrypted."""
  try:
    import pyhanko.pdf_utils.decode_limits  # noqa: F401 - it has its own limits
  except ImportError:
    from pyhanko.pdf_utils.filters import FlateDecode
    decode = FlateDecode.decode

    def capped(self, data, decode_params):
      if len(zlib.decompressobj().decompress(data, MAX_STREAM_BYTES + 1)) > MAX_STREAM_BYTES:
        raise _refused("decode_budget")
      return decode(self, data, decode_params)

    FlateDecode.decode = capped


def _diff_policy():
  """pyHanko's default modification rules, and one more: iText writes `/ITXT`, its version as a string, into the
  root of the page tree when it countersigns. Only that key, only a string, nothing else in the object changed."""
  from pyhanko.pdf_utils import generic
  from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY, ModificationLevel, StandardDiffPolicy
  from pyhanko.sign.diff_analysis.rules_api import ReferenceUpdate, WhitelistRule

  class ITextVersionMark(WhitelistRule):
    def apply(self, old, new):
      ref = new.root.raw_get("/Pages").reference
      before, after = dict(old.root["/Pages"]), dict(new.root["/Pages"])
      mark = after.pop("/ITXT", None)
      before.pop("/ITXT", None)
      if (old.root.raw_get("/Pages").reference == ref and before == after
          and isinstance(mark, (generic.TextStringObject, generic.ByteStringObject))):
        yield ReferenceUpdate(ref)

  return StandardDiffPolicy(
    [*DEFAULT_DIFF_POLICY.global_rules, ITextVersionMark().as_qualified(ModificationLevel.LTA_UPDATES)],
    DEFAULT_DIFF_POLICY.form_rule)


def _invisible(reader, names):
  """True when every widget of the signature fields `names` has a `/Rect` of zero area: it shows nothing on a page.
  A widget whose `/Rect` is missing or is not four numbers counts as visible."""
  from pyhanko.sign.fields import enumerate_sig_fields
  unseen = set(names)
  for name, _, ref in enumerate_sig_fields(reader):
    if name not in names:
      continue
    unseen.discard(name)
    field = ref.get_object()
    kids = [kid.get_object() for kid in field["/Kids"]] if "/Kids" in field else []
    for widget in kids + [field] if "/Rect" in field or not kids else kids:
      rect = widget["/Rect"] if "/Rect" in widget else []
      corners = [rect[at] for at in range(len(rect))]
      if len(corners) != 4 or not all(isinstance(value, (int, Decimal)) for value in corners):
        return False
      if corners[0] != corners[2] and corners[1] != corners[3]:
        return False
  return not unseen


def _allow_signed_hybrid(reader):
  """Strict parsing refuses every hybrid-reference file, Word's export among them. That one rule is lifted when each
  `/XRefStm` stream, and the table naming it, ends inside the first signer's signed range: every signer signed them.
  Returns what puts the rule back. The pyHanko names are private: a missing one raises, which refuses the file."""
  from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
  ends = [part.meta_info.end_location for section in reader.xrefs._xref_sections if section.xref_data.hybrid
          for part in (section, section.xref_data.hybrid)]
  if not ends or max(ends) > min(map(_signed_end, _signatures(reader))):
    return lambda: None
  policy = EmbeddedPdfSignature._enforce_hybrid_xref_policy
  EmbeddedPdfSignature._enforce_hybrid_xref_policy = lambda self: None
  return lambda: setattr(EmbeddedPdfSignature, "_enforce_hybrid_xref_policy", policy)


def _same_encryption(reader):
  """pyHanko reads every revision with the newest `/Encrypt` and `/ID`, and no modification rule compares them, so a
  later signer could change how the first signer's page decodes. True when every trailer after the first signed
  revision repeats that revision's `/Encrypt` (or lacks it, as that one did) and, when encrypted, its first `/ID`,
  and no later revision writes or frees the encryption object. Anything that cannot be compared raises."""
  from pyhanko.pdf_utils import generic
  xrefs = reader.xrefs
  trailers = reader.trailer._trailer_revisions[::-1]  # private, oldest first: one per revision, not inherited
  if len(trailers) != xrefs.total_revisions:
    return False
  first = min(sig.signed_revision for sig in _signatures(reader))
  signed = reader.trailer.flatten(first)
  encrypt = dict(signed).get("/Encrypt")
  for revision in range(first + 1, len(trailers)):
    trailer = dict(trailers[revision])
    if trailer.get("/Encrypt") != encrypt:
      return False
    if encrypt is None:
      continue
    if trailer["/ID"][0] != signed["/ID"][0]:
      return False
    written = xrefs.explicit_refs_in_revision(revision) | xrefs.refs_freed_in_revision(revision)
    if isinstance(encrypt, generic.IndirectObject) and encrypt.idnum in {ref.idnum for ref in written}:
      return False
  return True


def _tail_rules():
  """`pdf_tail`, loaded by path: the child runs this file as a script (`python -I`), outside the package."""
  spec = importlib.util.spec_from_file_location("redmesh_pdf_tail", Path(__file__).with_name("pdf_tail.py"))
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module


def _tail_cause(raw, end):
  """RM-410. In the child: None when everything after `raw[:end]` is proven harmless (`pdf_tail.py`), else why not."""
  try:
    from pyhanko.sign.validation import validate_pdf_timestamp
    from pyhanko.sign.validation.status import SignatureCoverageLevel
    from pyhanko_certvalidator import ValidationContext
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL + 1)
    context = ValidationContext(trust_roots=[], allow_fetching=False)

    def appended(revision, ref, prefix, ends):
      values = [(sig, sig.sig_field.raw_get("/V")) for sig in revision.embedded_signatures]
      found = [sig for sig, value in values if (value.idnum, value.generation) == tuple(ref)]
      if not (len(found) == 1 and _signed_end(found[0]) in ends and _gap_is_contents(prefix, found[0])):
        raise _refused("document_timestamp")
      status = validate_pdf_timestamp(found[0], validation_context=context)
      if not (status.intact and status.valid and status.coverage is not None
              and status.coverage >= SignatureCoverageLevel.ENTIRE_REVISION) or _weak_digest(found[0], status):
        raise _refused("document_timestamp")

    stamps = _tail_rules().check(raw, end, _open, appended)
    if len(list(_open(raw[:end]).embedded_signatures)) + stamps > MAX_SIGNATURES:
      return "too_many_signatures"
    return None
  except Exception as exc:  # noqa: BLE001 - whatever cannot be explained is flagged
    return str(getattr(exc, "cause", type(exc).__name__))


def _changed_after_signing(raw, end):
  """RM-410. False when nothing follows the signed part or all of it is proven harmless, else True, also when the
  check cannot finish. It only labels the upload: it never refuses one."""
  if not raw[end:].strip(b"\x00\t\n\x0c\r "):
    return False
  from ..report_identify import run_child  # lazy: the child runs this file as a script, outside the package
  try:
    outcome = run_child(__file__, raw, TAIL_SECONDS, "tail", str(end))
    if outcome.get("harmless") is True:
      return False
    cause = outcome.get("cause", "no_verdict")
  except Exception as exc:  # noqa: BLE001 - a timeout or a child that cannot start
    cause = type(exc).__name__
  logger.warning("signed PDF changed_after_signing: %s", cause)
  return True


def _check(raw):
  """The rules of the module docstring, in this process: `(signers, end)`, `raw[:end]` being the signed document."""
  try:
    from pyhanko.sign.fields import enumerate_sig_fields
    from pyhanko.sign.validation import validate_pdf_signature, validate_pdf_timestamp
    from pyhanko.sign.validation.status import SignatureCoverageLevel
    from pyhanko.sign.diff_analysis import ModificationLevel
    from pyhanko.sign.fields import MDPPerm
    from pyhanko_certvalidator import ValidationContext
    from cryptography import x509
  except Exception as exc:  # noqa: BLE001 - any import failure fails closed
    raise _refused(type(exc).__name__, UNAVAILABLE, 503) from None
  # pyHanko's warnings can quote document text.
  logging.getLogger("pyhanko").setLevel(logging.CRITICAL + 1)
  restore = lambda: None
  try:
    whole = _open(raw)
    end = max((_signed_end(sig) for sig in _signatures(whole)), default=len(raw))
    if not 0 < end <= len(raw):
      raise _refused("byte_range")
    cut = raw[:end]
    reader = _open(cut)
    # Two signers: the later one can add content before signing that other readers resolve differently. Strict
    # parsing refuses that. Not applied to one signer: real signing services write harmless deviations.
    if len(_signatures(reader)) > 1:
      reader = _open(cut, strict=True)
      restore = _allow_signed_hybrid(reader)
      if not _same_encryption(reader):
        raise _refused("encryption_changed")
    everything = list(reader.embedded_signatures)
    if len(everything) > MAX_SIGNATURES:  # timestamps count: they must not hide the cap
      raise _refused("too_many_signatures")
    # pyHanko 0.26+ leaves out a signature in a format it does not know: it would go unchecked.
    if len(list(enumerate_sig_fields(reader, filled_status=True))) > len(everything):
      raise _refused("unsupported_signature_format")
    embedded = _signatures(reader)
    if not embedded:
      raise _refused("not_signed", NOT_SIGNED)
    # `end` was read from the whole upload: a field only seen there must not stretch the cut past what was signed.
    if max(map(_signed_end, embedded)) != end:
      raise _refused("signature_coverage")
    # A second field showing an existing signature has the same ByteRange; two real signatures never do.
    if len({tuple(_byte_range(sig)) for sig in everything}) != len(everything):
      raise _refused("shared_signature_value")
    if not all(_gap_is_contents(cut, sig) for sig in everything):
      raise _refused("byte_range_gap")
    # No trust roots and no fetching: the path-building result is ignored, so nothing touches the OS store or network.
    context = ValidationContext(trust_roots=[], allow_fetching=False)
    for sig in everything:
      if sig in embedded:
        continue
      status = validate_pdf_timestamp(sig, validation_context=context)
      # `docmdp_ok` is not read: pyHanko leaves it unset on a good document timestamp.
      if not (status.intact and status.valid and status.coverage is not None
              and status.coverage >= SignatureCoverageLevel.ENTIRE_REVISION) or _weak_digest(sig, status):
        raise _refused("document_timestamp")
    signers = []
    for sig in embedded:
      status = validate_pdf_signature(sig, signer_validation_context=context, diff_policy=_diff_policy())
      if not (status.intact and status.valid):
        raise _refused("signature_broken")
      needed = SignatureCoverageLevel.ENTIRE_FILE if _signed_end(sig) == end else SignatureCoverageLevel.ENTIRE_REVISION
      if status.coverage is None or status.coverage < needed:
        raise _refused("signature_coverage")
      if status.docmdp_ok is not True:
        if sig.docmdp_level == MDPPerm.NO_CHANGES and _signed_end(sig) < end:
          raise _refused("certified_no_changes", CERTIFIED_NO_CHANGES)
        raise _refused("modification_check")
      if _weak_digest(sig, status):
        raise _refused("weak_digest")
      der = status.signing_cert.dump()
      subject = x509.load_der_x509_certificate(der).subject.rfc4514_string()
      signers.append({"fingerprint": hashlib.sha256(der).hexdigest(),
                      "subject": _CONTROL.sub(" ", subject)[:SUBJECT_MAX]})
    if raw[end:].strip():
      # Not the security boundary (the cut is): it only tells the uploader instead of dropping a visible edit.
      last = max(_signatures(whole), key=_signed_end)
      status = validate_pdf_signature(last, signer_validation_context=context, diff_policy=_diff_policy())
      level = status.modification_level
      # Some long-term validation tools give the archive timestamp a form field of its own; with nothing to show on a
      # page it is still only a timestamp.
      stamps = {sig.field_name for sig in whole.embedded_signatures if sig.sig_object.get("/Type") == "/DocTimeStamp"}
      changed = status.diff_result.changed_form_fields if level == ModificationLevel.FORM_FILLING else set()
      if level not in (ModificationLevel.NONE, ModificationLevel.LTA_UPDATES) and not (changed and changed <= stamps and _invisible(whole, changed)):
        raise _refused("changed_after_signing")
  except SignatureRefused:
    raise
  except MemoryError:  # the child's limit, not a verdict on the signature
    raise _refused("MemoryError", UNAVAILABLE, 503) from None
  except Exception as exc:  # noqa: BLE001 - malformed input of any kind is a refusal, never a 500
    raise _refused(type(exc).__name__) from None
  finally:
    restore()
  return signers, end


def _verified(raw):
  """`(signers, end)`: `_check` in a child process that is killed after `CHECK_SECONDS`; the refusal's cause is
  logged here.

  Raises `SignatureRefused`: 400 `document_not_signed` (no signature), 400 `document_signature_invalid`
  (any rule of the module docstring broken, a PDF that needs a password or a certificate, a malformed one) or 503 `signature_check_unavailable`
  (pyHanko cannot be imported, the time or memory limit, the child gave no verdict). RM-404: 400
  `document_certified_no_changes` (a later signature broke a certification that allows no change). Never returns on doubt.
  """
  from ..report_identify import run_child  # lazy: the child runs this file as a script, outside the package
  refused = None
  if len(raw) > MAX_PDF_BYTES:
    refused = _refused("too_large")
  else:
    try:
      outcome = run_child(__file__, raw, CHECK_SECONDS)
    except subprocess.TimeoutExpired:
      refused = _refused("timeout", UNAVAILABLE, 503)
    except OSError as exc:
      refused = _refused(type(exc).__name__, UNAVAILABLE, 503)
    else:
      if "end" in outcome:
        return outcome["signers"], outcome["end"]
      refused = _refused(outcome.get("refused", "no_verdict"), outcome.get("error", UNAVAILABLE),
                         outcome.get("status", 503))
  log_refusal(refused.cause)
  raise refused


def verify_signed_pdf(raw):
  """The signer list `[{"fingerprint", "subject"}]` of a signed PDF, one per signature (timestamps are not signers).
  Raises as `_verified`."""
  return _verified(raw)[0]


def verify_signed_document(document):
  """`(signers, document)` for a validated upload: its bytes, size and hash as uploaded, the only ones to store, hash
  and serve, `signed_part` marked, the only bytes to identify it by, and `changed_after_signing`. Raises as
  `_verified`."""
  signers, end = _verified(document.raw)
  return signers, replace(document, signed_size=end, changed_after_signing=_changed_after_signing(document.raw, end))


def signed_part(raw):
  """RM-410. The bytes of a stored document that may speak for it: a signed file up to its last signature, any other
  file whole. None when a signed file's signatures cannot be checked now."""
  if b"/ByteRange" not in raw:
    return raw
  try:
    return raw[:_verified(raw)[1]]
  except SignatureRefused as exc:
    return raw if exc.error == NOT_SIGNED else None


def _limit_memory():
  """Caps this process at `CHECK_MEMORY_BYTES` of address space; a lower inherited limit stays."""
  try:
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    limit = min(value for value in (CHECK_MEMORY_BYTES, soft, hard) if value != resource.RLIM_INFINITY)
    resource.setrlimit(resource.RLIMIT_AS, (limit, hard))
  except (ImportError, ValueError, OSError):  # no such limit on this platform
    pass


def _main():
  """The child: the PDF on stdin, one JSON line on stdout."""
  _limit_memory()
  try:
    _tolerate_free_object_zero()
    _cap_flate_decode()
  except ImportError:  # no pyHanko: `_check` answers that
    pass
  if sys.argv[1:2] == ["tail"]:
    cause = _tail_cause(sys.stdin.buffer.read(), int(sys.argv[2]))
    print(json.dumps({"harmless": True} if cause is None else {"harmless": False, "cause": cause}))
    return
  try:
    signers, end = _check(sys.stdin.buffer.read())
    outcome = {"signers": signers, "end": end}
  except SignatureRefused as exc:
    outcome = {"refused": exc.cause, "error": exc.error, "status": exc.status_code}
  print(json.dumps(outcome))


if __name__ == "__main__":
  _main()
