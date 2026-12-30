"""RM-338: agreement uploads take only a signed, intact PDF; the signers are recorded in the envelope."""
import base64
import hashlib
import importlib.util
import logging
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from unittest import mock

import pytest

from extensions.business.cybersec.red_mesh import report_identify
from extensions.business.cybersec.red_mesh.services.authorization_upload import MAX_AUTH_DOCUMENT_BYTES, validate_document
from extensions.business.cybersec.red_mesh.services.engagement_documents import store_engagement_document
from extensions.business.cybersec.red_mesh.services import pdf_signature
from extensions.business.cybersec.red_mesh.services.pdf_signature import (
  SignatureRefused, verify_signed_document, verify_signed_pdf)
from extensions.business.cybersec.red_mesh.services.tenant_contract import (
  ContractRefused, document_signer, resolve_contract, resolve_draft_document, store_contract, store_draft_document, store_engagement_pack,
  store_generated_document, store_tenant_contract_document)

from .contract_fixture import FakeDocumentStore, envelope

from . import signed_pdf_fixture as fx
from . import test_tenant_drafts as drafts  # builds PDFs with pyHanko only when called

needs_pyhanko = unittest.skipUnless(importlib.util.find_spec("pyhanko"), "pyHanko is not installed")

PNG = b"\x89PNG\r\n\x1a\nnot a contract"
UPLOADER = {"uploaded_by": "creator"}


def b64(raw):
  return base64.b64encode(raw).decode("ascii")


def refusal(call, *args, **kwargs):
  with pytest.raises((SignatureRefused, ContractRefused)) as caught:
    call(*args, **kwargs)
  return caught.value.status_code, caught.value.error


class TestSignatureCheckUnavailable(unittest.TestCase):
  """Runs with or without pyHanko: the check fails closed, never accepts and never errors."""

  def test_a_missing_pyhanko_or_a_check_that_cannot_run_refuses_with_unavailable(self):
    with mock.patch.dict(sys.modules, {"pyhanko.sign.validation": None}):
      self.assertEqual(refusal(pdf_signature._check, fx.signed_pdf()), (503, "signature_check_unavailable"))
    for executable in ("/nonexistent/python", "/bin/false"):  # cannot start; starts and gives no verdict
      documents = FakeDocumentStore()
      with self.subTest(executable), mock.patch.object(sys, "executable", executable):
        self.assertEqual(refusal(store_contract, documents, filename="c.pdf", content_b64=b64(fx.signed_pdf()),
                                 **UPLOADER), (503, "signature_check_unavailable"))
        self.assertEqual(documents.puts, [])

  def test_a_child_without_a_verdict_logs_its_return_code_and_exception_type_only(self):
    with tempfile.TemporaryDirectory() as folder:
      script = Path(folder) / "child.py"
      script.write_text("raise ValueError('text of the document')")
      with self.assertLogs(report_identify.__name__, "WARNING") as logs:
        self.assertEqual(report_identify.run_child(script, b"", 30), {})
    self.assertEqual([r.getMessage() for r in logs.records], ["child.py gave no verdict: return code 1, ValueError"])


def _encrypted():
  from io import BytesIO
  from pyhanko.pdf_utils.writer import PdfFileWriter
  writer = PdfFileWriter()
  writer.encrypt("owner")
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def _spaced_hex(signed):
  """A line break in place of one byte of the zero padding inside the signature's `<hex>`."""
  at = signed.index(b">", signed.rindex(b"/Contents <"))
  return signed[:at - 2] + b"\r\n" + signed[at:]


@needs_pyhanko
class TestVerifySignedPdf(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    cls.signed = fx.build_signed()

  def test_a_self_signed_pdf_is_accepted_and_its_signer_returned(self):
    signers = verify_signed_pdf(self.signed)
    self.assertEqual(len(signers), 1)
    self.assertIn("CN=Ana Pop", signers[0]["subject"])

  def test_the_fingerprint_is_the_sha256_of_the_signing_certificate_der(self):
    from pyhanko.pdf_utils.reader import PdfFileReader
    from io import BytesIO
    # the cert DER is read straight from the PDF's CMS blob, independent of the verifier's own path
    sig = next(iter(PdfFileReader(BytesIO(self.signed)).embedded_signatures))
    expected = hashlib.sha256(sig.signer_cert.dump()).hexdigest()
    fingerprint = verify_signed_pdf(self.signed)[0]["fingerprint"]
    self.assertNotEqual(fingerprint, "0" * 64)
    self.assertEqual(fingerprint, expected)

  def test_every_signer_is_recorded_when_the_last_signature_covers_the_whole_file(self):
    both = fx.build_signed(self.signed, common_name="Bob Ionescu", field="Signature2")
    signers = verify_signed_pdf(both)
    self.assertEqual([("CN=Ana Pop" in s["subject"], "CN=Bob Ionescu" in s["subject"]) for s in signers],
                     [(True, False), (False, True)])

  def test_a_signature_over_a_changed_document_cannot_hide_the_earlier_signer(self):
    client = fx.build_signed(common_name="Client")
    changed = fx.build_with_later_revision(client)
    mallory = fx.build_signed(changed, common_name="Mallory", field="Signature2")
    self.assertEqual(refusal(verify_signed_pdf, mallory), (400, "document_signature_invalid"))

  def test_a_self_signed_check_never_loads_the_operating_system_trust_list(self):
    import warnings
    with warnings.catch_warnings(record=True) as caught:
      warnings.simplefilter("always")
      pdf_signature._check(self.signed)  # in this process, where the warning would show
    self.assertEqual([str(w.message) for w in caught if "trust list" in str(w.message)], [])

  def test_more_signatures_than_the_cap_are_refused(self):
    both = fx.build_signed(self.signed, common_name="Bob Ionescu", field="Signature2")
    with mock.patch.object(pdf_signature, "MAX_SIGNATURES", 1):
      self.assertEqual(refusal(pdf_signature._check, both), (400, "document_signature_invalid"))
    self.assertEqual(len(verify_signed_pdf(both)), 2)

  def test_a_decompression_bomb_is_refused_not_decoded(self):
    bomb = fx.build_flate_bomb()
    self.assertLess(len(bomb), 1024 * 1024)
    self.assertEqual(refusal(verify_signed_pdf, bomb), (400, "document_signature_invalid"))

  def test_the_budget_for_a_pyhanko_without_decode_limits_counts_only_object_and_xref_streams(self):
    import zlib
    packed = zlib.compress(bytes(pdf_signature.MAX_DOCUMENT_BYTES + 1024 * 1024))
    stream = lambda head: b"1 0 obj\n<<" + head + b"/Filter/FlateDecode>>\nstream\n" + packed + b"\nendstream\nendobj\n"
    self.assertFalse(pdf_signature._inflates_within_budget(stream(b"/Type/ObjStm")))
    self.assertFalse(pdf_signature._inflates_within_budget(stream(b"/Type/XRef")))
    self.assertTrue(pdf_signature._inflates_within_budget(stream(b"")))  # page content: large and valid

  def test_timestamps_count_toward_the_signature_cap(self):
    stamped = fx.build_signed(fx.add_document_timestamp(fx.build_unsigned()), field="Signature2")
    with mock.patch.object(pdf_signature, "MAX_SIGNATURES", 1):
      self.assertEqual(refusal(pdf_signature._check, stamped), (400, "document_signature_invalid"))
    with mock.patch.object(pdf_signature, "MAX_SIGNATURES", 2):
      self.assertEqual(len(pdf_signature._check(stamped)[0]), 1)

  def test_an_oversize_pdf_is_refused(self):
    with mock.patch.object(pdf_signature, "MAX_PDF_BYTES", len(self.signed) - 1):
      self.assertEqual(refusal(verify_signed_pdf, self.signed), (400, "document_signature_invalid"))

  def test_a_signer_subject_is_capped_and_stripped_of_control_characters(self):
    odd = fx.build_signed(common_name="Line\nBreak\x07")
    subject = verify_signed_pdf(odd)[0]["subject"]
    self.assertNotRegex(subject, r"[\x00-\x1f\x7f]")
    self.assertIn("Line", subject)
    with mock.patch.object(pdf_signature, "SUBJECT_MAX", 10):
      self.assertEqual(len(pdf_signature._check(self.signed)[0][0]["subject"]), 10)

  def test_an_unsigned_pdf_is_not_signed(self):
    self.assertEqual(refusal(verify_signed_pdf, fx.build_unsigned()), (400, "document_not_signed"))

  def test_signatures_of_any_issuer_and_format_are_accepted(self):
    from pyhanko.sign.fields import MDPPerm, SigSeedSubFilter
    pades = {"subfilter": SigSeedSubFilter.PADES}
    base = fx.build_unsigned()
    sign = lambda pdf=base, **kwargs: fx.build_signed(pdf, **kwargs)
    second = lambda pdf: sign(pdf, common_name="Bob Ionescu", field="Signature2")
    second_encrypted = lambda pdf: fx.build_signed(pdf, field="Signature2", password="")
    certified = lambda: sign(certify=True, docmdp_permissions=MDPPerm.NO_CHANGES, **pades)
    for label, build, count in (
        ("issued by a CA", lambda: sign(signer=fx._signer("Ana Pop", ca=True)), 1),
        ("expired certificate", lambda: sign(signer=fx._signer("Ana Pop", ca=True, days=(-500, -100))), 1),
        ("RSA-PSS", lambda: sign(signer=fx._signer("Ana Pop", prefer_pss=True)), 1),
        ("ECDSA", lambda: sign(signer=fx._signer("Ana Pop", kind="ecdsa")), 1),
        ("Ed25519", lambda: sign(signer=fx._signer("Ana Pop", kind="ed25519"), md_algorithm="sha512"), 1),
        ("PAdES", lambda: sign(**pades), 1),
        ("signature timestamp", lambda: sign(timestamp=fx.timestamper(), **pades), 1),
        ("certified, then validation data", lambda: fx.add_validation_data(certified()), 1),
        ("two signers, then validation data", lambda: fx.add_validation_data(second(sign())), 2),
        ("validation data", lambda: fx.add_validation_data(sign(**pades)), 1),
        ("document timestamp", lambda: fx.add_document_timestamp(sign(**pades)), 1),
        ("validation data and document timestamp",
         lambda: fx.add_validation_data(fx.add_document_timestamp(fx.add_validation_data(sign(**pades)))), 1),
        ("validation data between two signers", lambda: second(fx.add_validation_data(sign())), 2),
        ("countersigned, object 0 generation deviation", lambda: second(sign(fx.build_generation_deviation())), 2),
        ("encrypted with an empty password", lambda: sign(fx.build_encrypted(), password=""), 1),
        ("encrypted, two signers", lambda: second_encrypted(sign(fx.build_encrypted(), password="")), 2),
        ("a document timestamp in a field with no area", lambda: fx.add_field_document_timestamp(sign(**pades)), 1),
        ("countersigned, iText version in the page tree",
         lambda: fx.build_signed(sign(), field="Signature2", change=fx.add_page_tree_key()), 2),
        ("hybrid-reference, two signers", lambda: second(sign(fx.build_hybrid())), 2),
        ("object 0 generation deviation", lambda: sign(fx.build_generation_deviation()), 1),
        ("whitespace after the end", lambda: sign() + b"\x00\x0c \r\n", 1)):
      with self.subTest(label):
        self.assertEqual(len(verify_signed_pdf(build())), count)

  def test_a_second_signature_on_a_file_certified_against_changes_is_named(self):
    from pyhanko.sign.fields import MDPPerm
    certified = fx.build_signed(certify=True, docmdp_permissions=MDPPerm.NO_CHANGES)
    # pyHanko refuses to sign such a file; other signing tools do not.
    with mock.patch("pyhanko.sign.signers.pdf_signer.PdfSigner._enforce_certification_constraints"):
      twice = fx.build_signed(certified, field="Signature2", common_name="Bob Ionescu")
    self.assertEqual(refusal(verify_signed_pdf, twice), (400, "document_certified_no_changes"))

  def test_an_edit_a_reader_shows_after_the_last_signature_refuses_the_upload(self):
    edited = fx.build_with_page_edit(self.signed)
    classic = fx.build_signed(fx.build_classic())
    for label, raw in (("page edit", edited),
                       ("page edit, then validation data", fx.add_validation_data(edited)),
                       ("page edit before a document timestamp", fx.add_document_timestamp(edited)),
                       ("page swapped through /XRefStm", fx.swap_page_through_xref_stream(classic)),
                       ("/XRefStm disagreeing with the table",
                        fx.swap_page_through_xref_stream(classic, table_keeps_page=True)),
                       ("hybrid-reference validation data", fx.add_hybrid_validation_data(classic)),
                       ("form field filled", fx.fill_form(fx.build_signed_form())),
                       ("catalog changed", fx.build_with_later_revision(self.signed)),
                       ("a damaged document timestamp", fx.damage_last_signature(fx.add_document_timestamp(classic))),
                       ("a trailing comment", classic + b"% appended\n"),
                       ("an unlisted object", fx.add_unlisted_object(classic)),
                       ("an object only a rebuilding reader finds", fx.add_rebuild_only_object(classic))):
      with self.subTest(label):
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_changed_after_signing"))

  def test_the_document_is_the_upload_and_its_signed_part_is_marked(self):
    signed = fx.build_signed(fx.build_classic())
    for label, raw in (("nothing", signed), ("validation data", fx.add_validation_data(signed)),
                       ("a document timestamp", fx.add_document_timestamp(signed))):
      with self.subTest(label):
        signers, document = verify_signed_document(validate_document("c.pdf", b64(raw)))
        self.assertEqual((document.raw, document.sha256_hex, document.size_bytes),
                         (raw, hashlib.sha256(raw).hexdigest(), len(raw)))
        self.assertEqual(document.signed_part, signed)
        self.assertEqual(len(signers), 1)

  def test_content_a_second_signer_slips_in_before_signing_is_refused(self):
    first = fx.build_signed(fx.build_classic(), common_name="Client")
    second = lambda pdf: fx.build_signed(pdf, common_name="Mallory", field="Signature2")
    self.assertEqual(len(verify_signed_pdf(second(first))), 2)
    for label, build in (("generation 70000", fx.add_high_generation_entry),
                         ("object header only a rebuild reads", fx.add_rebuild_only_object),
                         ("two /Pages keys", fx.add_duplicate_pages_key),
                         ("two fields sharing one signature", fx.add_shared_signature_field)):
      with self.subTest(label):
        self.assertEqual(refusal(verify_signed_pdf, second(build(first))), (400, "document_signature_invalid"))

  def test_a_timestamp_field_that_covers_the_page_is_refused(self):
    raw = fx.add_field_document_timestamp(self.signed, box=(0, 0, 200, 200))
    with self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
      self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_changed_after_signing"))
    self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: visible_field")

  def test_a_timestamp_field_does_not_excuse_an_edit_after_the_signature(self):
    form = fx.build_signed_form()
    for label, raw in (("form field filled", fx.add_field_document_timestamp(fx.fill_form(form))),
                       ("page edit", fx.add_field_document_timestamp(fx.build_with_page_edit(self.signed)))):
      with self.subTest(label):
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_changed_after_signing"))

  def test_a_second_signer_may_add_only_a_version_string_to_the_page_tree(self):
    from pyhanko.pdf_utils import generic
    first = fx.build_signed(common_name="Client")
    number = generic.NumberObject(1)

    def nested(writer):
      value = writer.add_object(generic.TextStringObject("2.1.7"))
      fx.add_page_tree_key(value=value)(writer)

    def with_box(writer):
      fx.add_page_tree_key()(writer)
      fx.add_page_tree_key("/MediaBox", generic.ArrayObject([number] * 4))(writer)

    for label, change in (("a number", fx.add_page_tree_key(value=number)), ("an indirect string", nested),
                          ("another key", fx.add_page_tree_key("/Rotate", generic.NumberObject(90))),
                          ("a page attribute beside it", with_box)):
      with self.subTest(label):
        raw = fx.build_signed(first, field="Signature2", change=change)
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))

  def test_a_pdf_that_needs_a_password_or_a_certificate_is_refused(self):
    for label, raw in (("password", fx.build_signed(fx.build_encrypted("secret"), password="secret")),
                       ("certificate", fx.build_certificate_encrypted())):
      with self.subTest(label), self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))
        self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: encrypted")

  def test_a_stream_past_the_limit_is_refused_where_pyhanko_has_no_decode_limits(self):
    if importlib.util.find_spec("pyhanko.pdf_utils.decode_limits"):
      self.skipTest("this pyHanko limits decoding itself")
    from pyhanko.pdf_utils.filters import FlateDecode
    with mock.patch.object(FlateDecode, "decode", FlateDecode.decode), \
         mock.patch.object(pdf_signature, "MAX_STREAM_BYTES", 10):
      pdf_signature._cap_flate_decode()
      self.assertEqual(refusal(FlateDecode().decode, zlib.compress(bytes(11)), None), (400, "document_signature_invalid"))
      self.assertEqual(bytes(FlateDecode().decode(zlib.compress(bytes(10)), None)), bytes(10))

  def test_the_shared_value_rule_refuses_two_fields_with_one_signature(self):
    first = fx.build_signed(fx.build_classic(), common_name="Client")
    raw = fx.build_signed(fx.add_shared_signature_field(first), common_name="Mallory", field="Signature2")
    with self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
      refusal(verify_signed_pdf, raw)
    self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: shared_signature_value")

  def test_the_child_caps_its_memory_before_it_reads_the_file(self):
    with mock.patch.object(pdf_signature, "_limit_memory", side_effect=KeyboardInterrupt) as limit, \
         mock.patch.object(sys, "stdin") as stdin, self.assertRaises(KeyboardInterrupt):
      pdf_signature._main()
    limit.assert_called_once_with()
    stdin.buffer.read.assert_not_called()

  def test_a_hybrid_section_the_first_signer_did_not_sign_is_refused(self):
    from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
    second = lambda pdf: fx.build_signed(pdf, common_name="Mallory", field="Signature2")
    first = fx.build_signed(fx.build_classic(), common_name="Client")
    planted, stream = fx.add_planted_xref_stream(fx.build_classic())
    signed_over_it = fx.build_signed(planted, common_name="Client")
    self.assertEqual(len(verify_signed_pdf(second(signed_over_it))), 2)
    policy = EmbeddedPdfSignature._enforce_hybrid_xref_policy
    for label, raw in (("added after the first signature", second(fx.add_hybrid_validation_data(first))),
                       ("a later table naming a signed stream",
                        second(fx.point_at_xref_stream(signed_over_it, stream)))):
      with self.subTest(label), self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))
        # pyHanko's hybrid refusal itself, not a later check that happens to catch this file
        self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: SignatureValidationError")
    pdf_signature._check(second(fx.build_signed(fx.build_hybrid())))
    self.assertIs(EmbeddedPdfSignature._enforce_hybrid_xref_policy, policy)  # put back after the check

  def test_the_private_pyhanko_names_the_hybrid_rule_reads_still_exist(self):
    from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
    self.assertTrue(callable(EmbeddedPdfSignature._enforce_hybrid_xref_policy))
    sections = pdf_signature._open(fx.build_hybrid(), strict=True).xrefs._xref_sections
    hybrid = [section for section in sections if section.xref_data.hybrid]
    self.assertEqual(len(hybrid), 1)
    for part in (hybrid[0], hybrid[0].xref_data.hybrid):
      self.assertIsInstance(part.meta_info.end_location, int)

  def test_a_second_signer_may_not_change_how_the_file_is_decrypted(self):
    second = lambda pdf: fx.build_signed(pdf, common_name="Mallory", field="Signature2", password="")
    encrypted = fx.build_signed(fx.build_encrypted(), common_name="Client", password="")
    for label, earlier in (
        ("added", fx.add_encryption_entry(fx.build_signed(fx.build_classic(), common_name="Client"))),
        ("replaced", fx.add_encryption_entry(encrypted)),
        ("rewritten as the same object", fx.add_encryption_entry(encrypted, fx.encryption_number(encrypted)))):
      with self.subTest(label), self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
        self.assertEqual(refusal(verify_signed_pdf, second(earlier)), (400, "document_signature_invalid"))
        self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: encryption_changed")

  def test_the_object_0_deviation_does_not_excuse_what_a_second_signer_slips_in(self):
    first = fx.build_signed(fx.build_generation_deviation(), common_name="Client")
    slipped = fx.build_signed(fx.add_high_generation_entry(first), common_name="Mallory", field="Signature2")
    self.assertEqual(refusal(verify_signed_pdf, slipped), (400, "document_signature_invalid"))

  def test_the_cut_must_end_where_a_verified_signature_ends(self):
    signed = fx.build_signed(fx.build_classic())
    forged = fx.add_fake_signature_field(fx.add_rebuild_only_object(signed), signed)
    with self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
      self.assertEqual(refusal(verify_signed_pdf, forged), (400, "document_signature_invalid"))
    self.assertEqual(logs.records[-1].getMessage(), "signed PDF refused: signature_coverage")

  def test_the_child_never_raises_a_lower_memory_limit_it_inherits(self):
    import resource
    unlimited, lower, own = resource.RLIM_INFINITY, 512 * 1024 * 1024, pdf_signature.CHECK_MEMORY_BYTES
    for soft, hard, expected in ((unlimited, unlimited, own), (lower, unlimited, lower), (unlimited, lower, lower)):
      with self.subTest(soft=soft, hard=hard), mock.patch.object(resource, "getrlimit", return_value=(soft, hard)), \
           mock.patch.object(resource, "setrlimit") as set_limit:
        pdf_signature._limit_memory()
        set_limit.assert_called_once_with(resource.RLIMIT_AS, (expected, hard))

  def test_a_byte_range_gap_that_is_not_the_signature_is_refused(self):
    forged = fx.wrap_signature(fx.build_signed(fx.build_classic()))
    self.assertEqual(refusal(verify_signed_pdf, forged), (400, "document_signature_invalid"))

  def test_a_file_that_would_loop_the_parser_is_refused_within_the_time_limit(self):
    looped = fx.add_prev_loop(fx.build_signed(fx.build_classic()))
    invalid, unavailable = (400, "document_signature_invalid"), (503, "signature_check_unavailable")
    # pyHanko 0.25.1 loops on the /Prev ring and 0.38.2 refuses it; the short limit times out on any version.
    for limit, answers in ((5, (invalid, unavailable)), (0.01, (unavailable,))):
      with self.subTest(limit), mock.patch.object(pdf_signature, "CHECK_SECONDS", limit):
        started = time.monotonic()
        self.assertIn(refusal(verify_signed_pdf, looped), answers)
        self.assertLess(time.monotonic() - started, limit + 5)

  def test_running_out_of_memory_is_unavailable_not_an_invalid_signature(self):
    with mock.patch.object(pdf_signature, "_open", side_effect=MemoryError):
      self.assertEqual(refusal(pdf_signature._check, self.signed), (503, "signature_check_unavailable"))

  def test_a_document_timestamp_is_verified_like_a_signature(self):
    stamped = fx.add_document_timestamp(self.signed)
    fake = fx.add_unverifiable_signature(fx.build_unsigned(), "ETSI.RFC3161", kind="DocTimeStamp")
    for label, earlier in (("damaged", fx.damage_last_signature(stamped)), ("fake", fake)):
      with self.subTest(label):  # inside the signed part, so it is checked
        raw = fx.build_signed(earlier, field="Signature2")
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))
    self.assertEqual(refusal(verify_signed_pdf, fx.add_document_timestamp(fx.build_unsigned())),
                     (400, "document_not_signed"))

  def test_sha1_and_md5_signatures_are_refused_on_every_pyhanko(self):
    for digest in ("sha1", "md5"):
      with self.subTest(digest):
        self.assertEqual(refusal(verify_signed_pdf, fx.build_signed(md_algorithm=digest)),
                         (400, "document_signature_invalid"))

  def test_a_weak_digest_in_the_signature_mechanism_or_a_timestamp_imprint_is_refused(self):
    stamped = fx.add_document_timestamp(self.signed, md_algorithm="sha1")
    for label, raw, causes in (
        ("SHA-1 with RSA over a SHA-256 digest",  # pyHanko 0.25.1 refuses this one itself
         fx.build_signed(signer=fx.sha1_mechanism_signer(), md_algorithm="sha256"),
         ("weak_digest", "DisallowedAlgorithmError")),
        ("SHA-1 timestamp imprint", fx.build_signed(stamped, field="Signature2"), ("document_timestamp",))):
      with self.subTest(label), self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))
        self.assertIn(logs.records[-1].getMessage(), ["signed PDF refused: " + cause for cause in causes])

  def test_a_legacy_signature_beside_a_valid_one_is_refused_not_skipped(self):
    for subfilter in ("adbe.pkcs7.sha1", "adbe.x509.rsa_sha1"):
      with self.subTest(subfilter):
        mixed = fx.build_signed(fx.add_unverifiable_signature(fx.build_unsigned(), subfilter))
        self.assertEqual(refusal(verify_signed_pdf, mixed), (400, "document_signature_invalid"))

  def test_a_refusal_logs_its_cause_and_no_document_content(self):
    for raw, cause in ((b"%PDF-1.7\nnot a pdf\n%%EOF", "PdfReadError"),
                       (_encrypted(), "encrypted"),
                       (_spaced_hex(self.signed), "byte_range_gap"),
                       (bytes(pdf_signature.MAX_PDF_BYTES + 1), "too_large")):
      with self.subTest(cause), self.assertLogs(level="WARNING") as logs:
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))
      self.assertEqual([r.getMessage() for r in logs.records], ["signed PDF refused: " + cause])
    refusal(pdf_signature._check, b"%PDF-1.7\nnot a pdf\n%%EOF")  # pyHanko's own warnings can quote the document
    self.assertFalse(logging.getLogger("pyhanko.pdf_utils.reader").isEnabledFor(logging.CRITICAL))

  def test_a_changed_byte_is_invalid(self):
    self.assertEqual(refusal(verify_signed_pdf, fx.flip_signed_byte(self.signed)), (400, "document_signature_invalid"))

  def test_a_truncated_pdf_is_invalid_never_an_error(self):
    self.assertEqual(refusal(verify_signed_pdf, self.signed[:len(self.signed) // 2]),
                     (400, "document_signature_invalid"))


@needs_pyhanko
class TestAgreementUploadGate(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    cls.signed = fx.signed_variant("gate")
    cls.signer = verify_signed_pdf(cls.signed)

  def setUp(self):
    self.documents = FakeDocumentStore()

  def uploads(self):
    """Each gated upload path with the file it takes."""
    d = self.documents
    return {
      "contract": lambda raw: store_contract(d, filename="c.pdf", content_b64=b64(raw), **UPLOADER),
      "contract slot": lambda raw: store_draft_document(d, draft_id="td_1", document_kind="contract",
                                                         filename="c.pdf", content_b64=b64(raw), **UPLOADER),
      "framework_agreement slot": lambda raw: store_draft_document(
        d, draft_id="td_1", document_kind="framework_agreement", filename="c.pdf", content_b64=b64(raw), **UPLOADER),
      "engagement pack": lambda raw: store_engagement_pack(d, engagement_draft_id="ed_1", filename="c.pdf",
                                                           content_b64=b64(raw), **UPLOADER),
      "contract draft file": lambda raw: store_tenant_contract_document(
        d, tenant_id="t_1", contract_id="c_2", filename="c.pdf", content_b64=b64(raw), **UPLOADER),
      "agreement document": lambda raw: store_engagement_document(
        d, filename="c.pdf", content_b64=b64(raw), tenant_id="t_1", kind="agreement", title="Signed", **UPLOADER),
    }

  def test_a_signed_pdf_is_stored_with_its_signer_read_back_by_document_signer(self):
    for label, upload in self.uploads().items():
      with self.subTest(label):
        ref = upload(self.signed)
        bound = {"store": self.documents.name, "ref": ref["ref"]}
        self.assertEqual(document_signer(self.documents, bound), self.signer)
        self.assertEqual(self.documents.envelopes[ref["ref"]]["signer"], self.signer)

  def test_an_agreement_is_stored_as_uploaded(self):
    raw = fx.add_validation_data(self.signed)
    for label, upload in self.uploads().items():
      with self.subTest(label):
        ref = upload(raw)
        stored = self.documents.envelopes[ref["ref"]]
        self.assertEqual(base64.b64decode(stored["content_b64"]), raw)
        for record in (ref, stored):
          self.assertEqual((record["sha256"], record["size_bytes"]), (hashlib.sha256(raw).hexdigest(), len(raw)))
        self.assertNotIn("signed_sha256", ref)
        if label != "agreement document":  # the contract store records what the duplicate guards compare
          self.assertEqual(stored["signed_sha256"], hashlib.sha256(self.signed).hexdigest())

  def test_an_unsigned_pdf_or_an_image_is_refused_before_anything_is_stored(self):
    for label, upload in self.uploads().items():
      for what, raw, code in (("unsigned", fx.build_unsigned(), "document_not_signed"),
                              ("png", PNG, "document_type_not_pdf"),
                              ("tampered", fx.flip_signed_byte(self.signed), "document_signature_invalid")):
        with self.subTest(label=label, file=what):
          self.assertEqual(refusal(upload, raw), (400, code))
    self.assertEqual(self.documents.puts, [])

  def test_a_refusal_before_the_signature_check_logs_its_cause(self):
    for label, upload in self.uploads().items():
      for content, cause in (("not base64!", "invalid_base64"), (b64(PNG), "document_type_not_pdf"),
                             (b64(b"%PDF-" + bytes(MAX_AUTH_DOCUMENT_BYTES)), "too_large")):
        with self.subTest(label=label, cause=cause), self.assertLogs(pdf_signature.__name__, "WARNING") as logs, \
             mock.patch(f"{__name__}.b64", return_value=content):
          refusal(upload, b"")
        self.assertEqual([r.getMessage() for r in logs.records], ["signed PDF refused: " + cause])

  def test_the_other_slots_and_kinds_stay_ungated_and_carry_no_signer(self):
    kinds = [("third_party_consent", PNG), ("other", fx.build_unsigned())]
    for kind, raw in kinds:
      ref = store_engagement_document(self.documents, filename="x.pdf", content_b64=b64(raw), tenant_id="t_1",
                                      kind=kind, title="Doc", **UPLOADER)
      self.assertIsNone(document_signer(self.documents, {"store": "fake", "ref": ref["ref"]}))
    ref = store_draft_document(self.documents, draft_id="td_1", document_kind="data_handling", filename="s.pdf",
                               content_b64=b64(fx.build_unsigned()), **UPLOADER)
    self.assertIsNone(document_signer(self.documents, {"store": "fake", "ref": ref["ref"]}))
    generated = store_generated_document(self.documents, draft_id="td_1", engagement_draft_id=None,
                                         document_kind="contract", filename="g.pdf",
                                         content_b64=b64(fx.build_unsigned()), snapshot="{}", **UPLOADER)
    self.assertIsNone(document_signer(self.documents, {"store": "fake", "ref": generated["document"]["ref"]}))

  def test_a_record_stored_before_the_check_reads_as_no_signer(self):
    self.documents.envelopes["doc-old"] = envelope()
    self.assertIsNone(document_signer(self.documents, {"store": "fake", "ref": "doc-old"}))

  def test_an_unsigned_pdf_stored_before_the_check_still_resolves(self):
    legacy = fx.build_unsigned("legacy")
    self.documents.envelopes["doc-old"] = envelope(raw=legacy)
    self.assertEqual(resolve_contract(self.documents, "doc-old")["sha256"], hashlib.sha256(legacy).hexdigest())
    self.documents.envelopes["doc-slot"] = envelope(raw=legacy, draft_id="td_1", document_kind="data_handling")
    self.assertEqual(resolve_draft_document(self.documents, "doc-slot", draft_id="td_1",
                                            document_kind="data_handling")["ref"], "doc-slot")


@needs_pyhanko
class TestLegacyUnsignedRecordActivation(drafts._ActivationCase):
  def test_a_draft_holding_an_unsigned_record_from_before_the_check_still_activates(self):
    draft_id = self.create(compliance_types=("nis2",))["draft_id"]
    self.complete_fields(draft_id)
    # Stored while uploads were not checked: unsigned bytes in the gated contract slot, no signer in the envelope.
    with mock.patch("extensions.business.cybersec.red_mesh.services.tenant_contract.check_signed_pdf",
                    side_effect=lambda document: (None, document)):
      drafts.ok(self, self.upload(draft_id, raw=fx.build_unsigned("legacy")))
    ref = self.stored(draft_id)["items"]["contract"]["document"]
    self.assertIsNone(document_signer(self.documents, ref))
    request_id = str(drafts.uuid4())
    self.assertEqual(drafts.ok(self, self.activate(draft_id, request_id))["state"], "pending")
    self.finish(draft_id, request_id)
