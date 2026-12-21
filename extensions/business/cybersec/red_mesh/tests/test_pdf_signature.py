"""RM-338: agreement uploads take only a signed, intact PDF; the signers are recorded in the envelope."""
import base64
import hashlib
import importlib.util
import sys
import unittest
from unittest import mock

import pytest

from extensions.business.cybersec.red_mesh.services.engagement_documents import store_engagement_document
from extensions.business.cybersec.red_mesh.services import pdf_signature
from extensions.business.cybersec.red_mesh.services.pdf_signature import SignatureRefused, verify_signed_pdf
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

  def test_a_missing_pyhanko_refuses_with_unavailable(self):
    with mock.patch.dict(sys.modules, {"pyhanko.pdf_utils.reader": None}):
      self.assertEqual(refusal(verify_signed_pdf, fx.signed_pdf()), (503, "signature_check_unavailable"))
    with mock.patch.dict(sys.modules, {"pyhanko.pdf_utils.reader": None}):
      documents = FakeDocumentStore()
      self.assertEqual(refusal(store_contract, documents, filename="c.pdf", content_b64=b64(fx.signed_pdf()),
                               **UPLOADER), (503, "signature_check_unavailable"))
    self.assertEqual(documents.puts, [])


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
      verify_signed_pdf(self.signed)
    self.assertEqual([str(w.message) for w in caught if "trust list" in str(w.message)], [])

  def test_more_signatures_than_the_cap_are_refused(self):
    both = fx.build_signed(self.signed, common_name="Bob Ionescu", field="Signature2")
    with mock.patch.object(pdf_signature, "MAX_SIGNATURES", 1):
      self.assertEqual(refusal(verify_signed_pdf, both), (400, "document_signature_invalid"))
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
    from unittest.mock import PropertyMock
    from pyhanko.pdf_utils.reader import PdfFileReader
    real = list(PdfFileReader(__import__("io").BytesIO(self.signed)).embedded_signatures)
    stamps = [mock.Mock(sig_object={"/Type": "/DocTimeStamp"}) for _ in range(pdf_signature.MAX_SIGNATURES)]
    with mock.patch.object(PdfFileReader, "embedded_signatures", new_callable=PropertyMock,
                           return_value=stamps + real):
      self.assertEqual(refusal(verify_signed_pdf, self.signed), (400, "document_signature_invalid"))
    with mock.patch.object(PdfFileReader, "embedded_signatures", new_callable=PropertyMock,
                           return_value=stamps[:-1] + real):
      self.assertEqual(len(verify_signed_pdf(self.signed)), 1)

  def test_an_oversize_pdf_is_refused(self):
    with mock.patch.object(pdf_signature, "MAX_PDF_BYTES", len(self.signed) - 1):
      self.assertEqual(refusal(verify_signed_pdf, self.signed), (400, "document_signature_invalid"))

  def test_a_signer_subject_is_capped_and_stripped_of_control_characters(self):
    odd = fx.build_signed(common_name="Line\nBreak\x07")
    subject = verify_signed_pdf(odd)[0]["subject"]
    self.assertNotRegex(subject, r"[\x00-\x1f\x7f]")
    self.assertIn("Line", subject)
    with mock.patch.object(pdf_signature, "SUBJECT_MAX", 10):
      self.assertEqual(len(verify_signed_pdf(self.signed)[0]["subject"]), 10)

  def test_an_unsigned_pdf_is_not_signed(self):
    self.assertEqual(refusal(verify_signed_pdf, fx.build_unsigned()), (400, "document_not_signed"))

  def test_a_changed_byte_a_later_revision_and_appended_bytes_are_invalid(self):
    for label, raw in (("flipped byte", fx.flip_signed_byte(self.signed)),
                       ("later unsigned revision", fx.build_with_later_revision(self.signed)),
                       ("appended bytes", self.signed + b"\n% appended\n")):
      with self.subTest(label):
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))

  def test_a_malformed_or_encrypted_pdf_is_invalid_never_an_error(self):
    from io import BytesIO
    from pyhanko.pdf_utils.writer import PdfFileWriter
    writer = PdfFileWriter()
    writer.encrypt("owner")
    encrypted = BytesIO()
    writer.write(encrypted)
    for label, raw in (("garbage", b"%PDF-1.7\nnot a pdf"), ("truncated", self.signed[:len(self.signed) // 2]),
                       ("encrypted", encrypted.getvalue())):
      with self.subTest(label):
        self.assertEqual(refusal(verify_signed_pdf, raw), (400, "document_signature_invalid"))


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

  def test_an_unsigned_pdf_or_an_image_is_refused_before_anything_is_stored(self):
    for label, upload in self.uploads().items():
      for what, raw, code in (("unsigned", fx.build_unsigned(), "document_not_signed"),
                              ("png", PNG, "document_type_not_pdf"),
                              ("tampered", fx.flip_signed_byte(self.signed), "document_signature_invalid")):
        with self.subTest(label=label, file=what):
          self.assertEqual(refusal(upload, raw), (400, code))
    self.assertEqual(self.documents.puts, [])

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
                    return_value=None):
      drafts.ok(self, self.upload(draft_id, raw=fx.build_unsigned("legacy")))
    ref = self.stored(draft_id)["items"]["contract"]["document"]
    self.assertIsNone(document_signer(self.documents, ref))
    request_id = str(drafts.uuid4())
    self.assertEqual(drafts.ok(self, self.activate(draft_id, request_id))["state"], "pending")
    self.finish(draft_id, request_id)
