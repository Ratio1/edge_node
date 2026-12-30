"""RM-340 phase 2: the signed assessment report upload, its identification and its storage.

Identification is exercised on real PDFs (pyHanko signatures, pypdf text extraction); the endpoints
run through the real tenant admission of `read_endpoint_fixture`, with R1FS replaced by a dict.
"""
import base64
from types import SimpleNamespace
from copy import deepcopy
import hashlib
import json
import re
import sys
import threading
import time
import unittest
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from unittest import mock

from .conftest import mock_plugin_modules  # noqa: F401  (installs the plugin stubs)
from .read_endpoint_fixtures import allow_pentester, as_role, designate_reviewer, read_endpoint_fixture
from .report_pdf_fixture import XMP, build_report, edit_then_sign, rewrite, sign
from .signed_pdf_fixture import (
  add_document_timestamp, add_info, add_validation_data, build_signed, build_unsigned, build_with_later_revision,
  flip_signed_byte)
from .test_tenant_rulebook_scope import allow_pentester_in, second_tenant
from extensions.business.cybersec.red_mesh.constants import RUN_MODE_CONTINUOUS_MONITORING
from extensions.business.cybersec.red_mesh.attestation_v2.body import link_hash
from extensions.business.cybersec.red_mesh import report_identify
from extensions.business.cybersec.red_mesh.services import pdf_signature, report_upload
from extensions.business.cybersec.red_mesh.repositories import JobStateRepository

REAL = Path(__file__).parent / "fixtures" / "report-identity-assessment.pdf"
REAL_SHA = "df7fedc5f5302e8dbc3b515970e67b37f652321bf57c929e89c413d2825b7a0d"


def sha(raw):
  return hashlib.sha256(raw).hexdigest()


def refused(case, result, code):
  case.assertEqual((result.get("success"), result.get("error")), (False, code), result)


class FakeR1fs:
  """Just enough of R1FS for the document store: add_json, get_json, delete_file."""

  def __init__(self):
    self.files, self.fail_delete = {}, False

  def add_json(self, payload, show_logs=False):
    cid = "Qm" + "".join("ABCDEFGHIJ"[int(c)] for c in str(len(self.files) + 1)).rjust(44, "A")
    self.files[cid] = payload
    return cid

  def get_json(self, cid, **kwargs):
    return self.files.get(cid)

  def delete_file(self, cid, **kwargs):
    return self.files.pop(cid, None) is not None


@contextmanager
def reviewer(role="tenant_admin"):
  with read_endpoint_fixture(bound=True) as fx:
    tenant = as_role(fx, role)
    allow_pentester(fx)
    designate_reviewer(fx)
    fx.owner.r1fs = FakeR1fs()
    fx.owner._get_job_from_cstore = lambda job_id: deepcopy(fx.store.jobs.get(job_id))
    yield fx, tenant


def upload(fx, tenant, pdf, **extra):
  return fx.Plugin.upload_signed_report(fx.owner, filename="report.pdf", content_b64=base64.b64encode(pdf).decode(),
                                        request_actor=fx.actor, tenant_id=tenant, **extra)


def record(fx, tenant, raw, pass_nr=1, job_id="job-1"):
  return fx.Plugin.report_hash_record(fx.owner, job_id, pass_nr, sha(raw), request_actor=fx.actor, tenant_id=tenant)


def listing(fx, tenant, job_id="job-1"):
  return fx.Plugin.list_signed_reports(fx.owner, job_id, request_actor=fx.actor, tenant_id=tenant)


def download(fx, tenant, pass_nr=1, revision=None):
  return fx.Plugin.download_signed_report(fx.owner, "job-1", pass_nr, revision, request_actor=fx.actor, tenant_id=tenant)


def checked(pdf, index):
  """`check_upload` on a real signed PDF with a recorded hash index, without the endpoint: the identity or the refusal."""
  result = report_upload.check_upload(base64.b64encode(pdf).decode(), "r.pdf", lambda raw: index)
  return result[2] if isinstance(result, tuple) else result


class TestIdentification(unittest.TestCase):
  """Identification on real signed PDFs, without the endpoint."""

  def test_an_incremental_signature_over_a_recorded_report_is_unchanged(self):
    original = build_report()
    identity = checked(sign(original), {sha(original): ("job-1", 1)})
    self.assertEqual(identity, {"job_id": "job-1", "pass_nr": 1, "identified_by": "generated_hash", "unchanged": True})

  def test_a_full_rewrite_is_identified_by_the_printed_id_and_never_unchanged(self):
    original = build_report()
    identity = checked(sign(rewrite(original)), {sha(original): ("job-1", 1)})
    self.assertEqual((identity["identified_by"], identity["unchanged"]), ("printed_id", False))

  def test_a_report_id_with_dots_colons_or_over_64_characters_identifies(self):
    channels = {"printed footer": {"info": False, "xmp": False}, "info metadata": {"footer": False, "xmp": False}}
    for name, only in channels.items():  # each channel alone, so each regex is proved
      for job_id in ("job.2:x", "j" * 100):
        with self.subTest(channel=name, job_id=job_id):
          identity = report_upload.identify_report(sign(build_report(job_id=job_id, **only)), {})
          self.assertEqual(identity["job_id"], job_id)

  def test_the_xmp_job_id_pattern_takes_dots_colons_and_100_characters(self):
    # pyHanko rewrites the XMP stream on write, so no built PDF carries XMP alone: the pattern is checked on the text
    for job_id in ("job.2:x", "j" * 100):
      found = re.search(report_identify._XMP % "JobId", XMP.format(job=job_id, nr=1))
      self.assertEqual(found[1], job_id)

  def test_metadata_alone_and_footer_alone_each_identify(self):
    self.assertEqual(report_upload.identify_report(sign(build_report(footer=False)))["identified_by"], "metadata")
    self.assertEqual(report_upload.identify_report(sign(build_report(info=False, xmp=False)))["identified_by"],
                     "printed_id")

  def test_no_identifier_and_disagreeing_identifiers_are_refused(self):
    for pdf, code in ((sign(build_report(info=False, xmp=False, footer=False)), "report_unidentified"),
                      (sign(build_report(footer_job="job-2")), "report_identity_conflict"),
                      (sign(build_report(footer_pass=3)), "report_identity_conflict")):
      with self.assertRaises(report_upload._Refused) as raised:
        report_upload.identify_report(pdf)
      self.assertEqual(raised.exception.code, code)

  def test_a_recorded_hash_that_disagrees_with_the_embedded_id_is_a_conflict(self):
    original = build_report()
    refused(self, checked(sign(original), {sha(original): ("job-2", 1)}), "report_identity_conflict")

  def test_an_edit_before_signing_still_matches_the_original_but_is_not_unchanged(self):
    original = build_report()
    identity = checked(edit_then_sign(original), {sha(original): ("job-1", 1)})
    self.assertEqual((identity["identified_by"], identity["unchanged"]), ("generated_hash", False))

  def test_validation_data_and_document_timestamps_after_the_signature_leave_a_report_unchanged(self):
    original = build_report(xmp=False)  # pyHanko 0.38 rewrites XMP on every update
    for label, pdf, unchanged in (
        ("validation data", add_validation_data(sign(original)), True),
        ("document timestamp", add_document_timestamp(add_validation_data(sign(original))), True),
        ("edited before signing", add_validation_data(edit_then_sign(original)), False)):
      with self.subTest(label):
        identity = checked(pdf, {sha(original): ("job-1", 1)})
        self.assertEqual((identity["identified_by"], identity["unchanged"]), ("generated_hash", unchanged))

  def test_only_the_signed_part_of_a_report_is_identified_and_the_whole_upload_is_hashed_and_returned(self):
    signed = sign(build_report(xmp=False))
    nameless = sign(build_report(info=False, xmp=False, footer=False))
    claim = {"RedMeshKind": "assessment", "RedMeshJobId": "job-2", "RedMeshPass": "1"}
    for checked_upload in (report_upload.check_upload, report_upload.check_reviewed):
      with self.subTest(checked_upload.__name__):
        whole = add_validation_data(signed)
        args = (base64.b64encode(whole).decode(), "r.pdf")
        if checked_upload is report_upload.check_upload:
          document, _, identity = checked_upload(*args, lambda raw: {})
          self.assertEqual(identity["job_id"], "job-1")
        else:
          document = checked_upload(*args)
        self.assertEqual((document.raw, document.sha256_hex, document.size_bytes, document.signed_part),
                         (whole, sha(whole), len(whole), signed))
        claimed = checked_upload(base64.b64encode(add_info(signed, claim)).decode(), "r.pdf",
                                 *([lambda raw: {}] if checked_upload is report_upload.check_upload else []))
        if checked_upload is report_upload.check_upload:  # what is appended names nothing
          self.assertEqual(claimed[2]["job_id"], "job-1")
          claimed = claimed[0]
        self.assertEqual((claimed.signed_part, claimed.changed_after_signing), (signed, True))
    self.assertEqual(checked(add_info(nameless, claim), {})["error"], "report_unidentified")

  def test_a_report_encrypted_with_an_empty_password_is_identified(self):
    from pypdf import PdfWriter
    for algorithm in ("AES-128", "AES-256"):
      with self.subTest(algorithm):
        writer = PdfWriter(clone_from=BytesIO(build_report()))
        writer.encrypt("", "owner", algorithm=algorithm)
        out = BytesIO()
        writer.write(out)
        signed = build_signed(out.getvalue(), password="")
        identity = checked(signed, {})
        self.assertEqual((identity["job_id"], identity["identified_by"]), ("job-1", "metadata"))

  def test_an_upload_refused_outside_the_signature_check_logs_its_cause(self):
    large = base64.b64encode(b"%PDF-" + bytes(report_upload.MAX_PDF_BYTES)).decode()
    for label, content, cause in (("over the signed-PDF cap", large, "too_large"), ("empty", "", "empty")):
      for upload in (lambda: report_upload.check_upload(content, "r.pdf", lambda raw: {}),
                     lambda: report_upload.check_reviewed(content, "r.pdf")):
        with self.subTest(label), self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
          self.assertEqual(upload()["error"], cause)
        self.assertEqual([r.getMessage() for r in logs.records], ["signed PDF refused: " + cause])
    nameless = sign(build_unsigned())
    with self.assertLogs(pdf_signature.__name__, "WARNING") as logs:
      self.assertEqual(checked(nameless, {})["error"], "report_unidentified")
    self.assertEqual([r.getMessage() for r in logs.records], ["signed PDF refused: report_unidentified"])

  def test_an_end_of_line_a_signing_tool_adds_after_the_marker_does_not_hide_the_original(self):
    original = build_report()
    for eol in (b"\n", b"\r\n", b"\r"):
      with self.subTest(eol=eol):
        identity = checked(sign(original + eol), {sha(original): ("job-1", 1)})
        self.assertEqual((identity["identified_by"], identity["unchanged"]), ("generated_hash", True))
    # A browser that hashed the buffer with its end-of-line is matched too.
    identity = checked(sign(original + b"\n"), {sha(original + b"\n"): ("job-1", 1)})
    self.assertEqual(identity["identified_by"], "generated_hash")

  def test_a_literal_end_marker_inside_a_content_stream_does_not_hide_the_original(self):
    original = build_report(comment="% %%EOF is only a comment here")
    self.assertEqual(original.count(b"%%EOF"), 2)
    identity = checked(sign(original), {sha(original): ("job-1", 1)})
    self.assertEqual((identity["identified_by"], identity["unchanged"]), ("generated_hash", True))

  def test_the_real_p1_fixture_is_identified_by_all_three_sources(self):
    raw = REAL.read_bytes()
    self.assertEqual(sha(raw), REAL_SHA)
    expected = ("a012664b-1234-5678-9abc-def012345678", 2)
    self.assertEqual(report_upload._metadata_pair(raw), expected)
    self.assertEqual(report_upload._printed_pairs(raw, lambda: None), {expected})
    identity = checked(build_signed(raw), {REAL_SHA: expected})
    self.assertEqual(identity, {"job_id": expected[0], "pass_nr": 2, "identified_by": "generated_hash", "unchanged": True})
    self.assertEqual(report_upload.identify_report(build_signed(raw))["identified_by"], "metadata")

  def _killed_at_the_deadline(self, child_source):
    import multiprocessing
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
      script = Path(tmp) / "child.py"
      script.write_text(child_source)
      with mock.patch.object(report_upload, "DEADLINE_SECONDS", 1), mock.patch.object(report_upload, "_CHILD", script):
        started = time.monotonic()
        with self.assertRaises(report_upload._Refused) as raised:
          report_upload.identify_report(sign(build_report()))
    self.assertEqual(raised.exception.code, "report_identify_timeout")
    self.assertLess(time.monotonic() - started, 5)
    self.assertEqual(multiprocessing.active_children(), [])

  def test_an_identification_that_never_answers_is_killed_at_the_deadline(self):
    self._killed_at_the_deadline("import sys, time\nsys.stdin.buffer.read()\ntime.sleep(30)\n")

  def test_the_deadline_covers_a_child_that_is_slow_to_start(self):
    self._killed_at_the_deadline("import time\ntime.sleep(30)\n")

  def test_a_child_that_crashes_or_prints_garbage_is_unidentified(self):
    import tempfile
    for source in ("raise SystemExit(3)\n", "print('not json')\n"):
      with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "child.py"
        script.write_text(source)
        with mock.patch.object(report_upload, "_CHILD", script), self.assertRaises(report_upload._Refused) as raised:
          report_upload.identify_report(sign(build_report()))
        self.assertEqual(raised.exception.code, "report_unidentified")

  def test_a_content_stream_that_inflates_past_the_cap_is_refused_quickly(self):
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.writer import PdfFileWriter
    import pypdf
    import zlib
    writer = PdfFileWriter()
    # 40 MB: over the 16 MB cap, under pypdf's own 75 MB default, so only `_pypdf_limits` refuses it.
    bomb = generic.StreamObject(dict_data={generic.NameObject("/Filter"): generic.NameObject("/FlateDecode")},
                                encoded_data=zlib.compress(b"0" * (40 * 1024 * 1024), 9))
    writer.insert_page(generic.DictionaryObject({
      generic.NameObject("/Type"): generic.NameObject("/Page"),
      generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 20, 20)]),
      generic.NameObject("/Contents"): writer.add_object(bomb), generic.NameObject("/Resources"): generic.DictionaryObject()}))
    from io import BytesIO
    out = BytesIO()
    writer.write(out)
    with report_upload._pypdf_limits(), self.assertRaises(Exception):
      pypdf.PdfReader(BytesIO(out.getvalue())).pages[0].get_contents().get_data()
    started = time.monotonic()
    with self.assertRaises(report_upload._Refused) as raised:
      report_upload.identify_report(sign(out.getvalue()))
    self.assertEqual(raised.exception.code, "report_unidentified")
    self.assertLess(time.monotonic() - started, 8)

  def test_pypdf_decode_caps_are_lowered_while_identifying(self):
    import pypdf
    with report_upload._pypdf_limits():
      self.assertEqual(pypdf.get_configuration().zlib_maximum_output_length, report_upload.PYPDF_STREAM_CAP)
    self.assertGreater(pypdf.get_configuration().zlib_maximum_output_length, report_upload.PYPDF_STREAM_CAP)


class TestHashRecord(unittest.TestCase):

  def test_a_hash_is_recorded_once_per_pass_and_a_repeat_changes_nothing(self):
    with reviewer() as (fx, tenant):
      raw = build_report()
      self.assertEqual(record(fx, tenant, raw)["recorded"], True)
      writes = len(fx.store.writes)
      self.assertEqual(record(fx, tenant, raw)["recorded"], True)
      self.assertEqual(len(fx.store.writes), writes)

  def test_the_same_hash_for_another_pass_is_a_conflict(self):
    with reviewer() as (fx, tenant):
      fx.job["pass_count"] = 2
      raw = build_report()
      record(fx, tenant, raw, 1)
      refused(self, record(fx, tenant, raw, 2), "report_hash_conflict")

  def test_refusals_name_the_job_the_pass_and_the_limit(self):
    with reviewer() as (fx, tenant):
      refused(self, record(fx, tenant, b"a", job_id="nope"), "report_job_unknown")
      refused(self, record(fx, tenant, b"a", pass_nr=2), "report_pass_unknown")
      refused(self, record(fx, tenant, b"a", pass_nr=0), "report_pass_unknown")
      refused(self, fx.Plugin.report_hash_record(fx.owner, "job-1", 1, "XYZ", request_actor=fx.actor, tenant_id=tenant),
              "report_hash_invalid")
      for number in range(report_upload.HASH_LIMIT):
        self.assertTrue(record(fx, tenant, str(number).encode())["recorded"])
      refused(self, record(fx, tenant, b"one too many"), "report_hash_limit")

  def test_an_unconfirmed_hash_write_answers_503_and_never_recorded(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_hash") else real(**kw)
      result = record(fx, tenant, build_report())
      self.assertEqual((result.get("success"), result.get("status_code"), result.get("recorded")), (False, 503, None))
      self.assertEqual(fx.owner.chainstore_hgetall(hkey="%s:report_hash" % fx.owner.cfg_instance_id) or {}, {})

  def test_a_hash_retry_after_an_unconfirmed_write_is_written_again_and_recorded_only_when_confirmed(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      def lands_unconfirmed(**kw):  # saved locally, the peers never answer
        real(**kw)
        return False
      fx.owner.chainstore_hset = lands_unconfirmed
      raw = build_report()
      for _ in range(2):
        result = record(fx, tenant, raw)
        self.assertEqual((result.get("success"), result.get("status_code"), result.get("recorded")), (False, 503, None))
      fx.owner.chainstore_hset = real
      self.assertEqual(record(fx, tenant, raw)["recorded"], True)

  def test_a_view_only_user_records_a_download_and_another_tenant_cannot(self):
    with reviewer("tenant_user") as (fx, tenant):
      self.assertTrue(record(fx, tenant, build_report())["recorded"])
    with reviewer() as (fx, tenant):
      other = second_tenant(fx)
      allow_pentester_in(fx, other)
      fx.store.data[("deployment:auth", "reader")]["memberships"] = [{"role": "tenant_admin", "tenant_id": other}]
      refused(self, record(fx, other, build_report()), "report_job_unknown")


class TestUpload(unittest.TestCase):

  def test_a_signed_report_is_filed_on_the_job_and_pass_it_names_and_downloads_byte_for_byte(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      record(fx, tenant, original)
      signed = sign(original)
      result = upload(fx, tenant, signed, request_id="r-1")
      self.assertEqual((result["status"], result["job_id"], result["pass_nr"], result["revision"]), ("ok", "job-1", 1, 1))
      self.assertEqual((result["identified_by"], result["unchanged"], result["anchor_state"]),
                       ("generated_hash", True, "disabled"))
      self.assertEqual(result["sha256"], sha(signed))
      self.assertEqual(result["signers"][0]["subject"], "O=Example Holdings SRL,CN=Ana Pop")
      downloaded = download(fx, tenant)
      self.assertEqual(base64.b64decode(downloaded["content_b64"]), signed)
      for payload in (result, downloaded, listing(fx, tenant)):
        self.assertNotIn("cid", str(payload).lower().replace("cidr", ""), payload)

  def test_the_uploaded_anchored_and_downloaded_file_have_one_sha256(self):
    with reviewer() as (fx, tenant), anchoring() as anchors:
      pdf = add_document_timestamp(add_validation_data(sign(build_report(xmp=False)))) + b"\n"
      result = upload(fx, tenant, pdf, request_id="r-1")
      downloaded = download(fx, tenant)
      self.assertEqual({sha(pdf), result["sha256"], anchors.calls[0]["payload"]["file_sha256"], downloaded["sha256"],
                        sha(base64.b64decode(downloaded["content_b64"]))}, {sha(pdf)})

  def test_the_full_version_of_a_report_stored_cut_is_a_new_revision_and_only_identical_bytes_are_unchanged(self):
    with reviewer() as (fx, tenant):
      original = build_report(xmp=False)
      record(fx, tenant, original)
      cut = sign(original)  # what a row from before RM-410 holds
      full = add_validation_data(cut)
      self.assertEqual(upload(fx, tenant, cut, request_id="r-1")["revision"], 1)
      second = upload(fx, tenant, full, request_id="r-2")
      self.assertEqual((second["revision"], second.get("idempotent_replay"), second["sha256"]), (2, None, sha(full)))
      third = upload(fx, tenant, full, request_id="r-3")
      self.assertEqual((third["revision"], third["idempotent_replay"]), (2, True))
      self.assertEqual(base64.b64decode(download(fx, tenant, 1, 1)["content_b64"]), cut)

  def test_a_request_id_reused_for_another_file_is_refused(self):
    with reviewer() as (fx, tenant):
      cut = sign(build_report(xmp=False))
      upload(fx, tenant, cut, request_id="r-1")
      refused(self, upload(fx, tenant, add_validation_data(cut), request_id="r-1"), "report_request_id_conflict")
      self.assertEqual(len(fx.owner.r1fs.files), 1)

  def test_the_next_upload_is_the_next_revision_and_a_retry_is_a_replay(self):
    with reviewer() as (fx, tenant):
      pdf_a = sign(build_report(label="a"))
      first = upload(fx, tenant, pdf_a, request_id="r-1")
      again = upload(fx, tenant, pdf_a, request_id="r-1")
      self.assertEqual((again["revision"], again["idempotent_replay"]), (1, True))
      second = upload(fx, tenant, sign(build_report(label="b")), request_id="r-2")
      self.assertEqual((first["revision"], second["revision"]), (1, 2))
      self.assertEqual(len(fx.owner.r1fs.files), 2)
      self.assertEqual([row["revision"] for row in listing(fx, tenant)["signed_reports"]], [2, 1])
      self.assertEqual(base64.b64decode(download(fx, tenant, 1, 1)["content_b64"]), pdf_a)
      self.assertEqual(download(fx, tenant)["revision"], 2)

  def test_a_revision_tombstoned_by_a_partial_purge_is_never_reused(self):
    with reviewer() as (fx, tenant):
      self.assertEqual(upload(fx, tenant, sign(build_report(label="a")), request_id="r-1")["revision"], 1)
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value=None)  # tombstoned; the job record stays
      self.assertEqual(upload(fx, tenant, sign(build_report(label="b")), request_id="r-2")["revision"], 2)

  def test_the_verdict_and_the_nis2_review_are_untouched(self):
    with reviewer() as (fx, tenant):
      before = {key: value for key, value in fx.store.data.items() if "report_review" in str(key[0])}
      self.assertEqual(upload(fx, tenant, sign(build_report()))["status"], "ok")
      self.assertEqual({key: value for key, value in fx.store.data.items() if "report_review" in str(key[0])}, before)

  def test_an_unsigned_a_tampered_and_a_non_pdf_upload_are_refused(self):
    with reviewer() as (fx, tenant):
      refused(self, upload(fx, tenant, build_report()), "document_not_signed")
      refused(self, upload(fx, tenant, flip_signed_byte(sign(build_report()))), "document_signature_invalid")
      refused(self, upload(fx, tenant, b"\x89PNG\r\n\x1a\n" + b"0" * 20), "document_type_not_pdf")
      self.assertEqual(fx.owner.r1fs.files, {})

  def test_an_unidentified_a_conflicting_and_a_mismatched_upload_are_refused_before_storage(self):
    with reviewer() as (fx, tenant):
      refused(self, upload(fx, tenant, sign(build_signed_blank())), "report_unidentified")
      refused(self, upload(fx, tenant, sign(build_report(footer_job="job-9"))), "report_identity_conflict")
      refused(self, upload(fx, tenant, sign(build_report()), job_id="job-2"), "report_job_mismatch")
      self.assertEqual(fx.owner.r1fs.files, {})

  def test_an_unknown_job_an_unknown_pass_and_a_job_still_running_are_refused(self):
    with reviewer() as (fx, tenant):
      refused(self, upload(fx, tenant, sign(build_report("job-404"))), "report_job_unknown")
      refused(self, upload(fx, tenant, sign(build_report(pass_nr=7))), "report_pass_unknown")
      fx.job["job_status"] = "RUNNING"
      fx.job["pass_reports"] = []
      refused(self, upload(fx, tenant, sign(build_report())), "job_not_finalized")

  def test_pass_three_of_a_continuous_job_is_valid_while_pass_four_exists(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2, 3, 4)])
      result = upload(fx, tenant, sign(build_report(pass_nr=3)))
      self.assertEqual((result["status"], result["pass_nr"], result["revision"]), ("ok", 3, 1))
      self.assertEqual(upload(fx, tenant, sign(build_report(pass_nr=4, label="x")))["pass_nr"], 4)

  def test_a_report_whose_hash_was_never_recorded_is_filed_by_its_embedded_id(self):
    with reviewer() as (fx, tenant):
      result = upload(fx, tenant, sign(build_report()))
      self.assertEqual((result["identified_by"], result["unchanged"], result["download_recorded"]),
                       ("metadata", False, False))
      self.assertNotIn("matched_by", result)
      record(fx, tenant, b"some other download")
      other = upload(fx, tenant, sign(build_report(label="n")))
      self.assertEqual((other["download_recorded"], "matched_by" in other, "matched_at" in other), (False, False, False))

  def test_an_upload_of_a_recorded_report_names_who_recorded_it_and_when(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      recorder = "Other-Reviewer"
      self.assertTrue(report_upload.record_report_hash(fx.owner, "job-1", 1, sha(original), checked_job=deepcopy(fx.job),
                                                       actor=recorder, tenant_id=tenant)["recorded"])
      result = upload(fx, tenant, sign(original))
      self.assertTrue(result["download_recorded"])
      self.assertEqual(result["matched_by"], "other-reviewer")
      self.assertNotEqual(result["matched_by"], result["uploaded_by"])
      self.assertRegex(result["matched_at"], r"^\d{4}-\d\d-\d\dT")
      self.assertEqual(listing(fx, tenant)["signed_reports"][0]["matched_by"], result["matched_by"])

  def test_a_failed_row_write_keeps_a_file_that_an_earlier_revision_shares_by_cid(self):
    with reviewer() as (fx, tenant):
      upload(fx, tenant, sign(build_report(label="a")))
      shared = next(iter(fx.owner.r1fs.files))
      fx.owner.r1fs.add_json = lambda payload, show_logs=False: shared
      real = fx.owner.chainstore_hset
      def failing(*, hkey, key, value):
        if hkey.endswith(":report_signed"):
          raise RuntimeError("store down")
        return real(hkey=hkey, key=key, value=value)
      fx.owner.chainstore_hset = failing
      self.assertFalse(upload(fx, tenant, sign(build_report(label="b"))).get("status") == "ok")
      self.assertIn(shared, fx.owner.r1fs.files)

  def test_a_failed_row_write_with_the_store_down_still_deletes_the_new_file_and_keeps_a_shared_one(self):
    with reviewer() as (fx, tenant):
      upload(fx, tenant, sign(build_report(label="a")))
      shared = next(iter(fx.owner.r1fs.files))
      real_hset, real_hgetall = fx.owner.chainstore_hset, fx.owner.chainstore_hgetall
      def down(*, hkey, **kwargs):
        raise RuntimeError("store down")
      def fail_after_put(*, hkey, key, value):
        if hkey.endswith(":report_signed"):
          fx.owner.chainstore_hgetall = down
          raise RuntimeError("store down")
        return real_hset(hkey=hkey, key=key, value=value)
      fx.owner.chainstore_hset = fail_after_put
      self.assertFalse(upload(fx, tenant, sign(build_report(label="b"))).get("status") == "ok")
      self.assertEqual(list(fx.owner.r1fs.files), [shared])
      fx.owner.chainstore_hgetall = real_hgetall
      fx.owner.r1fs.add_json = lambda payload, show_logs=False: shared
      fx.owner.chainstore_hset = fail_after_put
      self.assertFalse(upload(fx, tenant, sign(build_report(label="c"))).get("status") == "ok")
      self.assertIn(shared, fx.owner.r1fs.files)

  def test_a_job_purged_while_the_upload_waited_gets_no_file_and_no_row(self):
    with reviewer() as (fx, tenant):
      job = deepcopy(fx.job)
      fx.store.jobs.pop("job-1")
      identity = {"job_id": "job-1", "pass_nr": 1, "identified_by": "metadata", "unchanged": False}
      from extensions.business.cybersec.red_mesh.services.authorization_upload import validate_document
      document = validate_document("r.pdf", base64.b64encode(sign(build_report())).decode(), accepted=("application/pdf",))
      result = report_upload.store_signed_report(
        fx.owner, mock.Mock(), job_id="job-1", checked_job=job, identity=identity, document=document, signers=[],
        actor="reader", tenant_id=tenant, request_id="r-1")
      refused(self, result, "report_job_unknown")
      self.assertEqual(fx.owner.chainstore_hgetall(hkey=f"{fx.owner.cfg_instance_id}:report_signed") or {}, {})

  def test_another_tenant_cannot_upload_list_or_download(self):
    with reviewer() as (fx, tenant):
      upload(fx, tenant, sign(build_report()))
      other = second_tenant(fx)
      allow_pentester_in(fx, other)
      fx.store.data[("deployment:auth", "reader")]["memberships"] = [{"role": "tenant_admin", "tenant_id": other}]
      refused(self, upload(fx, other, sign(build_report(label="z"))), "report_job_unknown")
      refused(self, listing(fx, other), "report_job_unknown")
      refused(self, download(fx, other), "report_job_unknown")
      self.assertEqual(len(fx.owner.r1fs.files), 1)

  def test_a_chainstore_failure_while_checking_an_upload_is_an_opaque_503(self):
    with reviewer() as (fx, tenant):
      def down(*, hkey):
        raise RuntimeError("chainstore down")
      fx.owner.chainstore_hgetall = down
      result = upload(fx, tenant, sign(build_report()))
      self.assertEqual((result["error"], result["status_code"]), ("unavailable", 503), result)

  def test_every_report_endpoint_demands_a_tenant(self):
    with reviewer() as (fx, tenant):
      pdf = base64.b64encode(sign(build_report())).decode()
      calls = (lambda: fx.Plugin.report_hash_record(fx.owner, "job-1", 1, "0" * 64, request_actor=fx.actor, tenant_id=None),
               lambda: fx.Plugin.upload_signed_report(fx.owner, filename="r.pdf", content_b64=pdf, request_actor=fx.actor,
                                                      tenant_id=None),
               lambda: fx.Plugin.list_signed_reports(fx.owner, "job-1", request_actor=fx.actor, tenant_id=None),
               lambda: fx.Plugin.download_signed_report(fx.owner, "job-1", 1, None, request_actor=fx.actor, tenant_id=None))
      for call in calls:
        self.assertEqual(call()["status_code"], 400)

  def test_a_view_only_user_lists_and_downloads_but_another_tenants_hash_does_not_identify(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report())
      upload(fx, tenant, pdf)
      as_role(fx, "tenant_user")
      self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 1)
      self.assertEqual(base64.b64decode(download(fx, tenant)["content_b64"]), pdf)
      original = build_report(info=False, xmp=False, footer=False)
      record(fx, tenant, original)
      other = second_tenant(fx)
      self.assertEqual(report_upload.hash_index(fx.owner, other), {})
      self.assertEqual(list(report_upload.hash_index(fx.owner, tenant)), [sha(original)])

  def test_a_view_only_list_is_a_pure_read_and_an_uploader_list_still_sweeps(self):
    with reviewer() as (fx, tenant):
      with anchoring():
        upload(fx, tenant, sign(build_report()))
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      row = fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1")
      fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value={**row, "anchor_state": "pending"})
      as_role(fx, "tenant_user")
      with anchoring() as anchors, mock.patch.object(fx.owner, "chainstore_hset") as writes:
        self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 1)
        self.assertEqual((anchors.calls, writes.call_count), ([], 0))
      as_role(fx, "tenant_admin")
      designate_reviewer(fx)
      with anchoring() as anchors:
        listing(fx, tenant)
        self.assertEqual(len(anchors.calls), 1)

  def test_a_view_only_account_cannot_upload(self):
    with reviewer("tenant_user") as (fx, tenant):
      result = upload(fx, tenant, sign(build_report()))
      self.assertFalse(result["success"], result)
      self.assertEqual(fx.owner.r1fs.files, {})

  def test_concurrent_uploads_get_distinct_revisions(self):
    with reviewer() as (fx, tenant):
      results = []
      def go(number):
        results.append(upload(fx, tenant, sign(build_report(label=str(number))), request_id=f"r-{number}"))
      threads = [threading.Thread(target=go, args=(n,)) for n in range(5)]
      [t.start() for t in threads]
      [t.join() for t in threads]
      self.assertEqual(sorted(r["revision"] for r in results), [1, 2, 3, 4, 5], results)

  def test_a_failed_revision_write_removes_the_stored_file_and_a_retry_succeeds(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report())
      real = fx.owner.chainstore_hset
      def failing(*, hkey, key, value):
        if hkey.endswith(":report_signed"):
          raise RuntimeError("store down")
        return real(hkey=hkey, key=key, value=value)
      fx.owner.chainstore_hset = failing
      self.assertFalse(upload(fx, tenant, pdf, request_id="r-1").get("status") == "ok")
      self.assertEqual(fx.owner.r1fs.files, {})
      fx.owner.chainstore_hset = real
      retry = upload(fx, tenant, pdf, request_id="r-1")
      self.assertEqual((retry["status"], retry["revision"]), ("ok", 1))
      self.assertEqual(len(fx.owner.r1fs.files), 1)

  def test_an_unconfirmed_row_write_keeps_the_file_answers_503_and_a_retry_after_it_landed_downloads(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      def lands_unconfirmed(**kw):  # the write reaches the local store, the peers never answer
        real(**kw)
        return False
      fx.owner.chainstore_hset = lands_unconfirmed
      pdf = sign(build_report())
      result = upload(fx, tenant, pdf, request_id="r-1")
      self.assertEqual((result.get("success"), result.get("status_code")), (False, 503), result)
      self.assertEqual(len(fx.owner.r1fs.files), 1)  # the row may be live: the file stays
      fx.owner.chainstore_hset = real
      retry = upload(fx, tenant, pdf, request_id="r-1")
      self.assertEqual((retry["status"], retry["revision"], retry["idempotent_replay"]), ("ok", 1, True))
      self.assertEqual(base64.b64decode(download(fx, tenant)["content_b64"]), pdf)

  def test_an_unconfirmed_row_write_that_never_landed_keeps_the_file_and_the_retry_files_one_revision(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_signed") else real(**kw)
      pdf = sign(build_report())
      refused_ = upload(fx, tenant, pdf, request_id="r-1")
      self.assertEqual((refused_.get("success"), refused_.get("status_code")), (False, 503), refused_)
      self.assertEqual(listing(fx, tenant)["signed_reports"], [])
      fx.owner.chainstore_hset = real
      self.assertEqual(upload(fx, tenant, pdf, request_id="r-1")["revision"], 1)

  def test_a_retry_while_the_row_write_is_still_unconfirmed_answers_503_and_a_confirmed_retry_replays_and_anchors(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      def lands_unconfirmed(**kw):
        real(**kw)
        return False
      fx.owner.chainstore_hset = lands_unconfirmed
      pdf = sign(build_report())
      for _ in range(2):  # the first answer and the retry while the peers are still silent
        result = upload(fx, tenant, pdf, request_id="r-1")
        self.assertEqual((result.get("success"), result.get("status_code")), (False, 503), result)
      fx.owner.chainstore_hset = real
      with anchoring() as anchors:
        retry = upload(fx, tenant, pdf, request_id="r-1")
      self.assertEqual((retry["status"], retry["revision"], retry["idempotent_replay"]), ("ok", 1, True))
      self.assertEqual((len(anchors.calls), retry["anchor_state"]), (1, "queued"))

  def test_a_confirmed_hash_row_still_identifies_after_a_restart_and_an_unconfirmable_one_does_not(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: (real(**kw) and False) if kw["hkey"].endswith(":report_hash") else real(**kw)
      first = upload(fx, tenant, sign(original), request_id="a")
      self.assertNotEqual(first["identified_by"], "generated_hash")
      self.assertFalse(first["download_recorded"])
      fx.owner.chainstore_hset = real
      report_upload._CONFIRMED_HASHES.clear()
      second = upload(fx, tenant, sign(original), request_id="b")
      self.assertEqual((second["identified_by"], second["download_recorded"]), ("generated_hash", True))

  def test_a_purge_between_the_unconfirmed_read_and_the_reconfirm_leaves_the_hash_row_purged(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart
      real_hget, real_hset = fx.owner.chainstore_hget, fx.owner.chainstore_hset
      entries = real_hget(hkey=f"{fx.owner.cfg_instance_id}:report_hash", key="job-1:1")
      def purged_first(**kw):  # the purge lands after the caller read the row, before the re-confirm reads
        fx.store.jobs.pop("job-1")
        real_hset(hkey=kw["hkey"], key=kw["key"], value=None)
        return real_hget(**kw)
      fx.owner.chainstore_hget = purged_first
      writes = mock.Mock(wraps=real_hset)
      fx.owner.chainstore_hset = writes
      hkey = f"{fx.owner.cfg_instance_id}:report_hash"
      self.assertEqual(report_upload._confirmed_hashes(fx.owner, hkey, "job-1:1", entries, [sha(original)]), set())
      writes.assert_not_called()
      fx.owner.chainstore_hget = real_hget
      self.assertIsNone(real_hget(hkey=hkey, key="job-1:1"))

  def test_the_hash_index_holds_only_the_callers_tenant_even_when_another_tenant_recorded_the_uploaded_hash(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      other = second_tenant(fx)
      hkey = f"{fx.owner.cfg_instance_id}:report_hash"
      fx.store.jobs["job-2"] = deepcopy(fx.store.jobs["job-1"])
      fx.owner.chainstore_hset(hkey=hkey, key="job-2:1", value=[{"sha256": sha(original), "tenant_id": other, "actor": "x", "at": "t"}])
      self.assertEqual(report_upload.hash_index(fx.owner, tenant, raw=original), {})
      self.assertEqual(report_upload.hash_index(fx.owner, other, raw=original), {sha(original): ("job-2", 1)})

  def test_a_confirmed_hash_keeps_its_attribution_when_a_sibling_matching_hash_of_the_row_is_unconfirmed(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      hkey, key = f"{fx.owner.cfg_instance_id}:report_hash", "job-1:1"
      sibling = sha(original + b"\n")  # the same file with a newline after its %%EOF: a second candidate
      entries = [{"sha256": sibling, "tenant_id": tenant, "actor": "x", "at": "t"}] + fx.owner.chainstore_hget(hkey=hkey, key=key)
      fx.owner.chainstore_hset(hkey=hkey, key=key, value=entries)
      report_upload._CONFIRMED_HASHES.clear()
      report_upload._CONFIRMED_HASHES.add((hkey, key, sha(original)))  # the original was confirmed; the sibling was not
      fx.owner.chainstore_hset = lambda **kw: False
      matched = report_upload._matched_download(fx.owner, original + b"\n", "job-1", 1, tenant)
      self.assertEqual(matched["sha256"], sha(original))

  def test_a_registration_that_answered_503_stays_unattributed_even_when_the_peers_recover_before_the_upload(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: (real(**kw) and False) if kw["hkey"].endswith(":report_hash") else real(**kw)  # lands locally, unconfirmed
      self.assertEqual(record(fx, tenant, original).get("status_code"), 503)
      fx.owner.chainstore_hset = real  # the peers are back by the time of the upload
      result = upload(fx, tenant, sign(original))
      self.assertNotEqual(result["identified_by"], "generated_hash")
      self.assertEqual((result["download_recorded"], "matched_by" in result, "matched_at" in result), (False, False, False))
      self.assertTrue(record(fx, tenant, original)["recorded"])  # a confirmed retry registers it again
      self.assertEqual(upload(fx, tenant, sign(original), request_id="b")["identified_by"], "generated_hash")

  def test_a_failed_registration_on_another_pass_does_not_veto_a_report_whose_embedded_id_names_its_pass(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=2)
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: (real(**kw) and False) if kw["hkey"].endswith(":report_hash") else real(**kw)
      self.assertEqual(record(fx, tenant, original, pass_nr=1).get("status_code"), 503)  # the same bytes, filed under pass 1
      result = upload(fx, tenant, sign(original))
      self.assertEqual((result.get("pass_nr"), result.get("identified_by")), (2, "metadata"), result)

  def test_a_cold_hash_row_that_cannot_be_confirmed_does_not_veto_a_report_whose_embedded_id_names_another_pass(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=2)
      self.assertTrue(record(fx, tenant, original, pass_nr=1)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart: the row is cold
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_hash") else real(**kw)  # the peers do not answer
      result = upload(fx, tenant, sign(original))
      self.assertEqual((result.get("pass_nr"), result.get("identified_by"), result.get("download_recorded")), (2, "metadata", False), result)
      fx.owner.chainstore_hset = real
      report_upload._CONFIRMED_HASHES.clear()
      refused(self, upload(fx, tenant, sign(original), request_id="b"), "report_identity_conflict")  # confirmed: it vetoes

  def _two_prefix_rows(self, fx, tenant, signed, original, confirmed_keys, later="job-1:2"):
    hkey = f"{fx.owner.cfg_instance_id}:report_hash"
    rows = {"job-1:1": sha(original), later: sha(signed)}  # the earlier prefix names pass 1 (the embedded id), the later one `later`
    if later == "job-1:1":
      rows = {"job-1:1": [sha(original), sha(signed)]}
    for key, digests in rows.items():
      digests = digests if isinstance(digests, list) else [digests]
      fx.owner.chainstore_hset(hkey=hkey, key=key, value=[{"sha256": d, "tenant_id": tenant, "actor": "x", "at": "t"} for d in digests])
    report_upload._CONFIRMED_HASHES.clear()
    report_upload._CONFIRMED_HASHES.update((hkey, key, d) for key in confirmed_keys for d in (rows[key] if isinstance(rows[key], list) else [rows[key]]))
    real = fx.owner.chainstore_hset
    fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_hash") else real(**kw)  # peers do not answer

  def test_a_confirmed_row_of_another_pass_vetoes_even_when_a_sibling_row_agreeing_with_the_embedded_id_is_unconfirmed(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=1)
      signed = sign(original)
      self._two_prefix_rows(fx, tenant, signed, original, ["job-1:2"])
      refused(self, upload(fx, tenant, signed), "report_identity_conflict")

  def test_confirmed_prefix_rows_agreeing_with_the_embedded_id_file_by_hash(self):
    with reviewer() as (fx, tenant):
      original = build_report(pass_nr=1)
      signed = sign(original)
      self._two_prefix_rows(fx, tenant, signed, original, ["job-1:1"], later="job-1:1")
      result = upload(fx, tenant, signed)
      self.assertEqual((result.get("pass_nr"), result.get("identified_by")), (1, "generated_hash"), result)

  def test_unconfirmed_prefix_rows_leave_the_embedded_id_to_decide_and_agreeing_confirmed_rows_file(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=1)
      signed = sign(original)
      self._two_prefix_rows(fx, tenant, signed, original, [])
      result = upload(fx, tenant, signed)
      self.assertEqual((result.get("pass_nr"), result.get("identified_by")), (1, "metadata"), result)

  def test_unchanged_is_read_from_the_confirmed_prefix_not_an_earlier_unconfirmed_one(self):
    with reviewer() as (fx, tenant):
      original = build_report(pass_nr=1)
      edited = build_with_later_revision(original)  # recorded too; only this later prefix is confirmed
      hkey = f"{fx.owner.cfg_instance_id}:report_hash"
      fx.owner.chainstore_hset(hkey=hkey, key="job-1:1", value=[{"sha256": sha(d), "tenant_id": tenant, "actor": "x", "at": "t"} for d in (original, edited)])
      report_upload._CONFIRMED_HASHES.clear()
      report_upload._CONFIRMED_HASHES.add((hkey, "job-1:1", sha(edited)))
      fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_hash") else True  # the peers do not answer
      result = upload(fx, tenant, sign(edited))
      self.assertEqual((result.get("identified_by"), result.get("unchanged")), ("generated_hash", True), result)

  def test_an_unconfirmable_row_of_another_pass_does_not_veto_a_report_whose_confirmed_hash_and_embedded_id_name_one_pass(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=2)
      signed = sign(original)
      self.assertTrue(record(fx, tenant, original, pass_nr=1)["recorded"])  # the earlier prefix, filed under pass 1
      self.assertTrue(record(fx, tenant, signed, pass_nr=2)["recorded"])  # the later prefix, pass 2
      hkey = f"{fx.owner.cfg_instance_id}:report_hash"
      report_upload._CONFIRMED_HASHES.clear()  # a restart; only the pass-2 row is known confirmed
      report_upload._CONFIRMED_HASHES.add((hkey, "job-1:2", sha(signed)))
      real = fx.owner.chainstore_hset
      fx.owner.chainstore_hset = lambda **kw: False if kw["hkey"].endswith(":report_hash") else real(**kw)
      result = upload(fx, tenant, signed)
      self.assertEqual((result.get("pass_nr"), result.get("identified_by")), (2, "generated_hash"), result)

  def test_identification_with_many_cold_rows_and_slow_peers_returns_within_the_budget(self):
    raw = b"x" * 5
    rows = {hashlib.sha256(raw[:n]).hexdigest(): ("job-1", n) for n in range(1, 6)}
    def identify(raw, timeout):
      return {"job_id": "job-1", "pass_nr": 9, "identified_by": "metadata"}
    def slow_peers(raw, identity, timeout):
      time.sleep(min(timeout, 1))
      return False
    with mock.patch.object(report_upload, "DEADLINE_SECONDS", 4), \
         mock.patch.object(report_upload, "identify_report", identify), \
         mock.patch.object(report_upload, "validate_document", return_value=mock.Mock(raw=raw, signed_part=raw, size_bytes=1)), \
         mock.patch.object(report_upload, "_candidates", return_value=list(range(1, len(raw) + 1))), \
         mock.patch.object(report_upload, "verify_signed_document", lambda document: ([], document)):
      started = time.monotonic()
      checked = report_upload.check_upload("", "a.pdf", lambda raw: rows, slow_peers)
      elapsed = time.monotonic() - started
    self.assertEqual(checked[2]["pass_nr"], 9)  # unconfirmed rows: the embedded id decides
    self.assertLess(elapsed, 4)

  def test_a_confirmed_conflicting_row_still_vetoes_after_cold_rows_use_up_the_confirmation_window(self):
    raw = b"x" * 6
    rows = {hashlib.sha256(raw[:n]).hexdigest(): ("job-1", n) for n in range(1, 7)}  # five cold rows first, the confirmed one last
    def identify(raw, timeout):
      return {"job_id": "job-1", "pass_nr": 9, "identified_by": "metadata"}
    def peers(raw, identity, timeout):
      if timeout == 0:  # the memory-only look: only the last row is confirmed in this process
        return identity["pass_nr"] == 6
      time.sleep(min(timeout, 1))
      return False
    with mock.patch.object(report_upload, "DEADLINE_SECONDS", 4), \
         mock.patch.object(report_upload, "identify_report", identify), \
         mock.patch.object(report_upload, "validate_document", return_value=mock.Mock(raw=raw, signed_part=raw, size_bytes=1)), \
         mock.patch.object(report_upload, "_candidates", return_value=list(range(1, len(raw) + 1))), \
         mock.patch.object(report_upload, "verify_signed_document", lambda document: ([], document)):
      checked = report_upload.check_upload("", "a.pdf", lambda raw: rows, peers)
    refused(self, checked, "report_identity_conflict")

  def test_a_busy_hash_lock_counts_the_row_as_unconfirmed_within_the_identification_budget(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      original = build_report(pass_nr=2)
      self.assertTrue(record(fx, tenant, original, pass_nr=1)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart: the row is cold
      held, release = threading.Event(), threading.Event()
      def holder():  # a concurrent record stuck in its peer write
        with report_upload._submission_lock(fx.owner, "job-1", "report_hash"):
          held.set()
          release.wait(30)
      thread = threading.Thread(target=holder)
      thread.start()
      try:
        self.assertTrue(held.wait(5))
        started = time.monotonic()
        result = upload(fx, tenant, sign(original))
        elapsed = time.monotonic() - started
      finally:
        release.set()
        thread.join()
      self.assertLess(elapsed, 10)
      self.assertEqual((result.get("pass_nr"), result.get("identified_by")), (2, "metadata"), result)  # unconfirmed: the embedded id decides

  def test_a_registration_that_fails_while_the_confirmation_waits_for_the_lock_attributes_nothing(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart
      hkey, key = f"{fx.owner.cfg_instance_id}:report_hash", "job-1:1"
      entries = fx.owner.chainstore_hget(hkey=hkey, key=key)
      real_lock = report_upload._submission_lock
      @contextmanager
      def registration_fails_first(*args):
        report_upload._UNREGISTERED.add((hkey, key, sha(original)))  # the registration held the lock and answered 503
        with real_lock(*args):
          yield
      writes = mock.Mock(return_value=True)
      fx.owner.chainstore_hset = writes
      with mock.patch.object(report_upload, "_submission_lock", registration_fails_first):
        self.assertEqual(report_upload._confirmed_hashes(fx.owner, hkey, key, entries, [sha(original)]), set())
      writes.assert_not_called()

  def test_a_cold_hash_gets_one_bounded_reconfirm_write_and_the_wait_stays_inside_the_identification_budget(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart
      real = fx.owner.chainstore_hset
      calls = []
      def silent_peers(**kw):
        if kw["hkey"].endswith(":report_hash"):
          calls.append(kw)
          return False
        return real(**kw)
      fx.owner.chainstore_hset = silent_peers
      timeouts = []
      real_identify = report_upload.identify_report
      with mock.patch.object(report_upload, "identify_report", side_effect=lambda raw, timeout: timeouts.append(timeout) or real_identify(raw, timeout)):
        result = upload(fx, tenant, sign(original))
      self.assertNotEqual(result["identified_by"], "generated_hash")
      self.assertEqual(len(calls), 1)  # the store does not confirm again
      self.assertEqual(calls[0]["max_retries"], 0)
      self.assertLessEqual(calls[0]["timeout"], report_upload.DEADLINE_SECONDS / 2)
      self.assertEqual(len(timeouts), 1)  # the file's own id is read once
      self.assertLessEqual(timeouts[0], report_upload.DEADLINE_SECONDS)

  def test_the_hash_confirmation_wait_comes_after_the_bounded_identification(self):
    with reviewer() as (fx, tenant):
      original = build_report()
      self.assertTrue(record(fx, tenant, original)["recorded"])
      report_upload._CONFIRMED_HASHES.clear()  # a restart: the cold hash needs a peer wait
      order = []
      real_identify, real_hset = report_upload.identify_report, fx.owner.chainstore_hset
      with mock.patch.object(report_upload, "identify_report", side_effect=lambda *a: order.append("identify") or real_identify(*a)):
        fx.owner.chainstore_hset = lambda **kw: order.append("peer wait") or real_hset(**kw)
        upload(fx, tenant, sign(original))
      self.assertEqual(order[:2], ["identify", "peer wait"])

  def test_a_replay_whose_file_is_gone_is_not_a_success(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report())
      self.assertEqual(upload(fx, tenant, pdf, request_id="r-1")["status"], "ok")
      fx.owner.r1fs.files.clear()
      refused(self, upload(fx, tenant, pdf, request_id="r-1"), "report_file_unavailable")
      refused(self, download(fx, tenant), "report_file_unavailable")

  def test_a_download_without_a_pass_is_the_latest_revision_of_the_latest_pass(self):
    with reviewer() as (fx, tenant):
      fx.job.update(run_mode=RUN_MODE_CONTINUOUS_MONITORING, job_status="RUNNING",
                    pass_reports=[{"pass_nr": n, "report_cid": "pass"} for n in (1, 2)])
      first, second = sign(build_report(pass_nr=1)), sign(build_report(pass_nr=2, label="two"))
      for pdf, key in ((first, "a"), (second, "b")):
        self.assertEqual(upload(fx, tenant, pdf, request_id=key)["status"], "ok")
      latest = download(fx, tenant, pass_nr=None)
      self.assertEqual((latest["status"], latest["pass_nr"]), ("ok", 2), latest)
      self.assertEqual(base64.b64decode(latest["content_b64"]), second)


def build_signed_blank():
  return build_unsigned("plain")


class TestDecideIdentity(unittest.TestCase):
  """The one identification rule, over every combination of confirmed rows, embedded id and unconfirmed rows."""

  def test_decision_over_confirmed_rows_the_embedded_id_and_unconfirmed_rows(self):
    embedded = {"job_id": "j", "pass_nr": 1, "identified_by": "metadata", "unchanged": False}
    # confirmed rows: none, one (agrees/disagrees with the embedded id), two (agree / disagree with each other)
    confirmed = {"none": [], "one 1": [1], "one 2": [2], "two 1,1": [1, 1], "two 1,2": [1, 2], "two 2,2": [2, 2]}
    for cname, passes in confirmed.items():
      for ename, emb in (("embedded 1", embedded), ("absent", None)):
        for uname, extra in (("no extra", []), ("extra 1", [1]), ("extra 2", [2])):
          with self.subTest(confirmed=cname, embedded=ename, unconfirmed=uname):
            rows = [("j", n, True, 5) for n in passes] + [("j", n, False, 9) for n in extra]
            pairs = set(passes) | ({1} if emb else set())
            if len(pairs) > 1:
              with self.assertRaises(report_upload._Refused) as raised:
                report_upload.decide_identity(emb, rows)
              self.assertEqual(raised.exception.code, "report_identity_conflict")
            elif not pairs:
              with self.assertRaises(report_upload._Refused) as raised:
                report_upload.decide_identity(emb, rows)
              self.assertEqual(raised.exception.code, "report_unidentified")
            else:
              got = report_upload.decide_identity(emb, rows)
              self.assertEqual(got["pass_nr"], next(iter(pairs)))
              self.assertEqual(got["identified_by"], "generated_hash" if passes else "metadata")



class FakeAnchors:
  """`anchor_event` by event_key, as RM-337 keeps it: the same (tenant, key) returns the first anchor."""

  def __init__(self, fail=False):
    self.fail, self.calls, self.made = fail, [], {}

  def __call__(self, owner, **kwargs):
    self.calls.append(kwargs)
    if self.fail:
      raise RuntimeError("cstore down")
    return self.made.setdefault((kwargs["tenant_id"], kwargs["event_key"]), {"hash": "h" * 64, "cid": "c", "status": "queued"})


@contextmanager
def anchoring(**kwargs):
  fake = FakeAnchors(**kwargs)
  api = sys.modules["extensions.business.cybersec.red_mesh.pentester_api_01"]  # loaded by the fixture
  with mock.patch.object(report_upload, "anchor_event", fake), mock.patch.object(  # anchoring means a keyed deployment
      api, "attestation_secret", return_value="0x" + "11" * 32):
    yield fake


def row_state(fx, key="job-1:1:1"):
  return fx.owner.chainstore_hget(hkey=f"{fx.owner.cfg_instance_id}:report_signed", key=key)["anchor_state"]


def try_lock(lock, seen):
  """Record whether another thread could take the lock now; release it again."""
  seen.append(lock.acquire(blocking=False))
  if seen[-1]:
    lock.release()


class TestAnchor(unittest.TestCase):

  def test_an_accepted_revision_is_anchored_once_with_the_interface_payload(self):
    with reviewer() as (fx, tenant), anchoring() as anchors:
      signed = sign(build_report(), )
      first = upload(fx, tenant, signed, request_id="r-1")
      upload(fx, tenant, signed, request_id="r-1")  # replay
      report_upload.sweep_pending(fx.owner, tenant)
      self.assertEqual(first["anchor_state"], "queued")
      self.assertEqual(len(anchors.calls), 1)
      call = anchors.calls[0]
      self.assertEqual((call["tenant_id"], call["subject_id"], call["event_key"], call["category"], call["event_type"],
                        call["item_type"]), (tenant, "job-1:1:1", "job-1:1:1", "signed_report", "uploaded", "assessment_report"))
      signer = first["signers"][0]
      self.assertEqual(call["payload"], {"job_id": "job-1", "pass_nr": 1, "file_sha256": sha(signed),
          "signer": [{"fingerprint": signer["fingerprint"]}],
          "link_hash": link_hash(tenant, "job-1", "1")})
      self.assertNotIn(signer["subject"], json.dumps(call["payload"]))  # the subject stays in the file envelope
      self.assertEqual(call["display"], {"pass": 1, "revision": 1})  # two revisions of a pass differ in the log
      self.assertEqual(row_state(fx), "queued")

  def test_a_second_revision_has_its_own_event(self):
    with reviewer() as (fx, tenant), anchoring() as anchors:
      upload(fx, tenant, sign(build_report(label="a")), request_id="r-1")
      upload(fx, tenant, sign(build_report(label="b")), request_id="r-2")
      self.assertEqual([c["event_key"] for c in anchors.calls], ["job-1:1:1", "job-1:1:2"])

  def test_a_deployment_without_a_key_marks_the_upload_and_list_replies_disabled(self):
    with reviewer() as (fx, tenant):
      fx.owner.cfg_attestation = {"PRIVATE_KEY": ""}
      uploaded = upload(fx, tenant, sign(build_report()), request_id="r-1")
      self.assertEqual((uploaded["status"], uploaded["anchorStatus"]), ("ok", "disabled"))
      self.assertEqual(listing(fx, tenant)["anchorStatus"], "disabled")
      self.assertEqual({row["anchor_state"] for row in listing(fx, tenant)["signed_reports"]}, {"disabled"})
      downloaded = download(fx, tenant)
      self.assertEqual((downloaded["status"], downloaded["anchorStatus"], downloaded["anchor_state"]), ("ok", "disabled", "disabled"))

  def test_an_anchor_failure_keeps_the_upload_and_the_sweep_anchors_it_later(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        result = upload(fx, tenant, sign(build_report()), request_id="r-1")
      self.assertEqual((result["status"], result["anchor_state"]), ("ok", "pending"))
      self.assertEqual(row_state(fx), "pending")
      with anchoring() as anchors:
        listed = listing(fx, tenant)["signed_reports"]
      self.assertEqual([r["anchor_state"] for r in listed], ["queued"])
      self.assertEqual(len(anchors.calls), 1)

  def test_a_queued_revision_is_listed_with_the_state_its_anchor_has_now(self):
    with reviewer() as (fx, tenant), anchoring():
      upload(fx, tenant, sign(build_report()), request_id="r-1")
      for status, shown in (("queued", "queued"), ("sent", "sent"), ("anchored", "anchored"), ("failed", "failed")):
        with mock.patch.object(JobStateRepository, "list_attest", return_value={"job-1:1:1": {"status": status}}):
          self.assertEqual([r["anchor_state"] for r in listing(fx, tenant)["signed_reports"]], [shown])
      self.assertEqual(row_state(fx), "queued")  # a read never rewrites the stored row

  def test_a_revision_whose_anchor_names_another_nodes_pdf_is_listed_as_mismatch(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      with anchoring() as anchors:  # another node filed its own PDF as revision 1 and anchored it first
        anchors.made[(tenant, "job-1:1:1")] = {"hash": "h" * 64, "cid": "c", "status": "queued", "content_sha256": "f" * 64}
        listed = listing(fx, tenant)["signed_reports"]
      self.assertEqual(([r["anchor_state"] for r in listed], row_state(fx)), (["mismatch"], "mismatch"))

  def test_the_sweep_anchors_a_legacy_row_skips_anchored_ones_and_stays_in_its_tenant(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      row = fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1")
      legacy = {k: v for k, v in row.items() if k != "anchor_state"}  # accepted before the anchor existed
      fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value=legacy)
      fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:2", value={**row, "revision": 2, "anchor_state": "sent"})
      with anchoring() as anchors:
        report_upload.sweep_pending(fx.owner, "another-tenant")
        self.assertEqual(anchors.calls, [])
        report_upload.sweep_pending(fx.owner, tenant)
        report_upload.sweep_pending(fx.owner, tenant)  # twice: idempotent
      self.assertEqual([c["event_key"] for c in anchors.calls], ["job-1:1:1"])
      self.assertEqual((row_state(fx), row_state(fx, "job-1:1:2")), ("queued", "sent"))

  def test_an_unconfirmed_status_write_leaves_the_row_pending_for_the_sweep(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset

      def applied_but_unconfirmed(hkey, key, value, **kwargs):
        real(hkey=hkey, key=key, value=value, **kwargs)  # a peer timeout: this node holds the write
        return False if isinstance(value, dict) and value.get("anchor_state") == "queued" else True

      with anchoring(), mock.patch.object(fx.owner, "chainstore_hset", side_effect=applied_but_unconfirmed):
        result = upload(fx, tenant, sign(build_report()), request_id="r-1")
        self.assertEqual(result["anchor_state"], "pending")
      with anchoring() as anchors:
        self.assertEqual(listing(fx, tenant)["signed_reports"][0]["anchor_state"], "queued")
        self.assertEqual(len(anchors.calls), 1)

  def test_an_unconfirmed_status_write_is_not_followed_by_a_second_confirmation_wait(self):
    with reviewer() as (fx, tenant):
      real, status_writes = fx.owner.chainstore_hset, []

      def never_confirms(hkey, key, value, **kwargs):
        real(hkey=hkey, key=key, value=value, **kwargs)
        if isinstance(value, dict) and "anchor_state" in value:
          status_writes.append(value["anchor_state"])
          return value["anchor_state"] != "queued"  # the status write loses its confirmation
        return True

      with anchoring(), mock.patch.object(fx.owner, "chainstore_hset", side_effect=never_confirms):
        result = upload(fx, tenant, sign(build_report()), request_id="r-1")
      self.assertEqual(status_writes, ["pending", "queued"])  # the row, then one unconfirmed status write and no rollback
      self.assertEqual(result["anchor_state"], "pending")

  def test_two_concurrent_anchors_of_one_revision_call_anchor_event_once(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      inside, release, calls = threading.Event(), threading.Event(), []

      def slow(owner, **kwargs):
        calls.append(kwargs["event_key"])
        inside.set()
        release.wait(5)
        return {"hash": "h" * 64, "cid": "c", "status": "queued"}

      with mock.patch.object(report_upload, "anchor_event", slow):
        first = threading.Thread(target=report_upload.sweep_pending, args=(fx.owner, tenant))
        first.start()
        self.assertTrue(inside.wait(5))
        report_upload.sweep_pending(fx.owner, tenant)  # the loser skips while the first is anchoring
        release.set()
        first.join()
        for thread in threading.enumerate():  # the anchor runs on, past the sweep's wait
          if thread.name == "anchor-sweep":
            thread.join(5)
      self.assertEqual(calls, ["job-1:1:1"])
      self.assertEqual(row_state(fx), "queued")

  @contextmanager
  def unconfirmed_upload(self, fx, tenant):
    """Upload one revision whose `queued` status write reaches this node but loses its confirmation."""
    real = fx.owner.chainstore_hset

    def store(hkey, key, value, **kwargs):
      real(hkey=hkey, key=key, value=value, **kwargs)
      return not (isinstance(value, dict) and value.get("anchor_state") == "queued")

    with anchoring() as anchors, mock.patch.object(fx.owner, "chainstore_hset", side_effect=store):
      upload(fx, tenant, sign(build_report()), request_id="r-1")
    yield anchors

  def test_an_unconfirmed_queued_row_is_anchored_again_by_the_next_list_after_a_restart(self):
    with reviewer() as (fx, tenant):
      real = fx.owner.chainstore_hset
      lost = lambda hkey, key, value, **kw: (real(hkey=hkey, key=key, value=value, **kw), not (isinstance(value, dict) and value.get("anchor_state") == "queued"))[1]
      with anchoring(), mock.patch.object(fx.owner, "chainstore_hset", side_effect=lost):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      self.assertEqual(row_state(fx), "queued")  # this node holds it; the peers do not
      report_upload._SETTLED.clear()  # a restart
      with anchoring() as anchors:
        listing(fx, tenant)
        self.assertEqual(len(anchors.calls), 1)
        listing(fx, tenant)  # the confirmed write settles it: no third anchor
        self.assertEqual(len(anchors.calls), 1)

  def test_a_purge_after_an_unconfirmed_status_write_is_not_undone_by_a_later_list(self):
    with reviewer() as (fx, tenant):
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      with self.unconfirmed_upload(fx, tenant):
        report_upload.delete_job_signed_reports(fx.owner, "job-1", report_upload.signed_report_cids({key: row for key, row in fx.owner.chainstore_hgetall(hkey=f"{fx.owner.cfg_instance_id}:report_signed").items() if key.startswith("job-1:")}))
      with anchoring() as anchors:
        self.assertEqual(listing(fx, tenant)["signed_reports"], [])
        self.assertEqual(anchors.calls, [])
      self.assertIsNone(fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1"))

  def test_a_state_set_by_another_anchor_after_an_unconfirmed_status_write_is_not_downgraded(self):
    with reviewer() as (fx, tenant):
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      with self.unconfirmed_upload(fx, tenant):
        row = fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1")
        fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value={**row, "anchor_state": "anchored"})
      with anchoring() as anchors:
        self.assertEqual(listing(fx, tenant)["signed_reports"][0]["anchor_state"], "anchored")
        self.assertEqual(anchors.calls, [])

  def test_a_listed_legacy_row_without_state_reads_pending_and_one_list_anchors_one_revision(self):
    with reviewer() as (fx, tenant):
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report(label="a")), request_id="r-1")
        upload(fx, tenant, sign(build_report(label="b")), request_id="r-2")
        for key in ("job-1:1:1", "job-1:1:2"):
          row = fx.owner.chainstore_hget(hkey=hkey, key=key)
          fx.owner.chainstore_hset(hkey=hkey, key=key, value={k: v for k, v in row.items() if k != "anchor_state"})
        self.assertEqual([r["anchor_state"] for r in listing(fx, tenant)["signed_reports"]], ["pending", "pending"])
      with anchoring() as anchors:
        listing(fx, tenant)
        self.assertEqual(len(anchors.calls), 1)

  def test_the_job_lock_is_free_while_the_anchor_waits_on_the_network(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      lock = report_upload._submission_lock(fx.owner, "job-1", "report_signed")
      seen = []

      def anchor(owner, **kwargs):
        taker = threading.Thread(target=lambda: try_lock(lock, seen))
        taker.start()
        taker.join()
        return {"hash": "h" * 64, "cid": "c", "status": "queued"}

      with mock.patch.object(report_upload, "anchor_event", anchor):
        report_upload.sweep_pending(fx.owner, tenant)
      self.assertEqual(seen, [True])

  def test_a_racing_anchor_is_not_overwritten_and_a_purged_row_is_not_recreated(self):
    with reviewer() as (fx, tenant):
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")
      pending = fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1")

      def anchor_after(change):
        def call(owner, **kwargs):
          fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value=change)
          return {"hash": "h" * 64, "cid": "c", "status": "queued"}
        return call

      with mock.patch.object(report_upload, "anchor_event", anchor_after({**pending, "anchor_state": "sent"})):
        report_upload.sweep_pending(fx.owner, tenant)
      self.assertEqual(row_state(fx), "sent")
      with mock.patch.object(report_upload, "anchor_event", anchor_after(None)):
        fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value=pending)
        report_upload.sweep_pending(fx.owner, tenant)
      self.assertIsNone(fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1"))

  def test_the_job_sources_lock_covers_signed_reports_and_verdicts(self):
    from extensions.business.cybersec.red_mesh.services import control
    with reviewer() as (fx, tenant):
      seen = []
      with control.deleting_job_sources(fx.owner, "job-1"):
        for scope in ("report_signed", "report_review"):
          lock = report_upload._submission_lock(fx.owner, "job-1", scope)
          taker = threading.Thread(target=lambda: try_lock(lock, seen))
          taker.start()
          taker.join()
      self.assertEqual(seen, [False, False])


class TestHashRecordAgainstPurge(unittest.TestCase):

  def test_a_hash_admitted_before_a_purge_leaves_no_row_once_the_job_is_gone(self):
    with reviewer() as (fx, tenant):
      snapshot = deepcopy(fx.job)
      fx.store.jobs.pop("job-1")
      result = report_upload.record_report_hash(fx.owner, "job-1", 1, sha(b"x"), checked_job=snapshot,
                                                actor="reader", tenant_id=tenant)
      refused(self, result, "report_job_unknown")
      self.assertEqual(fx.owner.chainstore_hgetall(hkey=f"{fx.owner.cfg_instance_id}:report_hash") or {}, {})


class TestStorageRegistration(unittest.TestCase):

  def test_the_new_hkeys_are_in_the_backup_registry_and_the_purge_takes_the_files_and_rows(self):
    from extensions.business.cybersec.red_mesh.services import control, data_maintenance
    from .test_rulebook_assessment import _Owner
    suffixes = {suffix: (kind, prefixed) for suffix, kind, prefixed in data_maintenance._PER_JOB}
    self.assertEqual(suffixes[":report_signed"], (dict, True))
    self.assertEqual(suffixes[":report_hash"], (list, True))
    self.assertEqual(list(data_maintenance.references({"cid": "Qm" + "A" * 44})), [("Qm" + "A" * 44, "cid")])
    owner = _Owner()
    base = owner.cfg_instance_id
    cid = "QmSignedReport1"
    owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": cid, "tenant_id": "t"})
    owner.chainstore_hset(f"{base}:report_signed", "job-2:1:1", {"job_id": "job-2", "cid": "QmOther", "tenant_id": "t"})
    owner.chainstore_hset(f"{base}:report_hash", "job-1:1", [{"sha256": "0" * 64, "tenant_id": "t"}])
    owner.records[(base, "job-1")] = owner.job_specs
    result = control.purge_job(owner, "job-1")
    self.assertEqual(result["status"], "success", result)
    self.assertIn(cid, owner.artifact_repo.deleted)
    self.assertNotIn("QmOther", owner.artifact_repo.deleted)
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-2:1:1"])
    self.assertEqual(owner.chainstore_hgetall(f"{base}:report_hash"), {})

  def test_a_tombstone_that_leaves_the_row_readable_or_unreadable_is_partial_and_keeps_the_job(self):
    from extensions.business.cybersec.red_mesh.services import control
    from .test_rulebook_assessment import _Owner
    for case in ("readable", "unobservable"):
      owner = _Owner()
      base = owner.cfg_instance_id
      owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": "QmSigned1", "tenant_id": "t"})
      owner.records[(base, "job-1")] = owner.job_specs
      real_set, real_getall, tombstoned = owner.chainstore_hset, owner.chainstore_hgetall, []

      def hset(hkey, key, value, **kw):
        if value is None and hkey.endswith(":report_signed"):
          tombstoned.append(key)
          return True  # local deletion only: claimed, not applied
        return real_set(hkey, key, value, **kw)

      def hgetall(hkey, **kw):
        if tombstoned and case == "unobservable":
          raise RuntimeError("peers unreachable")
        return real_getall(hkey, **kw)

      owner.chainstore_hset, owner.chainstore_hgetall = hset, hgetall
      result = control.purge_job(owner, "job-1")
      self.assertEqual(result["status"], "partial", (case, result))
      self.assertIs(result.get("tombstone_peer_unconfirmed"), True if case == "unobservable" else None)
      self.assertIn((base, "job-1"), owner.records, case)

  def test_a_purge_waits_for_an_upload_that_holds_the_signed_report_lock(self):
    from extensions.business.cybersec.red_mesh.services import control
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import _submission_lock
    from .test_graybox_evidence_purge import _Owner as PurgeOwner
    from .test_triage_store import TENANT_A
    owner = PurgeOwner()
    owner.add_graybox_job("job-1", TENANT_A, "rep-1", {})
    held, release, results = threading.Event(), threading.Event(), []

    def upload_in_flight():
      with _submission_lock(owner, "job-1", "report_signed"):
        held.set()
        release.wait(10)

    holder = threading.Thread(target=upload_in_flight)
    holder.start()
    held.wait(10)
    purge = threading.Thread(target=lambda: results.append(
      control.purge_job(owner, "job-1", checked_job=deepcopy(owner.hashes["inst"]["job-1"]))))
    purge.start()
    purge.join(0.5)
    self.assertTrue(purge.is_alive())
    release.set()
    holder.join(10)
    purge.join(10)
    self.assertEqual(results[0]["status"], "success", results)

  def test_a_force_purge_removes_the_signed_report_files_and_both_hash_rows(self):
    from extensions.business.cybersec.red_mesh.services import control
    from .test_graybox_evidence_purge import _Owner as PurgeOwner
    from .test_triage_store import TENANT_A
    owner = PurgeOwner()
    record = owner.add_graybox_job("job-1", TENANT_A, "rep-1", {})
    base = owner.cfg_instance_id
    owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": "QmSigned1"})
    owner.chainstore_hset(f"{base}:report_signed", "job-2:1:1", {"job_id": "job-2", "cid": "QmOther"})
    owner.chainstore_hset(f"{base}:report_hash", "job-1:1", [{"sha256": "0" * 64}])
    control._force_purge_job(owner, "job-1", record, [])
    self.assertIn("QmSigned1", owner.deleted)
    self.assertNotIn("QmOther", owner.deleted)
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-2:1:1"])
    self.assertEqual(owner.chainstore_hgetall(f"{base}:report_hash"), {})


class TestForcePurgeOfSignedReports(unittest.TestCase):

  def _owner(self, refuse):
    from .test_graybox_evidence_purge import _Owner as PurgeOwner, _Repo
    from .test_triage_store import TENANT_A

    class Repo(_Repo):
      def delete(self, cid, **kwargs):
        return False if cid in refuse else super().delete(cid, **kwargs)

    class Owner(PurgeOwner):
      def _get_artifact_repository(self):
        return Repo(self)

    owner = Owner()
    record = owner.add_graybox_job("job-1", TENANT_A, "rep-1", {})
    base = owner.cfg_instance_id
    owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": "QmSigned1"})
    owner.chainstore_hset(f"{base}:report_hash", "job-1:1", [{"sha256": "0" * 64}])
    return owner, record, base

  def test_a_signed_file_that_r1fs_refuses_to_delete_keeps_its_row_for_a_retry(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner({"QmSigned1"})
    control._force_purge_job(owner, "job-1", record, [])
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-1:1:1"])
    owner, record, base = self._owner(set())
    control._force_purge_job(owner, "job-1", record, [])
    self.assertEqual(owner.chainstore_hgetall(f"{base}:report_signed"), {})
    self.assertIn("QmSigned1", owner.deleted)

  def test_an_unconfirmed_row_tombstone_keeps_the_job_and_the_file_and_reports_failure(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    real = owner.chainstore_hset
    owner.chainstore_hset = lambda hkey, key, value, **kw: (
      False if hkey.endswith(":report_signed") else real(hkey, key, value, **kw))
    errors = []
    control._force_purge_job(owner, "job-1", record, errors)
    self.assertNotEqual(errors, [])
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-1:1:1"])
    self.assertIn(("job-1", None), [(e.get("job_id"), None) for e in errors])

  def test_a_force_purge_keeps_the_job_when_a_tombstoned_row_still_reads(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    real = owner.chainstore_hset
    owner.chainstore_hset = lambda hkey, key, value, **kw: (
      True if hkey.endswith(":report_signed") else real(hkey, key, value, **kw))  # claims the delete, the row stays
    errors = []
    control._force_purge_job(owner, "job-1", record, errors)
    self.assertNotEqual(errors, [])
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-1:1:1"])

  def test_a_raising_report_store_keeps_the_job_in_a_force_purge(self):
    from extensions.business.cybersec.red_mesh.services import control
    for raising in ("hgetall", "hset"):
      owner, record, base = self._owner(set())
      owner.chainstore_hset(f"{base}:report_hash", "job-1:1", None)  # only the signed rows can show the failure
      real_set, real_getall = owner.chainstore_hset, owner.chainstore_hgetall

      def hset(hkey, key, value, **kw):
        if raising == "hset" and value is None and hkey.endswith(":report_signed"):
          raise RuntimeError("store down")
        return real_set(hkey, key, value, **kw)

      reads = []

      def hgetall(hkey, **kw):
        reads.append(hkey)
        if raising == "hgetall" and hkey.endswith(":report_signed") and len(reads) > 3:  # past the CID listing
          raise RuntimeError("store down")
        return real_getall(hkey, **kw)

      owner.chainstore_hset, owner.chainstore_hgetall = hset, hgetall
      errors = []
      _, failed = control._force_purge_job(owner, "job-1", record, errors)
      self.assertGreaterEqual(failed, 1, raising)
      self.assertTrue(any(e["scope"].endswith(":report_signed") for e in errors), raising)

  def test_a_first_signed_report_read_that_raises_keeps_the_job_row_and_the_purge_goes_on(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    owner.add_graybox_job("job-2", "t", "rep-2", {})
    real = owner.chainstore_hgetall
    def hgetall(hkey, **kw):
      if hkey.endswith(":report_signed") and not hgetall.raised:
        hgetall.raised = True
        raise RuntimeError("store down")
      return real(hkey, **kw)
    hgetall.raised = False
    owner.chainstore_hgetall = hgetall
    errors = []
    self.assertEqual(control._force_purge_job(owner, "job-1", record, errors), (0, 1))
    self.assertTrue(any(e["job_id"] == "job-1" and e["detail"] == "attestation_failed" for e in errors), errors)
    self.assertIn("job-1", owner.hashes["inst"])
    self.assertEqual(list(owner.chainstore_hgetall(f"{base}:report_signed")), ["job-1:1:1"])
    self.assertEqual(control._force_purge_job(owner, "job-2", owner.hashes["inst"]["job-2"], []), (2, 0))  # the next job is not blocked
    self.assertNotIn("job-2", owner.hashes["inst"])

  def test_a_signed_report_read_or_row_that_gives_no_cid_keeps_the_row_and_answers_partial(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    real = owner.chainstore_hgetall
    owner.chainstore_hgetall = lambda hkey, **kw: None if hkey.endswith(":report_signed") else real(hkey, **kw)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "partial")
    owner.chainstore_hgetall = real
    self.assertEqual(list(real(f"{base}:report_signed")), ["job-1:1:1"])
    self.assertNotIn("QmSigned1", owner.deleted)
    owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": None})
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "partial")
    errors = []
    control._force_purge_job(owner, "job-1", record, errors)
    self.assertNotEqual(errors, [])
    self.assertEqual(list(real(f"{base}:report_signed")), ["job-1:1:1"])

  def test_a_purge_of_all_jobs_goes_on_with_the_next_job_after_one_signed_report_read_fails(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    owner.add_graybox_job("job-2", "t", "rep-2", {})
    real = owner.chainstore_hgetall
    def hgetall(hkey, **kw):
      if hkey.endswith(":report_signed") and hgetall.raised < 1:  # job-1's purge
        hgetall.raised += 1
        raise RuntimeError("store down")
      return real(hkey, **kw)
    hgetall.raised = 0
    owner.chainstore_hgetall = hgetall
    control.purge_all_jobs(owner)
    self.assertIn("job-1", owner.hashes["inst"])
    self.assertNotIn("job-2", owner.hashes["inst"])

  def test_a_purge_answers_success_when_the_store_keeps_tombstoned_keys_with_none_values(self):
    from extensions.business.cybersec.red_mesh.services import control
    from .test_rulebook_assessment import _Owner
    owner = _Owner()
    base = owner.cfg_instance_id
    owner.chainstore_hset(f"{base}:report_signed", "job-1:1:1", {"job_id": "job-1", "cid": "QmSigned1", "tenant_id": "t"})
    owner.records[(base, "job-1")] = owner.job_specs
    owner.chainstore_hgetall = lambda hkey, **kw: {k: v for (h, k), v in owner.records.items() if h == hkey}  # keeps None
    result = control.purge_job(owner, "job-1")
    self.assertEqual(result["status"], "success", result)

  def test_a_report_hash_read_that_returns_none_is_unconfirmed_and_the_purge_keeps_the_job(self):
    from extensions.business.cybersec.red_mesh.services import control
    from .test_rulebook_assessment import _Owner
    owner = _Owner()
    base = owner.cfg_instance_id
    owner.records[(base, "job-1")] = owner.job_specs
    real = owner.chainstore_hgetall
    owner.chainstore_hgetall = lambda hkey, **kw: None if hkey.endswith(":report_hash") else real(hkey, **kw)
    self.assertEqual(control.purge_job(owner, "job-1")["status"], "partial")
    self.assertIn((base, "job-1"), owner.records)
    owner, record, base = self._owner(set())
    real = owner.chainstore_hgetall
    owner.chainstore_hgetall = lambda hkey, **kw: None if hkey.endswith(":report_hash") else real(hkey, **kw)
    errors = []
    control._force_purge_job(owner, "job-1", record, errors)
    self.assertNotEqual(errors, [])
    self.assertIn(("job-1", None), [(e.get("job_id"), None) for e in errors])

  def test_a_live_signed_row_the_listing_missed_keeps_its_row_and_its_file_when_the_getter_recovers_before_the_tombstone(self):
    from extensions.business.cybersec.red_mesh.services import control
    for purge in (lambda owner, record: control.purge_job(owner, "job-1")["status"],
                  lambda owner, record: ("partial" if control._force_purge_job(owner, "job-1", record, [])[1] else "success")):
      owner, record, base = self._owner(set())
      real = owner.chainstore_hgetall
      seen = []
      def flaky(hkey, **kw):  # the first read of the signed rows is a failed getter (every row None); later reads recover
        rows = real(hkey, **kw)
        if hkey.endswith(":report_signed") and not seen:
          seen.append(hkey)
          return {key: None for key in rows}
        return rows
      owner.chainstore_hgetall = flaky
      self.assertEqual(purge(owner, record), "partial")
      self.assertEqual(real(f"{base}:report_signed")["job-1:1:1"]["cid"], "QmSigned1")  # row and pointer stay
      self.assertIn("job-1", owner.hashes["inst"])

  def test_a_signed_row_that_reads_none_at_settle_and_delete_is_kept_whether_or_not_its_anchor_is_released(self):
    from extensions.business.cybersec.red_mesh.services import control
    for released in (None, {"status": "anchored"}):
      for purge in (lambda owner, record: control.purge_job(owner, "job-1")["status"],
                    lambda owner, record: ("partial" if control._force_purge_job(owner, "job-1", record, [])[1] else "success")):
        owner, record, base = self._owner(set())
        real = owner.chainstore_hgetall
        # the getter of the signed row fails at every read: settle skips it, the delete sees it listed as None
        owner.chainstore_hgetall = lambda hkey, **kw: {key: (None if hkey.endswith(":report_signed") and key == "job-1:1:1"
                                                              else row) for key, row in real(hkey, **kw).items()}
        with mock.patch.object(report_upload, "attestation_secret", return_value="0x" + "11" * 32), \
             mock.patch.object(report_upload, "known_anchor", return_value=released) as known:
          self.assertEqual(purge(owner, record), "partial", released)
        self.assertEqual(known.call_args.args[1:3], (record["execution_binding"]["tenant_id"], "job-1:1:1"))
        self.assertEqual(real(f"{base}:report_signed")["job-1:1:1"]["cid"], "QmSigned1")
        self.assertEqual(owner.deleted, [])  # PURGE-1: refused before the first delete, the readable archive included

  def test_a_keyless_partial_purge_that_tombstoned_a_signed_row_completes_after_a_key_is_enabled(self):
    from extensions.business.cybersec.red_mesh.services import control
    for purge in (lambda owner, record: control.purge_job(owner, "job-1")["status"],
                  lambda owner, record: ("partial" if control._force_purge_job(owner, "job-1", record, [])[1] else "success")):
      owner, record, base = self._owner(set())
      hash_confirms = []

      def hset(hkey, key, value, **kw):  # a tombstone stays listed, reading None; report_hash tombstones go unconfirmed once
        if hkey.endswith(":report_hash") and value is None and not hash_confirms:
          return False
        owner.hashes.setdefault(hkey, {})[key] = value
        return True
      owner.chainstore_hset = hset
      with mock.patch.object(report_upload, "attestation_secret", return_value=None):
        self.assertEqual(purge(owner, record), "partial")
      self.assertIsNone(owner.hashes[f"{base}:report_signed"]["job-1:1:1"])  # tombstoned keyless, the job stays
      hash_confirms.append(True)
      with mock.patch.object(report_upload, "attestation_secret", return_value="0x" + "11" * 32), \
           mock.patch.object(report_upload, "known_anchor", return_value=None):
        self.assertEqual(purge(owner, record), "success")

  def test_an_unconfirmed_erased_marker_keeps_the_signed_row(self):
    from extensions.business.cybersec.red_mesh.services import control
    for purge in (lambda owner, record: control.purge_job(owner, "job-1")["status"],
                  lambda owner, record: ("partial" if control._force_purge_job(owner, "job-1", record, [])[1] else "success")):
      owner, record, base = self._owner(set())
      real = owner.chainstore_hset

      def hset(hkey, key, value, **kw):  # the marker write lands nowhere: a keyed retry could not tell the tombstone apart
        if hkey.endswith(":purge_progress") and isinstance(value, dict) and value.get("erased"):
          return False
        return real(hkey, key, value, **kw)
      owner.chainstore_hset = hset
      self.assertEqual(purge(owner, record), "partial")
      self.assertEqual(owner.hashes[f"{base}:report_signed"]["job-1:1:1"]["cid"], "QmSigned1")

  def test_an_unconfirmed_job_tombstone_keeps_the_erased_marker(self):
    from extensions.business.cybersec.red_mesh.services import control
    for purge in (lambda owner, record: control.purge_job(owner, "job-1")["status"],
                  lambda owner, record: ("partial" if control._force_purge_job(owner, "job-1", record, [])[1] else "success")):
      owner, record, base = self._owner(set())
      real = owner.chainstore_hset

      def hset(hkey, key, value, **kw):  # the job tombstone lands nowhere: the job survives its tombstoned signed rows
        if hkey == base and value is None:
          return False
        return real(hkey, key, value, **kw)
      owner.chainstore_hset = hset
      purge(owner, record)
      self.assertIn("job-1", owner.hashes[base])
      self.assertEqual(owner.hashes[f"{base}:purge_progress"]["job-1"]["erased"], ["job-1:1:1"])

  def test_a_force_purge_refuses_a_listed_job_whose_record_reads_none_under_the_lock(self):
    from extensions.business.cybersec.red_mesh.services import control
    owner, record, base = self._owner(set())
    real = owner.chainstore_hget
    owner.chainstore_hget = lambda hkey, key, **kw: None if (hkey, key) == (base, "job-1") else real(hkey, key, **kw)
    errors = []
    self.assertEqual(control._force_purge_job(owner, "job-1", record, errors), (0, 1))
    self.assertTrue(any(e["detail"] == "attestation_failed" for e in errors), errors)
    self.assertEqual(owner.deleted, [])  # scan settlement was not skipped: nothing went
    self.assertIn("job-1:1:1", owner.hashes[f"{base}:report_signed"])

  def test_a_force_purge_retry_counts_an_already_unpinned_signed_file_as_deleted(self):
    from extensions.business.cybersec.red_mesh.services import control
    from extensions.business.cybersec.red_mesh.repositories import ArtifactRepository
    from .test_graybox_evidence_purge import _Owner as PurgeOwner, _Repo
    from .test_triage_store import TENANT_A
    unpinned, refuse = set(), {"QmSigned2"}

    def delete_file(cid, unpin_remote=True, **_):  # R1FS: an unpinned CID is refused again, the relay naming it
      if cid in refuse:
        return False
      if cid in unpinned and unpin_remote:
        raise RuntimeError("relay: not pinned or pinned indirectly")
      unpinned.add(cid)
      return True

    class Repo(_Repo):
      def delete(self, cid, **kwargs):
        store = SimpleNamespace(r1fs=SimpleNamespace(delete_file=delete_file), P=lambda *a, **k: None,
                                cfg_instance_id="test",
                                chainstore_hset=lambda **_: True)
        deleted = ArtifactRepository(store).delete(cid, **kwargs)
        return deleted and super().delete(cid, **kwargs)

    class Owner(PurgeOwner):
      def _get_artifact_repository(self):
        return Repo(self)

    owner = Owner()
    record = owner.add_graybox_job("job-1", TENANT_A, "rep-1", {})
    base = owner.cfg_instance_id
    for number in (1, 2):
      owner.chainstore_hset(f"{base}:report_signed", f"job-1:1:{number}", {"job_id": "job-1", "cid": f"QmSigned{number}"})
    control._force_purge_job(owner, "job-1", record, [])
    self.assertEqual(len(owner.chainstore_hgetall(f"{base}:report_signed")), 2)  # one file refused: both rows stay
    refuse.clear()
    with mock.patch("extensions.business.cybersec.red_mesh.services.data_maintenance.pinned_locally", return_value=False):
      control._force_purge_job(owner, "job-1", record, [])
    self.assertEqual(owner.chainstore_hgetall(f"{base}:report_signed"), {})
    self.assertIn("QmSigned2", unpinned)

  def test_a_none_row_that_this_purge_did_not_tombstone_is_not_gone(self):
    with reviewer() as (fx, tenant):
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      fx.owner.chainstore_hgetall = lambda hkey, **kw: {"job-1:1:1": None}
      self.assertEqual(report_upload.report_rows_readable(fx.owner, "job-1"), "unobservable")
      self.assertEqual(report_upload.report_rows_readable(fx.owner, "job-1", {(f"{fx.owner.cfg_instance_id}:report_hash", "job-1:1:1"), (hkey, "job-1:1:1")}), "gone")

  def test_a_purge_forgets_the_confirmed_hashes_so_a_later_local_only_write_answers_503(self):
    with reviewer() as (fx, tenant):
      raw = build_report()
      self.assertTrue(record(fx, tenant, raw)["recorded"])
      self.assertEqual(report_upload.delete_job_signed_reports(fx.owner, "job-1", report_upload.signed_report_cids({key: row for key, row in fx.owner.chainstore_hgetall(hkey=f"{fx.owner.cfg_instance_id}:report_signed").items() if key.startswith("job-1:")})), "gone")
      real = fx.owner.chainstore_hset
      def lands_unconfirmed(**kw):
        real(**kw)
        return False
      fx.owner.chainstore_hset = lands_unconfirmed
      for _ in range(2):
        result = record(fx, tenant, raw)
        self.assertEqual((result.get("success"), result.get("status_code"), result.get("recorded")), (False, 503, None))

  def test_a_purge_waits_for_a_hash_registration_that_holds_the_hash_lock(self):
    from extensions.business.cybersec.red_mesh.services import control
    from extensions.business.cybersec.red_mesh.services.rulebook_assessment import _submission_lock
    for purge_call in (lambda owner, record: control._force_purge_job(owner, "job-1", record, []),
                       lambda owner, record: control.purge_job(owner, "job-1", checked_job=deepcopy(record))):
      owner, record, base = self._owner(set())
      held, release, done = threading.Event(), threading.Event(), []

      def registration_in_flight():
        with _submission_lock(owner, "job-1", "report_hash"):
          held.set()
          release.wait(10)

      holder = threading.Thread(target=registration_in_flight)
      holder.start()
      held.wait(10)
      purge = threading.Thread(target=lambda: done.append(purge_call(owner, record)))
      purge.start()
      purge.join(0.5)
      self.assertTrue(purge.is_alive())
      release.set()
      holder.join(10)
      purge.join(10)
      self.assertTrue(done)


class TestErrorCatalogue(unittest.TestCase):

  def test_every_code_the_report_upload_can_return_is_in_the_error_catalogue(self):
    import json
    import re
    root = Path(report_upload.__file__).parents[1]
    catalogue = {entry["code"] for entry in json.loads((root / "references/static/error-codes.json").read_text())["codes"]}
    source = Path(report_upload.__file__).read_text()
    codes = set(report_upload._STATUS) | set(re.findall(r'(?:refusal|_Refused)\("([a-z_]+)"', source))
    self.assertGreater(len(codes), 10)
    self.assertEqual(codes - catalogue, set())


class TestRequestIdActorAndDuplicate(unittest.TestCase):

  def test_a_request_id_first_used_by_another_account_is_refused_not_replayed(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report())
      self.assertEqual(upload(fx, tenant, pdf, request_id="r-1")["revision"], 1)
      other = dict(fx.actor)
      other["account_id"] = other["person_id"] = "someone-else"
      real = report_upload.canonical_account_id
      report_upload.canonical_account_id = lambda actor: "someone-else"
      try:
        result = upload(fx, tenant, pdf, request_id="r-1")
      finally:
        report_upload.canonical_account_id = real
      self.assertEqual((result["error"], result["status_code"]), ("report_request_id_conflict", 409))
      self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 1)

  def test_the_byte_identical_latest_pdf_under_a_new_request_id_adds_no_revision_but_other_bytes_do(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report(label="a"))
      first = upload(fx, tenant, pdf, request_id="r-1")
      again = upload(fx, tenant, pdf, request_id="r-2")
      self.assertEqual((again["revision"], again["unchanged"]), (first["revision"], True))
      self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 1)
      self.assertEqual(upload(fx, tenant, sign(build_report(label="b")), request_id="r-3")["revision"], 2)

  def test_a_byte_identical_reupload_binds_its_new_request_id_to_the_matched_revision(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report(label="x"))
      self.assertEqual(upload(fx, tenant, pdf, request_id="id1")["revision"], 1)
      again = upload(fx, tenant, pdf, request_id="id2")
      self.assertEqual((again["revision"], again["unchanged"]), (1, True))
      real = report_upload.canonical_account_id
      report_upload.canonical_account_id = lambda actor: "someone-else"
      try:
        result = upload(fx, tenant, pdf, request_id="id2")
      finally:
        report_upload.canonical_account_id = real
      self.assertEqual((result["error"], result["status_code"]), ("report_request_id_conflict", 409))
      replay = upload(fx, tenant, pdf, request_id="id2")
      self.assertEqual((replay["revision"], replay["idempotent_replay"]), (1, True))
      self.assertNotIn("request_ids", replay)
      self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 1)

  def test_the_replay_of_a_new_id_on_identical_bytes_answers_unchanged_like_its_first_answer(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report(label="x"))
      upload(fx, tenant, pdf, request_id="id1")
      first = upload(fx, tenant, pdf, request_id="id2")
      replay = upload(fx, tenant, pdf, request_id="id2")
      self.assertEqual((first["unchanged"], replay["unchanged"], replay["idempotent_replay"]), (True, True, True))

  def test_an_alias_write_that_stays_unconfirmed_answers_503_until_confirmed_and_then_binds_the_id(self):
    with reviewer() as (fx, tenant):
      pdf = sign(build_report(label="x"))
      upload(fx, tenant, pdf, request_id="id1")
      real = fx.owner.chainstore_hset
      def lands_unconfirmed(**kw):  # the alias row reaches the local store, the peers never answer
        real(**kw)
        return False
      fx.owner.chainstore_hset = lands_unconfirmed
      for _ in range(2):  # the first answer and the retry while the peers are still silent
        result = upload(fx, tenant, pdf, request_id="id2")
        self.assertEqual((result.get("success"), result.get("status_code")), (False, 503), result)
      writes = []
      fx.owner.chainstore_hset = lambda **kw: writes.append(kw["value"]) or real(**kw)
      retry = upload(fx, tenant, pdf, request_id="id2")
      self.assertEqual((retry["revision"], retry["idempotent_replay"]), (1, True))
      self.assertIn("id2", writes[-1]["request_ids"])  # the confirmed write carried the alias


class TestReuploadOfAnOlderRevision(unittest.TestCase):

  def test_reuploading_an_older_pdf_after_a_newer_revision_answers_the_older_revision_without_a_new_anchor(self):
    with reviewer() as (fx, tenant), anchoring() as anchors:
      x, y = sign(build_report(label="x")), sign(build_report(label="y"))
      first = upload(fx, tenant, x, request_id="r-1")
      self.assertEqual(upload(fx, tenant, y, request_id="r-2")["revision"], 2)
      third = upload(fx, tenant, x, request_id="r-3")
      self.assertEqual((third["revision"], third["unchanged"], third["idempotent_replay"]), (first["revision"], True, True))
      self.assertEqual(len(listing(fx, tenant)["signed_reports"]), 2)
      self.assertEqual(len(anchors.calls), 2)


class TestAnyNodeUpload(unittest.TestCase):

  def test_a_signed_upload_on_a_node_that_did_not_launch_the_job_is_filed_with_the_job_launcher(self):
    with reviewer() as (fx, tenant):
      fx.owner.ee_addr = "another-node"
      self.assertEqual(upload(fx, tenant, sign(build_report()), request_id="r-1")["status"], "ok")
      row = fx.owner.chainstore_hget(hkey=f"{fx.owner.cfg_instance_id}:report_signed", key="job-1:1:1")
      self.assertEqual(row["launcher"], "node-a")

  def test_a_heal_list_on_a_node_that_did_not_launch_the_job_anchors_the_pending_revision(self):
    with reviewer() as (fx, tenant):
      with anchoring(fail=True):
        upload(fx, tenant, sign(build_report()), request_id="r-1")  # the row stays pending
      fx.owner.ee_addr = "another-node"
      with anchoring() as anchors:
        listing(fx, tenant)
        self.assertEqual(len(anchors.calls), 1)
      self.assertEqual(row_state(fx), "queued")

  def test_a_retry_on_a_node_with_a_stale_row_writes_nothing(self):
    for request_id in ("r-1", ""):  # by its request id, or by its bytes
      with self.subTest(request_id=request_id), reviewer() as (fx, tenant):
        pdf = sign(build_report(label="x"))
        hkey = f"{fx.owner.cfg_instance_id}:report_signed"
        with anchoring(fail=True):
          upload(fx, tenant, pdf, request_id="r-1")
        old = deepcopy(fx.owner.chainstore_hgetall(hkey=hkey))
        with anchoring():
          upload(fx, tenant, pdf, request_id="r-2")  # through another node: a new id and the anchor
        new = deepcopy(fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1"))
        report_upload._CONFIRMED_HASHES.clear()  # another process
        hget, hgetall = fx.owner.chainstore_hget, fx.owner.chainstore_hgetall
        fx.owner.chainstore_hget = lambda **kw: deepcopy(old.get(kw["key"])) if kw["hkey"] == hkey else hget(**kw)
        fx.owner.chainstore_hgetall = lambda **kw: deepcopy(old) if kw["hkey"] == hkey else hgetall(**kw)
        with anchoring() as anchors:
          retry = upload(fx, tenant, pdf, request_id=request_id)
        fx.owner.chainstore_hget, fx.owner.chainstore_hgetall = hget, hgetall
        self.assertEqual((retry["revision"], retry["idempotent_replay"]), (1, True), retry)
        self.assertEqual(fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1"), new)
        self.assertEqual(anchors.calls, [])

  def test_signed_report_list_and_download_never_show_the_launcher_node(self):
    with reviewer() as (fx, tenant):
      upload(fx, tenant, sign(build_report()), request_id="r-1")
      self.assertNotIn("launcher", listing(fx, tenant)["signed_reports"][0])
      self.assertNotIn("launcher", download(fx, tenant))


class TestReviewedReport(unittest.TestCase):
  """RM-345: the reviewer's signed PDF is validated like an upload and served as the default download."""

  @staticmethod
  def check(pdf, name="reviewed.pdf"):
    return report_upload.check_reviewed(base64.b64encode(pdf).decode(), name)

  def test_a_reviewed_pdf_is_validated_like_a_signed_upload(self):
    signed = sign(build_report())
    self.assertEqual(self.check(signed).sha256_hex, sha(signed))
    refused(self, self.check(build_report()), "document_not_signed")
    refused(self, self.check(flip_signed_byte(signed)), "document_signature_invalid")
    refused(self, self.check(b"\x89PNG\r\n\x1a\n" + b"0" * 20), "document_type_not_pdf")

  def test_the_download_serves_the_reviewed_file_by_default_the_original_on_request_and_falls_back_without_one(self):
    from extensions.business.cybersec.red_mesh.repositories import JobStateRepository
    from extensions.business.cybersec.red_mesh.tenancy.adapters.r1fs_documents import R1fsDocumentStore
    with reviewer() as (fx, tenant):
      original = sign(build_report(label="orig"))
      reviewed = sign(build_report(label="rev"))
      uploaded = upload(fx, tenant, original)
      self.assertEqual(uploaded.get("status"), "ok", uploaded)
      plain = download(fx, tenant)
      self.assertEqual((plain["variant"], plain["hasReviewed"], base64.b64decode(plain["content_b64"])),
                       ("original", False, original))
      cid = R1fsDocumentStore(fx.Plugin._get_artifact_repository(fx.owner)).put(
        {"content_b64": base64.b64encode(reviewed).decode()})
      JobStateRepository(fx.owner).put_report_review({
        "job_id": "job-1", "pass_nr": 1, "state": "approved", "review_revision": 1, "reviewed_cid": cid,
        "reviewed_sha256": sha(reviewed), "reviewed_filename": "rev.pdf", "reviewed_size": len(reviewed)})
      self.assertEqual([row["hasReviewed"] for row in listing(fx, tenant)["signed_reports"]], [True])
      served = download(fx, tenant)
      self.assertEqual((served["variant"], served["hasReviewed"], served["sha256"], served["filename"]),
                       ("reviewed", True, sha(reviewed), "rev.pdf"))
      self.assertEqual(base64.b64decode(served["content_b64"]), reviewed)
      back = fx.Plugin.download_signed_report(fx.owner, "job-1", 1, None, variant="original",
                                              request_actor=fx.actor, tenant_id=tenant)
      self.assertEqual((back["variant"], back["hasReviewed"], base64.b64decode(back["content_b64"])),
                       ("original", True, original))
      refused(self, fx.Plugin.download_signed_report(fx.owner, "job-1", 1, None, variant="x",
                                                     request_actor=fx.actor, tenant_id=tenant), "invalid_variant")


if __name__ == "__main__":
  unittest.main()


class TestSignedRowSweep(unittest.TestCase):
  """RM-335 R7/R8: the launcher's row sweep anchors pending signed revisions no one lists, a failing one never holds
  the cursor."""

  def pending_copies(self, fx, tenant, count):
    with anchoring(fail=True):
      upload(fx, tenant, sign(build_report()), request_id="r-1")
    hkey = f"{fx.owner.cfg_instance_id}:report_signed"
    row = fx.owner.chainstore_hget(hkey=hkey, key="job-1:1:1")
    fx.owner.chainstore_hset(hkey=hkey, key="job-1:1:1", value=None)
    for number in range(count):
      fx.owner.chainstore_hset(hkey=hkey, key=f"job-{number:02d}:1:1", value={**row, "job_id": f"job-{number:02d}"})
    return row

  def test_a_pending_revision_no_one_lists_is_anchored_by_its_launcher_only(self):
    with reviewer() as (fx, tenant):
      row = self.pending_copies(fx, tenant, 1)
      launcher, fx.owner.ee_addr = fx.owner.ee_addr, "another-node"
      with anchoring() as anchors:
        report_upload.sweep_pending(fx.owner)
        self.assertEqual(anchors.calls, [])
        fx.owner.ee_addr = launcher
        report_upload.sweep_pending(fx.owner)
      self.assertEqual((row["launcher"], row_state(fx, "job-00:1:1")), (launcher, "queued"))

  def test_twenty_always_failing_revisions_do_not_starve_a_healthy_one(self):
    with reviewer() as (fx, tenant):
      self.pending_copies(fx, tenant, report_upload.SWEEP_LIMIT + 1)
      healthy = f"job-{report_upload.SWEEP_LIMIT:02d}"

      def anchor(owner, **kwargs):
        if kwargs["payload"]["job_id"] != healthy:
          raise RuntimeError("refused for good")
        return {"hash": "h" * 64, "cid": "c", "status": "queued"}
      with mock.patch.object(report_upload, "anchor_event", anchor):
        for _ in range(-(-(report_upload.SWEEP_LIMIT + 1) // report_upload.SWEEP_LIMIT)):
          report_upload.sweep_pending(fx.owner)
      self.assertEqual(row_state(fx, f"{healthy}:1:1"), "queued")

  def test_a_list_of_a_failing_revision_between_sweeps_does_not_starve_a_later_one(self):
    with reviewer() as (fx, tenant):
      count = 2 * report_upload.SWEEP_LIMIT + 1
      self.pending_copies(fx, tenant, count)
      healthy = f"job-{count - 1:02d}"

      def anchor(owner, **kwargs):
        if kwargs["payload"]["job_id"] != healthy:
          raise RuntimeError("refused for good")
        return {"hash": "h" * 64, "cid": "c", "status": "queued"}
      with mock.patch.object(report_upload, "anchor_event", anchor):
        for _ in range(-(-count // report_upload.SWEEP_LIMIT)):
          report_upload.list_signed_reports(fx.owner, "job-00", tenant_id=tenant, heal=True)
          report_upload.sweep_pending(fx.owner)
      self.assertEqual(row_state(fx, f"{healthy}:1:1"), "queued")

  def test_a_row_with_a_non_scalar_tenant_id_does_not_block_a_healthy_one(self):
    with reviewer() as (fx, tenant):
      row = self.pending_copies(fx, tenant, 1)
      hkey = f"{fx.owner.cfg_instance_id}:report_signed"
      fx.owner.chainstore_hset(hkey=hkey, key="job-!!:1:1", value={**row, "job_id": "job-!!", "tenant_id": ["x"]})
      with anchoring():
        report_upload.sweep_pending(fx.owner)
      self.assertEqual(row_state(fx, "job-00:1:1"), "queued")
