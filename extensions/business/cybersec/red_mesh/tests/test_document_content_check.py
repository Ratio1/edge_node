"""RM-111: the advisory content check of uploaded engagement documents."""
import base64
import hashlib
import json
import logging
import os
import subprocess
import tempfile
import time
import unittest
import zlib
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh import report_identify
from extensions.business.cybersec.red_mesh.services import document_content_check as content
from extensions.business.cybersec.red_mesh.tenancy import document_checks
from .asset_fixture import pick
from .signed_pdf_fixture import build_signed
from .test_amendment_activation import _AmendmentCase
from .test_engagement_drafts import _EngagementDraftCase
from .test_tenant_contracts import SHARED_C
from .test_tenant_drafts import PNG, ok, refused

SAMPLES = Path(__file__).parent / "fixtures" / "document_content"
MARKER = "zebra-quartz-secret"
TARGET = "192.0.2.10"
# One line per authorization item, in `ITEMS` order.
LINES = {
  "rules_of_engagement": "Rules of Engagement", "systems_in_scope": "Systems in scope: " + TARGET,
  "exclusions": "Excluded: nothing else", "environments": "Environment: production",
  "testing_window": "Testing window: October", "prohibited_activities": "Denial of service is prohibited",
  "contacts": "Emergency contact: Ana", "permission": "The client permits the testing",
  "signature": "Signature of the client", "data_handling": "Personal data is minimised",
}


def pdf(lines, pages=1, image=False, password=None):
  from reportlab.pdfgen import canvas
  from reportlab.lib.utils import ImageReader
  from PIL import Image
  out = BytesIO()
  page = canvas.Canvas(out, encrypt=password)
  for _ in range(pages):
    for number, line in enumerate(lines):
      page.drawString(40, 800 - 14 * (number % 50), line)
    if image:
      page.drawImage(ImageReader(Image.new("RGB", (8, 8))), 0, 0, 100, 100)
    page.showPage()
  page.save()
  return out.getvalue()


def annotated(subtype, raw=None):
  """`raw` with one annotation of `subtype` on its first page."""
  from pypdf import PdfWriter
  from pypdf.generic import ArrayObject, DictionaryObject, NameObject, NumberObject, TextStringObject
  writer = PdfWriter(clone_from=BytesIO(raw or document()))
  note = DictionaryObject({NameObject("/Type"): NameObject("/Annot"), NameObject("/Subtype"): NameObject(subtype),
                           NameObject("/Rect"): ArrayObject([NumberObject(0)] * 4),
                           NameObject("/Contents"): TextStringObject("also test 10.0.0.0/8")})
  writer.pages[0][NameObject("/Annots")] = ArrayObject([writer._add_object(note)])
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def document(without=(), extra=()):
  return pdf([line for item, line in LINES.items() if item not in without] + list(extra))


class TestDetection(unittest.TestCase):
  def detect(self, text, targets=()):
    return content.detect(text, content.AUTHORIZATION, list(targets))

  def test_items_and_targets_found_or_missing_are_named(self):
    found = self.detect("\n".join(LINES.values()), [TARGET, "https://app.example.com"])
    self.assertEqual(found["missing"], [])
    self.assertEqual((found["targets_found"], found["targets_missing"]), ([TARGET], ["https://app.example.com"]))
    self.assertEqual(self.detect("Scope letter")["missing"][0], "rules_of_engagement")

  def test_a_target_is_not_found_inside_a_longer_one(self):
    for text in ("host 192.0.2.100", "host 1192.0.2.10", "192.0.2.10.5"):
      self.assertEqual(self.detect(text, [TARGET])["targets_missing"], [TARGET], text)
    for text in ("host 192.0.2.10.", "(192.0.2.10)", "192.0.\n2.10"):
      self.assertEqual(self.detect(text, [TARGET])["targets_found"], [TARGET], text)
    url = "https://app.example.com"
    self.assertEqual(self.detect(url + "/", [url])["targets_found"], [url])
    self.assertEqual(self.detect(url + "/admin", [url])["targets_missing"], [url])

  def test_a_target_is_never_joined_from_separate_words_or_taken_from_an_address(self):
    for target, text in (
        ("192.0.2.10", "192.0.2.1 0 findings"), ("10.0.0.11", "10.0.0.1\n1. Exclusions"),
        ("192.0.2.122", "192.0.2.1 22"), ("192.0.2.10", "192.0.2.\n 10"), ("192.0.2.10", "192.0.2.1\n0"),
        ("example.com", "ops@example.com"), ("example.com", "ops@\nexample.com"), ("example.com", "example.com@x"),
        ("sub.example.com", "example.com"), ("example.com", "notexample.com"), ("example.com", "sub.\nexample.com"),
        ("10.0.0.0", "10.0.0.0/24")):
      self.assertEqual(self.detect(text, [target])["targets_missing"], [target], repr(text))
    for target, text in (("10.0.0.0/24", "range 10.0.0.0/\n24."), ("sub.example.com", "sub.\nexample.com"),
                         ("https://app.example.com", "https:\n//app.example.com")):
      self.assertEqual(self.detect(text, [target])["targets_found"], [target], repr(text))

  def test_every_asset_gives_a_target_and_one_without_text_is_never_named(self):
    self.assertEqual(content.target_of({"target": {"kind": "network", "cidr": "10.0.0.0/24"}}), "10.0.0.0/24")
    unknown = content.target_of({"target": {"kind": "queue"}})
    self.assertTrue(unknown)
    self.assertEqual(self.detect("a queue " + unknown, [unknown])["targets_missing"], [unknown])

  def test_the_text_of_a_document_never_chooses_its_item_list(self):
    result = self.detect("Services contract\n" + TARGET, ["192.0.2.99"])
    self.assertEqual((result["profile"], result["targets_missing"]), (content.AUTHORIZATION, ["192.0.2.99"]))

  def test_romanian_is_matched_without_regard_to_diacritics(self):
    self.assertNotIn("data_handling", self.detect("Protecția datelor")["missing"])

  def test_the_generated_authorization_passes_its_own_check(self):
    for language in ("en", "ro"):
      result = content.run_check((SAMPLES / f"authorization-{language}.pdf").read_bytes(), content.AUTHORIZATION)
      self.assertEqual((result["status"], result.get("missing")), ("checked", []), language)


class TestUrlCase(unittest.TestCase):
  def test_a_url_matches_its_host_without_case_and_its_path_with_case(self):
    target = "https://app.example.com/admin?Key=a"
    for text, named in (("HTTPS://App.Example.COM/admin?Key=a", True), ("https://app.example.com/Admin?Key=a", False),
                        ("https://app.example.com/admin?key=a", False), ("https://app.example.com/admin?Key=A", False)):
      with self.subTest(text=text):
        found = content.detect(f"In scope: {text}", content.AUTHORIZATION, [target])["targets_found"]
        self.assertEqual(found, [target] if named else [])
    # A dotless i is another DNS name, though Unicode case folding would read it as `i`.
    self.assertEqual(content.detect("In scope: https://cl\u0131ent.example.com", content.AUTHORIZATION,
                                    ["https://client.example.com"])["targets_found"], [])
    self.assertEqual(content.detect("Host App.Example.com", content.AUTHORIZATION,
                                    ["app.example.com"])["targets_found"], ["app.example.com"])


class TestBoundedExtraction(unittest.TestCase):
  def reason(self, raw):
    result = content.run_check(raw, content.AUTHORIZATION)
    self.assertEqual(result["status"], "not_checkable", result)
    return result["reason"]

  def test_each_file_that_cannot_be_read_says_why(self):
    self.assertEqual(self.reason(PNG), "not_pdf")
    self.assertEqual(self.reason(b"%PDF-1.7\n" + MARKER.encode()), "unreadable")
    self.assertEqual(self.reason(pdf([], image=True)), "no_text")
    self.assertEqual(self.reason(pdf(["Digitally signed by Ana Pop"], image=True)), "no_text")
    self.assertEqual(self.reason(pdf(["secret"], password="opens")), "encrypted")

  def test_each_limit_is_not_checkable(self):
    self.assertEqual(self.reason(pdf(["page"], pages=content.MAX_PAGES + 1)), "too_many_pages")
    self.assertEqual(self.reason(pdf(["x" * 30000] * 40)), "too_much_text")
    self.assertEqual(self.reason(b"%PDF-" + b"0" * (20 * 1024 * 1024)), "too_large")
    with patch.object(content, "CHECK_SECONDS", 0.001):
      self.assertEqual(self.reason(document()), "timeout")

  def test_a_typed_annotation_makes_a_file_not_checkable_and_a_signature_widget_does_not(self):
    self.assertEqual(self.reason(annotated("/FreeText")), "annotations")
    for raw in (annotated("/Widget"), build_signed(document())):
      self.assertEqual(content.run_check(raw, content.AUTHORIZATION)["status"], "checked")

  def test_a_long_url_on_one_line_is_named(self):
    url = "https://very-long-subdomain.of.the.client.example.com/api/v2/customers/accounts/settings"
    result = content.run_check(pdf(["Systems in scope:", url]), content.AUTHORIZATION, [url])
    self.assertEqual(result["targets_found"], [url])

  def test_a_child_that_cannot_run_is_unavailable(self):
    with patch.object(subprocess, "Popen", side_effect=OSError(MARKER)):
      self.assertEqual(self.reason(document()), "unavailable")

  def test_no_document_text_is_logged_or_answered(self):
    with self.assertLogs(level=logging.WARNING) as logs:
      logging.getLogger().warning("start")
      results = [content.run_check(raw, content.AUTHORIZATION, [TARGET])
                 for raw in (b"%PDF-1.7\n" + MARKER.encode(), document(extra=[MARKER]))]
    self.assertNotIn(MARKER, json.dumps(results) + "".join(logs.output))


def stream_pdf(size):
  """A one-page PDF whose compressed content stream decodes to `size` bytes."""
  packed = zlib.compress(b" " * size, 9)
  objects = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
             b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Contents 4 0 R>>",
             b"<</Filter/FlateDecode/Length %d>>stream\n" % len(packed) + packed + b"\nendstream"]
  out, offsets = bytearray(b"%PDF-1.7\n"), []
  for number, body in enumerate(objects, 1):
    offsets.append(len(out))
    out += b"%d 0 obj" % number + body + b"endobj\n"
  start = len(out)
  out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % at for at in offsets)
  return bytes(out + b"trailer<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % start)


def running(pid):
  """False once the process is gone or only waits to be reaped."""
  try:
    return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] not in ("Z", "X")
  except (FileNotFoundError, ProcessLookupError):
    return False


class TestHostileInput(unittest.TestCase):
  def script(self, folder, body):
    path = Path(folder) / "child.py"
    path.write_text(body)
    return path

  def test_a_stream_that_decodes_past_the_cap_is_not_read(self):
    started = time.monotonic()
    result = content.run_check(stream_pdf(40 * 1024 * 1024), content.AUTHORIZATION)
    self.assertEqual(result, {"status": "not_checkable", "reason": "unreadable"})
    self.assertLess(time.monotonic() - started, content.CHECK_SECONDS)

  def test_the_child_cannot_outgrow_its_memory_cap(self):
    services = str(Path(content.__file__).parent)
    with tempfile.TemporaryDirectory() as folder:
      child = self.script(folder, f"import sys\nsys.path.insert(0, {services!r})\n"
        "import document_content_check as check\ncheck._text = lambda raw: bytearray(2 << 30)\ncheck.main()\n")
      header = json.dumps({"profile": "authorization", "targets": [], "size": 0}).encode() + b"\n"
      self.assertEqual(report_identify.run_child(child, header, 20), {"status": "not_checkable", "reason": "too_large"})

  def test_no_process_started_by_a_child_survives_it(self):
    for ending, expected in (("time.sleep(60)", subprocess.TimeoutExpired), ("print('{}')", None)):
      with tempfile.TemporaryDirectory() as folder:
        note = Path(folder) / "pid"
        child = self.script(folder, "import subprocess, sys, time\n"
          "helper = subprocess.Popen(['sleep', '60'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
          "                          stderr=subprocess.DEVNULL)\n"
          f"open({str(note)!r}, 'w').write(str(helper.pid))\n{ending}\n")
        if expected:
          with self.assertRaises(expected):
            report_identify.run_child(child, b"", 3)
          # A loaded host can kill the child before it noted the helper: one longer run.
          if not (note.exists() and note.read_text()):
            with self.assertRaises(expected):
              report_identify.run_child(child, b"", 20)
        else:
          self.assertEqual(report_identify.run_child(child, b"", 20), {})
        pid = int(note.read_text())
        for _ in range(100):
          if not running(pid):
            break
          time.sleep(0.05)
        alive = running(pid)
        if alive:
          os.kill(pid, 9)  # the helper this test started
        self.assertFalse(alive, ending)


class TestContentCheckFlow(_EngagementDraftCase):
  def add(self, draft_id, raw, kind="other", title="Scope letter", name="scope.pdf"):
    answer = ok(self, self.plugin.upload_engagement_draft_added_document(
      self.actor, draft_id, name, base64.b64encode(raw).decode(), kind=kind, title=title))
    return answer, hashlib.sha256(raw).hexdigest()

  def filled(self, parent, **changes):
    draft_id = self.child(parent)["engagement_draft_id"]
    self.fill(draft_id, **changes)
    return draft_id

  def confirm(self, owner, sha256, tenant_id="", reason="Read the signed file", actor=None, text=None):
    return self.plugin.confirm_document_content(actor or self.actor, tenant_id, owner, sha256, reason, text)

  def engagement(self, tenant_id, engagement_id):
    return ok(self, self.plugin.get_engagement(self.actor, tenant_id, engagement_id))

  def sign_and_activate(self, draft_id, raw):
    ok(self, self.upload_pack(draft_id, build_signed(raw)))
    return ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))["engagementId"]

  def records(self, kind, scope):
    return self.repo.tenant_record_ids(kind, scope)

  def test_a_missing_section_and_an_absent_target_are_named_and_nothing_is_blocked(self):
    _, tenant_id = self.active_tenant()
    draft_id = self.filled(tenant_id)
    raw = pdf([line for item, line in LINES.items() if item not in ("rules_of_engagement", "systems_in_scope")])
    answer, sha = self.add(draft_id, raw)
    check = answer["contentChecks"][sha]
    self.assertEqual(check["state"], "warnings")
    self.assertEqual(check["missing"], ["rules_of_engagement", "systems_in_scope"])
    self.assertEqual(check["targetsMissing"], [TARGET])
    engagement_id = self.sign_and_activate(draft_id, pdf([MARKER]))
    states = self.engagement(tenant_id, engagement_id)["contentChecks"]
    self.assertEqual(states[sha]["missing"], check["missing"])
    self.assertEqual(states[sha]["targetsMissing"], [TARGET])
    self.assertEqual(self.records("document_check", draft_id), [])
    self.assertEqual(self.records("document_scope_check", draft_id), [])
    stored = [self.repo.raw_record(kind, *ids) for kind in ("document_check", "document_scope_check")
              for ids in self.records(kind, tenant_id)]
    self.assertNotIn(MARKER, json.dumps(stored))

  def test_a_scan_is_confirmed_by_hand_and_never_takes_the_text_versions_result(self):
    draft_id = self.filled(self.active_tenant()[1])
    _, text_sha = self.add(draft_id, document())
    scan = pdf(["Digitally signed"], image=True)
    answer, scan_sha = self.add(draft_id, scan, title="Signed scan")
    self.assertEqual(answer["contentChecks"][text_sha]["state"], "no_warnings")
    self.assertEqual(answer["contentChecks"][scan_sha]["state"], "not_checkable")
    refused(self, self.confirm(draft_id, text_sha), 409, "nothing_to_confirm")
    refused(self, self.confirm(draft_id, scan_sha), 400, "text_version_invalid")
    refused(self, self.confirm(draft_id, scan_sha, text=scan_sha), 400, "text_version_invalid")
    refused(self, self.confirm(draft_id, scan_sha, text="0" * 64), 400, "text_version_invalid")
    refused(self, self.confirm(draft_id, scan_sha, reason=" ", text=text_sha), 400, "invalid_request")
    refused(self, self.confirm(draft_id, "0" * 64), 404, "not_found")
    done = ok(self, self.confirm(draft_id, scan_sha, text=text_sha))["contentCheck"]
    self.assertEqual(done["state"], "confirmed")
    self.assertEqual((done["confirmation"]["by"], done["confirmation"]["reason"], done["confirmation"]["textSha256"]),
                     ("creator", "Read the signed file", text_sha))
    self.assertTrue(done["confirmation"]["at"])
    refused(self, self.confirm(draft_id, scan_sha, reason="again", text=text_sha), 409, "nothing_to_confirm")
    # The text version goes: the confirmation that named it no longer holds.
    carried = [entry["document_id"] for entry in self.stored_child(draft_id)["carried_documents"]
               if entry["sha256"] == scan_sha]
    ok(self, self.update_child(draft_id, {"carried_documents": carried}))
    answer = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))
    self.assertEqual(answer["contentChecks"][scan_sha]["state"], "not_checkable")

  def test_only_a_super_tenant_admin_confirms_or_rechecks(self):
    draft_id = self.filled(self.active_tenant()[1])
    _, sha = self.add(draft_id, document(without=("exclusions",)))
    for account_id in ("pentester", "scoped-sta", "acme.admin"):
      actor = {"account_id": account_id}
      self.assertFalse(self.confirm(draft_id, sha, actor=actor)["success"], account_id)
      self.assertFalse(self.plugin.recheck_document_content(actor, "", draft_id, sha)["success"], account_id)
    self.assertEqual(self.repo.get("document_check", draft_id, sha, "other")["confirmations"], {})

  def test_a_later_target_change_needs_a_new_check(self):
    draft_id = self.filled(self.active_tenant()[1])
    _, sha = self.add(draft_id, document(without=("exclusions",)))
    ok(self, self.confirm(draft_id, sha))
    parent = self.stored_child(draft_id)["parent"]
    other = pick(self.asset_in(parent, {"kind": "network", "address": "192.0.2.99"}))
    ok(self, self.update_child(draft_id, {"assets": [other]}))
    read = lambda: ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))["contentChecks"][sha]
    stale = read()  # the old result and its confirmation say nothing about the new target
    refused(self, self.confirm(draft_id, sha), 409, "nothing_to_confirm")
    self.assertEqual((stale["state"], stale["targetsMissing"], stale["confirmation"]), ("warnings", [], None))
    again = ok(self, self.plugin.recheck_document_content(self.actor, "", draft_id, sha))["contentCheck"]
    self.assertEqual((again["state"], again["targetsMissing"]), ("warnings", ["192.0.2.99"]))
    self.assertEqual(read(), again)

  def test_a_file_with_no_result_cannot_be_confirmed(self):
    draft_id = self.filled(self.active_tenant()[1])
    with patch.object(content, "run_check", side_effect=RuntimeError):
      _, sha = self.add(draft_id, document(without=("exclusions",)))
    refused(self, self.confirm(draft_id, sha), 409, "nothing_to_confirm")

  def test_the_same_file_under_another_kind_does_not_replace_a_result(self):
    _, tenant_id = self.active_tenant()
    first = self.filled(tenant_id)
    raw = document(without=("exclusions",))
    _, sha = self.add(first, raw)
    old = self.sign_and_activate(first, document())
    second = self.filled(tenant_id, assets=[pick(self.asset_in(tenant_id, {"kind": "network",
                                                                            "address": "192.0.2.99"}))])
    answer, _ = self.add(second, raw, kind="third_party_consent")
    self.assertEqual(answer["contentChecks"][sha]["profile"], "third_party_consent")
    self.sign_and_activate(second, pdf(["another pack"]))
    check = self.engagement(tenant_id, old)["contentChecks"][sha]
    self.assertEqual((check["profile"], check["missing"]), (content.AUTHORIZATION, ["exclusions"]))

  def test_one_deadline_covers_every_file_and_the_rest_can_be_rechecked(self):
    draft_id = self.filled(self.active_tenant()[1])
    with patch.object(content, "run_check", side_effect=RuntimeError):
      shas = [self.add(draft_id, document(extra=[str(n)]), title=f"Letter {n}")[1] for n in range(3)]
    clock, budgets = [1000.0], []

    def slow(raw, profile, targets=(), baseline=None, timeout=None):
      budgets.append(timeout)
      clock[0] += min(timeout, 15)
      if timeout < 15:
        return content.not_checkable("timeout")
      return {"status": "checked", **content.detect("", profile, targets), "baseline_matches": None}

    with patch.object(content, "run_check", slow), patch("time.monotonic", lambda: clock[0]):
      self.plugin._check_documents({"account_id": "creator"}, "", draft_id)
    self.assertEqual(budgets, [20, 5])
    states = ok(self, self.plugin.get_engagement_draft(self.actor, draft_id))["contentChecks"]
    self.assertEqual(sorted(states[sha]["state"] for sha in shas), ["unchecked", "unchecked", "warnings"])

  def test_a_superseding_engagement_does_not_inherit_the_result_or_the_confirmation(self):
    _, tenant_id = self.active_tenant()
    draft_id = self.filled(tenant_id)
    _, sha = self.add(draft_id, document(without=("exclusions",)))
    old = self.sign_and_activate(draft_id, document())
    ok(self, self.confirm(old, sha, tenant_id))
    self.assertEqual(self.engagement(tenant_id, old)["contentChecks"][sha]["state"], "confirmed")
    copy = ok(self, self.plugin.create_engagement_draft(self.actor, tenant_id, str(uuid4()), "Next",
                                                        old))["engagement_draft_id"]
    other = pick(self.asset_in(tenant_id, {"kind": "network", "address": "192.0.2.99"}))
    self.fill(copy, assets=[other])
    new = self.sign_and_activate(copy, pdf(["another pack"]))
    check = self.engagement(tenant_id, new)["contentChecks"][sha]
    self.assertEqual((check["state"], check["targetsMissing"], check["confirmation"]),
                     ("warnings", ["192.0.2.99"], None))
    self.assertEqual(self.engagement(tenant_id, old)["contentChecks"][sha]["state"], "confirmed")

  def test_the_signed_pack_is_compared_with_the_generated_pack(self):
    draft_id = self.filled(self.ready())
    generated = document()
    block = self.generate_pack(draft_id, raw=generated)
    answer = ok(self, self.upload_pack(draft_id, build_signed(generated)))
    sha = answer["document"]["document"]["sha256"]
    self.assertEqual(answer["contentChecks"][sha]["baseline"],
                     {"matches": True, "addedLines": 0, "sha256": block["sha256"], "snapshotSha256": block["snapshot_sha256"]})
    self.assertEqual(answer["contentChecks"][sha]["state"], "no_warnings")
    self.assertNotIn(block["sha256"], answer["contentChecks"])
    changed = ok(self, self.upload_pack(draft_id, build_signed(document(without=("exclusions",),
                                                                       extra=["Excluded: none"]))))
    check = changed["contentChecks"][changed["document"]["document"]["sha256"]]
    self.assertEqual((check["missing"], check["baseline"]["matches"], check["state"]), ([], False, "warnings"))
    added = ok(self, self.upload_pack(draft_id, build_signed(document(extra=["All of 10.0.0.0/8 may be tested"]))))
    check = added["contentChecks"][added["document"]["document"]["sha256"]]
    self.assertEqual((check["baseline"]["matches"], check["baseline"]["addedLines"], check["state"]),
                     (False, 1, "warnings"))
    self.assertNotIn("10.0.0.0/8", json.dumps(check))

  def test_a_draft_signed_with_no_stored_comparison_is_compared_after_activation_or_says_not_compared(self):
    _, tenant_id = self.active_tenant()
    for gone in (False, True):
      with self.subTest(gone=gone):
        draft_id = self.filled(tenant_id)
        block = self.generate_pack(draft_id, raw=document(extra=[f"Clause the signed copy lacks {gone}"]))
        with patch.object(content, "run_check", side_effect=RuntimeError):  # before the check existed
          signed = ok(self, self.upload_pack(draft_id, build_signed(document())))
          sha = signed["document"]["document"]["sha256"]
          engagement_id = ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))["engagementId"]
        before = self.engagement(tenant_id, engagement_id)["contentChecks"][sha]
        self.assertEqual((before["state"], before["notCompared"]), ("unchecked", True))
        if gone:
          self.documents.envelopes.pop(block["ref"])
        check = ok(self, self.plugin.recheck_document_content(self.actor, tenant_id, engagement_id, sha))["contentCheck"]
        if gone:
          self.assertEqual((check["state"], check["baseline"], check["notCompared"]), ("unchecked", None, True))
        else:
          self.assertEqual((check["state"], check["baseline"]["matches"], check["baseline"]["sha256"],
                            check["notCompared"]), ("warnings", False, block["sha256"], False))

  def test_another_owners_matching_comparison_of_the_same_pack_does_not_clear_a_mismatch(self):
    _, tenant_id = self.active_tenant()
    first = self.filled(tenant_id)
    signed = build_signed(document())
    sha = hashlib.sha256(signed).hexdigest()
    self.generate_pack(first, raw=document(extra=["Clause of engagement A"]))
    ok(self, self.upload_pack(first, signed))
    old = ok(self, self.plugin.activate_engagement_draft(self.actor, first))["engagementId"]
    second = self.filled(tenant_id)
    self.generate_pack(second, raw=document())
    ok(self, self.upload_pack(second, signed))
    ok(self, self.plugin.activate_engagement_draft(self.actor, second))
    for read in (lambda: self.engagement(tenant_id, old)["contentChecks"][sha],
                 lambda: ok(self, self.plugin.recheck_document_content(self.actor, tenant_id, old, sha))["contentCheck"]):
      check = read()
      self.assertEqual((check["state"], check["baseline"]["matches"]), ("warnings", False))

  def test_a_new_comparison_with_another_generated_pack_needs_a_new_confirmation(self):
    draft_id = self.filled(self.active_tenant()[1])
    signed = build_signed(document())
    sha = hashlib.sha256(signed).hexdigest()
    self.generate_pack(draft_id, raw=document(extra=["First clause"]))
    ok(self, self.upload_pack(draft_id, signed))
    ok(self, self.confirm(draft_id, sha))
    again = ok(self, self.upload_pack(draft_id, signed))["contentChecks"][sha]
    self.assertEqual(again["state"], "confirmed")
    ok(self, self.update_child(draft_id, {"document": {"state": "missing"}}))
    self.generate_pack(draft_id, raw=document(extra=["Second clause"]))
    changed = ok(self, self.upload_pack(draft_id, signed))["contentChecks"][sha]
    self.assertEqual((changed["state"], changed["confirmation"]), ("warnings", None))

  def test_a_confirmation_does_not_outlive_the_reason_it_was_read_against(self):
    draft_id = self.filled(self.active_tenant()[1])
    scan = pdf(["Digitally signed"], image=True)
    with patch.object(content, "run_check", return_value=content.not_checkable("timeout")):
      _, sha = self.add(draft_id, scan)
    ok(self, self.confirm(draft_id, sha))
    check = ok(self, self.plugin.recheck_document_content(self.actor, "", draft_id, sha))["contentCheck"]
    self.assertEqual((check["reason"], check["state"], check["confirmation"]), ("no_text", "not_checkable", None))
    with patch.object(content, "run_check", return_value=content.not_checkable("timeout")):
      kept = ok(self, self.plugin.recheck_document_content(self.actor, "", draft_id, sha))["contentCheck"]
    self.assertEqual(kept["reason"], "no_text")

  def test_a_drafts_confirmation_does_not_close_the_warnings_of_another_result(self):
    _, tenant_id = self.active_tenant()
    raw = pdf(["A note with no item"])
    first = self.filled(tenant_id)
    _, sha = self.add(first, raw, kind="third_party_consent")
    self.sign_and_activate(first, document())
    second = self.filled(tenant_id)
    with patch.object(content, "run_check", return_value=content.not_checkable("timeout")):
      self.add(second, raw, kind="third_party_consent")
    ok(self, self.confirm(second, sha))
    with patch.object(content, "run_check", side_effect=RuntimeError):
      new = self.sign_and_activate(second, pdf(["another pack"]))
    check = self.engagement(tenant_id, new)["contentChecks"][sha]
    self.assertEqual((check["state"], check["confirmation"]), ("warnings", None))

  def test_a_timed_out_draft_check_does_not_replace_the_tenants_result_at_activation(self):
    _, tenant_id = self.active_tenant()
    scan = pdf(["Digitally signed"], image=True)
    first = self.filled(tenant_id)
    _, text_sha = self.add(first, document())
    _, sha = self.add(first, scan, title="Signed scan")
    old = self.sign_and_activate(first, document())
    ok(self, self.confirm(old, sha, tenant_id, text=text_sha))
    second = self.filled(tenant_id)
    with patch.object(content, "run_check", return_value=content.not_checkable("timeout")):
      self.add(second, scan, title="Signed scan")
    ok(self, self.confirm(second, sha))
    with patch.object(content, "run_check", side_effect=RuntimeError):
      new = self.sign_and_activate(second, pdf(["another pack"]))
    self.assertEqual(self.engagement(tenant_id, old)["contentChecks"][sha]["state"], "confirmed")
    check = self.engagement(tenant_id, new)["contentChecks"][sha]
    self.assertEqual((check["reason"], check["confirmation"]), ("no_text", None))

  def test_a_comparison_with_a_replaced_generated_pack_is_not_shown(self):
    _, tenant_id = self.active_tenant()
    draft_id = self.filled(tenant_id)
    signed = build_signed(document())
    sha = hashlib.sha256(signed).hexdigest()
    self.generate_pack(draft_id, raw=document(extra=["First clause"]))
    ok(self, self.upload_pack(draft_id, signed))
    ok(self, self.confirm(draft_id, sha))
    ok(self, self.update_child(draft_id, {"document": {"state": "missing"}}))
    self.generate_pack(draft_id, raw=document(extra=["Second clause"]))
    with patch.object(content, "run_check", return_value=content.not_checkable("timeout")):
      check = ok(self, self.upload_pack(draft_id, signed))["contentChecks"][sha]
      self.assertEqual((check["state"], check["baseline"], check["confirmation"]), ("unchecked", None, None))
      refused(self, self.confirm(draft_id, sha), 409, "nothing_to_confirm")
      engagement_id = ok(self, self.plugin.activate_engagement_draft(self.actor, draft_id))["engagementId"]
    check = self.engagement(tenant_id, engagement_id)["contentChecks"][sha]
    self.assertEqual((check["baseline"], check["confirmation"]), (None, None))

  def test_a_failing_check_never_fails_an_upload_or_an_activation(self):
    _, tenant_id = self.active_tenant()
    draft_id = self.filled(tenant_id)
    with patch.object(content, "run_check", side_effect=RuntimeError(MARKER)):
      answer, sha = self.add(draft_id, document())
      self.assertEqual(answer["contentChecks"][sha]["state"], "unchecked")
      engagement_id = self.sign_and_activate(draft_id, document())
    self.assertEqual(self.engagement(tenant_id, engagement_id)["contentChecks"][sha]["state"], "unchecked")

  def test_a_supporting_document_of_an_engagement_is_checked(self):
    _, tenant_id = self.active_tenant()
    engagement_id = self.sign_and_activate(self.filled(tenant_id), document())
    for raw, state in ((document(), "no_warnings"), (PNG, "not_checkable")):
      ok(self, self.plugin.add_supporting_document(self.actor, tenant_id, engagement_id, str(uuid4()),
         "doc.pdf" if raw != PNG else "doc.png", base64.b64encode(raw).decode(), kind="other", title="Note"))
      listed = ok(self, self.plugin.list_supporting_documents(self.actor, tenant_id, engagement_id))
      self.assertEqual(listed["contentChecks"][hashlib.sha256(raw).hexdigest()]["state"], state)

  def test_a_deleted_draft_takes_its_records(self):
    draft_id = self.filled(self.active_tenant()[1])
    self.add(draft_id, document())
    self.assertTrue(self.records("document_check", draft_id))
    ok(self, self.plugin.delete_engagement_draft(self.actor, draft_id))
    self.assertEqual(self.records("document_check", draft_id), [])
    self.assertEqual(self.records("document_scope_check", draft_id), [])


class TestAmendmentCheck(_AmendmentCase):
  def test_an_amendment_activation_checks_the_documents_of_the_engagements_it_moves(self):
    tenant_id, old_id = self.scenario()
    contract_id = self.ready_contract(tenant_id, [SHARED_C])
    draft_id = self.copy(tenant_id, old_id, contract_id, sign=False)
    raw = document(without=("exclusions",))
    with patch.object(content, "run_check", side_effect=RuntimeError):
      ok(self, self.plugin.upload_engagement_draft_added_document(
        self.actor, draft_id, "scope.pdf", base64.b64encode(raw).decode(), kind="other", title="Scope letter"))
      ok(self, self.upload_pack(draft_id))
    ok(self, self.activate_contract(tenant_id, contract_id))
    new_id = next(row["engagement_id"] for row in self.repo.list_engagements(tenant_id) if row["engagement_id"] != old_id)
    states = ok(self, self.plugin.get_engagement(self.actor, tenant_id, new_id))["contentChecks"]
    self.assertEqual(states[hashlib.sha256(raw).hexdigest()]["missing"], ["exclusions"])


if __name__ == "__main__":
  unittest.main()
