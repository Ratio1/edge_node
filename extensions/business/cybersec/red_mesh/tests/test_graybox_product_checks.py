"""RM-279 Phase 2: product findings and CVE rows of a named product in a graybox job (design §12.1)."""

import tempfile
import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh import cve_db
from extensions.business.cybersec.red_mesh.exposure_catalog import CODE_EXPOSURE_BY_ID
from extensions.business.cybersec.red_mesh.graybox import app_detection
from extensions.business.cybersec.red_mesh.vulndb.reader import load_vulndb
from extensions.business.cybersec.red_mesh.worker.web import app_detection as blackbox

from .test_app_detection import _worker as _blackbox_worker
from .test_exposure_catalog import build
from .test_app_detection_servers import FakeSession, ODOO
from .test_graybox_detection_pass import _worker

ROW = app_detection.DETECTION_ROW


def _found(product, version, **extra):
  return {"product": product, "version": version, "markers": ["m1"], "counts": {}, "facts": {},
          "exposures": [], "blocked": False, **extra}


def _stored(worker):
  return worker.state["web_tests_info"].get(worker._port_key, {}).get(ROW)


def _run(found, **overrides):
  worker, _ = _worker(**overrides)
  worker.app_detector = lambda fetch: found
  worker._run_detection_pass()
  return worker


class TestProductChecks(unittest.TestCase):

  def test_a_visible_version_stores_the_cve_rows_check_cves_returns(self):
    rows = cve_db.check_cves("wordpress", "6.4.2")
    self.assertTrue(rows)
    info = _stored(_run(_found("wordpress", "6.4.2")))
    self.assertTrue({r.title for r in rows} <= {f["title"] for f in info["findings"]})
    self.assertEqual(info["findings"][0]["cve_data"], cve_db.CVE_DATA_ROWS)

  def test_the_exposure_title_comes_from_the_generated_row_or_the_code(self):
    code = CODE_EXPOSURE_BY_ID["EXP-mailpit-info-noauth"]
    cases = {"generated": ({"rows": [(code.id, "mailpit", "Fixture title", "LOW", None, "Fix.")]}, "Fixture title"),
             "code": ({"ddl": None}, code.title)}  # a build with no exposure table
    for source, (kw, title) in cases.items():
      with self.subTest(source), tempfile.TemporaryDirectory() as tmp:
        self.addCleanup(cve_db.set_vulndb_reader, None)
        cve_db.set_vulndb_reader(load_vulndb("generated", *build(tmp, **kw))[0])
        info = _stored(_run(_found("mailpit", "1.27.11", exposures=[code.id])))
        exposure = [f for f in info["findings"] if f["title"] == title]
        self.assertEqual([f["catalog_source"] for f in exposure], [source])

  def test_version_unknown_stores_no_cve_row_and_says_so(self):
    info = _stored(_run(_found("wordpress", None)))
    self.assertEqual([f["title"] for f in info["findings"]], ["WordPress profile"])
    self.assertEqual(info["findings"][0]["cve_data"], cve_db.CVE_DATA_VERSION_UNKNOWN)

  def test_custom_and_unknown_run_no_product_check(self):
    for found in (_found(None, None), _found("custom", None)):
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.detection_result",
                 side_effect=AssertionError("ran")):
        self.assertIsNone(_stored(_run(found)))

  def test_a_custom_record_stores_the_server_stage_issues_and_no_product_finding(self):
    server = _found("nginx", "1.24.0", facts={"webdav": True})
    found = _found(None, None, server=server)
    worker, _ = _worker()
    worker.app_detector = lambda fetch: (fetch("/"), found)[1]  # one answer: the record is `custom`
    worker._run_detection_pass()
    self.assertEqual(worker.state["detected_apps"][0]["product"], "custom")
    info = _stored(worker)
    self.assertEqual([f["title"] for f in info["findings"]], ["WebDAV answers an OPTIONS request"])
    self.assertEqual(info["server"]["product"], "nginx")
    worker, _ = _worker()
    worker.app_detector = lambda fetch: (fetch("/"), _found(None, None))[1]
    worker._run_detection_pass()
    self.assertIsNone(_stored(worker))

  def test_roe_strict_findings_equal_the_blackbox_findings(self):
    found = _found("wordpress", "6.4.2")
    gray = _stored(_run(found, safety_profile="roe_strict"))
    with patch.object(blackbox.rules, "detect_application", return_value=found):
      black = _blackbox_worker(strict=True)
      probe = black._web_test_app_detection("testapp.local", 8000)
    black._minimise(probe, "_web_test_app_detection")  # the blackbox worker's store rule
    self.assertEqual([(f["title"], f["description"], f["evidence"]) for f in gray["findings"]],
                     [(f["title"], f["description"], f["evidence"]) for f in probe["findings"]])

  def test_findings_equal_the_blackbox_findings_of_the_same_result(self):
    found = _found("wordpress", "6.4.2", facts={"xmlrpc": {"multicall": True, "pingback": False}})
    gray = _stored(_run(found))
    with patch.object(blackbox.rules, "detect_application", return_value=found):
      probe = _blackbox_worker()._web_test_app_detection("testapp.local", 8000)
    self.assertEqual({k: v for k, v in gray.items() if k != "findings"},
                     {k: v for k, v in probe.items() if k != "findings"})
    # The identity keys differ by probe id on purpose (design §12.1); every other field is the same.
    keep = ("title", "severity", "cvss_vector", "description", "evidence", "remediation", "product", "version",
            "cve_data", "confidence", "cwe", "cwe_id", "owasp_top10", "owasp_id", "references")
    content = lambda rows: [{k: r.get(k) for k in keep} for r in rows]
    self.assertGreater(len(gray["findings"]), 2)
    self.assertEqual(content(gray["findings"]), content(probe["findings"]))

  def test_anonymous_mode_stores_no_post_fact_and_keeps_the_get_findings(self):
    worker, _ = _worker(auth_mode="none")
    session = FakeSession(ODOO)
    worker.auth.make_anonymous_session.side_effect = lambda: session
    worker.app_detector = blackbox.rules.detect_application
    worker._run_detection_pass()
    info = _stored(worker)
    self.assertEqual([m for m, _, _ in session.sent if m == "POST"], [])
    self.assertEqual((info["product"], info["version"]), ("odoo", None))
    self.assertEqual(info["facts"]["posts_skipped"], "anonymous")
    self.assertGreater(len(info["findings"]), 1)  # the product finding and a GET-derived exposure

  def test_roe_strict_withholds_a_version_that_is_not_a_bare_token(self):
    info = _stored(_run(_found("wordpress", "6.4.2 <script>"), safety_profile="roe_strict"))
    self.assertNotIn("<script>", info["findings"][0]["title"])
