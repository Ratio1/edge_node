"""RM-282: the `cve_data` state of a product finding, and the cPanel lookup form."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from extensions.business.cybersec.red_mesh import cve_db
from extensions.business.cybersec.red_mesh.findings import Finding, Severity, _finding_to_jsonable
from extensions.business.cybersec.red_mesh.mixins.report import _dedup_finding_list
from extensions.business.cybersec.red_mesh.vulndb.reader import load_vulndb

from .test_vulndb_reader import BUILD_ID, make_db

# (cve, product, constraint, source, confidence, reason, platform_dependent, client_side)
ROWS = [
  ("CVE-2030-0101", "roundcube", "<1.6.12", "nvd", "firm", "nvd_range", 0, 0),
  ("CVE-2030-0102", "odoo", "<=18.0", "nvd", "firm", "nvd_range", 0, 0),  # a series row a rolling banner would hit
  ("CVE-2030-0103", "cpanel", ">=11.40,<86.0.41", "nvd", "firm", "nvd_range", 0, 0),  # old form: 11 sorts below 86
  ("CVE-2030-0104", "cpanel", "<110.0.97", "nvd", "firm", "nvd_range", 0, 0),
  ("CVE-2030-0105", "streamlit", "<1.0", "nvd", "firm", "nvd_range", 0, 0),
]


class CveDataTests(unittest.TestCase):
  def setUp(self):
    self.addCleanup(cve_db.set_vulndb_reader, None)
    tmp = tempfile.TemporaryDirectory()
    self.addCleanup(tmp.cleanup)
    db, pin = Path(tmp.name) / "v.sqlite", Path(tmp.name) / "pin.json"
    make_db(db, rows=ROWS)
    conn = sqlite3.connect(db)
    conn.executescript("CREATE TABLE eol(product TEXT PRIMARY KEY, oldest_supported TEXT);"
                       "INSERT INTO eol VALUES ('cpanel', '110');")
    conn.commit()
    conn.close()
    pin.write_text(json.dumps({"build_id": BUILD_ID, "sha256_sqlite": hashlib.sha256(db.read_bytes()).hexdigest()}))
    reader, keys = load_vulndb("generated", db, pin)
    self.assertIsNone(keys["vulndb_load_error"])
    cve_db.set_vulndb_reader(reader)

  def test_one_product_per_state(self):
    state, findings = cve_db.product_cves("roundcube", "1.6.11")
    self.assertEqual((state, [f.cve[0] for f in findings]), ("rows", ["CVE-2030-0101"]))
    self.assertEqual(cve_db.product_cves("roundcube", "1.6.12"), ("rows", []))  # looked up, not affected
    self.assertEqual(cve_db.product_cves("streamlit", None), ("version_unknown", []))  # no version visible
    self.assertEqual(cve_db.product_cves("odoo", "18.0-20261124"), ("version_unknown", []))  # rolling series, R1
    with patch.object(cve_db, "NO_FEED_DATA_PRODUCTS", frozenset({"roundcube"})):
      self.assertEqual(cve_db.product_cves("roundcube", "1.6.11"), ("no_feed_data", []))

  def test_no_feed_data_when_the_node_holds_no_row_for_the_key(self):
    with patch.object(cve_db, "check_cves") as check:
      self.assertEqual(cve_db.product_cves("mailpit", "1.27.11"), ("no_feed_data", []))  # not in this build
      cve_db.set_vulndb_reader(None)
      self.assertEqual(cve_db.product_cves("mailpit", "1.27.11"), ("no_feed_data", []))  # not in `CVE_DATABASE`
      check.assert_not_called()
    self.assertEqual(cve_db.product_cves("wordpress", "4.0")[0], "rows")  # static rows

  def test_cve_data_on_the_product_finding_only_when_set(self):
    finding = Finding(severity=Severity.LOW, title="Roundcube 1.6.11 detected", description="d")
    self.assertNotIn("cve_data", _finding_to_jsonable(finding))
    self.assertEqual(_finding_to_jsonable(replace(finding, cve_data="rows"))["cve_data"], "rows")
    two_builds = [_finding_to_jsonable(replace(finding, cve_data=state)) for state in ("rows", "no_feed_data")]
    self.assertEqual(len(_dedup_finding_list(two_builds)), 1)  # nodes on different builds: one finding

  def test_cpanel_banner_is_compared_in_the_lookup_form(self):
    for banner in ("11.110.0.5", "110.0.5"):
      findings = cve_db.check_cves("cpanel", banner)
      self.assertEqual([f.cve[0] for f in findings], ["CVE-2030-0104"], banner)  # no `<86.0.41` row, no eol finding
      self.assertIn(f"Detected version: {banner},", findings[0].evidence)  # the banner, not the lookup form
    self.assertTrue([f for f in cve_db.check_cves("cpanel", "11.108.0.1") if not f.cve])  # 108 < 110: end of life
    ids = lambda span: sorted(f.cve[0] for f in cve_db.check_cves("cpanel", span[0], inferred_span=span) if f.cve)
    self.assertEqual(ids(("11.110.0.5", "11.110.0.6")), ids(("110.0.5", "110.0.6")))
    self.assertEqual(ids(("110.0.5", "110.0.6")), ["CVE-2030-0104"])


if __name__ == "__main__":
  unittest.main()
