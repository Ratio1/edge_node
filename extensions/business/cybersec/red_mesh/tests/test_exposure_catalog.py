"""RM-283: the exposure catalog lookup, its code fallback, `catalog_source`, and parity with the vulndb rows."""

import hashlib
import json
import os
import sqlite3
import tempfile
import tomllib
import unittest
from pathlib import Path

from extensions.business.cybersec.red_mesh import cve_db
from extensions.business.cybersec.red_mesh.exposure_catalog import CODE_EXPOSURES, ExposureRow, row_problems
from extensions.business.cybersec.red_mesh.findings import Severity, _finding_to_jsonable
from extensions.business.cybersec.red_mesh.mixins.report import _dedup_finding_list
from extensions.business.cybersec.red_mesh.vulndb.reader import DB_PATH, PIN_PATH, load_vulndb

from .test_vulndb_reader import make_db

EID = "EXP-mailpit-info-noauth"
CODE = {r.id: r for r in CODE_EXPOSURES}
EXPOSURE_DDL = ("CREATE TABLE exposure(id TEXT PRIMARY KEY, product TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,"
                " cwe TEXT, remediation TEXT NOT NULL)")


def build(dirpath, ddl=EXPOSURE_DDL, rows=()):
  """A generated database and its pin; `ddl` None leaves the build without an `exposure` table (a schema 1.0.2 file with no exposure table, read like an older build)."""
  db, pin = Path(dirpath) / "v.sqlite", Path(dirpath) / "pin.json"
  make_db(db, schema="1.0.2")
  conn = sqlite3.connect(db)
  if ddl:
    conn.execute(ddl)
    for row in rows:
      conn.execute("INSERT INTO exposure VALUES (%s)" % ",".join("?" * len(row)), row)
  conn.commit()
  conn.close()
  pin.write_text(json.dumps({"build_id": "vulndb-0123456789ab", "sha256_sqlite": hashlib.sha256(db.read_bytes()).hexdigest()}))
  return db, pin


class ExposureLookupTests(unittest.TestCase):
  def setUp(self):
    self.addCleanup(cve_db.set_vulndb_reader, None)
    tmp = tempfile.TemporaryDirectory()
    self.addCleanup(tmp.cleanup)
    self.dir = tmp.name

  def use(self, **kw):
    reader, keys = load_vulndb("generated", *build(self.dir, **kw))
    self.assertIsNone(keys["vulndb_load_error"])
    cve_db.set_vulndb_reader(reader)

  def test_generated_row_gives_the_finding_its_title_and_severity(self):
    self.use(rows=[(EID, "mailpit", "Fixture title", "LOW", "CWE-287", "Fixture fix.")])
    finding = cve_db.exposure_finding(EID, description="d", evidence="e")
    self.assertEqual((finding.title, finding.severity, finding.cwe_id, finding.remediation, finding.catalog_source),
                     ("Fixture title", Severity.LOW, "CWE-287", "Fixture fix.", "generated"))
    self.assertEqual(_finding_to_jsonable(finding)["catalog_source"], "generated")

  def test_code_definition_when_the_database_cannot_give_the_row(self):
    code = CODE[EID]
    cases = {
      "static (file missing or not loaded)": None,
      "build with no exposure table": {"ddl": None},
      "unreadable table": {"ddl": "CREATE TABLE exposure(x TEXT)", "rows": [("y",)]},
      "no row for the id": {"rows": [("EXP-odoo-db-list-open", "odoo", "Other", "LOW", None, "Fix.")]},
      "invalid severity": {"rows": [(EID, "mailpit", "T", "SEVERE", None, "Fix.")]},
      "title with a placeholder": {"rows": [(EID, "mailpit", "T {x}", "LOW", None, "Fix.")]},
      "empty remediation": {"rows": [(EID, "mailpit", "T", "LOW", None, " ")]},
      "malformed cwe": {"rows": [(EID, "mailpit", "T", "LOW", "287", "Fix.")]},
      "id of another product": {"rows": [(EID, "odoo", "T", "LOW", None, "Fix.")]},
    }
    for name, kw in cases.items():
      with self.subTest(name):
        cve_db.set_vulndb_reader(None)
        if kw is not None:
          self.use(**kw)
        self.assertEqual(cve_db.exposure(EID), (code, "code"))
        finding = cve_db.exposure_finding(EID, description="d")
        self.assertEqual((finding.title, finding.severity, finding.catalog_source), (code.title, Severity.HIGH, "code"))

  def test_unknown_id_is_a_programming_error(self):
    with self.assertRaises(KeyError):
      cve_db.exposure("EXP-nothing-here")

  def test_nodes_with_and_without_the_database_give_one_finding(self):
    code = _finding_to_jsonable(cve_db.exposure_finding(EID, description="d"))
    self.use(rows=[tuple(CODE[EID])])
    generated = _finding_to_jsonable(cve_db.exposure_finding(EID, description="d"))
    self.assertEqual(len(_dedup_finding_list([code, generated])), 1)

  def test_catalog_source_absent_on_other_findings(self):
    self.assertNotIn("catalog_source", _finding_to_jsonable(cve_db.Finding(severity=Severity.LOW, title="x", description="y")))


class ExposureCodeDefinitionTests(unittest.TestCase):
  def test_code_definitions_follow_the_row_rules(self):
    self.assertEqual(len(CODE), len(CODE_EXPOSURES), "duplicate exposure id")
    for row in CODE_EXPOSURES:
      with self.subTest(row.id):
        self.assertEqual(row_problems(row), [])
    self.assertEqual(len(row_problems(ExposureRow("EXP-x-Bad_Slug", "x", "", "NONE", "CWE-x", ""))), 5)

  def test_code_definitions_match_the_vulndb_rows(self):
    """Parity: the shipped table (pinned build with an `exposure` table), else `$REDMESH_VULNDB_REPO/exposure.toml`."""
    sources = {}
    reader, _ = load_vulndb("generated", DB_PATH, PIN_PATH)
    if reader is not None and reader.exposure_rows():
      sources["pinned build"] = reader.exposure_rows()
    repo = os.environ.get("REDMESH_VULNDB_REPO")
    if repo:
      toml = tomllib.loads((Path(repo) / "exposure.toml").read_text())
      sources["exposure.toml"] = {eid: ExposureRow(eid, r["product"], r["title"], r["severity"], r.get("cwe"), r["remediation"])
                                  for eid, r in toml.items()}
    if not sources:
      self.skipTest("no pinned build with an exposure table and no REDMESH_VULNDB_REPO checkout")
    for name, rows in sources.items():
      with self.subTest(name):
        self.assertEqual(rows, CODE)


if __name__ == "__main__":
  unittest.main()
