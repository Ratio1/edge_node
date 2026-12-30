"""RM-108 (temporary): backup export, old-format cleanup and restore through the plugin endpoints."""
import base64
import copy
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from extensions.business.cybersec.red_mesh.services import data_maintenance
from .signed_pdf_fixture import signed_variant
from .contract_fixture import declare_nodes, install_contract
from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import CstoreTenantAdministrationStore
from .test_execution_binding_models import binding_payload
from .test_framework_manifest import static_dir
from .test_tenant_administration import FakeAdministrationStore

TENANCY = '["redmesh","tenancy",1,"deployment"]'
CHECKS = '["redmesh","tenancy-checks",1,"deployment"]'
COMPLIANCE = '["redmesh","tenancy-compliance",1,"deployment"]'
JOBS = "jobs"


def binding_v1_payload():
  """Schema 1 (RM-084): a tenant asset row. No longer built or read outside this tool."""
  value = {key: item for key, item in binding_payload().items()
           if key not in ("engagement_id", "engagement_asset_id", "engagement_hash")}
  return {**value, "schema_version": 1, "asset_id": "as_" + str(uuid4())}


def cid(number):
  return "Qm" + str(number).rjust(44, "1").replace("0", "A")


CONFIG, ARCHIVE, REPORT, SECRET, BUNDLE, SHARED, EVIDENCE = (cid(n) for n in range(1, 8))


def job(job_id, binding, **extra):
  return {"job_id": job_id, "job_status": "FINALIZED", "run_mode": "SINGLEPASS", "launcher": "node-a",
          "target": "192.0.2.10", "start_port": 20, "end_port": 25, "date_created": 1,
          "job_config_cid": CONFIG, "job_cid": ARCHIVE, **({"execution_binding": binding}
                                                           if binding is not None else {}), **extra}


class Files:
  """R1FS as the artifact repository sees it, plus what the raw `ipfs` calls would return."""

  def __init__(self):
    self.json = {
      CONFIG: {"target": "192.0.2.10", "secret_ref": SECRET},
      ARCHIVE: {"job_id": "old1", "passes": [{"pass_nr": 1, "aggregated_report_cid": SHARED,
                                                "worker_reports": {"node-a": {"report_cid": REPORT}}}]},
    }
    self.deleted = []
    self.refuse = set()

  def get_json(self, reference, **kwargs):
    return copy.deepcopy(self.json.get(reference))

  def delete(self, reference, **kwargs):
    if reference in self.refuse:
      return False
    self.deleted.append(reference)
    return True


class TestDataMaintenance(unittest.TestCase):
  @classmethod
  def setUpClass(cls):
    from .conftest import mock_plugin_modules
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def setUp(self):
    self.storage = FakeAdministrationStore()
    self.storage.account("pentester", memberships=[{"role": "super_pentester", "tenant_id": None}])
    self.plugin = object.__new__(self.Plugin)
    self.plugin._stream_id = "deployment"
    self.plugin.cfg_instance_id = JOBS
    self.plugin.cfg_super_tenant_permissions = {"edit_branding": True}  # RM-314: locked by default
    self.plugin.P = lambda *args, **kwargs: None
    self.plugin.ee_addr = "node-a"  # the jobs' launcher: R10, only it deletes their rows
    for name in ("chainstore_hget", "chainstore_hgetall", "chainstore_hkeys", "chainstore_hset"):
      setattr(self.plugin, name, getattr(self.storage, name))
    self.events = []
    self.plugin._log_audit_event = lambda event, details: self.events.append((event, details))
    self.actor = {"account_id": "creator"}
    request = str(uuid4())
    prepared = self.plugin.prepare_tenant(self.actor, request, "Example", "example", "initial",
                                          **install_contract(self.plugin))
    self.assertTrue(prepared["success"], prepared)
    self.tenant = prepared["data"]["tenantId"]
    self.storage.grant("initial", self.tenant)
    self.assertTrue(self.plugin.activate_tenant(self.actor, request)["success"])
    self.files = Files()
    self.plugin._get_artifact_repository = lambda: self.files
    # What `ipfs pin ls` would say: unknown unless a test says so.
    self.pins = {}
    pins = patch.object(data_maintenance, "pinned_locally", side_effect=lambda item, home: self.pins.get(item))
    pins.start()
    self.addCleanup(pins.stop)
    self.current = binding_payload()
    self.current["tenant_id"] = self.tenant
    self.put(JOBS, "new1", job("new1", self.current, job_config_cid=cid(20), job_cid=cid(21),
                                stix_export={"artifact_cid": SHARED}))
    self.files.json[cid(20)] = {"target": "192.0.2.10"}
    self.files.json[cid(21)] = {"job_id": "new1", "passes": []}
    self.put(JOBS, "old1", job("old1", binding_v1_payload(), opencti_export={"artifact_cid": BUNDLE}))
    self.put(f"{JOBS}:live", "old1:node-a", {"job_id": "old1"})
    self.put(f"{JOBS}:model_test_raw_evidence", "old1", {"artifact_cid": EVIDENCE})
    self.events.clear()

  def put(self, hkey, field, value):
    self.storage.data[(hkey, field)] = copy.deepcopy(value)

  def scan(self):
    rows, cursor = [], {"hkey_index": 0, "offset": 0}
    while cursor:
      page = self.plugin.export_redmesh_records(self.actor, cursor["hkey_index"], cursor["offset"], 2)
      self.assertTrue(page["success"], page)
      rows += page["data"]["rows"]
      cursor = page["data"]["next"]
    return {(row["hkey"], row["field"]): row for row in rows}

  def target(self, row):
    return {"hkey": row["hkey"], "field": row["field"], "expected_sha256": row["sha256"]}

  def clean(self, *rows):
    done = self.plugin.cleanup_redmesh_old_data(self.actor, True, [self.target(row) for row in rows])
    self.assertTrue(done["success"], done)
    return done["data"]["outcomes"]

  def test_signed_report_rows_are_backed_up_with_their_file_and_restore(self):
    """RM-340: the revision rows name their stored file (`cid`); both hkeys follow their job."""
    signed, hashes = f"{JOBS}:report_signed", f"{JOBS}:report_hash"
    row = {"job_id": "new1", "pass_nr": 1, "revision": 1, "cid": cid(30)}
    self.put(signed, "new1:1:1", row)
    self.put(hashes, "new1:1", [{"sha256": "0" * 64}])
    self.put(hashes, "gone:1", [{"sha256": "1" * 64}])
    rows = self.scan()
    self.assertEqual(rows[(signed, "new1:1:1")]["class"], "current")
    self.assertEqual([(entry["cid"], entry["role"]) for entry in rows[(signed, "new1:1:1")]["cids"]], [(cid(30), "cid")])
    self.assertEqual(rows[(hashes, "new1:1")]["class"], "current")
    self.assertEqual(rows[(hashes, "gone:1")]["class"], "orphan")
    del self.storage.data[(signed, "new1:1:1")]  # never stored here (a purge's tombstone is refused: A4)
    restored = self.plugin.restore_redmesh_records(self.actor, [{"hkey": signed, "field": "new1:1:1", "value": row}])
    self.assertEqual(restored["data"]["outcomes"][0]["outcome"], "written", restored)
    self.assertEqual(self.storage.data[(signed, "new1:1:1")], row)

  # -- RM-120: framework assessment rows in their own hkey ---------------------------------------

  def assessment_row(self, tenant_id):
    return {"schemaVersion": 1, "namespace": "deployment", "kind": "framework_assessment", "ids": [tenant_id, "ro.dnsc.o1-2026"],
            "row_format": 2,
            "tenant_id": tenant_id, "pack_id": "ro.dnsc.o1-2026", "pack_acts": [], "assurance_level": None,
            "level_provenance": None, "sectoral_requirements": "", "completion_date": "", "management_signoff": None,
            "remediation": [], "state": "draft", "assessment_revision": 1, "reopened_from": None, "pending": None,
            "scores": {}, "submissions": [], "created_by": "initial", "created_at": "t", "updated_by": "initial", "updated_at": "t"}

  def test_profile_singleton_backup_restore_and_current_old_orphan_classification(self):
    result = self.plugin.save_tenant_compliance_profile(self.actor, self.tenant, {"country": "DE"}, 0, str(uuid4()))
    self.assertTrue(result["success"], result)
    field = json.dumps(["compliance_profile", "deployment", self.tenant], separators=(",", ":"))
    rows = self.scan()
    current = rows[(COMPLIANCE, field)]
    self.assertEqual(current["class"], "current")
    self.assertEqual(current["cids"], [])
    row = current["value"]
    self.storage.data[(COMPLIANCE, field)] = None
    restored = self.plugin.restore_redmesh_records(self.actor, [{"hkey": COMPLIANCE, "field": field, "value": row}])
    self.assertTrue(restored["success"], restored)
    self.assertEqual(restored["data"]["outcomes"][0]["outcome"], "written")
    self.assertEqual(self.storage.data[(COMPLIANCE, field)], row)
    tenant_key = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    tenant = self.storage.data[(TENANCY, tenant_key)]
    tenant["active"] = False
    self.assertEqual(self.scan()[(COMPLIANCE, field)]["class"], "current")
    tenant["schemaVersion"] = 0
    self.assertEqual(self.scan()[(COMPLIANCE, field)]["class"], "old")
    self.storage.data[(TENANCY, tenant_key)] = None
    orphan = self.scan()[(COMPLIANCE, field)]
    self.assertEqual(orphan["class"], "orphan")
    self.assertEqual(self.clean(orphan)[0]["outcome"], "deleted")
    # Malformed singleton is recognized as old, rather than accidentally parsed as assessment ids.
    row["revision"] = 0
    self.put(COMPLIANCE, field, row)
    self.assertEqual(self.scan()[(COMPLIANCE, field)]["class"], "old")

  def test_review_rows_classify_current_old_orphan_and_carry_the_stored_value_hash(self):
    def review(tenant, **extra):
      return {"schemaVersion": 1, "namespace": "deployment", "kind": "framework_assessment_review",
        "ids": [tenant, "ro.dnsc.o1-2026", "default", "1"], "tenant_id": tenant,
        "pack_id": "ro.dnsc.o1-2026", "assessment_id": "default", "submitted_revision": 1,
        "fingerprint": "a" * 64, "review_revision": 1, "history": [{"actor": "creator", "action": "submit",
          "time": "2026-11-16T00:00:00Z", "revision": 1, "request_id": str(uuid4()),
          "control_id": None, "comment": None, "self_approved": False}], **extra}
    fields = {}
    for tenant, extra in ((self.tenant, {}), ("tn_gone", {}), ("tn_bad", {"review_revision": 0})):
      field = json.dumps(["framework_assessment_review", "deployment", tenant, "ro.dnsc.o1-2026", "default", "1"], separators=(",", ":"))
      fields[tenant] = field
      self.put(COMPLIANCE, field, review(tenant, **extra))
    rows = self.scan()
    for tenant, expected in ((self.tenant, "current"), ("tn_gone", "orphan"), ("tn_bad", "old")):
      row = rows[(COMPLIANCE, fields[tenant])]
      self.assertEqual(row["class"], expected)
      self.assertIn("sha256", row)
      self.assertEqual(row["sha256"], data_maintenance.row_sha256(self.storage.data[(COMPLIANCE, fields[tenant])]))

  def test_assessment_rows_are_registered_and_classified_by_their_tenant(self):
    field = lambda tenant_id: json.dumps(["framework_assessment", "deployment", tenant_id, "ro.dnsc.o1-2026"], separators=(",", ":"))
    self.put(COMPLIANCE, field(self.tenant), self.assessment_row(self.tenant))
    self.put(COMPLIANCE, field("tn_gone"), self.assessment_row("tn_gone"))
    self.put(COMPLIANCE, field("tn_bad"), {**self.assessment_row("tn_bad"), "state": "lost"})
    rows = self.scan()
    self.assertEqual(rows[(COMPLIANCE, field(self.tenant))]["class"], "current")
    self.assertEqual((rows[(COMPLIANCE, field("tn_gone"))]["class"], rows[(COMPLIANCE, field("tn_gone"))]["reason"]), ("orphan", "tenant_gone"))
    self.assertEqual((rows[(COMPLIANCE, field("tn_bad"))]["class"], rows[(COMPLIANCE, field("tn_bad"))]["reason"]), ("old", "unrecognized"))
    # The tenancy rows stay what they were: the compliance hkey is read on its own.
    tenancy = [row for (hkey, _), row in rows.items() if hkey == TENANCY]
    self.assertEqual({row["class"] for row in tenancy}, {"current"})

  def test_five_element_assessment_rows_are_classified_like_the_four_element_row(self):
    fa = "fa_11111111-1111-4111-8111-111111111111"
    field = lambda tenant_id, *tail: json.dumps(["framework_assessment", "deployment", tenant_id, "ro.dnsc.o1-2026", *tail],
                                               separators=(",", ":"))
    row = lambda tenant_id, **extra: {**self.assessment_row(tenant_id), "assessment_id": fa, **extra,
                                      "ids": [tenant_id, "ro.dnsc.o1-2026", fa]}
    self.put(COMPLIANCE, field(self.tenant, fa), row(self.tenant))
    self.put(COMPLIANCE, field("tn_gone", fa), row("tn_gone"))
    self.put(COMPLIANCE, field("tn_bad", fa), row("tn_bad", state="lost"))
    self.put(COMPLIANCE, field(self.tenant, "fa_bad"), row(self.tenant))
    self.put(COMPLIANCE, field(self.tenant, fa, "x"), row(self.tenant))  # six elements
    rows = self.scan()
    self.assertEqual(rows[(COMPLIANCE, field(self.tenant, fa))]["class"], "current")
    gone = rows[(COMPLIANCE, field("tn_gone", fa))]
    self.assertEqual((gone["class"], gone["reason"]), ("orphan", "tenant_gone"))
    for key in (field("tn_bad", fa), field(self.tenant, "fa_bad"), field(self.tenant, fa, "x")):
      self.assertEqual((rows[(COMPLIANCE, key)]["class"], rows[(COMPLIANCE, key)]["reason"]), ("old", "unrecognized"), key)

  def test_row_format_marker_pack_and_retirement_decide_the_assessment_class(self):
    """RM-182 phase 4: no marker or an unknown pack is `old` / `unrecognized`; a retired pack stays `current`."""
    field = lambda pack: json.dumps(["framework_assessment", "deployment", self.tenant, pack], separators=(",", ":"))
    unmarked = {key: value for key, value in self.assessment_row(self.tenant).items() if key != "row_format"}
    unknown = {**self.assessment_row(self.tenant), "pack_id": "cyfun.2025", "ids": [self.tenant, "cyfun.2025"]}
    self.put(COMPLIANCE, field("ro.dnsc.o1-2026"), unmarked)
    self.put(COMPLIANCE, field("cyfun.2025"), unknown)
    rows = self.scan()
    for pack in ("ro.dnsc.o1-2026", "cyfun.2025"):
      self.assertEqual((rows[(COMPLIANCE, field(pack))]["class"], rows[(COMPLIANCE, field(pack))]["reason"]),
                       ("old", "unrecognized"), pack)
    self.put(COMPLIANCE, field("ro.dnsc.o1-2026"), self.assessment_row(self.tenant))
    static_dir(self, edit=lambda manifest: manifest["packs"][0].__setitem__("status", "retired"))
    rows = self.scan()
    self.assertEqual(rows[(COMPLIANCE, field("ro.dnsc.o1-2026"))]["class"], "current")

  # -- authorization ----------------------------------------------------------------------------

  def test_only_a_full_portfolio_super_tenant_admin_calls_any_of_the_five(self):
    calls = (
      lambda actor: self.plugin.export_redmesh_records(actor, 0, 0, 10),
      lambda actor: self.plugin.export_redmesh_file(actor, JOBS, "old1", CONFIG),
      lambda actor: self.plugin.cleanup_redmesh_old_data(actor, True, []),
      lambda actor: self.plugin.restore_redmesh_file(actor, CONFIG, "a.bin", "", ""),
      lambda actor: self.plugin.restore_redmesh_records(actor, []),
    )
    before = copy.deepcopy(self.storage.data)
    for actor in ({"account_id": "pentester"}, {"account_id": "initial"}, {"account_id": "nobody"}, None):
      for call in calls:
        result = call(actor)
        self.assertFalse(result["success"])
        self.assertIn(result["status_code"], (401, 403, 404))
    self.assertEqual(self.storage.data, before)
    self.assertEqual(self.files.deleted, [])

  # -- export -----------------------------------------------------------------------------------

  def test_export_pages_through_every_registered_hkey_and_classifies_rows(self):
    rows = self.scan()
    self.assertEqual(rows[(JOBS, "new1")]["class"], "current")
    self.assertEqual((rows[(JOBS, "old1")]["class"], rows[(JOBS, "old1")]["reason"]),
                     ("old", "binding_schema_1"))
    self.assertEqual(rows[(f"{JOBS}:live", "old1:node-a")]["reason"], "old_job")
    self.assertEqual(rows[("deployment:auth", "creator")]["class"], "current")
    tenancy = [row for (hkey, _), row in rows.items() if hkey == TENANCY]
    self.assertEqual({row["class"] for row in tenancy}, {"current"})
    self.assertEqual({json.loads(row["field"])[0] for row in tenancy}, {"tenant", "receipt", "domain"})
    # Every page is audited, with where it read and nothing of what it read.
    exported = [details for event, details in self.events if event == "data_exported"]
    self.assertGreater(len(exported), 5)
    self.assertEqual(exported[0], {"actor": "creator", "hkey_index": 0, "offset": 0, "status_code": 200})

  def test_the_registry_names_every_hkey_the_plugin_builds(self):
    import pathlib
    import re
    root = pathlib.Path(data_maintenance.__file__).resolve().parents[1]
    built = set()
    for path in root.rglob("*.py"):
      if "tests" in path.parts or path.name == "data_maintenance.py":
        continue
      text = path.read_text(encoding="utf-8")
      built.update(re.findall(r"""cfg_instance_id[^"'\n]*\}((?::[a-z_]+)+)[:"']""", text))
    self.assertTrue(built)
    # `:triage:t:{tenant}` is a per-tenant family like `:integrations:{tenant}`: the tenant names are asserted below.
    self.assertIn(":triage:t", built)
    built.discard(":triage:t")
    hkeys = self.plugin.export_redmesh_records(self.actor, 0, 0, 1)["data"]["hkeys"]
    names = {item["hkey"] for item in hkeys}
    self.assertEqual({JOBS + suffix for suffix in built} - names, set())
    self.assertLessEqual({JOBS, TENANCY, COMPLIANCE, "deployment:auth", f"{JOBS}:integrations:{self.tenant}",
                          f"{JOBS}:triage:t:{self.tenant}", f"{JOBS}:triage:audit:{self.tenant}",
                          f"{JOBS}:attest:rows"}, names)
    self.assertEqual([item["hkey"] for item in hkeys if item["account"]], ["deployment:auth"])

  def test_the_sender_lease_and_demo_sends_export_as_current_records(self):
    self.put(f"{JOBS}:attest:sender", "lease", {"node": "node-a", "until": 1.0})
    self.put(f"{JOBS}:demo:attest", "demo-job-1:complete", {"record_hash": "ab" * 32, "tx_hash": "0x" + "cd" * 32})
    self.put(f"{JOBS}:demo:attest", "junk", "not a dict")
    found = {key: row["class"] for key, row in self.scan().items()
             if key[0] in (f"{JOBS}:attest:sender", f"{JOBS}:demo:attest")}
    self.assertEqual(found, {(f"{JOBS}:attest:sender", "lease"): "current",
                             (f"{JOBS}:demo:attest", "demo-job-1:complete"): "current",
                             (f"{JOBS}:demo:attest", "junk"): "old"})

  def test_attest_outbox_rows_are_classified(self):
    hkey = f"{JOBS}:attest:rows"
    self.put(hkey, f"{self.tenant}\x1fk1", {"status": "queued"})
    self.put(hkey, "deployment\x1ferased:acct", {"erased_at": 1.0})
    self.put(hkey, "junk", "not a dict")
    found = {key[1]: (row["class"], row["reason"]) for key, row in self.scan().items() if key[0] == hkey}
    self.assertEqual(found, {f"{self.tenant}\x1fk1": ("current", ""), "deployment\x1ferased:acct": ("current", ""),
                             "junk": ("old", "unrecognized")})

  def test_the_anchor_rows_of_a_deleted_tenant_are_exported_and_restored(self):
    # One hkey for the deployment, listed with no tenant registry: a tenant deleted after its anchors drained
    # (or restored after the delete) still has its rows exported.
    gone = "tn_" + str(uuid4())
    hkey = f"{JOBS}:attest:rows"
    row = {"status": "anchored", "cid": cid(5), "tenant_id": gone, "event_key": "k1"}
    self.put(hkey, f"{gone}\x1fk1", row)
    self.assertIn(hkey, {item["hkey"] for item in self.plugin.export_redmesh_records(self.actor, 0, 0, 1)["data"]["hkeys"]})
    rows = {key[1]: item for key, item in self.scan().items() if key[0] == hkey}
    self.assertEqual(set(rows), {f"{gone}\x1fk1"})
    del self.storage.data[(hkey, f"{gone}\x1fk1")]
    done = self.plugin.restore_redmesh_records(self.actor, [{"hkey": hkey, "field": f"{gone}\x1fk1", "value": row}])
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]], ["written"])
    self.assertEqual(self.storage.data[(hkey, f"{gone}\x1fk1")], row)

  def test_host_triage_rows_are_registered_classified_and_restorable(self):
    # RM-169 step 4a: one hkey per tenant, field `host\x1ffinding_id`; no job owns a row.
    gone = "tn_" + str(uuid4())
    other = "tn_" + str(uuid4())
    host = "192.0.2.10"
    field = f"{host}\x1ff1"
    entry_field = f"{field}\x1f000000000001000-ab12cd34"
    t_hkey, a_hkey = f"{JOBS}:triage:t:{self.tenant}", f"{JOBS}:triage:audit:{self.tenant}"
    row = {"job_id": "new1", "finding_id": "f1", "status": "open", "tenant_id": self.tenant, "host": host}
    self.put(t_hkey, field, row)
    self.put(t_hkey, "no-separator", {"status": "open"})
    self.put(a_hkey, entry_field, row)
    self.put(a_hkey, f"{host}\x1ff2\x1fx", {"not": "an entry"})
    self.put(a_hkey, field, [row])  # one field per entry now: a list under the two-part field is not one
    # identity: the value must name the hkey's tenant and the field's host and finding
    self.put(t_hkey, f"{host}\x1ff3", {**row, "finding_id": "f3", "tenant_id": other})
    self.put(t_hkey, f"{host}\x1ff4", {**row, "finding_id": "f9"})
    self.put(t_hkey, f"198.51.100.1\x1ff5", {**row, "finding_id": "f5"})
    self.put(a_hkey, f"{host}\x1ff6\x1fy", {**row, "finding_id": "f6", "tenant_id": other})
    rows = self.scan()
    found = {key: (row["class"], row["reason"]) for key, row in rows.items()
             if key[0].startswith(f"{JOBS}:triage:") and key[0] not in (f"{JOBS}:triage", f"{JOBS}:triage:audit")}
    old = ("old", "unrecognized")
    self.assertEqual(found, {
      (t_hkey, field): ("current", ""),
      (t_hkey, "no-separator"): old,
      (a_hkey, entry_field): ("current", ""),
      (a_hkey, f"{host}\x1ff2\x1fx"): old,
      (a_hkey, field): old,
      (t_hkey, f"{host}\x1ff3"): old,
      (t_hkey, f"{host}\x1ff4"): old,
      (t_hkey, "198.51.100.1\x1ff5"): old,
      (a_hkey, f"{host}\x1ff6\x1fy"): old,
    })
    # A backup row of a tenant that no longer exists is still accepted, as an integration status row is; the legacy
    # audit hkey and a lookalike are not.
    mine = lambda tenant, **kw: {**row, "tenant_id": tenant, **kw}
    backup = [{"hkey": f"{JOBS}:triage:t:{gone}", "field": field, "value": mine(gone)},
              {"hkey": f"{JOBS}:triage:audit:{gone}", "field": entry_field, "value": mine(gone)},
              {"hkey": f"{JOBS}:triage:t:audit", "field": field, "value": mine("audit")},
              {"hkey": f"{JOBS}:triage:t:{gone}x", "field": field, "value": mine(gone + "x")},
              # a row naming another tenant, host or finding than its hkey and field is not restored
              {"hkey": f"{JOBS}:triage:t:{gone}", "field": f"{host}\x1fg2", "value": mine(other, finding_id="g2")},
              {"hkey": f"{JOBS}:triage:t:{gone}", "field": f"{host}\x1fg3", "value": mine(gone, finding_id="x")},
              {"hkey": f"{JOBS}:triage:audit:{gone}", "field": f"{host}\x1fg4\x1fz", "value": mine(gone, host="h")},
              {"hkey": f"{JOBS}:triage:audit:{gone}", "field": field, "value": [mine(gone)]}]
    done = self.plugin.restore_redmesh_records(self.actor, backup)
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]],
                     ["written", "written"] + ["refused"] * 6)

  def test_restore_skips_a_triage_audit_entry_the_prune_tombstoned(self):
    host = "192.0.2.10"
    a_hkey = f"{JOBS}:triage:audit:{self.tenant}"
    row = {"job_id": "new1", "finding_id": "f1", "status": "open", "tenant_id": self.tenant, "host": host}
    pruned, fresh = f"{host}\x1ff1\x1f000000000001000-aa", f"{host}\x1ff1\x1f000000000002000-bb"
    self.put(a_hkey, pruned, None)  # listed by hkeys, reads None
    done = self.plugin.restore_redmesh_records(self.actor, [
      {"hkey": a_hkey, "field": pruned, "value": row}, {"hkey": a_hkey, "field": fresh, "value": row}])
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]], ["refused", "written"])
    self.assertIsNone(self.storage.data[(a_hkey, pruned)])

  def test_a_job_lists_the_files_its_record_config_and_archive_name(self):
    row = self.scan()[(JOBS, "old1")]
    self.assertEqual({item["cid"] for item in row["cids"]}, {CONFIG, ARCHIVE, REPORT, SECRET, BUNDLE, SHARED})
    self.assertTrue(row["files_complete"])
    self.assertEqual(self.scan()[(f"{JOBS}:model_test_raw_evidence", "old1")]["cids"],
                     [{"cid": EVIDENCE, "role": "artifact_cid", "withheld": False}])

  def test_an_unreadable_archive_marks_the_row_and_blocks_its_cleanup(self):
    del self.files.json[ARCHIVE]
    row = self.scan()[(JOBS, "old1")]
    self.assertFalse(row["files_complete"])
    self.assertEqual(self.clean(row)[0]["outcome"], "files_unknown")
    self.assertIsNotNone(self.storage.data[(JOBS, "old1")])
    self.assertEqual(self.files.deleted, [])

  def test_old_formats_of_every_kind_are_named(self):
    asset = json.dumps(["asset", "deployment", self.tenant, "as_1"], separators=(",", ":"))
    engagement = json.dumps(["engagement", "deployment", self.tenant, "en_1"], separators=(",", ":"))
    gone = json.dumps(["tenant_node", "deployment", "tn_" + str(uuid4()), "node"], separators=(",", ":"))
    self.put(TENANCY, asset, {"kind": "asset"})
    self.put(TENANCY, engagement, {"kind": "engagement", "engagement_kind": "point-in-time",
                                   "roe_document": {"ref": cid(30)}})
    self.put(TENANCY, gone, {"kind": "tenant_node"})
    self.put(TENANCY, "not json", {"x": 1})
    self.put(JOBS, "unbound", job("unbound", None))
    self.put(JOBS, "moved", job("other", self.current))
    self.put(JOBS, "text", "a string")
    self.put(JOBS, "dead", None)
    self.put(f"{JOBS}:triage", "missing:f1", {"state": "open"})
    self.put(f"{JOBS}:triage:audit", "new1:f1", {"not": "a list"})
    self.put(f"{JOBS}:integrations", "wazuh", {"last_success_at": "2026-09-01T00:00:00Z",
                                                "last_artifact_cid": SECRET})
    self.put(f"{JOBS}:integrations", "retired", {"last_success_at": "2026-09-01T00:00:00Z"})
    self.put(f"{JOBS}:integrations", "stix", "text")
    rows = self.scan()
    found = {key: (row["class"], row["reason"]) for key, row in rows.items()}
    self.assertEqual(found[(TENANCY, asset)], ("old", "asset_row"))
    self.assertEqual(found[(TENANCY, engagement)], ("old", "engagement_v1"))
    self.assertEqual(rows[(TENANCY, engagement)]["cids"], [{"cid": cid(30), "role": "roe_document.ref", "withheld": False}])
    self.assertEqual(found[(TENANCY, gone)], ("old", "unrecognized"))
    self.assertEqual(found[(TENANCY, "not json")], ("old", "unrecognized"))
    self.assertEqual(found[(JOBS, "unbound")], ("old", "unbound_job"))
    self.assertEqual(found[(JOBS, "moved")], ("old", "legacy_job_key"))
    self.assertEqual(found[(JOBS, "text")], ("old", "unrecognized"))
    self.assertEqual(found[(JOBS, "dead")], ("tombstone", ""))
    self.assertEqual(found[(f"{JOBS}:triage", "missing:f1")], ("orphan", "job_gone"))
    self.assertEqual(found[(f"{JOBS}:triage:audit", "new1:f1")], ("old", "unrecognized"))
    self.assertEqual(found[(f"{JOBS}:integrations", "wazuh")], ("current", ""))
    self.assertEqual(found[(f"{JOBS}:integrations", "retired")], ("old", "unrecognized"))
    self.assertEqual(found[(f"{JOBS}:integrations", "stix")], ("old", "unrecognized"))
    # A status row remembers a file without owning it: the old job's file still goes.
    self.assertEqual(self.clean(rows[(JOBS, "old1")])[0]["files_kept"], 1)
    self.assertIn(SECRET, self.files.deleted)

  def test_a_tenant_without_a_contract_is_old_and_so_are_its_rows(self):
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    row = self.storage.data[(TENANCY, tenant)]
    del row["contract"], row["legal"]
    self.put(f"{JOBS}:integrations:{self.tenant}", "wazuh", {"last_success_at": "2026-09-01T00:00:00Z"})
    rows = self.scan()
    self.assertEqual((rows[(TENANCY, tenant)]["class"], rows[(TENANCY, tenant)]["reason"]),
                     ("old", "tenant_without_contract"))
    self.assertEqual((rows[(f"{JOBS}:integrations:{self.tenant}", "wazuh")]["class"],
                      rows[(f"{JOBS}:integrations:{self.tenant}", "wazuh")]["reason"]), ("old", "old_tenant"))
    self.assertEqual(rows[(JOBS, "new1")]["class"], "current")

  def draft_row(self):
    """RM-109. A tenant draft with a signed contract file, written through the real endpoint."""
    created = self.plugin.create_tenant_draft(self.actor, str(uuid4()), "Draft", ["nis2"])
    self.assertTrue(created["success"], created)
    draft_id = created["data"]["draft_id"]
    field = json.dumps(["tenant_draft", "deployment", draft_id], separators=(",", ":"))
    row = self.storage.data[(TENANCY, field)]
    row["items"]["contract"].update(state="signed", document={
      "store": "r1fs", "ref": cid(40), "filename": "contract.pdf", "mime": "application/pdf",
      "uploaded_at": "2026-10-07T00:00:00Z", "uploaded_by": "creator", "sha256": "a" * 64, "size_bytes": 10})
    self.events.clear()
    return field

  def test_a_tenant_draft_is_current_its_files_are_listed_and_cleanup_keeps_it(self):
    # A draft has no tenant: it must never read as an orphan of the tenant its id is not.
    field = self.draft_row()
    rows = self.scan()
    row = rows[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))
    self.assertEqual(row["cids"], [{"cid": cid(40), "role": "items.contract.document.ref", "withheld": False}])
    self.assertTrue(row["files_complete"])
    self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    self.assertIsNotNone(self.storage.data[(TENANCY, field)])
    self.assertEqual(self.files.deleted, [])
    # Still current once every tenant is gone.
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]["contract"]
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")

  def test_a_tenant_draft_written_before_the_generated_slot_is_current(self):
    # RM-109 phases 2-3 wrote items without `generated`; such a row must not be cleaned up as old.
    field = self.draft_row()
    for item in self.storage.data[(TENANCY, field)]["items"].values():
      del item["generated"]
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))
    self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    self.assertEqual(self.files.deleted, [])

  def test_a_malformed_tenant_draft_is_old_not_orphan(self):
    field = self.draft_row()
    self.storage.data[(TENANCY, field)]["items"]["contract"]["state"] = "done"
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("old", "unrecognized"))
    self.assertEqual(row["cids"], [{"cid": cid(40), "role": "items.contract.document.ref", "withheld": False}])

  # RM-133: a contract draft is keyed by its tenant and takes the related-tenant rule; the tenant
  # row that counts its contracts stays current.
  def test_a_contract_draft_is_current_under_its_tenant_with_its_files_and_old_without(self):
    created = self.plugin.create_tenant_contract_draft(self.actor, self.tenant, str(uuid4()), supersedes="c_1")
    self.assertTrue(created["success"], created)
    field = json.dumps(["tenant_contract_draft", "deployment", self.tenant, created["data"]["contract_id"]],
                       separators=(",", ":"))
    row = self.storage.data[(TENANCY, field)]
    row.update(state="signed", document={
      "store": "r1fs", "ref": cid(70), "filename": "contract.pdf", "mime": "application/pdf",
      "uploaded_at": "2026-10-12T00:00:00Z", "uploaded_by": "creator", "sha256": "b" * 64, "size_bytes": 10})
    self.events.clear()
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    self.assertEqual(self.storage.data[(TENANCY, tenant)]["next_contract_no"], 3)
    rows = self.scan()
    scanned = rows[(TENANCY, field)]
    self.assertEqual((scanned["class"], scanned["reason"]), ("current", ""))
    self.assertEqual(scanned["cids"], [{"cid": cid(70), "role": "document.ref", "withheld": False}])
    self.assertEqual(rows[(TENANCY, tenant)]["class"], "current")
    self.assertEqual(self.clean(scanned)[0]["outcome"], "not_old")
    self.assertEqual(self.files.deleted, [])
    # A tenant row carrying a further contract stays current and its files are in the inventory.
    block = {"contract": {**row["document"], "ref": cid(71)}, "contract_generated": None, "effective_from": "2027-01-01", "effective_until": None,
             "nodes": [{"node_address": "Node-A", "mode": "shared"}], "activated_by": "creator", "activated_at": "2026-10-13T00:00:00Z",
             "supersedes": None, "superseded_by": None}
    self.storage.data[(TENANCY, tenant)]["contracts"] = {"c_2": block}
    with_contracts = self.scan()[(TENANCY, tenant)]
    self.assertEqual(with_contracts["class"], "current")
    self.assertIn({"cid": cid(71), "role": "contracts.c_2.contract.ref", "withheld": False}, with_contracts["cids"])
    # A malformed row is old; one whose tenant is gone is an orphan.
    self.storage.data[(TENANCY, field)]["state"] = "done"
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "old")
    self.storage.data[(TENANCY, field)]["state"] = "signed"
    del self.storage.data[(TENANCY, tenant)]["contract"]
    scanned = self.scan()[(TENANCY, field)]
    self.assertEqual((scanned["class"], scanned["reason"]), ("old", "old_tenant"))
    self.storage.data[(TENANCY, tenant)] = None
    scanned = self.scan()[(TENANCY, field)]
    self.assertEqual((scanned["class"], scanned["reason"]), ("orphan", "tenant_gone"))

  def engagement_draft_row(self, parent, first_cid):
    """RM-109 phase 4. A child with a signed and a generated pack file, written through the real endpoint."""
    created = self.plugin.create_engagement_draft(self.actor, parent, str(uuid4()), "Pack")
    self.assertTrue(created["success"], created)
    field = json.dumps(["engagement_draft", "deployment", created["data"]["engagement_draft_id"]],
                       separators=(",", ":"))
    ref = {"store": "r1fs", "ref": cid(first_cid), "filename": "pack.pdf", "mime": "application/pdf",
           "uploaded_at": "2026-10-07T00:00:00Z", "uploaded_by": "creator", "sha256": "a" * 64, "size_bytes": 10}
    self.storage.data[(TENANCY, field)]["document"].update(state="signed", document=ref, generated={
      **ref, "ref": cid(first_cid + 1), "sha256": "b" * 64, "snapshot_sha256": "c" * 64,
      "generated_at": "2026-10-07T00:00:00Z", "generated_by": "creator"})
    self.events.clear()
    return field

  def test_an_engagement_draft_is_current_with_a_live_parent_and_parent_gone_without(self):
    parent = self.draft_row()
    draft_id = json.loads(parent)[2]
    child = self.engagement_draft_row(draft_id, 41)
    under_tenant = self.engagement_draft_row(self.tenant, 43)
    rows = self.scan()
    for field, first_cid in ((child, 41), (under_tenant, 43)):
      row = rows[(TENANCY, field)]
      self.assertEqual((row["class"], row["reason"]), ("current", ""), field)
      self.assertEqual(row["cids"], [{"cid": cid(first_cid), "role": "document.document.ref", "withheld": False},
                                     {"cid": cid(first_cid + 1), "role": "document.generated.ref", "withheld": False}])
      self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    self.assertEqual(self.files.deleted, [])
    # The parent tenant draft gone: orphan, never old_tenant, and cleanup removes it with its files.
    del self.storage.data[(TENANCY, parent)]
    row = self.scan()[(TENANCY, child)]
    self.assertEqual((row["class"], row["reason"]), ("orphan", "parent_gone"))
    self.assertEqual(self.clean(row)[0]["outcome"], "deleted")
    self.assertEqual(sorted(self.files.deleted), sorted([cid(41), cid(42)]))
    # The parent tenant deleted (`delete_tenant` does not cascade to drafts): parent_gone too, even
    # while the tenant is still known as an old row.
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]["contract"]
    row = self.scan()[(TENANCY, under_tenant)]
    self.assertEqual((row["class"], row["reason"]), ("orphan", "parent_gone"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, under_tenant)]["reason"], "parent_gone")
    # A malformed child is old/unrecognized, whatever its parent.
    self.storage.data[(TENANCY, under_tenant)]["document"]["state"] = "done"
    self.assertEqual(self.scan()[(TENANCY, under_tenant)]["reason"], "unrecognized")

  def test_v2_shaped_engagements_and_drafts_are_old_and_cleanup_removes_them(self):
    # RM-125 phase 2b: entries without `asset_id` predate the asset library. RM-277: one with an `asset_id` and
    # a scope that does not read is simply unrecognized.
    tenant = self.tenant
    field = self.engagement_draft_row(tenant, 60)
    entry = {"engagement_asset_id": "ea_1", "display_name": "Edge", "kind": "network",
             "target": {"kind": "network", "address": "192.0.2.10"}, "target_digest": "d" * 64,
             "authorized_ports": "443"}
    self.storage.data[(TENANCY, field)]["assets"] = [entry]
    engagement = json.dumps(["engagement", "deployment", tenant, "en_" + str(uuid4())], separators=(",", ":"))
    self.put(TENANCY, engagement, {"tenant_id": tenant, "assets": [{**entry, "authorized_tests": ["x"]}]})
    with_id = self.engagement_draft_row(tenant, 62)
    self.storage.data[(TENANCY, with_id)]["assets"] = [{**entry, "asset_id": "ta_" + str(uuid4()),
                                                        "authorized_tests": ["x"]}]
    rows = self.scan()
    self.assertEqual((rows[(TENANCY, field)]["class"], rows[(TENANCY, field)]["reason"]),
                     ("old", "engagement_draft_v1"))
    self.assertEqual((rows[(TENANCY, with_id)]["class"], rows[(TENANCY, with_id)]["reason"]),
                     ("old", "unrecognized"))
    self.assertEqual((rows[(TENANCY, engagement)]["class"], rows[(TENANCY, engagement)]["reason"]),
                     ("old", "engagement_v2"))
    self.assertEqual(self.clean(rows[(TENANCY, field)])[0]["outcome"], "deleted")
    self.assertEqual(sorted(self.files.deleted), sorted([cid(60), cid(61)]))
    self.assertEqual(self.clean(rows[(TENANCY, engagement)])[0]["outcome"], "deleted")

  def test_an_rm251_draft_with_the_engagement_level_scope_is_current(self):
    # RM-277: 2.10.810 drafts and engagements hold the pair on the row; they read, so they are never offered for cleanup.
    field = self.engagement_draft_row(self.tenant, 70)
    self.storage.data[(TENANCY, field)].update(authorized_ports=[[1, 1024]], authorized_tests=["web_discovery"])
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")

  def tenant_asset_row(self, parent, address):
    """RM-125. A tenant asset written through the real endpoint."""
    created = self.plugin.create_tenant_asset(self.actor, parent, str(uuid4()), "Host",
                                              {"kind": "network", "address": address}, environment="dev")
    self.assertTrue(created["success"], created)
    self.events.clear()
    return json.dumps(["tenant_asset", "deployment", created["data"]["asset_id"]], separators=(",", ":"))

  def test_a_tenant_asset_is_current_with_a_live_parent_and_parent_gone_without(self):
    parent = self.draft_row()
    under_draft = self.tenant_asset_row(json.loads(parent)[2], "192.0.2.30")
    under_tenant = self.tenant_asset_row(self.tenant, "192.0.2.31")
    rows = self.scan()
    for field in (under_draft, under_tenant):
      row = rows[(TENANCY, field)]
      self.assertEqual((row["class"], row["reason"], row["cids"]), ("current", "", []), field)
      self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    del self.storage.data[(TENANCY, parent)]
    row = self.scan()[(TENANCY, under_draft)]
    self.assertEqual((row["class"], row["reason"]), ("orphan", "parent_gone"))
    self.assertEqual(self.clean(row)[0]["outcome"], "deleted")
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, under_tenant)]["reason"], "parent_gone")
    # A malformed asset is old/unrecognized, whatever its parent.
    self.storage.data[(TENANCY, under_tenant)]["target_digest"] = "0" * 64
    self.assertEqual(self.scan()[(TENANCY, under_tenant)]["reason"], "unrecognized")

  def test_the_super_tenant_profile_is_current_and_cleanup_keeps_it(self):
    # RM-110: one row per deployment, no tenant and no file; never an orphan of a tenant it is not.
    updated = self.plugin.update_super_tenant_profile(self.actor, {"legal_name": "RedMesh SRL"})
    self.assertTrue(updated["success"], updated)
    self.events.clear()
    field = json.dumps(["super_tenant_profile", "deployment", "deployment"], separators=(",", ":"))
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"], row["cids"]), ("current", "", []))
    self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    self.assertIsNotNone(self.storage.data[(TENANCY, field)])
    # Still current once every tenant is gone; malformed, old/unrecognized as every refused row.
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")
    self.storage.data[(TENANCY, field)]["legal_name"] = 7
    self.assertEqual(self.scan()[(TENANCY, field)]["reason"], "unrecognized")

  def test_an_account_profile_is_current_with_its_certificate_ref_and_cleanup_keeps_it(self):
    # RM-155: one row per account, no tenant; its certificate's `ref` is a file the row names.
    from .contract_fixture import FakeDocumentStore
    from .test_account_profile import PNG, b64

    class CidDocuments(FakeDocumentStore):
      def put(self, envelope):
        ref = super().put(envelope)
        address = cid(90 + int(ref[4:]))
        self.envelopes[address] = self.envelopes.pop(ref)
        return address
    documents = CidDocuments()
    self.plugin._document_store = lambda: documents
    self.plugin.ee_addr, self.plugin.bc = "0xai_node1", type("BC", (), {"eth_address": "0x" + "ab" * 20})()
    self.plugin.r1fs = type("R1fs", (), {"add_json": lambda self, payload, **kwargs: "cid-body"})()
    self.assertTrue(self.plugin.update_account_profile(self.actor, "initial", {
      "full_name": "Una User", "qualifications": [{"name": "OSCP"}]})["success"])
    uploaded = self.plugin.upload_account_certificate(self.actor, "initial", "q1", "a.png", b64(PNG))
    self.assertTrue(uploaded["success"], uploaded)
    self.events.clear()
    field = json.dumps(["account_profile", "deployment", "initial"], separators=(",", ":"))
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))
    self.assertEqual([(file["cid"], file["role"]) for file in row["cids"]],
                     [(cid(91), "qualifications[0].certificate.ref")])
    self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    self.assertIsNotNone(self.storage.data[(TENANCY, field)])
    # Still current once every tenant is gone; malformed, old/unrecognized as every refused row.
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")
    self.storage.data[(TENANCY, field)]["report_reviewer"] = "yes"
    self.assertEqual(self.scan()[(TENANCY, field)]["reason"], "unrecognized")

  def test_the_super_tenant_branding_is_current_with_its_logo_and_cleanup_keeps_it(self):
    # RM-134: one row per deployment, as the profile; its logo's ref is a file the row names.
    from .contract_fixture import FakeDocumentStore
    from .test_super_tenant_branding import png, upload

    class CidDocuments(FakeDocumentStore):
      def put(self, envelope):
        ref = super().put(envelope)
        address = cid(90 + int(ref[4:]))
        self.envelopes[address] = self.envelopes.pop(ref)
        return address
    documents = CidDocuments()
    self.plugin._document_store = lambda: documents
    updated = self.plugin.update_super_tenant_branding(self.actor, {"theme": "navy", "logo": upload(png())})
    self.assertTrue(updated["success"], updated)
    self.events.clear()
    field = json.dumps(["super_tenant_branding", "deployment", "deployment"], separators=(",", ":"))
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))
    self.assertEqual([(file["cid"], file["role"]) for file in row["cids"]], [(cid(91), "logo.ref")])
    self.assertEqual(self.clean(row)[0]["outcome"], "not_old")
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")
    self.storage.data[(TENANCY, field)]["theme"] = "pink"
    self.assertEqual(self.scan()[(TENANCY, field)]["reason"], "unrecognized")

  def test_the_branding_row_with_a_name_is_current_and_a_bad_name_is_unrecognized(self):
    # RM-192: a row stored before the name keys existed stays current; a row with them is validated too.
    updated = self.plugin.update_super_tenant_branding(
      self.actor, {"display_name": "Acme", "name_in": {"title": True, "header": False}})
    self.assertTrue(updated["success"], updated)
    field = json.dumps(["super_tenant_branding", "deployment", "deployment"], separators=(",", ":"))
    self.assertEqual(self.scan()[(TENANCY, field)]["class"], "current")
    old = self.storage.data[(TENANCY, field)]
    del old["display_name"], old["name_in"]
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))
    old.update(display_name="x" * 81, name_in={"title": True, "header": False})
    self.assertEqual(self.scan()[(TENANCY, field)]["reason"], "unrecognized")

  def test_a_retired_tenant_integration_is_old_and_the_deployment_override_is_current(self):
    # RM-139: the tenant `integration` kind is retired; the STA override has no tenant and stays
    # current once every tenant is gone, as the profile does.
    from extensions.business.cybersec.red_mesh.tenancy.adapters.cstore_administration import (
      CstoreTenantAdministrationStore)
    from .test_tenant_integration_records import plant
    orphan = "tn_" + str(uuid4())
    plant(self.storage, self.tenant, "misp")
    plant(self.storage, orphan, "taxii")
    CstoreTenantAdministrationStore(self.storage, "deployment").put(
      "super_tenant_integration", "misp", record={
        "integration_id": "misp", "config": None, "sharing_groups": None, "auto_export": False,
        "updated_by": "creator", "updated_at": "2026-10-14T00:00:00+00:00"})
    retired = [json.dumps(["integration", "deployment", tenant, name], separators=(",", ":"))
               for tenant, name in ((self.tenant, "misp"), (orphan, "taxii"))]
    override = json.dumps(["super_tenant_integration", "deployment", "misp"], separators=(",", ":"))
    rows = self.scan()
    for field in retired:
      self.assertEqual((rows[(TENANCY, field)]["class"], rows[(TENANCY, field)]["reason"]), ("old", "unrecognized"))
    self.assertEqual((rows[(TENANCY, override)]["class"], rows[(TENANCY, override)]["reason"]), ("current", ""))
    # A retired row no longer registers its tenant's status hkey.
    self.assertNotIn((f"{JOBS}:integrations:{orphan}"),
                     {item["hkey"] for item in self.plugin.export_redmesh_records(self.actor, 0, 0, 1)["data"]["hkeys"]})
    self.assertEqual([item["outcome"] for item in self.clean(*(rows[(TENANCY, field)] for field in retired))],
                     ["deleted", "deleted"])
    tenant = json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":"))
    del self.storage.data[(TENANCY, tenant)]
    self.assertEqual(self.scan()[(TENANCY, override)]["class"], "current")

  def test_a_node_operator_declaration_is_current(self):
    declare_nodes(CstoreTenantAdministrationStore(self.storage, "deployment"), "node-a")
    row = self.scan()[(TENANCY, json.dumps(["node_operator", "deployment", "node-a"], separators=(",", ":")))]
    self.assertEqual((row["class"], row["reason"]), ("current", ""))

  def check_rows(self, scope, owner_id):
    """A content check with its manual confirmation, and the owner's scope check, both under `scope`."""
    store, sha = CstoreTenantAdministrationStore(self.storage, "deployment"), "a" * 64
    store.put("document_check", scope, sha, "agreement", record={
      "tenant_id": scope, "sha256": sha, "document_kind": "agreement", "profile": None, "status": "unchecked",
      "reason": None, "found": [], "missing": [], "checked_at": "2026-12-30T00:00:00Z",
      "confirmations": {owner_id: {"by": "creator", "at": "2026-12-30T00:00:00Z", "reason": "read by hand",
                                   "text_sha256": None}}})
    store.put("document_scope_check", scope, owner_id, sha, record={
      "tenant_id": scope, "engagement_id": owner_id, "sha256": sha, "found_targets": [], "missing_targets": [],
      "baseline": None, "checked_at": "2026-12-30T00:00:00Z"})
    return [(CHECKS, json.dumps([kind, "deployment", *ids], separators=(",", ":")))
            for kind, ids in (("document_check", (scope, sha, "agreement")),
                              ("document_scope_check", (scope, owner_id, sha)))]

  def assert_check_rows(self, keys, expected, outcome):
    rows = self.scan()
    for key in keys:
      self.assertEqual((rows[key]["class"], rows[key]["reason"]), expected, key)
      self.assertEqual(self.clean(rows[key])[0]["outcome"], outcome, key)

  def test_document_checks_of_a_tenant_are_current_until_the_tenant_is_gone(self):
    keys = self.check_rows(self.tenant, "en_" + str(uuid4()))
    self.assert_check_rows(keys, ("current", ""), "not_old")
    del self.storage.data[(TENANCY, json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":")))]
    self.assert_check_rows(keys, ("orphan", "tenant_gone"), "deleted")

  def test_document_checks_of_a_draft_are_current_until_the_draft_is_gone(self):
    draft = self.engagement_draft_row(self.tenant, 80)
    draft_id = json.loads(draft)[2]
    keys = self.check_rows(draft_id, draft_id)
    self.assert_check_rows(keys, ("current", ""), "not_old")
    del self.storage.data[(TENANCY, draft)]
    self.assert_check_rows(keys, ("orphan", "parent_gone"), "deleted")

  def test_a_tenant_activated_from_a_draft_is_current_with_all_its_files(self):
    # RM-109 phase 3: the receipt carries the draft id; tenant and receipt name three documents.
    # RM-110: and the contract's generated baseline, whose file the draft row names too.
    from .contract_fixture import FakeDocumentStore

    class CidDocuments(FakeDocumentStore):
      """Refs as R1FS gives them (CIDs), so the inventory follows them."""
      def put(self, envelope):
        ref = super().put(envelope)
        address = cid(60 + int(ref[4:]))
        self.envelopes[address] = self.envelopes.pop(ref)
        return address
    documents = CidDocuments()
    self.plugin._document_store = lambda: documents
    self.storage.account("acme.admin")
    request = str(uuid4())
    declare_nodes(CstoreTenantAdministrationStore(self.storage, "deployment"), "node-a")
    draft_id = self.plugin.create_tenant_draft(self.actor, request, "Acme", ["nis2"])["data"]["draft_id"]
    self.assertTrue(self.plugin.update_tenant_draft(self.actor, draft_id, {
      "domain_id": "acme", "initial_admin_id": "acme.admin",
      "legal": {"name": "A", "registration_id": "B", "signer_name": "C", "signer_role": "D"},
      "items": {"contract": {"effective_from": "2026-11-01"}},
      "nodes": [{"node_address": "node-a", "mode": "shared"}]})["success"])
    generated = self.plugin.store_generated_document(
      self.actor, draft_id=draft_id, document_kind="contract", filename="generated.pdf",
      content_b64=base64.b64encode(b"%PDF-1.7\n%generated\n%%EOF\n").decode("ascii"),
      snapshot='{"nodes":[{"mode":"shared","nodeAddress":"node-a"}],"v":1}',
      generated_at="2026-10-07T10:00:00Z")
    self.assertTrue(generated["success"], generated)
    for number, kind in enumerate(("contract", "framework_agreement", "data_handling")):
      raw = signed_variant(kind)
      uploaded = self.plugin.upload_tenant_draft_document(self.actor, draft_id, kind, f"{kind}.pdf",
                                                          base64.b64encode(raw).decode("ascii"))
      self.assertTrue(uploaded["success"], uploaded)
    prepared = self.plugin.prepare_tenant(self.actor, request, draft_id=draft_id)
    self.assertTrue(prepared["success"], prepared)
    self.storage.grant("acme.admin", prepared["data"]["tenantId"])
    # RM-127: activation assigns the contract's node, a configured peer.
    self.plugin.cfg_chainstore_peers = ["node-a"]
    self.assertTrue(self.plugin.activate_tenant(self.actor, request)["success"])
    rows = self.scan()
    receipt = json.dumps(["receipt", "deployment", "creator", request], separators=(",", ":"))
    tenant = json.dumps(["tenant", "deployment", prepared["data"]["tenantId"]], separators=(",", ":"))
    draft = json.dumps(["tenant_draft", "deployment", draft_id], separators=(",", ":"))
    files = {cid(61): "contract_generated.ref", cid(62): "contract.ref", cid(63): "framework_agreement.ref",
             cid(64): "data_handling.ref"}
    for field in (receipt, tenant):
      row = rows[(TENANCY, field)]
      self.assertEqual((row["class"], row["reason"]), ("current", ""), field)
      self.assertEqual({item["cid"]: item["role"] for item in row["cids"]}, files)
    self.assertEqual(rows[(TENANCY, draft)]["class"], "current")
    self.assertEqual({item["cid"]: item["role"] for item in rows[(TENANCY, draft)]["cids"]},
                     {cid(61): "items.contract.generated.ref", cid(62): "items.contract.document.ref",
                      cid(63): "items.framework_agreement.document.ref", cid(64): "items.data_handling.document.ref"})

  def test_a_file_is_served_only_for_a_row_that_references_it(self):
    with patch.object(data_maintenance, "read_stored_file", return_value={"cid": CONFIG}) as read:
      self.assertTrue(self.plugin.export_redmesh_file(self.actor, JOBS, "old1", CONFIG)["success"])
      refused = self.plugin.export_redmesh_file(self.actor, JOBS, "new1", CONFIG)
      self.assertEqual((refused["status_code"], refused["error"]), (404, "file_not_in_inventory"))
      self.assertEqual(self.plugin.export_redmesh_file(self.actor, "other", "x", CONFIG)["status_code"], 400)
      self.assertEqual(read.call_count, 1)

  def test_bad_paging_is_refused(self):
    for arguments in ((-1, 0, 10), (0, -1, 10), (0, 0, 0), (0, 0, 51), (99, 0, 10), ("0", 0, 10), (True, 0, 10)):
      result = self.plugin.export_redmesh_records(self.actor, *arguments)
      self.assertEqual((result["status_code"], result["error"]), (400, "invalid_request"), arguments)

  # -- cleanup ----------------------------------------------------------------------------------

  def test_cleanup_deletes_each_old_row_with_its_files_and_keeps_a_shared_file(self):
    rows = self.scan()
    targets = [rows[(JOBS, "old1")], rows[(f"{JOBS}:live", "old1:node-a")],
               rows[(f"{JOBS}:model_test_raw_evidence", "old1")]]
    outcomes = self.clean(*targets)
    self.assertEqual(outcomes[0], {"hkey": JOBS, "field": "old1", "outcome": "deleted",
                                   "files_deleted": 5, "files_kept": 1, "files_unverified": 0})
    self.assertEqual([item["outcome"] for item in outcomes], ["deleted"] * 3)
    self.assertEqual(sorted(self.files.deleted), sorted([CONFIG, ARCHIVE, REPORT, SECRET, BUNDLE, EVIDENCE]))
    for key in ((JOBS, "old1"), (f"{JOBS}:live", "old1:node-a"), (f"{JOBS}:model_test_raw_evidence", "old1")):
      self.assertIsNone(self.storage.data[key])
    self.assertIsNotNone(self.storage.data[(JOBS, "new1")])
    self.assertEqual(self.events[-1], ("old_data_deleted", {"actor": "creator", "targets": 3, "status_code": 200,
                                                             "outcomes": {"deleted": 3}}))
    after = self.scan()
    self.assertEqual({row["class"] for row in after.values()}, {"current", "tombstone"})

  def test_a_job_row_is_deleted_alone_and_its_other_rows_keep_their_own_hash_check(self):
    rows = self.scan()
    self.clean(rows[(JOBS, "old1")])
    self.assertIsNotNone(self.storage.data[(f"{JOBS}:live", "old1:node-a")])
    # Changed after the scan: refused, so the backup never misses the newer value.
    self.storage.data[(f"{JOBS}:live", "old1:node-a")]["progress"] = 50
    self.assertEqual(self.clean(rows[(f"{JOBS}:live", "old1:node-a")])[0]["outcome"], "changed")
    fresh = self.scan()[(f"{JOBS}:live", "old1:node-a")]
    self.assertEqual((fresh["class"], fresh["reason"]), ("orphan", "job_gone"))
    self.assertEqual(self.clean(fresh)[0]["outcome"], "deleted")

  def test_the_rows_of_a_running_old_job_are_never_deleted(self):
    self.put(JOBS, "busy", job("busy", binding_v1_payload(), job_status="RUNNING"))
    self.put(f"{JOBS}:triage", "busy:f1", {"state": "open"})
    rows = self.scan()
    self.assertEqual(rows[(f"{JOBS}:triage", "busy:f1")]["reason"], "old_job")
    outcomes = self.clean(rows[(JOBS, "busy")], rows[(f"{JOBS}:triage", "busy:f1")])
    self.assertEqual([item["outcome"] for item in outcomes], ["running", "running"])
    self.assertIsNotNone(self.storage.data[(f"{JOBS}:triage", "busy:f1")])

  def test_nothing_with_files_is_deleted_while_a_current_row_cannot_be_read_in_full(self):
    del self.files.json[cid(21)]
    rows = self.scan()
    self.assertFalse(rows[(JOBS, "new1")]["files_complete"])
    self.assertEqual(self.clean(rows[(JOBS, "old1")])[0]["outcome"], "files_unknown")
    self.assertEqual(self.files.deleted, [])
    asset = json.dumps(["asset", "deployment", self.tenant, "as_1"], separators=(",", ":"))
    self.put(TENANCY, asset, {"kind": "asset"})
    self.assertEqual(self.clean(self.scan()[(TENANCY, asset)])[0]["outcome"], "deleted")

  def test_a_config_with_inline_credentials_is_withheld_from_the_backup(self):
    self.files.json[CONFIG]["official_password"] = "not-for-export"
    self.files.json[cid(40)] = {"third": 1}
    self.put(JOBS, "old1", {**self.storage.data[(JOBS, "old1")],
                             "authorization": {"third_party_auth_cids": [cid(40), "not a cid"]}})
    row = self.scan()[(JOBS, "old1")]
    listed = {item["cid"]: item for item in row["cids"]}
    self.assertTrue(listed[CONFIG]["withheld"])
    self.assertFalse(listed[ARCHIVE]["withheld"])
    self.assertEqual(listed[cid(40)]["role"], "authorization.third_party_auth_cids[0]")
    with patch.object(data_maintenance, "read_stored_file") as read:
      refused = self.plugin.export_redmesh_file(self.actor, JOBS, "old1", CONFIG)
      self.assertEqual((refused["status_code"], refused["error"]), (409, "file_withheld"))
      read.assert_not_called()
    # Withheld from the backup, still deleted with its job.
    self.assertEqual(self.clean(row)[0]["outcome"], "deleted")
    self.assertIn(CONFIG, self.files.deleted)

  def test_credential_files_under_the_built_in_key_are_withheld(self):
    fallback, safe, evidence = cid(41), cid(42), cid(43)
    self.files.json[CONFIG].update(secret_store_unsafe_fallback=True, secret_ref=fallback)
    self.files.json[ARCHIVE]["job_config"] = {"model_provider_secret_ref": safe,
                                              "model_provider_secret_store_unsafe_fallback": False}
    self.put(f"{JOBS}:model_test_raw_evidence", "old1", {"artifact_cid": evidence, "unsafe_key_fallback": True})
    rows = self.scan()
    listed = {item["cid"]: item["withheld"] for item in rows[(JOBS, "old1")]["cids"]}
    self.assertEqual((listed[fallback], listed[safe], listed[CONFIG]), (True, False, False))
    self.assertEqual(rows[(f"{JOBS}:model_test_raw_evidence", "old1")]["cids"],
                     [{"cid": evidence, "role": "artifact_cid", "withheld": True}])

  def test_a_host_credential_file_under_the_built_in_key_is_withheld(self):
    # RM-167 Phase 2: an engagement row binds each network asset's host credential file with its key flag.
    host_secret = cid(45)
    engagement = json.dumps(["engagement", "deployment", self.tenant, "en_1"], separators=(",", ":"))
    self.put(TENANCY, engagement, {"tenant_id": self.tenant, "host_credentials": {"ea_1": {
      "kind": "ssh", "username": "u", "secret_ref": host_secret, "secret_store_unsafe_fallback": True,
      "set_by": "creator", "set_at": "2026-12-02T00:00:00+00:00"}}})
    with patch.object(data_maintenance, "read_stored_file") as read:
      refused = self.plugin.export_redmesh_file(self.actor, TENANCY, engagement, host_secret)
      self.assertEqual((refused["status_code"], refused["error"]), (409, "file_withheld"))
      read.assert_not_called()

  def test_an_archive_embedding_a_config_with_inline_credentials_is_withheld(self):
    self.files.json[ARCHIVE]["job_config"] = {"regular_password": "not-for-export", "official_password": ""}
    listed = {item["cid"]: item["withheld"] for item in self.scan()[(JOBS, "old1")]["cids"]}
    self.assertEqual((listed[ARCHIVE], listed[CONFIG]), (True, False))

  def test_a_current_config_with_blank_credential_fields_is_exported(self):
    self.files.json[cid(20)].update(official_password="", bearer_token="", weak_candidates=[],
                                    secret_store_unsafe_fallback=False, secret_ref=cid(44))
    listed = {item["cid"]: item["withheld"] for item in self.scan()[(JOBS, "new1")]["cids"]}
    self.assertEqual((listed[cid(20)], listed[cid(44)]), (False, False))

  def test_a_file_two_old_rows_share_is_deleted_once(self):
    self.put(JOBS, "old2", job("old2", binding_v1_payload(), job_config_cid=cid(50), job_cid=cid(51),
                                opencti_export={"artifact_cid": BUNDLE}))
    self.files.json[cid(50)] = {"target": "192.0.2.10"}
    self.files.json[cid(51)] = {"job_id": "old2", "passes": []}
    rows = self.scan()
    outcomes = self.clean(rows[(JOBS, "old1")], rows[(JOBS, "old2")])
    self.assertEqual([item["outcome"] for item in outcomes], ["deleted", "deleted"])
    self.assertEqual(self.files.deleted.count(BUNDLE), 1)

  def test_a_failed_delete_stops_before_the_files_that_list_the_others(self):
    self.files.refuse = {BUNDLE}
    row = self.scan()[(JOBS, "old1")]
    self.assertEqual(self.clean(row)[0]["outcome"], "partial")
    # The config and the archive were not touched: the row still lists all its files.
    self.assertNotIn(CONFIG, self.files.deleted)
    self.assertNotIn(ARCHIVE, self.files.deleted)
    self.assertTrue(self.scan()[(JOBS, "old1")]["files_complete"])

  def test_a_file_gone_from_this_node_is_counted_unverified_and_a_failed_one_stops_the_row(self):
    self.files.refuse = {BUNDLE}
    self.pins[BUNDLE] = False
    outcome = self.clean(self.scan()[(JOBS, "old1")])[0]
    self.assertEqual((outcome["outcome"], outcome["files_unverified"]), ("deleted", 1))
    self.assertEqual(self.events[-1][1]["outcomes"], {"deleted": 1})
    # Still pinned here after a failed delete: a real failure.
    self.pins[BUNDLE] = True
    self.put(JOBS, "old1", job("old1", binding_v1_payload(), opencti_export={"artifact_cid": BUNDLE},
                               job_config_cid=None, job_cid=None))
    self.assertEqual(self.clean(self.scan()[(JOBS, "old1")])[0]["outcome"], "partial")
    # `ipfs` could not tell: a failure too.
    self.pins[BUNDLE] = None
    self.assertEqual(self.clean(self.scan()[(JOBS, "old1")])[0]["outcome"], "partial")

  def test_a_container_gone_from_this_node_does_not_lock_the_row(self):
    # A restored old job whose archive was withheld: the archive is gone, the row can be cleaned.
    del self.files.json[ARCHIVE]
    self.pins[ARCHIVE] = False
    row = self.scan()[(JOBS, "old1")]
    self.assertTrue(row["files_complete"])
    self.assertNotIn(ARCHIVE, {item["cid"] for item in row["cids"]})
    self.assertEqual(self.clean(row)[0]["outcome"], "deleted")
    self.assertNotIn(ARCHIVE, self.files.deleted)

  def test_a_gone_file_is_answered_410(self):
    self.pins[CONFIG] = False
    with patch.object(data_maintenance, "read_stored_file",
                      side_effect=data_maintenance.MaintenanceError(503, "file_unavailable")):
      answer = self.plugin.export_redmesh_file(self.actor, JOBS, "old1", CONFIG)
    self.assertEqual((answer["status_code"], answer["error"]), (410, "file_gone"))

  def test_audit_details_from_the_caller_are_bounded(self):
    self.plugin.export_redmesh_file({"account_id": "x" * 500}, JOBS, "old1", {"not": "a cid"})
    self.plugin.export_redmesh_records(self.actor, 0, "y" * 500, 10)
    self.assertEqual(self.events[0][1], {"actor": "x" * 128, "cid": None, "status_code": 404})
    self.assertEqual(self.events[1][1]["offset"], "y" * 128)

  def test_the_files_of_a_running_old_job_are_kept(self):
    self.put(JOBS, "busy", job("busy", binding_v1_payload(), job_status="RUNNING", job_config_cid=cid(52),
                               job_cid=None, opencti_export={"artifact_cid": BUNDLE}))
    self.files.json[cid(52)] = {"target": "192.0.2.10"}
    outcome = self.clean(self.scan()[(JOBS, "old1")])[0]
    self.assertEqual(outcome["outcome"], "deleted")
    self.assertNotIn(BUNDLE, self.files.deleted)

  def test_a_refused_call_is_audited_with_the_account_it_claimed(self):
    self.plugin.export_redmesh_records({"account_id": "pentester"}, 0, 0, 10)
    self.assertEqual(self.events, [("data_exported", {"actor": "pentester", "hkey_index": 0, "offset": 0,
                                                      "status_code": 403})])

  def test_file_exports_and_restores_are_audited_by_cid(self):
    with patch.object(data_maintenance, "read_stored_file", return_value={"cid": CONFIG}):
      self.plugin.export_redmesh_file(self.actor, JOBS, "old1", CONFIG)
    self.plugin.restore_redmesh_file(self.actor, "--bad", "a.bin", "", "")
    self.assertEqual(self.events, [
      ("data_file_exported", {"actor": "creator", "cid": CONFIG, "status_code": 200}),
      ("data_file_restored", {"actor": "creator", "cid": "--bad", "status_code": 400})])

  def test_cleanup_refuses_what_changed_runs_or_is_current(self):
    rows = self.scan()
    self.put(JOBS, "busy", job("busy", binding_v1_payload(), job_status="RUNNING"))
    busy = self.scan()[(JOBS, "busy")]
    stale = dict(rows[(JOBS, "old1")])
    self.storage.data[(JOBS, "old1")]["job_status"] = "STOPPED"
    outcomes = self.clean(stale, busy, rows[(JOBS, "new1")], rows[("deployment:auth", "creator")],
                          {"hkey": JOBS, "field": "never", "sha256": "0" * 64})
    self.assertEqual([item["outcome"] for item in outcomes],
                     ["changed", "running", "not_old", "refused", "absent"])
    self.assertEqual(self.files.deleted, [])
    self.assertIsNotNone(self.storage.data[("deployment:auth", "creator")])

  def test_a_failed_file_delete_keeps_the_row(self):
    self.files.refuse = {REPORT}
    outcome = self.clean(self.scan()[(JOBS, "old1")])[0]
    self.assertEqual(outcome["outcome"], "partial")
    self.assertIsNotNone(self.storage.data[(JOBS, "old1")])
    self.files.refuse = set()
    self.assertEqual(self.clean(self.scan()[(JOBS, "old1")])[0]["outcome"], "deleted")

  def test_cleanup_needs_confirm_and_a_bounded_list(self):
    row = self.target(self.scan()[(JOBS, "old1")])
    for confirm, targets in ((False, [row]), ("true", [row]), (True, []), (True, [row, row]),
                             (True, [{**row, "extra": 1}]), (True, [row] * 101), (True, None)):
      result = self.plugin.cleanup_redmesh_old_data(self.actor, confirm, targets)
      self.assertEqual((result["status_code"], result["error"]), (400, "invalid_request"))
    self.assertIsNotNone(self.storage.data[(JOBS, "old1")])

  # -- restore ----------------------------------------------------------------------------------

  # -- RM-335: anchor sources in cleanup (R5e) and restore (A4) ---------------------------------

  KEY = {"PRIVATE_KEY": "0x" + "11" * 32}
  ATTEST = f"{JOBS}:attest:rows"

  def supporting_row(self, tenant, document_cid):
    """A v2 supporting file uploaded to a live parent: it sources `{owner}:{doc}:uploaded:1` (kind 6)."""
    from extensions.business.cybersec.red_mesh.tenancy import supporting_documents
    owner_id, document_id = "en_" + str(uuid4()), "sd_" + str(uuid4())
    row = supporting_documents.new_row(tenant, owner_id, document_id, {
      "kind": "other", "title": "Consent", "comment": "", "store": "r1fs", "ref": document_cid, "filename": "c.pdf",
      "mime": "application/pdf", "size_bytes": 10, "sha256": "a" * 64, "uploaded_at": "2026-12-20T00:00:00Z",
      "uploaded_by": "creator"})
    ids = [tenant, owner_id, document_id]
    field = json.dumps(["supporting_document", "deployment", *ids], separators=(",", ":"))
    self.put(TENANCY, field, {**row, "schemaVersion": 1, "namespace": "deployment", "kind": "supporting_document",
                              "ids": ids})
    return field, f"{tenant}\x1f{owner_id}:{document_id}:uploaded:1"

  def test_an_owed_supporting_row_of_a_gone_tenant_keeps_its_row_and_file_until_its_anchor_is_confirmed(self):
    self.plugin.cfg_attestation = self.KEY
    gone = "tn_" + str(uuid4())
    field, attest = self.supporting_row(gone, cid(70))
    self.put(self.ATTEST, attest, {"status": "queued", "hash": "b" * 64, "cid": cid(71)})
    hset = self.plugin.chainstore_hset
    self.plugin.chainstore_hset = lambda *, hkey, key, value, **kw: (
      False if hkey == self.ATTEST else hset(hkey=hkey, key=key, value=value, **kw))  # the re-put is not confirmed
    row = self.scan()[(TENANCY, field)]
    self.assertEqual((row["class"], row["reason"]), ("orphan", "tenant_gone"))
    self.assertEqual(self.clean(row)[0]["outcome"], "anchors_owed")
    self.assertIsNotNone(self.storage.data[(TENANCY, field)])
    self.assertNotIn(cid(70), self.files.deleted)
    self.put(self.ATTEST, attest, {"status": "anchored", "hash": "b" * 64, "cid": cid(71)})
    self.assertEqual(self.clean(row)[0]["outcome"], "deleted")
    self.assertIn(cid(70), self.files.deleted)

  def test_two_orphan_rows_sharing_a_document_release_the_settled_row_and_keep_the_file(self):
    self.plugin.cfg_attestation = self.KEY
    gone = "tn_" + str(uuid4())
    settled, attest = self.supporting_row(gone, cid(72))
    owed, _ = self.supporting_row(gone, cid(72))
    self.put(self.ATTEST, attest, {"status": "anchored", "hash": "b" * 64, "cid": cid(71)})
    rows = self.scan()
    outcomes = self.clean(rows[(TENANCY, settled)], rows[(TENANCY, owed)])
    self.assertEqual([(item["outcome"], item["files_kept"]) for item in outcomes], [("deleted", 1), ("anchors_owed", 0)])
    self.assertIsNone(self.storage.data[(TENANCY, settled)])
    self.assertNotIn(cid(72), self.files.deleted)

  def test_an_orphan_signed_row_that_turns_readable_after_the_guard_keeps_its_row_until_its_anchor_is_written(self):
    from extensions.business.cybersec.red_mesh.services import control
    self.plugin.cfg_attestation = self.KEY
    signed = f"{JOBS}:report_signed"
    self.put(signed, "gone1:1:1", {"job_id": "gone1", "pass_nr": 1, "revision": 1, "cid": cid(30),
                                   "tenant_id": self.tenant, "launcher": "node-a"})
    row = self.scan()[(signed, "gone1:1:1")]
    self.assertEqual(row["class"], "orphan")
    hgetall = self.plugin.chainstore_hgetall
    # the guard's listing reads the row as None (a failed getter); the cleanup's point read sees it
    self.plugin.chainstore_hgetall = lambda hkey, **kw: {
      key: (None if (hkey, key) == (signed, "gone1:1:1") else value) for key, value in (hgetall(hkey=hkey, **kw) or {}).items()}
    with patch.object(control, "_anchor_row", side_effect=lambda owner, value: value), \
         patch.object(control, "known_anchor", return_value=None):  # the anchor cannot be written
      self.assertEqual(self.clean(row)[0]["outcome"], "anchors_owed")
    self.assertIsNotNone(self.storage.data[(signed, "gone1:1:1")])

  def test_restore_refuses_an_outbox_row_that_erasure_could_have_removed(self):
    """A pre-erasure backup never brings a person's unsent anchor or owed record back (owner Q7)."""
    def anchor(status, **extra):
      return {"status": status, "hash": "c" * 64, "cid": cid(73), **extra}
    backup = {"queued": anchor("queued", account_id="acct"), "failed": anchor("failed", account_id="acct"),
              "owed": {"pending": True, "account_id": "acct", "created_at": 1, "facts": {}},
              "sent": anchor("sent", account_id="acct"), "keyless": anchor("queued")}
    for name in backup:
      self.put(self.ATTEST, f"deployment\x1f{name}", None)  # erase_person deleted them
    done = self.plugin.restore_redmesh_records(self.actor, [
      {"hkey": self.ATTEST, "field": f"deployment\x1f{name}", "value": value} for name, value in backup.items()])
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]],
                     ["refused", "refused", "refused", "refused", "written"])
    self.assertIsNone(self.storage.data[(self.ATTEST, "deployment\x1fqueued")])

  def test_restore_writes_a_review_or_signed_row_on_any_node_and_never_over_a_tombstone(self):
    signed, review = f"{JOBS}:report_signed", f"{JOBS}:report_review"
    revision = lambda job_id, number, **extra: {"job_id": job_id, "pass_nr": 1, "revision": number, "cid": cid(30),
                                                 "launcher": "node-a", **extra}
    self.put(signed, "new1:1:1", None)  # tombstoned by a purge
    self.put(review, "new1:1", None)
    rows = [{"hkey": signed, "field": "new1:1:1", "value": revision("new1", 1)},
            {"hkey": review, "field": "new1:1", "value": {"job_id": "new1", "pass_nr": 1, "state": "approved"}},
            {"hkey": signed, "field": "gone1:1:1", "value": revision("gone1", 1, launcher="node-b")},
            {"hkey": review, "field": "gone1:1", "value": {"job_id": "gone1", "pass_nr": 1, "state": "approved",
                                                           "launcher": "node-b"}},
            {"hkey": signed, "field": "new1:1:2", "value": revision("new1", 2)}]
    done = self.plugin.restore_redmesh_records(self.actor, rows)
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]], ["refused", "refused", "written", "written", "written"])
    self.assertIsNone(self.storage.data[(signed, "new1:1:1")])
    self.assertIsNone(self.storage.data[(review, "new1:1")])
    for row in rows[2:]:
      self.assertEqual(self.storage.data[(row["hkey"], row["field"])], row["value"])

  def test_restore_writes_back_what_is_gone_and_never_overwrites(self):
    rows = self.scan()
    saved = [{"hkey": key[0], "field": key[1], "value": rows[key]["value"]}
             for key in ((JOBS, "old1"), (JOBS, "new1"), ("deployment:auth", "creator"))]
    self.clean(rows[(JOBS, "old1")])
    self.storage.data[(JOBS, "new1")]["job_status"] = "STOPPED"
    self.events.clear()
    done = self.plugin.restore_redmesh_records(self.actor, saved + [
      {"hkey": "elsewhere", "field": "x", "value": {"a": 1}},
      {"hkey": f"{JOBS}:integrations:tn_{uuid4()}", "field": "wazuh", "value": {"schema_version": "1.0.0"}}])
    self.assertTrue(done["success"], done)
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]],
                     ["written", "conflict", "refused", "refused", "written"])
    self.assertEqual(self.storage.data[(JOBS, "old1")], rows[(JOBS, "old1")]["value"])
    self.assertEqual(self.storage.data[(JOBS, "new1")]["job_status"], "STOPPED")
    self.assertEqual(self.events[0], ("data_restored", {"actor": "creator", "rows": 5, "status_code": 200,
                                                        "outcomes": {"written": 2, "conflict": 1, "refused": 2}}))
    again = self.plugin.restore_redmesh_records(self.actor, saved[:1])
    self.assertEqual(again["data"]["outcomes"][0]["outcome"], "same")

  def test_restoring_a_backup_from_before_the_cleanup_never_brings_back_tenant_integrations(self):
    # RM-139: the tenancy hkey is accepted as a whole, so the retired kind is refused by its field.
    from .test_tenant_integration_records import SECRET, integration_location, plant
    plant(self.storage, self.tenant, "misp")
    plant(self.storage, "tn_" + str(uuid4()), "opencti")
    rows = self.scan()
    retired = sorted(key for key in rows if key[0] == TENANCY and json.loads(key[1])[0] == "integration")
    self.assertEqual(len(retired), 2)
    tenant = (TENANCY, json.dumps(["tenant", "deployment", self.tenant], separators=(",", ":")))
    backup = [{"hkey": hkey, "field": field, "value": rows[(hkey, field)]["value"]}
              for hkey, field in [*retired, tenant]]
    self.Plugin._maybe_retire_tenant_integration_records(self.plugin)
    tenant_row = self.storage.data.pop(tenant)
    self.events.clear()
    done = self.plugin.restore_redmesh_records(self.actor, backup)
    self.assertTrue(done["success"], done)
    self.assertEqual([item["outcome"] for item in done["data"]["outcomes"]], ["refused", "refused", "written"])
    for hkey, field in retired:
      self.assertIsNone(self.storage.data[(hkey, field)])
    self.assertEqual(self.storage.data[tenant], tenant_row)
    self.assertNotIn(SECRET, json.dumps([self.storage.data.get(integration_location(self.tenant, "misp"))]))
    # A field that is not a tenancy key at all is still the hkey rule's to judge, never a crash.
    odd = self.plugin.restore_redmesh_records(self.actor, [{"hkey": TENANCY, "field": "not json", "value": {"x": 1}}])
    self.assertEqual(odd["data"]["outcomes"][0]["outcome"], "written")


class TestAgreementKeys(unittest.TestCase):
  def test_an_engagement_row_sources_the_keys_the_agreement_pass_derives_for_it(self):
    from extensions.business.cybersec.red_mesh.attestation_v2.body import agreement_events
    from extensions.business.cybersec.red_mesh.tenancy.engagement_drafts import GENERATED_PACK_TITLE, SIGNED_PACK_TITLE
    pack = {"document_id": "d1", "kind": "agreement", "title": SIGNED_PACK_TITLE, "sha256": "a" * 64}
    generated = {"document_id": "d2", "kind": "agreement", "title": GENERATED_PACK_TITLE, "sha256": "b" * 64}
    scope = {"document_id": "d3", "kind": "other", "title": "Scope", "sha256": "c" * 64}
    steps = [{"event": "suspended", "at": "2026-12-20T01:00:00Z"}, {"event": "resumed", "at": "2026-12-20T02:00:00Z"}]
    row = {"created_at": "2026-12-20T00:00:00Z", "documents": [pack, generated, scope], "active": False,
           "revoked_at": "2026-12-21T00:00:00Z", "suspension_log": steps}
    # `attestation_facts` sets the signed pack apart and drops the generated one
    facts = {"tenantId": "t", "contracts": [], "supporting": [], "engagements": [{
      "id": "e", "at": row["created_at"], "committed_at": None, "pack": pack, "nodes": [], "node_ips": {},
      "documents": [scope], "active": False, "revoked_at": row["revoked_at"], "suspension_log": steps}]}
    self.assertEqual(sorted(data_maintenance.agreement_keys("engagement", ["t", "e"], row)),
                     sorted(event["key"] for event in agreement_events(facts)))
    self.assertEqual(data_maintenance.agreement_keys("engagement", ["t", "e"], {**row, "created_at": "2026-01-01T00:00:00Z"}), [])


class TestStoredFiles(unittest.TestCase):
  """The raw `ipfs` calls, with the binary replaced by a recorder."""

  def setUp(self):
    self.calls = []
    self.answers = {}
    patcher = patch.object(data_maintenance, "_ipfs", side_effect=self.ipfs)
    patcher.start()
    self.addCleanup(patcher.stop)

  def ipfs(self, arguments, ipfs_home, *, cwd=None, timeout=None):
    self.calls.append(list(arguments))
    if arguments[0] == "get":
      with open(f"{cwd}/file", "wb") as handle:
        handle.write(b"stored bytes")
      return ""
    return self.answers[arguments[0] if "--only-hash" not in arguments else "hash"]

  def test_read_returns_the_stored_bytes_and_name(self):
    self.answers["ls"] = f"{cid(9)} 12 abc123.bin\n"
    found = data_maintenance.read_stored_file(CONFIG, "/repo")
    self.assertEqual(found, {"cid": CONFIG, "filename": "abc123.bin",
                             "content_b64": base64.b64encode(b"stored bytes").decode(),
                             "sha256": hashlib.sha256(b"stored bytes").hexdigest(), "size_bytes": 12})
    self.assertEqual(self.calls[1], ["get", "-o", "file", "--", f"{CONFIG}/abc123.bin"])

  def test_read_refuses_bad_input_strange_listings_and_large_files(self):
    for bad in ("-o/etc/passwd", "../x", "", None, "Qmshort", CONFIG + "/x", CONFIG + "\n"):
      with self.assertRaises(data_maintenance.MaintenanceError) as raised:
        data_maintenance.read_stored_file(bad, "/repo")
      self.assertEqual(raised.exception.code, "invalid_request")
    self.assertEqual(self.calls, [])
    for listing, code in ((f"{cid(9)} 12 ../evil\n", "file_unavailable"),
                          (f"{cid(9)} 12 a.bin\n{cid(9)} 12 b.bin\n", "file_unavailable"),
                          ("", "file_unavailable"),
                          (f"{cid(9)} {51 * 1024 * 1024} a.bin\n", "file_too_large")):
      self.answers["ls"] = listing
      with self.assertRaises(data_maintenance.MaintenanceError) as raised:
        data_maintenance.read_stored_file(CONFIG, "/repo")
      self.assertEqual(raised.exception.code, code)
    self.assertNotIn("get", [call[0] for call in self.calls])

  def write(self, **changes):
    data = b"stored bytes"
    arguments = {"cid": CONFIG, "filename": "abc123.bin",
                 "content_b64": base64.b64encode(data).decode(),
                 "sha256": hashlib.sha256(data).hexdigest(), **changes}
    return data_maintenance.write_stored_file(ipfs_home="/repo", **arguments)

  def test_write_adds_the_file_only_when_the_cid_is_the_same(self):
    self.answers.update(hash=f"{cid(9)}\n{CONFIG}\n", add=f"{cid(9)}\n{CONFIG}\n")
    self.assertEqual(self.write(), {"cid": CONFIG, "outcome": "written"})
    self.assertEqual(self.calls[-1], ["add", "-q", "-w", "--", "abc123.bin"])
    self.calls.clear()
    self.answers["hash"] = f"{cid(9)}\n{cid(8)}\n"
    with self.assertRaises(data_maintenance.MaintenanceError) as raised:
      self.write()
    self.assertEqual(raised.exception.code, "cid_mismatch")
    self.assertEqual(len(self.calls), 1)

  def test_write_refuses_bad_names_bad_bytes_and_a_wrong_hash(self):
    for changes, code in (({"filename": "../a.bin"}, "invalid_request"), ({"filename": ".hidden"}, "invalid_request"),
                          ({"filename": "-rf"}, "invalid_request"), ({"filename": "a/b"}, "invalid_request"),
                          ({"cid": "--help"}, "invalid_request"), ({"content_b64": "not base64!"}, "invalid_request"),
                          ({"sha256": "0" * 64}, "hash_mismatch"), ({"sha256": None}, "invalid_request")):
      with self.assertRaises(data_maintenance.MaintenanceError) as raised:
        self.write(**changes)
      self.assertEqual(raised.exception.code, code, changes)
    self.assertEqual(self.calls, [])


class TestPinnedLocally(unittest.TestCase):
  """`ipfs pin ls` answers: pinned, definitely not pinned, or anything else (unknown)."""

  def answer(self, returncode, stdout=b"", stderr=b""):
    done = type("Done", (), {"returncode": returncode, "stdout": stdout, "stderr": stderr})()
    with patch.object(data_maintenance.subprocess, "run", return_value=done) as run:
      found = data_maintenance.pinned_locally(CONFIG, "/repo")
    return found, run

  def test_the_three_answers(self):
    found, run = self.answer(0, stdout=f"{CONFIG} recursive\n".encode())
    self.assertIs(found, True)
    self.assertEqual(run.call_args.args[0], ["ipfs", "pin", "ls", "--type=recursive", "--", CONFIG])
    self.assertEqual(run.call_args.kwargs["env"]["IPFS_PATH"], "/repo")
    self.assertIs(self.answer(1, stderr=f"Error: path '/ipfs/{CONFIG}' is not pinned".encode())[0], False)
    self.assertIsNone(self.answer(1, stderr=b"Error: no IPFS repo found")[0])
    self.assertIsNone(self.answer(0, stdout=b"")[0])
    self.assertIsNone(data_maintenance.pinned_locally("--help", "/repo"))


if __name__ == "__main__":
  unittest.main()
