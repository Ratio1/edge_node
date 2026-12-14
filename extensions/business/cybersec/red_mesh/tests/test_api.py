import ast
import inspect
import json
import sys
import struct
import time
import textwrap
import unittest
from concurrent.futures import Future
from copy import deepcopy
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.constants import JOB_ARCHIVE_VERSION, MAX_CONTINUOUS_PASSES
from extensions.business.cybersec.red_mesh.graybox.scenario_runtime import (
  build_graybox_worker_assignments,
  runtime_scenario_ids,
)
from extensions.business.cybersec.red_mesh.models import CStoreJobRunning

from .conftest import DummyOwner, MANUAL_RUN, PentestLocalWorker, color_print, mock_plugin_modules
from .test_execution_binding_models import binding_payload



def _engagement(kind="network", **ignored):
  """Engagement facts as admission loads them (RM-095). RM-128: no rules of engagement.

  Suites about launch configuration launch inside an engagement; the refusals have their own tests.
  `ignored` keeps old call sites that passed RoE flags working (the flags no longer exist).
  """
  return {
    "engagement_id": "en_00000000-0000-4000-8000-000000000003", "engagement_hash": "e" * 64,
    "contract_sha256": "c" * 64, "authorized_ports": "all", "authorized_tests": "all",
    "context": {"client_name": "Example"},
    "authorization": {"document_cid": "", "authorized_signer_name": "Ana Pop", "authorized_signer_role": "CISO",
                      "document_sha256": "a" * 64},
  }


_UNSET = object()


def _bound_context(kind="network", address="192.0.2.10", tenant_id="tn_00000000-0000-4000-8000-000000000001",
                   candidates=("node-1",), engagement=_UNSET, environment="dev"):
  """A resolved execution admission, as `_resolve_execution_admission_for_account` returns one.

  RM-084 P6 removed the unbound launch: `_admit_execution` now refuses a request with no tenant,
  engagement and engagement asset (RM-107). These suites are about launch configuration and endpoint shape rather than about
  who is admitted (which has its own suites), so they stub the admission -- with a real context,
  because the launch path derives the destination, the worker set and the stored binding from it.
  A network asset is an IPv4 literal, so the network suites launch against one. The asset is `dev`
  (RM-131), so the prod Dune floor stays out of the way unless a suite asks for it.
  """
  from extensions.business.cybersec.red_mesh.tenancy.assets import canonical_digest, normalize_target
  from extensions.business.cybersec.red_mesh.tenancy.execution import ResolvedExecutionContext
  target = normalize_target({"kind": kind, "address": address} if kind == "network"
                            else {"kind": kind, "url": address, "allowedPathPrefix": "/"})
  engagement = _engagement(kind) if engagement is _UNSET else engagement
  return ResolvedExecutionContext({
    "namespace": "deployment", "tenant_id": tenant_id,
    "engagement_id": engagement["engagement_id"], "engagement_asset_id": "ea_1",
    "engagement_hash": engagement["engagement_hash"], "asset_target": target,
    "asset_target_digest": canonical_digest(target), "actor_id": "tester",
    "actor_generation": "generation-1", "node_failure_policy": "stop",
    "selected_candidates": list(candidates),
    "engagement": engagement, "asset_environment": environment,
  })


_DEFAULT_ASSET = {"network": "192.0.2.10", "webapp": "https://example.com/app"}


def _file_authorization(plugin, *references, tenant_id="tn_00000000-0000-4000-8000-000000000001"):
  """Store permission-to-test envelopes as `upload_authorization` does: stamped with the tenant.

  RM-084 P3 made launch read the named document back and refuse one filed for any other tenant,
  so a suite that launches with a document reference has to have filed it first.
  """
  filed = {reference: {"tenant_id": tenant_id} for reference in references}
  plugin.r1fs.get_json.side_effect = lambda cid, *args, **kwargs: deepcopy(filed.get(cid))


def _stub_launch_actor(plugin, kind="network", target="192.0.2.10", engagement=_UNSET, environment="dev"):
  """A known stored platform account, admitted into a bound tenant execution.

  The admitted asset is the one the test launches against (`kind`, `target`), and its candidate
  nodes come from the real peer resolver -- the tenant subfleet stands in for the deployment's
  chainstore peers, which is what these suites configure.
  """
  from extensions.business.cybersec.red_mesh.services.launch_api import resolve_active_peers
  from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
  account = AccountView("tester", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),))

  def admit(actor, tenant_id=None, engagement_id=None, engagement_asset_id=None, selected_peers=None, **_audit):
    # Through the actor seam, as the real admission does, so a suite that swaps the account in
    # (attribution tests) is admitted as that account.
    resolved, denial = plugin._resolve_launch_actor(actor)
    if denial:
      return None, None, denial
    # As the real admission: every launch must forward the engagement it launches under.
    if engagement_id != _engagement()["engagement_id"]:
      return None, None, {"error": "engagement_required", "status_code": 400, "success": False}
    peers = getattr(plugin, "cfg_chainstore_peers", None)
    if isinstance(peers, (list, tuple)) and peers:
      candidates, error = resolve_active_peers(plugin, selected_peers)
      if error:
        return None, None, error
    else:
      candidates = ["node-1"]
    try:
      context = _bound_context(kind, target, candidates=candidates, engagement=engagement, environment=environment)
    except ValueError:
      # No asset can carry a malformed destination; the request is then launching somewhere other
      # than the saved asset, which is what the launch path has to refuse.
      context = _bound_context(kind, _DEFAULT_ASSET[kind], candidates=candidates, engagement=engagement,
                               environment=environment)
    return resolved, context, None

  plugin._resolve_launch_actor = lambda actor=None: (account, None)
  plugin._execution_service = lambda: MagicMock()
  plugin._admit_execution = admit
  return plugin

def _recording(plugin):
  """RM-313: proof needs chain recording; a node without it runs the job with proof disabled."""
  plugin.cfg_attestation = {"CHAIN_ID": 31337, "RECORD_LOG_ADDRESS": "0x" + "11" * 20, "PRIVATE_KEY": "0x" + "22" * 32}
  return plugin


class TestPhase1ConfigCID(unittest.TestCase):
  """Phase 1: Job Config CID — extract static config from CStore to R1FS."""

  def test_bound_compatibility_launch_rejects_opposite_target_fields(self):
    from .test_tenant_execution_effects import context
    from extensions.business.cybersec.red_mesh.services.launch_api import launch_test
    for scan_type, saved, alias in (
      ("network", {"kind": "network", "address": "192.0.2.1"}, {"target_url": "https://foreign.example"}),
      ("webapp", {"kind": "webapp", "url": "https://target.example/app", "allowedPathPrefix": "/app"},
       {"target": "foreign.example"}),
    ):
      with self.subTest(scan_type=scan_type):
        owner = self._build_mock_plugin()
        self._bind_launch_helpers(owner)
        result = launch_test(owner, execution_context=context(saved), scan_type=scan_type,
                            start_port=1, end_port=4, authorized=True, **alias)
        self.assertEqual(result.get("error"), "validation_error")
        self.assertEqual(result.get("detail"), "Execution target mismatch")
        owner.r1fs.add_json.assert_not_called()
        owner.chainstore_hset.assert_not_called()

  def test_config_cid_roundtrip(self):
    """JobConfig.from_dict(config.to_dict()) preserves all fields."""
    from extensions.business.cybersec.red_mesh.models import JobConfig

    original = JobConfig(
      target="example.com",
      start_port=1,
      end_port=1024,
      exceptions=[22, 80],
      distribution_strategy="SLICE",
      port_order="SHUFFLE",
      nr_local_workers=4,
      enabled_features=["http_headers", "sql_injection"],
      excluded_features=["brute_force"],
      run_mode="SINGLEPASS",
      scan_min_delay=0.1,
      scan_max_delay=0.5,
      ics_safe_mode=True,
      redact_credentials=False,
      scanner_identity="test-scanner",
      scanner_user_agent="RedMesh/1.0",
      task_name="Test Scan",
      task_description="A test scan",
      monitor_interval=300,
      selected_peers=["peer1", "peer2"],
      created_by_name="tester",
      created_by_id="user-123",
      authorized=True,
    )
    d = original.to_dict()
    restored = JobConfig.from_dict(d)
    self.assertEqual(original, restored)

  def test_config_to_dict_has_required_fields(self):
    """to_dict() includes target, start_port, end_port, run_mode."""
    from extensions.business.cybersec.red_mesh.models import JobConfig

    config = JobConfig(
      target="10.0.0.1",
      start_port=1,
      end_port=65535,
      exceptions=[],
      distribution_strategy="SLICE",
      port_order="SEQUENTIAL",
      nr_local_workers=2,
      enabled_features=[],
      excluded_features=[],
      run_mode="CONTINUOUS_MONITORING",
    )
    d = config.to_dict()
    self.assertEqual(d["target"], "10.0.0.1")
    self.assertEqual(d["start_port"], 1)
    self.assertEqual(d["end_port"], 65535)
    self.assertEqual(d["run_mode"], "CONTINUOUS_MONITORING")

  def test_config_strip_none(self):
    """_strip_none removes None values from serialized config."""
    from extensions.business.cybersec.red_mesh.models import JobConfig

    config = JobConfig(
      target="example.com",
      start_port=1,
      end_port=100,
      exceptions=[],
      distribution_strategy="SLICE",
      port_order="SEQUENTIAL",
      nr_local_workers=2,
      enabled_features=[],
      excluded_features=[],
      run_mode="SINGLEPASS",
      selected_peers=None,
    )
    d = config.to_dict()
    self.assertNotIn("selected_peers", d)

  def test_worker_report_meta_optional_finding_evidence_roundtrip(self):
    from extensions.business.cybersec.red_mesh.models import WorkerReportMeta

    legacy = WorkerReportMeta.from_dict({
      "report_cid": "cid-legacy", "start_port": 1, "end_port": 10,
    })
    self.assertIsNone(legacy.finding_counts)
    self.assertIsNone(legacy.finding_signatures)
    self.assertNotIn("finding_counts", legacy.to_dict())
    self.assertNotIn("finding_signatures", legacy.to_dict())

    current = WorkerReportMeta(
      report_cid="cid-current", start_port=1, end_port=10, nr_findings=2,
      finding_counts={"HIGH": 2}, finding_signatures=["type-a"],
    )
    restored = WorkerReportMeta.from_dict(current.to_dict())
    self.assertEqual(restored.finding_counts, {"HIGH": 2})
    self.assertEqual(restored.finding_signatures, ["type-a"])

  @classmethod
  def _mock_plugin_modules(cls):
    mock_plugin_modules()

  @classmethod
  def _build_mock_plugin(cls, job_id="test-job", time_val=1000000.0, r1fs_cid="QmFakeConfigCID"):
    """Build a mock plugin instance for launch_test testing."""
    plugin = MagicMock()
    plugin.ee_addr = "node-1"
    plugin.ee_id = "node-alias-1"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_redmesh_secret_store_key = "unit-test-redmesh-secret-key"
    plugin.cfg_port_order = "SEQUENTIAL"
    plugin.cfg_excluded_features = []
    plugin.cfg_distribution_strategy = "SLICE"
    plugin.cfg_run_mode = "SINGLEPASS"
    plugin.cfg_monitor_interval = 60
    plugin.cfg_scanner_identity = ""
    plugin.cfg_scanner_user_agent = ""
    plugin.cfg_roe_enforcement_rolled_out = False
    plugin.cfg_nr_local_workers = 2
    plugin.cfg_scan_target_allowlist = []
    plugin.cfg_network_concurrency_warning_threshold = 16
    plugin.cfg_graybox_budgets = {
      "AUTH_ATTEMPTS": 10,
      "ROUTE_DISCOVERY": 100,
      "STATEFUL_ACTIONS": 1,
    }
    plugin.cfg_llm_agent = {"ENABLED": False}
    plugin.cfg_ics_safe_mode = False
    plugin.cfg_scan_min_rnd_delay = 0
    plugin.cfg_scan_max_rnd_delay = 0
    plugin.uuid.return_value = job_id
    plugin.time.return_value = time_val
    plugin.json_dumps.return_value = "{}"
    plugin.r1fs = MagicMock()
    plugin.r1fs.add_json.return_value = r1fs_cid
    plugin.chainstore_hset = MagicMock()
    plugin.chainstore_hgetall.return_value = {}
    plugin.chainstore_peers = ["node-1"]
    plugin.cfg_chainstore_peers = ["node-1"]
    plugin._redact_job_config = staticmethod(lambda d: d)
    plugin._validate_feature_catalog = MagicMock()
    _stub_launch_actor(plugin)
    return plugin

  @classmethod
  def _bind_launch_helpers(cls, plugin):
    """Bind real launch helper methods onto a MagicMock plugin host."""
    cls._mock_plugin_modules()
    _stub_launch_actor(plugin)
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin._coerce_scan_type = lambda scan_type=None: PentesterApi01Plugin._coerce_scan_type(plugin, scan_type)
    plugin._validation_error = lambda message: PentesterApi01Plugin._validation_error(plugin, message)
    plugin._parse_exceptions = lambda exceptions: PentesterApi01Plugin._parse_exceptions(plugin, exceptions)
    plugin._get_supported_features = lambda scan_type=None, categs=False: PentesterApi01Plugin._get_supported_features(
      plugin, scan_type=scan_type, categs=categs
    )
    plugin._get_all_features = lambda categs=False, scan_type=None: PentesterApi01Plugin._get_all_features(
      plugin, categs=categs, scan_type=scan_type
    )
    plugin._get_feature_catalog = lambda scan_type=None: PentesterApi01Plugin._get_feature_catalog(plugin, scan_type)
    plugin._resolve_enabled_features = lambda excluded, scan_type="network": (
      PentesterApi01Plugin._resolve_enabled_features(plugin, excluded, scan_type=scan_type)
    )
    plugin._resolve_active_peers = lambda selected: PentesterApi01Plugin._resolve_active_peers(plugin, selected)
    plugin._normalize_common_launch_options = lambda **kwargs: PentesterApi01Plugin._normalize_common_launch_options(
      plugin, **kwargs
    )
    plugin._build_network_workers = lambda active_peers, start_port, end_port, distribution_strategy: (
      PentesterApi01Plugin._build_network_workers(plugin, active_peers, start_port, end_port, distribution_strategy)
    )
    plugin._build_webapp_workers = lambda active_peers, target_port: (
      PentesterApi01Plugin._build_webapp_workers(plugin, active_peers, target_port)
    )
    plugin.launch_network_scan = lambda **kwargs: PentesterApi01Plugin.launch_network_scan(plugin, **kwargs)
    plugin.launch_webapp_scan = lambda **kwargs: PentesterApi01Plugin.launch_webapp_scan(plugin, **kwargs)
    return plugin

  @classmethod
  def _extract_job_specs(cls, plugin, job_id):
    """Extract the job_specs dict from chainstore_hset calls."""
    for call in plugin.chainstore_hset.call_args_list:
      kwargs = call[1] if call[1] else {}
      if kwargs.get("key") == job_id:
        return kwargs["value"]
    return None

  @classmethod
  def _latest_job_config(cls, plugin):
    """Return the last R1FS JSON payload that looks like a JobConfig."""
    for call in reversed(plugin.r1fs.add_json.call_args_list):
      payload = call[0][0]
      if isinstance(payload, dict) and "target" in payload and "start_port" in payload:
        return payload
    return None

  def _launch(self, plugin, engagement=_UNSET, **kwargs):
    """Call launch_test with mocked base modules."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    self._bind_launch_helpers(plugin)
    defaults = dict(target="192.0.2.10", start_port=1, end_port=1024, exceptions="", authorized=True,
                    engagement_id=_engagement()["engagement_id"])
    defaults.update(kwargs)
    kind = "webapp" if defaults.get("scan_type") == "webapp" else "network"
    _stub_launch_actor(plugin, kind, defaults.get("target_url") if kind == "webapp" else defaults.get("target"),
                       engagement=engagement)
    return PentesterApi01Plugin.launch_test(plugin, **defaults)

  def _launch_network(self, plugin, engagement=_UNSET, environment="dev", **kwargs):
    """Call launch_network_scan with mocked base modules."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    self._bind_launch_helpers(plugin)
    defaults = dict(target="192.0.2.10", start_port=1, end_port=1024, exceptions="", authorized=True,
                    engagement_id=_engagement()["engagement_id"])
    defaults.update(kwargs)
    _stub_launch_actor(plugin, "network", defaults.get("target"), engagement=engagement, environment=environment)
    return PentesterApi01Plugin.launch_network_scan(plugin, **defaults)

  def _launch_webapp(self, plugin, engagement=_UNSET, environment="dev", **kwargs):
    """Call launch_webapp_scan with mocked base modules."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    self._bind_launch_helpers(plugin)
    defaults = dict(
      target_url="https://example.com/app",
      official_username="admin",
      official_password="secret",
      regular_username="user",
      regular_password="pass",
      authorized=True,
      engagement_id=_engagement("webapp")["engagement_id"],
    )
    defaults.update(kwargs)
    _stub_launch_actor(plugin, "webapp", defaults.get("target_url"), engagement=engagement,
                       environment=environment)
    return PentesterApi01Plugin.launch_webapp_scan(plugin, **defaults)

  def test_launch_records_the_backend_release_that_ran_the_scan(self):
    """A report has to say which release produced it; "1.0.0" in the export is
    the finding schema version, not the scanner's."""
    plugin = self._build_mock_plugin(job_id="test-job-1", r1fs_cid="QmFakeConfigCID123")
    self._launch(plugin)
    from extensions.business.cybersec.red_mesh.models import JobConfig
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["redmesh_release"], {"backend": "0.14.3"})
    restored = JobConfig.from_dict(config_dict).to_dict()
    self.assertEqual(restored["redmesh_release"], {"backend": "0.14.3"})

  def test_launch_records_the_console_and_report_pipeline_it_was_sent(self):
    """RM-103 item 12: the release names all three deployables. Only the
    console knows its own and its report pipeline's version, so it sends them;
    every launch path must carry them into the JobConfig."""
    from extensions.business.cybersec.red_mesh.constants import REDMESH_BACKEND_VERSION
    versions = dict(console_version="1.33.0", report_pipeline_version="1.2.0")
    expected = {"backend": REDMESH_BACKEND_VERSION, "console": "1.33.0", "report_pipeline": "1.2.0"}
    for path, launch in (
      ("launch_test network", lambda p: self._launch(p, **versions)),
      ("launch_test webapp", lambda p: self._launch(
        p, scan_type="webapp", target="", target_url="https://example.com/app",
        official_username="admin", official_password="secret",
        regular_username="user", regular_password="pass", **versions)),
      ("launch_network_scan", lambda p: self._launch_network(p, **versions)),
      ("launch_webapp_scan", lambda p: self._launch_webapp(p, **versions)),
    ):
      with self.subTest(path=path):
        plugin = self._build_mock_plugin(job_id="release-job", r1fs_cid="QmFakeConfigCID123")
        result = launch(plugin)
        self.assertNotIn("error", result)
        self.assertEqual(self._latest_job_config(plugin)["redmesh_release"], expected)

  def test_a_malformed_console_version_refuses_the_launch(self):
    for bad in ("1.33.0; rm -rf", "x" * 40, 133, " 1.0"):
      with self.subTest(value=bad):
        plugin = self._build_mock_plugin(job_id="release-bad", r1fs_cid="QmFakeConfigCID123")
        result = self._launch(plugin, console_version=bad)
        self.assertIn("error", result)
        plugin.r1fs.add_json.assert_not_called()

  def test_a_launch_records_no_port_scope_or_authorization_update(self):
    # RM-128: network scans have no engagement port bound; nothing records authorized_ports.
    plugin = self._build_mock_plugin(job_id="scope-1")
    result = self._launch_network(plugin, end_port=1024)
    self.assertNotIn("error", result)
    config = self._latest_job_config(plugin)
    self.assertNotIn("authorized_ports", config)
    self.assertNotIn("authorization_update", config)

  def test_comparison_mode_launches_without_a_port_bound(self):
    plugin = self._build_mock_plugin(job_id="scope-3")
    result = self._launch_network(plugin, end_port=100, comparison_mode=True)
    self.assertNotIn("error", result)

  def test_a_wide_range_launches_without_an_update(self):
    plugin = self._build_mock_plugin(job_id="scope-7")
    result = self._launch_network(plugin, end_port=65535, comparison_mode=True)
    self.assertNotIn("error", result)
    self.assertNotIn("authorized_ports", self._latest_job_config(plugin))

  # -- RM-095: the engagement gate. Refusals come before anything is stored. --

  def _refused(self, plugin, result, error, **fields):
    self.assertEqual((result.get("error"), result.get("status_code")), (error, 400), result)
    for key, value in fields.items():
      self.assertEqual(result[key], value)
    plugin.r1fs.add_json.assert_not_called()

  def test_the_launch_gate_refuses_a_context_without_an_engagement(self):
    # RM-107: a resolved context always carries its engagement; the gate stays as defense in depth.
    from types import SimpleNamespace
    from extensions.business.cybersec.red_mesh.services.launch_api import require_engagement
    facts, error = require_engagement(SimpleNamespace(to_dict=lambda: {"tenant_id": "tn_x"}))
    self.assertIsNone(facts)
    self.assertEqual((error["error"], error["status_code"]), ("engagement_required", 400))

  def test_engagement_id_is_forwarded_by_every_scan_endpoint(self):
    # Each endpoint passes its engagement_id to admission, and a missing one is refused there.
    launches = (("network", self._launch_network, {}), ("webapp", self._launch_webapp, {}),
                ("launch_test network", self._launch, {}),
                ("launch_test webapp", self._launch, {"scan_type": "webapp", "target": "",
                                                      "target_url": "https://example.com/app",
                                                      "regular_username": "user", "regular_password": "pass"}))
    for name, launch, extra in launches:
      for engagement_id in (None, "", "en_00000000-0000-4000-8000-000000000009"):
        with self.subTest(name, engagement_id=engagement_id):
          plugin = self._build_mock_plugin(job_id="engagement-forwarded")
          self._refused(plugin, launch(plugin, engagement_id=engagement_id, **extra), "engagement_required")
      with self.subTest(name, engagement_id="forwarded"):
        plugin = self._build_mock_plugin(job_id="engagement-forwarded-ok")
        self.assertNotIn("error", launch(plugin, **extra))

  def test_an_engagement_launch_runs_every_feature_of_the_kind(self):
    # RM-125: an engagement picks no tests, so nothing is excluded and no test list is snapshotted.
    for kind, launch in (("network", self._launch_network), ("webapp", self._launch_webapp)):
      with self.subTest(kind):
        plugin = self._build_mock_plugin(job_id="engagement-all-tests")
        self.assertNotIn("error", launch(plugin))
        config = self._latest_job_config(plugin)
        self.assertEqual(config["excluded_features"], [])
        self.assertNotIn("authorized_tests", config)

  def test_an_engagement_admits_single_pass_and_continuous_launches(self):
    # RM-125: both run modes are always allowed (an empty run mode is continuous).
    for launch in (self._launch_network, self._launch_webapp):
      for run_mode, expected in (("SINGLEPASS", "SINGLEPASS"), ("CONTINUOUS_MONITORING", "CONTINUOUS_MONITORING"),
                                 ("", "CONTINUOUS_MONITORING")):
        with self.subTest(launch=launch.__name__, run_mode=run_mode):
          plugin = self._build_mock_plugin(job_id="engagement-run-modes")
          self.assertNotIn("error", launch(plugin, run_mode=run_mode))
          self.assertEqual(self._latest_job_config(plugin)["run_mode"], expected)

  def test_a_port_outside_1_to_65535_is_refused(self):
    # I-117: both bounds are checked before anything is stored.
    for start, end in ((0, 100), (1, 65536), (-5, 10), (70000, 80000)):
      with self.subTest(start=start, end=end):
        plugin = self._build_mock_plugin(job_id="port-range")
        result = self._launch_network(plugin, start_port=start, end_port=end)
        self.assertEqual(result["error"], "validation_error", result)
        plugin.r1fs.add_json.assert_not_called()

  def _scoped(self, **scope):
    return {**_engagement(), **scope}

  def test_a_launch_outside_the_authorized_ports_is_refused_by_range_and_audited(self):
    # RM-251: the range minus the exceptions must lie inside the ranges; a restriction of "all" refuses nothing.
    engagement = self._scoped(authorized_ports=[[1, 1024]])
    plugin = self._build_mock_plugin(job_id="scope-ports")
    self.assertNotIn("error", self._launch_network(plugin, engagement=engagement, end_port=1024))
    plugin = self._build_mock_plugin(job_id="scope-ports")
    result = self._launch_network(plugin, engagement=engagement, end_port=2000, exceptions=[1500])
    self._refused(plugin, result, "scope_exceeded", ports=[[1025, 1499], [1501, 2000]], tests=[])
    self.assertIn("1025-1499", result["detail"])
    self.assertEqual(plugin._log_audit_event.call_args.args[0], "launch_refused")
    audited = plugin._log_audit_event.call_args.args[1]
    self.assertEqual((audited["reason"], audited["ports"], audited["tests"]),
                     ("scope_exceeded", [[1025, 1499], [1501, 2000]], []))
    # An exception inside the gap narrows the launch back into the scope.
    plugin = self._build_mock_plugin(job_id="scope-ports")
    self.assertNotIn("error", self._launch_network(
      plugin, engagement=self._scoped(authorized_ports=[[1, 1024], [2000, 2000]]), end_port=2000,
      exceptions=list(range(1025, 2000))))

  def test_the_comparison_tier_outside_the_authorized_ports_is_refused(self):
    engagement = self._scoped(authorized_ports=[[1, 100]])
    plugin = self._build_mock_plugin(job_id="scope-tier")
    self.assertNotIn("error", self._launch_network(plugin, engagement=engagement, end_port=100))
    plugin = self._build_mock_plugin(job_id="scope-tier")
    result = self._launch_network(plugin, engagement=engagement, end_port=100, comparison_mode=True)
    self.assertEqual(result["error"], "scope_exceeded", result)
    self.assertIn([443, 443], result["ports"])
    plugin.r1fs.add_json.assert_not_called()

  def test_exceptions_narrow_the_comparison_tier_too(self):
    from extensions.business.cybersec.red_mesh.constants import COMMON_PORTS
    engagement = self._scoped(authorized_ports=[[1, 100]])
    plugin = self._build_mock_plugin(job_id="scope-tier-exc")
    result = self._launch_network(plugin, engagement=engagement, end_port=100, comparison_mode=True,
                                  exceptions=[port for port in COMMON_PORTS if port > 100])
    self.assertNotIn("error", result, result)

  def test_a_kind_with_no_authorized_test_is_refused_even_when_nothing_is_enabled(self):
    from extensions.business.cybersec.red_mesh.tenancy.engagements import feature_ids_for_kind
    for kind, launch, other in (("network", self._launch_network, "graybox_injection"), ("webapp", self._launch_webapp, "web_discovery")):
      with self.subTest(kind):
        plugin = self._build_mock_plugin(job_id="scope-empty-kind")
        features = self._get_features(plugin, kind)
        result = launch(plugin, engagement=self._scoped(authorized_tests=[other]), excluded_features=features)
        self._refused(plugin, result, "scope_exceeded")
        self.assertEqual(result["tests"], sorted(feature_ids_for_kind(kind))[:20])

  def _get_features(self, plugin, kind):
    self._bind_launch_helpers(plugin)  # mocks the base modules before the plugin is imported
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin._get_all_features(plugin, scan_type=kind)

  def test_the_enabled_tests_must_be_inside_the_authorized_tests_and_an_exclusion_narrows(self):
    from extensions.business.cybersec.red_mesh.constants import FEATURE_CATALOG
    methods = {item["id"]: item["methods"] for item in FEATURE_CATALOG}
    scoped = self._scoped(authorized_tests=["service_info_common"])
    plugin = self._build_mock_plugin(job_id="scope-tests")
    result = self._launch_network(plugin, engagement=scoped)
    self._refused(plugin, result, "scope_exceeded", ports=[])
    self.assertIn("web_discovery", result["tests"])
    self.assertNotIn("service_info_common", result["tests"])
    # Excluding every method of the other items launches inside the scope.
    outside = [method for item, found in methods.items() if item != "service_info_common" for method in found]
    plugin = self._build_mock_plugin(job_id="scope-tests")
    self.assertNotIn("error", self._launch_network(plugin, engagement=scoped, excluded_features=outside))
    self.assertEqual(self._latest_job_config(plugin)["engagement_authorized_tests"], ["service_info_common"])

  def test_a_webapp_asset_limited_to_some_graybox_families_is_held_to_them(self):
    # RM-277: a webapp test is a graybox probe family (the probe method without the leading underscore).
    from extensions.business.cybersec.red_mesh.tenancy.engagements import feature_ids_for_kind
    families = ["graybox_access_control", "graybox_weak_auth"]
    scoped = self._scoped(authorized_tests=families)
    plugin = self._build_mock_plugin(job_id="scope-families")
    result = self._launch_webapp(plugin, engagement=scoped)
    self._refused(plugin, result, "scope_exceeded", ports=[])
    self.assertEqual(result["tests"], sorted(set(feature_ids_for_kind("webapp")) - set(families))[:20])
    plugin = self._build_mock_plugin(job_id="scope-families")
    outside = [method for method in self._get_features(plugin, "webapp") if method.lstrip("_") not in families]
    self.assertNotIn("error", self._launch_webapp(plugin, engagement=scoped, excluded_features=outside))
    self.assertEqual(self._latest_job_config(plugin)["engagement_authorized_tests"], families)

  def test_a_comparison_bundle_forced_on_is_held_to_the_authorized_tests(self):
    # The bundle re-enables `web_discovery` methods the request excluded, so the check follows it.
    plugin = self._build_mock_plugin(job_id="scope-bundle")
    self._mock_plugin_modules()  # before the plugin is imported
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    original = PentesterApi01Plugin._get_supported_features
    # The webapp worker supports one bundle method, as a deployment that registers it would.
    widened = lambda host, scan_type=None, categs=False: (
      [*original(host, scan_type=scan_type), "_web_test_common"] if str(scan_type) == "webapp" else original(
        host, scan_type=scan_type, categs=categs))
    from extensions.business.cybersec.red_mesh.tenancy.engagements import feature_ids_for_kind
    scoped = self._scoped(authorized_tests=sorted(feature_ids_for_kind("webapp")))
    with patch.object(PentesterApi01Plugin, "_get_supported_features", widened):
      result = self._launch_webapp(plugin, engagement=scoped, comparison_mode=True,
                                   excluded_features=["_web_test_common"])
    self._refused(plugin, result, "scope_exceeded", tests=["web_discovery"])

  def test_the_job_config_snapshots_the_authorized_scope(self):
    plugin = self._build_mock_plugin(job_id="scope-snapshot")
    result = self._launch_network(plugin, engagement=self._scoped(authorized_ports=[[1, 1024]]), end_port=100,
                                  excluded_features=[m for item in __import__(
                                    "extensions.business.cybersec.red_mesh.constants", fromlist=["x"]).FEATURE_CATALOG
                                                     for m in item["methods"]])
    self.assertNotIn("error", result, result)
    config = self._latest_job_config(plugin)
    self.assertEqual((config["engagement_authorized_ports"], config["engagement_authorized_tests"]),
                     ([[1, 1024]], "all"))

  def test_until_rollout_an_auth_only_or_roe_strict_launch_is_refused_and_audited_with_no_job_persisted(self):
    # RM-281 launcher refusal, kept by RM-164 behind `ROE_ENFORCEMENT_ROLLED_OUT` (False here; RM-300: default True): an old worker in
    # a mixed-version network would run the job lax. Before `persist_job_config_with_secrets`.
    for name, launch in (("network", self._launch_network), ("webapp", self._launch_webapp)):
      for engagement, profile in ((self._scoped(credential_attempts="auth_only"), None), (self._scoped(), "roe_strict"),
                                  (self._scoped(credential_attempts="bogus"), None)):
        with self.subTest(name, profile=profile):
          plugin = self._build_mock_plugin(job_id="roe-guard")
          self._refused(plugin, launch(plugin, engagement=engagement, safety_profile=profile),
                        "roe_enforcement_unavailable")
          plugin.chainstore_hset.assert_not_called()
          self.assertEqual(self._audited_reason(plugin), "roe_enforcement_unavailable")
    plugin = self._build_mock_plugin(job_id="lax")
    self.assertNotIn("error", self._launch_network(plugin, engagement=self._scoped()))  # a lax launch: as today

  def test_a_launch_on_an_auth_only_asset_runs_and_snapshots_the_asset_value(self):
    # With the rollout flag on, the workers enforce the key.
    for name, launch in (("network", self._launch_network), ("webapp", self._launch_webapp)):
      with self.subTest(name):
        plugin = self._build_mock_plugin(job_id="roe-enforced")
        plugin.cfg_roe_enforcement_rolled_out = True
        self.assertNotIn("error", launch(plugin, engagement=self._scoped(credential_attempts="auth_only")))
        config = self._latest_job_config(plugin)
        self.assertEqual((config["engagement_credential_attempts"], config.get("safety_profile")), ("auth_only", None))

  def test_a_roe_strict_launch_snapshots_the_effective_value_stateful_off_and_an_identifying_user_agent(self):
    # RM-164: the launcher writes `auth_only` (so an RM-281 Phase 1 worker aborts the job too), whatever the asset says.
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    for name, launch in (("network", self._launch_network), ("webapp", self._launch_webapp)):
      with self.subTest(name):
        plugin = self._build_mock_plugin(job_id="roe-strict")
        plugin.cfg_roe_enforcement_rolled_out = True
        result = launch(plugin, engagement=self._scoped(), safety_profile="roe_strict")
        self.assertNotIn("error", result, result)
        config = self._latest_job_config(plugin)
        self.assertEqual((config["safety_profile"], config["engagement_credential_attempts"]), ("roe_strict", "auth_only"))
        self.assertIs(config.get("allow_stateful_probes", False), False)
        self.assertRegex(config["scanner_user_agent"], r"^RedMesh/\S+ \(job \S+\)$")
        self.assertEqual(JobConfig.from_dict(config).safety_profile, "roe_strict")
    plugin = self._build_mock_plugin(job_id="roe-bogus")
    self.assertEqual(self._launch_network(plugin, engagement=self._scoped(), safety_profile="lax")["error"],
                     "validation_error")
    with self.assertRaises(ValueError):  # a node that does not know a profile does not run it lax
      JobConfig.from_dict({**config, "safety_profile": "lax"})

  def test_the_job_config_snapshots_the_credential_attempts_beside_the_scope_and_it_survives_from_dict(self):
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    for engagement, expected in ((self._scoped(), "allowed"), (self._scoped(credential_attempts="allowed"), "allowed")):
      plugin = self._build_mock_plugin(job_id="roe-snapshot")
      self.assertNotIn("error", self._launch_network(plugin, engagement=engagement))
      config = self._latest_job_config(plugin)
      self.assertEqual(config["engagement_credential_attempts"], expected)
      self.assertEqual(JobConfig.from_dict(config).engagement_credential_attempts, expected)
    self.assertEqual(JobConfig.from_dict({**config, "engagement_credential_attempts": "auth_only"}).to_dict()[
      "engagement_credential_attempts"], "auth_only")

  def test_the_job_config_snapshots_allow_unauthenticated_and_it_survives_from_dict(self):
    # RM-281 Phase 2: false for an engagement without the key, true when the targeted asset holds it.
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    for engagement, expected in ((self._scoped(), False), (self._scoped(allow_unauthenticated=True), True)):
      plugin = self._build_mock_plugin(job_id="unauth-snapshot")
      self.assertNotIn("error", self._launch_network(plugin, engagement=engagement))
      config = self._latest_job_config(plugin)
      self.assertIs(config["engagement_allow_unauthenticated"], expected)
      self.assertIs(JobConfig.from_dict(config).engagement_allow_unauthenticated, expected)
    # An archive from before the key reads false.
    old = {key: value for key, value in config.items() if key != "engagement_allow_unauthenticated"}
    self.assertIs(JobConfig.from_dict(old).engagement_allow_unauthenticated, False)
    # Only a real true widens a scan: a truthy non-bool reads false.
    for value in ("false", "true", 1, {}):
      self.assertIs(JobConfig.from_dict(dict(config, engagement_allow_unauthenticated=value)).engagement_allow_unauthenticated, False)

  # RM-273 Phase 3a: `auth_mode`.
  def _anonymous_launch(self, gate=True, roe=True, allow=True, **kwargs):
    """A webapp launch with `auth_mode none` and no credentials; `gate` patches the activation constant, `roe` keeps
    the `auth_only` launcher refusal (effective under `none`) on, as `ROE_ENFORCEMENT_ROLLED_OUT` False does."""
    from extensions.business.cybersec.red_mesh.services import launch_api
    plugin = self._build_mock_plugin(job_id="anon")
    plugin.cfg_roe_enforcement_rolled_out = not roe
    kwargs = {"official_username": "", "official_password": "", "regular_username": "", "regular_password": "",
              "auth_mode": "none", **kwargs}
    with patch.object(launch_api, "ANONYMOUS_MODE_ENABLED", gate):
      result = self._launch_webapp(plugin, engagement=self._scoped(allow_unauthenticated=True) if allow else self._scoped(),
                                   **kwargs)
    return plugin, result

  def _audited_reason(self, plugin):
    self.assertEqual(plugin._log_audit_event.call_args.args[0], "launch_refused")
    return plugin._log_audit_event.call_args.args[1]["reason"]

  def test_a_none_launch_is_refused_while_the_activation_gate_is_off_before_anything_else_is_checked(self):
    # The constant ships True (RM-276 lab step 7); off, credentials, a missing asset key and a bad target are all behind it.
    from extensions.business.cybersec.red_mesh.services import launch_api
    self.assertIs(launch_api.ANONYMOUS_MODE_ENABLED, True)
    for kwargs in ({}, {"allow": False}, {"regular_username": "u", "regular_password": "p"}, {"target_url": "ftp://x"}):
      with self.subTest(kwargs):
        plugin, result = self._anonymous_launch(gate=False, **kwargs)
        self._refused(plugin, result, "anonymous_mode_unavailable")
        self.assertEqual(self._audited_reason(plugin), "anonymous_mode_unavailable")

  def test_a_none_launch_needs_an_engagement_asset_that_allows_it_and_no_app_credentials(self):
    plugin, result = self._anonymous_launch(allow=False)
    self._refused(plugin, result, "anonymous_not_allowed")
    self.assertEqual(self._audited_reason(plugin), "anonymous_not_allowed")
    for name, value in (("official_username", "a"), ("official_password", "a"), ("regular_username", "a"),
                        ("regular_password", "a"), ("bearer_token", "a"), ("api_key", "a"),
                        ("bearer_refresh_token", "a"), ("regular_bearer_token", "a"), ("regular_api_key", "a"),
                        ("regular_bearer_refresh_token", "a"), ("weak_candidates", ["a"]),
                        ("target_config_secrets", {"ref": "a"}),
                        ("target_config", {"misconfig": {"jwt_endpoints": {"username": "a"}}}),
                        ("target_config", {"misconfig": {"jwt_endpoints": {"password": "a"}}}),
                        ("target_config", {"api_security": {"token_endpoints": {"token_request_body": {"k": "v"}}}})):
      with self.subTest(name, value=value):
        plugin, result = self._anonymous_launch(**{name: value})
        self._refused(plugin, result, "anonymous_credentials_refused")
        self.assertEqual(self._audited_reason(plugin), "anonymous_credentials_refused")

  def test_a_non_tenant_none_launch_is_refused_and_audited(self):
    # No execution context (so no engagement): `anonymous_not_allowed` behind the gate, audited with empty selectors.
    from extensions.business.cybersec.red_mesh.services import launch_api
    for gate, reason in ((False, "anonymous_mode_unavailable"), (True, "anonymous_not_allowed")):
      plugin = self._build_mock_plugin(job_id="anon-none-ctx")
      with patch.object(launch_api, "ANONYMOUS_MODE_ENABLED", gate):
        for target in ("https://example.com/app", ""):   # refused before the target is checked
          result = launch_api.launch_webapp_scan(plugin, execution_context=None, target_url=target,
                                                 authorized=True, auth_mode="none")
          self.assertEqual((result["error"], result["status_code"]), (reason, 400))
          self.assertEqual(self._audited_reason(plugin), reason)
      plugin.r1fs.add_json.assert_not_called()

  def test_a_none_launch_does_not_need_the_unverified_auth_confirmation(self):
    # `auth_type` and its descriptor are ignored under none, so `allow_unverified_auth` adds no unsafe confirmation.
    target_config = {"api_security": {"auth": {"auth_type": "bearer", "allow_unverified_auth": True}}}
    plugin, result = self._anonymous_launch(roe=False, target_config=target_config)
    self.assertNotIn("error", result, result)
    plugin = self._build_mock_plugin(job_id="anon-required")
    result = self._launch_webapp(plugin, regular_bearer_token="t", regular_username="", regular_password="",
                                 target_config=target_config)
    self.assertIn("confirmation", result["detail"])

  def test_a_none_launch_is_refused_roe_enforcement_unavailable_until_the_rollout_flag_is_on(self):
    plugin, result = self._anonymous_launch()
    self._refused(plugin, result, "roe_enforcement_unavailable")
    self.assertEqual(self._audited_reason(plugin), "roe_enforcement_unavailable")

  def test_rm300_the_rollout_flag_defaults_to_true_and_an_unmarked_asset_still_refuses_a_none_launch(self):
    # RM-300: the node config default flips (a node that sets False is the test above); an asset stored without
    # `allow_unauthenticated` (every pre-release row) still refuses, with the RoE refusal off.
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import _CONFIG
    self.assertIs(_CONFIG["ROE_ENFORCEMENT_ROLLED_OUT"], True)
    plugin, result = self._anonymous_launch(roe=False, allow=False)
    self._refused(plugin, result, "anonymous_not_allowed")
    self.assertEqual(self._audited_reason(plugin), "anonymous_not_allowed")

  def test_a_roe_strict_launch_with_no_engagement_snapshots_auth_only(self):
    # A launch with no execution context fails the binding check today; the snapshot rule still must not depend on it.
    from extensions.business.cybersec.red_mesh.services import launch_api
    self._mock_plugin_modules()
    for rolled_out in (False, True):
      plugin = self._build_mock_plugin(job_id="roe-no-engagement")
      self._bind_launch_helpers(plugin)
      plugin.cfg_roe_enforcement_rolled_out = rolled_out
      with patch.object(launch_api, "validate_effective_config"):
        result = launch_api.launch_network_scan(plugin, execution_context=None, target="192.0.2.10", start_port=1,
                                                end_port=10, authorized=True, safety_profile="roe_strict")
      if not rolled_out:
        self._refused(plugin, result, "roe_enforcement_unavailable")
        continue
      self.assertNotIn("error", result, result)
      self.assertEqual(self._latest_job_config(plugin)["engagement_credential_attempts"], "auth_only")

  def test_a_none_launch_ignores_auth_type_allows_gateway_secrets_and_snapshots_auth_mode(self):
    # With the RoE refusal off: no credential-required block, `auth_type` bearer with no token is fine.
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    plugin, result = self._anonymous_launch(
      roe=False, gateway_api_key="GW", target_config={"api_security": {
        "auth": {"auth_type": "bearer"},
        "gateway_auth": {"auth_type": "api_key", "api_key_location": "header", "api_key_header_name": "X-Gw"}}})
    self.assertNotIn("error", result, result)
    config = self._latest_job_config(plugin)
    self.assertEqual(config["auth_mode"], "none")
    self.assertEqual(JobConfig.from_dict(config).auth_mode, "none")
    self.assertIs(config["engagement_allow_unauthenticated"], True)

  def test_the_auth_mode_parameter_reads_none_or_required_only_and_defaults_to_required(self):
    plugin = self._build_mock_plugin(job_id="anon-default")
    self.assertNotIn("error", self._launch_webapp(plugin))
    self.assertEqual(self._latest_job_config(plugin)["auth_mode"], "required")
    for value in ("bogus", "None", "optional", 1):
      plugin = self._build_mock_plugin(job_id="anon-bad")
      self.assertEqual(self._launch_webapp(plugin, auth_mode=value)["error"], "validation_error")
      plugin.r1fs.add_json.assert_not_called()
    # A non-webapp launch_test refuses any value but `required`: nothing there reads it.
    for value in ("none", "bogus"):
      plugin = self._build_mock_plugin(job_id="anon-net")
      self.assertEqual(self._launch(plugin, auth_mode=value)["error"], "validation_error")
      plugin.r1fs.add_json.assert_not_called()
    # The compatibility shim forwards it: with the gate off, the gate's refusal shows `none` arrived.
    from extensions.business.cybersec.red_mesh.services import launch_api
    plugin = self._build_mock_plugin(job_id="anon-shim")
    with patch.object(launch_api, "ANONYMOUS_MODE_ENABLED", False):
      result = self._launch(plugin, scan_type="webapp", target="", target_url="https://example.com/app",
                            regular_username="user", regular_password="pass", auth_mode="none")
    self._refused(plugin, result, "anonymous_mode_unavailable")

  def test_job_config_auth_mode_absent_reads_required_and_anything_but_the_two_values_fails(self):
    from extensions.business.cybersec.red_mesh.models.archive import JobConfig
    config = {"target": "192.0.2.10", "start_port": 80, "end_port": 80}
    self.assertEqual(JobConfig.from_dict(config).auth_mode, "required")
    self.assertEqual(JobConfig.from_dict(dict(config, auth_mode="none")).to_dict()["auth_mode"], "none")
    for value in ("bogus", "", None, 0, "None"):
      with self.assertRaises(ValueError, msg=repr(value)):
        JobConfig.from_dict(dict(config, auth_mode=value))

  def test_an_unknown_request_exclusion_is_refused_by_name_on_every_launch_path(self):
    # I-185: catalogue ids such as `graybox` are not feature names; no alias, no silent drop.
    for name, launch in (("network", self._launch_network), ("webapp", self._launch_webapp)):
      with self.subTest(name):
        plugin = self._build_mock_plugin(job_id="unknown-feature")
        result = launch(plugin, excluded_features=["graybox", "no_such_test"])
        self._refused(plugin, result, "unknown_feature", features=["graybox", "no_such_test"])
        self.assertIn("graybox", result["detail"])

  def test_another_scan_types_method_is_a_known_exclusion(self):
    # The console sends exclusions from the all-types catalog, so a webapp method on a network launch
    # (and the reverse) is known, not refused.
    for name, launch, other in (("network", self._launch_network, "_graybox_weak_auth"),
                                ("webapp", self._launch_webapp, "_service_info_http")):
      with self.subTest(name):
        self.assertNotIn("error", launch(self._build_mock_plugin(job_id="cross-" + name), excluded_features=[other]))

  def test_a_stale_config_exclusion_is_dropped_and_does_not_refuse_the_launch(self):
    plugin = self._build_mock_plugin(job_id="stale-config-exclusion")
    plugin.cfg_excluded_features = ["removed_test"]
    self.assertNotIn("error", self._launch_network(plugin))
    self.assertEqual(self._latest_job_config(plugin)["excluded_features"], [])

  def test_engagement_comparison_mode_still_launches_a_webapp(self):
    # Comparison mode force-enables the graybox bundle; no test allow-list gates it (RM-125).
    plugin = self._build_mock_plugin(job_id="engagement-bundle")
    result = self._launch_webapp(plugin, comparison_mode=True)
    self.assertNotIn("error", result)
    self.assertIsNotNone(self._latest_job_config(plugin))

  def test_an_engagement_never_blocks_ics_or_stateful_options(self):
    # RM-128: the engagement no longer caps these; the launch form decides them.
    plugin = self._build_mock_plugin(job_id="engagement-ics")
    self.assertNotIn("error", self._launch_network(plugin, ics_safe_mode=False,
                                                   unsafe_launch_confirmations=["ics-safe-mode-off"]))
    for option, confirmation in (("allow_stateful_probes", "stateful-probes-on"),
                                 ("allow_mirror_stateful", "mirror-stateful-on")):
      with self.subTest(option):
        plugin = self._build_mock_plugin(job_id="engagement-stateful")
        self.assertNotIn("error", self._launch_webapp(plugin, unsafe_launch_confirmations=[confirmation],
                                                      **{option: True}))

  def test_a_launch_uses_any_port_range(self):
    # RM-128: any port range launches; the record has no authorized_ports.
    plugin = self._build_mock_plugin(job_id="engagement-narrow")
    result = self._launch_network(plugin, start_port=8080, end_port=8090)
    self.assertNotIn("error", result)
    config = self._latest_job_config(plugin)
    self.assertEqual((config["start_port"], config["end_port"]), (8080, 8090))
    self.assertNotIn("authorized_ports", config)
    self.assertNotIn("authorization_update", config)

  def test_launch_test_uses_any_port_range(self):
    plugin = self._build_mock_plugin(job_id="scope-test-3")
    result = self._launch(plugin, end_port=1100)
    self.assertNotIn("error", result)
    config = self._latest_job_config(plugin)
    self.assertNotIn("authorized_ports", config)
    self.assertNotIn("authorization_update", config)

  def test_the_plugin_version_is_the_recorded_release(self):
    from extensions.business.cybersec.red_mesh import pentester_api_01
    from extensions.business.cybersec.red_mesh.constants import REDMESH_BACKEND_VERSION
    self.assertEqual(pentester_api_01.__VER__, REDMESH_BACKEND_VERSION)

  def test_launch_builds_job_config_and_stores_cid(self):
    """launch_test() builds JobConfig, saves to R1FS, stores job_config_cid in CStore."""
    plugin = self._build_mock_plugin(job_id="test-job-1", r1fs_cid="QmFakeConfigCID123")
    self._launch(plugin)

    # Verify r1fs.add_json was called with a JobConfig dict
    self.assertTrue(plugin.r1fs.add_json.called)
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["target"], "192.0.2.10")
    self.assertEqual(config_dict["start_port"], 1)
    self.assertEqual(config_dict["end_port"], 1024)
    self.assertIn("run_mode", config_dict)

    # Verify CStore has job_config_cid
    job_specs = self._extract_job_specs(plugin, "test-job-1")
    self.assertIsNotNone(job_specs, "Expected chainstore_hset call for job_specs")
    self.assertEqual(job_specs["job_config_cid"], "QmFakeConfigCID123")

  def test_network_timeout_profile_is_validated_and_persisted(self):
    plugin = self._build_mock_plugin(job_id="test-job-thorough")

    result = self._launch_network(plugin, timeout_profile="thorough")

    self.assertNotIn("error", result)
    self.assertEqual(self._latest_job_config(plugin)["timeout_profile"], "THOROUGH")

    invalid_plugin = self._build_mock_plugin(job_id="test-job-invalid-timeout")
    invalid = self._launch_network(invalid_plugin, timeout_profile="patient")
    self.assertEqual(invalid["error"], "validation_error")
    self.assertIn("STANDARD or THOROUGH", invalid["detail"])
    invalid_plugin.r1fs.add_json.assert_not_called()

  def test_cstore_has_no_static_config(self):
    """After launch, CStore object has no exceptions, distribution_strategy, etc."""
    plugin = self._build_mock_plugin(job_id="test-job-2")
    self._launch(plugin)

    job_specs = self._extract_job_specs(plugin, "test-job-2")
    self.assertIsNotNone(job_specs)

    # These static config fields must NOT be in CStore
    removed_fields = [
      "exceptions", "distribution_strategy", "enabled_features",
      "excluded_features", "scan_min_delay", "scan_max_delay",
      "ics_safe_mode", "redact_credentials", "scanner_identity",
      "scanner_user_agent", "nr_local_workers", "task_description",
      "monitor_interval", "selected_peers", "created_by_name",
      "created_by_id", "authorized", "port_order",
    ]
    for field in removed_fields:
      self.assertNotIn(field, job_specs, f"CStore should not contain '{field}'")

  def test_cstore_has_listing_fields(self):
    """CStore has target, task_name, start_port, end_port, date_created."""
    plugin = self._build_mock_plugin(job_id="test-job-3", time_val=1700000000.0)
    self._launch(plugin, start_port=80, end_port=443, task_name="Web Scan")

    job_specs = self._extract_job_specs(plugin, "test-job-3")
    self.assertIsNotNone(job_specs)

    self.assertEqual(job_specs["target"], "192.0.2.10")
    self.assertEqual(job_specs["task_name"], "Web Scan")
    self.assertEqual(job_specs["start_port"], 80)
    self.assertEqual(job_specs["end_port"], 443)
    self.assertEqual(job_specs["date_created"], 1700000000.0)
    self.assertEqual(job_specs["risk_score"], 0)

  def test_pass_reports_initialized_empty(self):
    """CStore has pass_reports: [] (no pass_history)."""
    plugin = self._build_mock_plugin(job_id="test-job-4")
    self._launch(plugin, start_port=1, end_port=100)

    job_specs = self._extract_job_specs(plugin, "test-job-4")
    self.assertIsNotNone(job_specs)

    self.assertIn("pass_reports", job_specs)
    self.assertEqual(job_specs["pass_reports"], [])
    self.assertNotIn("pass_history", job_specs)

  def test_launch_fails_if_r1fs_unavailable(self):
    """If R1FS fails to store config, launch aborts with error."""
    plugin = self._build_mock_plugin(job_id="test-job-5", r1fs_cid=None)
    result = self._launch(plugin, start_port=1, end_port=100)

    self.assertIn("error", result)
    # CStore should NOT have been written with the job
    job_specs = self._extract_job_specs(plugin, "test-job-5")
    self.assertIsNone(job_specs)

  def test_launch_webapp_scan_default_slices_api_scenarios(self):
    """B5: webapp launches default to SLICE so the per-scan budget stays per-scan."""
    plugin = self._build_mock_plugin(job_id="test-job-webapp")
    plugin.chainstore_peers = ["node-1", "node-2"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2"]

    result = self._launch_webapp(plugin, selected_peers=["node-1", "node-2"])
    self.assertNotIn("error", result)

    job_specs = self._extract_job_specs(plugin, "test-job-webapp")
    workers = job_specs["workers"]
    self.assertEqual(workers["node-1"]["graybox_assignment_strategy"], "SLICE")
    self.assertEqual(workers["node-2"]["graybox_assignment_strategy"], "SLICE")
    self.assertEqual({workers[node]["budget_scope"] for node in workers}, {"per_scan"})
    self.assertTrue(workers["node-1"]["assignment_hash"])

  def test_launch_webapp_scan_private_target_needs_the_engagement_flag(self):
    """RM-273 (D30): a private-range webapp target is refused unless the engagement allows it."""
    plugin = self._build_mock_plugin(job_id="test-job-private")
    result = self._launch_webapp(plugin, target_url="https://10.0.0.5/app")
    self.assertEqual(result.get("error"), "validation_error")
    self.assertIn("allow_private_targets", result.get("detail", ""))

    plugin = self._build_mock_plugin(job_id="test-job-private")
    allowed = {**_engagement("webapp"), "context": {"client_name": "Example", "allow_private_targets": True}}
    result = self._launch_webapp(plugin, engagement=allowed, target_url="https://10.0.0.5/app")
    self.assertNotIn("error", result)

  def test_launch_webapp_scan_explicit_mirror_divides_budget_without_opt_in(self):
    """Multi-worker MIRROR without per-worker opt-in must divide the budget."""
    plugin = self._build_mock_plugin(job_id="test-job-mirror-div")
    plugin.chainstore_peers = ["node-1", "node-2"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2"]

    result = self._launch_webapp(
      plugin,
      selected_peers=["node-1", "node-2"],
      graybox_assignment_strategy="MIRROR",
      request_budget=40,
    )
    self.assertNotIn("error", result)

    workers = self._extract_job_specs(plugin, "test-job-mirror-div")["workers"]
    self.assertEqual({workers[n]["budget_scope"] for n in workers}, {"per_scan"})
    self.assertEqual(
      sum(workers[n]["assigned_request_budget"] for n in workers),
      40,
    )

  def test_launch_webapp_scan_explicit_mirror_per_worker_with_opt_in(self):
    """MIRROR + multi-worker + allow_mirror_per_worker_budget=True keeps per-worker budget."""
    plugin = self._build_mock_plugin(job_id="test-job-mirror-pw")
    plugin.chainstore_peers = ["node-1", "node-2"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2"]

    result = self._launch_webapp(
      plugin,
      selected_peers=["node-1", "node-2"],
      graybox_assignment_strategy="MIRROR",
      request_budget=40,
      allow_mirror_per_worker_budget=True,
    )
    self.assertNotIn("error", result)

    workers = self._extract_job_specs(plugin, "test-job-mirror-pw")["workers"]
    self.assertEqual({workers[n]["budget_scope"] for n in workers}, {"per_worker"})
    self.assertEqual(workers["node-1"]["assigned_request_budget"], 40)
    self.assertEqual(workers["node-2"]["assigned_request_budget"], 40)

  def test_launch_webapp_scan_emits_top_level_assignment_summary(self):
    plugin = self._build_mock_plugin(job_id="test-job-summary")
    plugin.chainstore_peers = ["node-1", "node-2"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2"]

    result = self._launch_webapp(plugin, selected_peers=["node-1", "node-2"])
    self.assertNotIn("error", result)

    summary = self._extract_job_specs(plugin, "test-job-summary").get("graybox_assignment_summary")
    self.assertIsNotNone(summary)
    self.assertEqual(summary["graybox_assignment_strategy"], "SLICE")
    self.assertEqual(summary["budget_scope"], "per_scan")
    self.assertGreater(summary["total_assigned_scenarios"], 0)
    self.assertEqual(len(summary["worker_assignment_summary"]), 2)

  def test_launch_webapp_scan_can_slice_api_scenarios_between_workers(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-slice")
    plugin.chainstore_peers = ["node-1", "node-2", "node-3"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2", "node-3"]

    result = self._launch_webapp(
      plugin,
      selected_peers=["node-1", "node-2", "node-3"],
      graybox_assignment_strategy="SLICE",
      request_budget=30,
    )
    self.assertNotIn("error", result)

    job_specs = self._extract_job_specs(plugin, "test-job-webapp-slice")
    workers = job_specs["workers"]
    assigned_sets = [
      set(workers[node]["assigned_scenario_ids"])
      for node in ("node-1", "node-2", "node-3")
    ]
    self.assertEqual(set().union(*assigned_sets), set(runtime_scenario_ids()))
    self.assertFalse(assigned_sets[0] & assigned_sets[1])
    self.assertFalse(assigned_sets[0] & assigned_sets[2])
    self.assertFalse(assigned_sets[1] & assigned_sets[2])
    self.assertEqual(
      sum(workers[node]["assigned_request_budget"] for node in workers),
      30,
    )
    self.assertEqual({workers[node]["budget_scope"] for node in workers}, {"per_scan"})

  def test_launch_webapp_scan_rejects_mirror_stateful_multi_worker(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-stateful")
    plugin.chainstore_peers = ["node-1", "node-2"]
    plugin.cfg_chainstore_peers = ["node-1", "node-2"]

    result = self._launch_webapp(
      plugin,
      selected_peers=["node-1", "node-2"],
      allow_stateful_probes=True,
      graybox_assignment_strategy="MIRROR",
      unsafe_launch_confirmations=["stateful-probes-on", "mirror-stateful-on"],
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("MIRROR with stateful", result["detail"])

  def test_launch_webapp_scan_neutralizes_network_only_fields(self):
    """Webapp config does not persist bogus network defaults like exceptions='64297'."""
    plugin = self._build_mock_plugin(job_id="test-job-webcfg")
    self._launch_webapp(plugin)

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["scan_type"], "webapp")
    self.assertEqual(config_dict["exceptions"], [])
    self.assertEqual(config_dict["distribution_strategy"], "MIRROR")
    self.assertEqual(config_dict["nr_local_workers"], 1)
    self.assertEqual(config_dict["target_url"], "https://example.com/app")

  def test_launch_defaults_to_production_continuous_timing_and_one_worker(self):
    plugin = self._build_mock_plugin(job_id="test-job-prod-defaults")

    self._launch_network(plugin)

    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["run_mode"], "CONTINUOUS_MONITORING")
    self.assertEqual(config_dict["scan_min_delay"], 25.0)
    self.assertEqual(config_dict["scan_max_delay"], 70.0)
    self.assertEqual(config_dict["nr_local_workers"], 1)

  def test_launch_webapp_defaults_to_webapp_dune_profile(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-dune-defaults")

    result = self._launch_webapp(plugin)

    self.assertNotIn("error", result)
    config_dict = self._latest_job_config(plugin)
    self.assertEqual(config_dict["scan_type"], "webapp")
    self.assertEqual(config_dict["scan_min_delay"], 3.0)
    self.assertEqual(config_dict["scan_max_delay"], 10.0)

  def test_launch_accepts_confirmed_singlepass_warning_id(self):
    plugin = self._build_mock_plugin(job_id="test-job-singlepass-confirmed")

    result = self._launch_network(
      plugin,
      run_mode="SINGLEPASS",
      unsafe_launch_confirmations=["continuous-monitoring-off"],
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["run_mode"], "SINGLEPASS")

  def test_launch_accepts_15_second_dune_delay_without_confirmation(self):
    plugin = self._build_mock_plugin(job_id="test-job-dune-15")

    result = self._launch_network(
      plugin,
      scan_min_delay=15,
      scan_max_delay=15,
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["scan_min_delay"], 15.0)
    self.assertEqual(config_dict["scan_max_delay"], 15.0)

  def test_launch_webapp_accepts_3_second_dune_delay_without_confirmation(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-dune-3")

    result = self._launch_webapp(
      plugin,
      scan_min_delay=3,
      scan_max_delay=10,
    )

    self.assertNotIn("error", result)
    config_dict = self._latest_job_config(plugin)
    self.assertEqual(config_dict["scan_min_delay"], 3.0)
    self.assertEqual(config_dict["scan_max_delay"], 10.0)

  def test_a_prod_asset_keeps_dune_at_or_above_the_network_defaults(self):
    """RM-131: below the floor or with Dune off, a prod (or unset) asset is refused before any write."""
    for environment in ("prod", None):
      for delays in ({"scan_min_delay": 10, "scan_max_delay": 70}, {"scan_min_delay": 25, "scan_max_delay": 30},
                     {"scan_min_delay": 15, "scan_max_delay": 15,
                      "unsafe_launch_confirmations": ["dune-delay-below-production"]},
                     {"scan_min_delay": 0, "scan_max_delay": 0, "unsafe_launch_confirmations": ["dune-disabled"]}):
        with self.subTest(environment=environment, delays=delays):
          plugin = self._build_mock_plugin(job_id="test-job-prod-floor")
          result = self._launch_network(plugin, environment=environment, **delays)
          self.assertEqual((result["error"], result["environment"], result["min_seconds"], result["max_seconds"]),
                           ("environment_dune_floor", "prod", 25.0, 70.0))
          self.assertIsNone(self._latest_job_config(plugin))
    # At or above the defaults (zeros take the defaults) it runs.
    for delays in ({}, {"scan_min_delay": 25, "scan_max_delay": 70}, {"scan_min_delay": 30, "scan_max_delay": 90}):
      with self.subTest(delays=delays):
        plugin = self._build_mock_plugin(job_id="test-job-prod-raised")
        self.assertNotIn("error", self._launch_network(plugin, environment="prod", **delays))

  def test_a_prod_asset_keeps_dune_at_or_above_the_webapp_defaults(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-prod-floor")
    result = self._launch_webapp(plugin, environment="prod", scan_min_delay=2, scan_max_delay=10)
    self.assertEqual((result["error"], result["min_seconds"], result["max_seconds"]),
                     ("environment_dune_floor", 3.0, 10.0))
    plugin = self._build_mock_plugin(job_id="test-job-webapp-prod-dune-off")
    result = self._launch_webapp(plugin, environment="prod", scan_min_delay=0, scan_max_delay=0,
                                 unsafe_launch_confirmations=["dune-disabled"])
    self.assertEqual(result["error"], "environment_dune_floor")
    self.assertIsNone(self._latest_job_config(plugin))
    plugin = self._build_mock_plugin(job_id="test-job-webapp-prod-ok")
    self.assertNotIn("error", self._launch_webapp(plugin, environment="prod", scan_min_delay=3, scan_max_delay=12))

  def test_a_non_prod_asset_keeps_the_confirmations(self):
    for environment in ("dev", "test", "qa", "staging"):
      with self.subTest(environment=environment):
        plugin = self._build_mock_plugin(job_id="test-job-dev-dune-off")
        result = self._launch_network(plugin, environment=environment, scan_min_delay=0, scan_max_delay=0,
                                      unsafe_launch_confirmations=["dune-disabled"])
        self.assertNotIn("error", result)
        self.assertEqual(self._latest_job_config(plugin)["scan_min_delay"], 0.0)

  def test_launch_rejects_unconfirmed_unsafe_network_settings_before_persistence(self):
    plugin = self._build_mock_plugin(job_id="test-job-unsafe-network")

    result = self._launch_network(
      plugin,
      scan_min_delay=14,
      scan_max_delay=15,
      redact_credentials=False,
      ics_safe_mode=False,
      nr_local_workers=2,
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("dune-delay-below-production", result["detail"])
    self.assertIn("redact-credentials-off", result["detail"])
    self.assertIn("ics-safe-mode-off", result["detail"])
    self.assertIn("threads-per-node-raised", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_rejects_dune_delay_below_webapp_threshold(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-dune-2")

    result = self._launch_webapp(
      plugin,
      scan_min_delay=2,
      scan_max_delay=10,
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("dune-delay-below-production", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_accepts_confirmed_unsafe_network_settings(self):
    plugin = self._build_mock_plugin(job_id="test-job-confirmed-network")

    result = self._launch_network(
      plugin,
      scan_min_delay=5,
      scan_max_delay=10,
      nr_local_workers=2,
      unsafe_launch_confirmations=[
        "dune-delay-below-production",
        "threads-per-node-raised",
      ],
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertEqual(config_dict["scan_min_delay"], 5.0)
    self.assertEqual(config_dict["scan_max_delay"], 10.0)
    self.assertEqual(config_dict["nr_local_workers"], 2)

  def test_launch_webapp_requires_regular_form_credentials_but_not_admin(self):
    plugin = self._build_mock_plugin(job_id="test-job-form-regular-required")
    result = self._launch_webapp(plugin, regular_username="", regular_password="")

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("regular credentials", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

    plugin = self._build_mock_plugin(job_id="test-job-form-admin-optional")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]
    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      app_routes=[],
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["app_routes"], [])
    self.assertFalse(config_dict["has_admin_credentials"])
    self.assertEqual(config_dict["admin_context_status"], "absent")
    self.assertTrue(config_dict["has_regular_credentials"])

  def test_launch_webapp_requires_regular_bearer_and_api_key_credentials(self):
    plugin = self._build_mock_plugin(job_id="test-job-bearer-regular-required")
    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="ADMIN-BEARER",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("regular_bearer_token", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

    plugin = self._build_mock_plugin(job_id="test-job-api-key-regular-required")
    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      api_key="ADMIN-KEY",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "api_key",
            "api_key_header_name": "X-App-Key",
            "authenticated_probe_path": "/api/me/",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("regular_api_key", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_basic_auth_rules(self):
    from extensions.business.cybersec.red_mesh.services.launch_api import (
      _auth_descriptor_carrier, _validate_api_auth_descriptor,
    )
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import AuthDescriptor
    basic = AuthDescriptor(auth_type="basic")
    self.assertIn("authenticated_probe_path", _validate_api_auth_descriptor(basic)["detail"])
    self.assertIsNone(_validate_api_auth_descriptor(
      AuthDescriptor(auth_type="basic", authenticated_probe_path="/me")))
    self.assertEqual(_auth_descriptor_carrier(basic)[:2], ("header", "authorization"))

    plugin = self._build_mock_plugin(job_id="test-job-basic-regular-required")
    result = self._launch_webapp(
      plugin, regular_username="", regular_password="",
      target_config={"api_security": {"auth": {
        "auth_type": "basic", "authenticated_probe_path": "/me"}}})
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("regular credentials", result["detail"])

  def test_launch_webapp_rejects_unconfirmed_security_downgrades(self):
    plugin = self._build_mock_plugin(job_id="test-job-webapp-unsafe")

    result = self._launch_webapp(
      plugin,
      verify_tls=False,
      allow_stateful_probes=True,
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "allow_unverified_auth": True,
          },
        },
      },
      regular_bearer_token="REGULAR-BEARER",
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("tls-verification-off", result["detail"])
    self.assertIn("stateful-probes-on", result["detail"])
    self.assertIn("unverified-auth-on", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_attestation_disabled_does_not_submit_start_attestation(self):
    plugin = self._build_mock_plugin(job_id="test-job-attestation-disabled")
    plugin._submit_redmesh_job_start_attestation = MagicMock()

    result = self._launch_network(plugin, blockchain_attestation_enabled=False)

    self.assertNotIn("error", result)
    plugin._submit_redmesh_job_start_attestation.assert_not_called()
    job_specs = self._extract_job_specs(plugin, "test-job-attestation-disabled")
    self.assertFalse(job_specs["blockchain_attestation_enabled"])

  def test_launch_requires_start_record_when_enabled(self):
    """RM-313 launch gate: a start request that is not mined refuses the launch; no job record is written."""
    plugin = _recording(self._build_mock_plugin(job_id="test-job-attestation-required"))
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now",
               return_value={"ok": False, "reason": "timeout"}) as record_now:
      result = self._launch_network(plugin, blockchain_attestation_enabled=True)

    self.assertEqual((result["error"], result["reason"]), ("attestation_failed", "timeout"))
    record_now.assert_called_once()
    self.assertFalse(plugin.chainstore_hset.called)
    refused = [c.args for c in plugin._log_audit_event.call_args_list if c.args[0] == "scan_launched_failed"]
    self.assertTrue(all(args[1].get("entry_facts") == {"request_seq": 4} for args in refused))

  def test_a_refused_launch_announces_nothing_as_started_on_either_path(self):
    """C1: the start proof comes first. A launch the gate refuses (a start-up check code or a revert), or the V1 start attestation refuses,
    writes no `started` timeline event, emits no `redmesh.job.started` and leaves no job record. (Recording off is V1: see the next test.)"""
    entry = {"seq": 4, "entry_hash": "a" * 64}
    cases = [("sender_mismatch", True), ("chain_id_mismatch", True), ("reverted", True)]
    for reason, recording in cases:
      plugin = self._build_mock_plugin(job_id="test-job-refused")
      if recording:
        _recording(plugin)
      else:
        plugin._submit_redmesh_job_start_attestation = MagicMock(return_value=None)
      with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
           patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now",
                 return_value={"ok": False, "reason": reason}), \
           patch("extensions.business.cybersec.red_mesh.services.launch_api.emit_lifecycle_event") as lifecycle:
        result = self._launch_network(plugin, blockchain_attestation_enabled=True)
      label = reason or "v1"
      self.assertEqual(result["error"], "attestation_failed", label)
      if recording:
        self.assertEqual(result["reason"], reason, label)
      announced = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
      self.assertNotIn("started", announced, label)
      lifecycle.assert_not_called()
      self.assertFalse(plugin.chainstore_hset.called, label)

  def test_recording_off_a_failed_v1_start_attestation_still_announces_started_as_v1_did(self):
    """Codex 6: recording off is V1 exactly. V1 announced the start before it asked for the attestation, so a failed attestation refuses
    the launch (no job record) but `started` was already emitted."""
    plugin = self._build_mock_plugin(job_id="test-job-refused")
    plugin._submit_redmesh_job_start_attestation = MagicMock(return_value=None)
    with patch("extensions.business.cybersec.red_mesh.services.launch_api.emit_lifecycle_event") as lifecycle:
      result = self._launch_network(plugin, blockchain_attestation_enabled=True)
    self.assertEqual(result["error"], "attestation_failed")
    self.assertIn("started", [c.args[1] for c in plugin._emit_timeline_event.call_args_list])
    self.assertEqual([c.kwargs["event_type"] for c in lifecycle.call_args_list], ["redmesh.job.started"])
    self.assertFalse(plugin.chainstore_hset.called)

  def test_recording_off_a_raise_after_the_v1_attestation_refuses_the_launch_as_v1_did(self):
    """V1 placement: the `blockchain_submit` event and the `submitted` status event sit inside the attestation `try`, so a raise from
    them gives the `attestation_failed` reply and the failure audit, not an exception out of the launch."""
    plugin = self._build_mock_plugin(job_id="test-job-refused")
    plugin._submit_redmesh_job_start_attestation = MagicMock(return_value={"tx_hash": "0xstart", "job_id": "test-job-refused"})
    def emit(owner, job_specs, state, **kwargs):
      if state == "submitted":
        raise RuntimeError("emit boom")  # the `failed` event the handler then emits must go through
    with patch("extensions.business.cybersec.red_mesh.services.launch_api.emit_attestation_status_event", side_effect=emit):
      result = self._launch_network(plugin, blockchain_attestation_enabled=True)
    self.assertEqual(result["error"], "attestation_failed")
    self.assertIn("scan_launched_failed", [c.args[0] for c in plugin._log_audit_event.call_args_list])
    self.assertFalse(plugin.chainstore_hset.called)

  def test_launch_persists_start_record_when_enabled(self):
    plugin = _recording(self._build_mock_plugin(job_id="test-job-attestation-start"))
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry), \
         patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now", return_value={"ok": True, "state": "sent"}):
      result = self._launch_network(plugin, blockchain_attestation_enabled=True)

    self.assertNotIn("error", result)
    job_specs = [c[1]["value"] for c in plugin.chainstore_hset.call_args_list if c[1].get("key") == "test-job-attestation-start"][-1]
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertTrue(config_dict["blockchain_attestation_enabled"])
    self.assertTrue(config_dict["start_attestation_required"])
    self.assertTrue(config_dict["end_attestation_required"])
    self.assertNotIn("redmesh_job_start_attestation", job_specs)  # no V1 `jobStarted`
    self.assertEqual(job_specs["chain_entries"]["test_started"], {"seq": 4, "entry_hash": "a" * 64})
    plugin._submit_redmesh_job_start_attestation.assert_not_called()  # the V1 sender is unreachable with recording on
    self.assertTrue(job_specs["blockchain_attestation_enabled"])

  def test_launch_requires_start_attestation_when_enabled_and_recording_is_off(self):
    plugin = self._build_mock_plugin(job_id="test-job-attestation-required")
    plugin._submit_redmesh_job_start_attestation = MagicMock(return_value=None)

    result = self._launch_network(plugin, blockchain_attestation_enabled=True)

    self.assertEqual(result["error"], "attestation_failed")
    plugin._submit_redmesh_job_start_attestation.assert_called_once()
    self.assertFalse(plugin.chainstore_hset.called)

  def test_launch_persists_start_attestation_when_enabled_and_recording_is_off(self):
    plugin = self._build_mock_plugin(job_id="test-job-attestation-start")
    plugin._submit_redmesh_job_start_attestation = MagicMock(
      return_value={"tx_hash": "0xstart", "job_id": "test-job-attestation-start"}
    )

    result = self._launch_network(plugin, blockchain_attestation_enabled=True)

    self.assertNotIn("error", result)
    job_specs = self._extract_job_specs(plugin, "test-job-attestation-start")
    config_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    self.assertTrue(config_dict["blockchain_attestation_enabled"])
    self.assertTrue(config_dict["start_attestation_required"])
    self.assertTrue(config_dict["end_attestation_required"])
    self.assertEqual(job_specs["redmesh_job_start_attestation"]["tx_hash"], "0xstart")
    self.assertTrue(job_specs["blockchain_attestation_enabled"])

  def test_launch_with_proof_and_a_disabled_registry_but_no_chain_recording_runs_with_the_v1_reason(self):
    """Recording off: the chain writes are V1 (a registry that is not usable disables the proof with its own code, nothing is recorded to
    the record log), and the start entry is still written: it is local audit trail content."""
    plugin = self._build_mock_plugin(job_id="test-job-attestation-off")
    plugin.get_attestation_status = MagicMock(return_value={"state": "disabled", "code": "registry_address_missing"})
    entry = {"seq": 4, "entry_hash": "a" * 64}
    with patch("extensions.business.cybersec.red_mesh.services.chain_service.record_now") as record_now, \
         patch("extensions.business.cybersec.red_mesh.services.job_chain.write_entry", return_value=entry) as write_entry:
      result = self._launch_network(plugin, blockchain_attestation_enabled=True)

    self.assertNotIn("error", result)
    record_now.assert_not_called()  # no gate, no record-log write
    self.assertEqual([c.args[1] for c in write_entry.call_args_list], ["test_started"])  # and no `test_start_requested`
    job_specs = [c[1]["value"] for c in plugin.chainstore_hset.call_args_list if c[1].get("key") == "test-job-attestation-off"][-1]
    self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]), ("disabled", "registry_address_missing"))
    self.assertEqual(job_specs["chain_entries"]["test_started"], {**entry, "audit_only": True})  # recording off: no row is expected

  def test_launch_webapp_scan_persists_secret_ref_not_inline_passwords(self):
    """Webapp launch stores a separate secret blob and persists only secret_ref in JobConfig."""
    plugin = self._build_mock_plugin(job_id="test-job-websecret")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="admin",
      official_password="secret",
      regular_username="user",
      regular_password="pass",
      weak_candidates=["admin:admin"],
    )

    self.assertNotIn("error", result)
    self.assertEqual(len(plugin.r1fs.add_json.call_args_list), 2)

    secret_doc = plugin.r1fs.add_json.call_args_list[0][0][0]
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    secret_kwargs = plugin.r1fs.add_json.call_args_list[0][1]

    self.assertEqual(secret_doc["kind"], "redmesh_graybox_credentials")
    self.assertEqual(secret_doc["storage_mode"], "encrypted_r1fs_json_v1")
    self.assertEqual(secret_doc["payload"]["official_password"], "secret")
    self.assertEqual(secret_doc["payload"]["regular_password"], "pass")
    self.assertEqual(secret_doc["payload"]["weak_candidates"], ["admin:admin"])
    self.assertEqual(secret_kwargs["secret"], "unit-test-redmesh-secret-key")

    self.assertEqual(config_dict["secret_ref"], "QmSecretCID")
    self.assertEqual(config_dict["official_username"], "")
    self.assertEqual(config_dict["official_password"], "")
    self.assertEqual(config_dict["regular_username"], "")
    self.assertEqual(config_dict["regular_password"], "")
    self.assertNotIn("weak_candidates", config_dict)
    self.assertTrue(config_dict["has_regular_credentials"])
    self.assertTrue(config_dict["has_weak_candidates"])

    job_specs = self._extract_job_specs(plugin, "test-job-websecret")
    self.assertEqual(job_specs["job_config_cid"], "QmConfigCID")

  def test_launch_webapp_scan_persists_bearer_token_only_in_secret_payload(self):
    """API-native bearer auth uses the same R1FS secret lane as form passwords."""
    plugin = self._build_mock_plugin(job_id="test-job-bearer-secret")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="BEARER-TOKEN-MUST-NOT-PERSIST",
      regular_bearer_token="REGULAR-BEARER-TOKEN-MUST-NOT-PERSIST",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
          },
        },
      },
    )

    self.assertNotIn("error", result)
    secret_doc = plugin.r1fs.add_json.call_args_list[0][0][0]
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]

    self.assertEqual(
      secret_doc["payload"]["bearer_token"],
      "BEARER-TOKEN-MUST-NOT-PERSIST",
    )
    self.assertEqual(config_dict["secret_ref"], "QmSecretCID")
    self.assertTrue(config_dict["has_bearer_token"])
    self.assertEqual(config_dict["bearer_token"], "")
    self.assertNotIn(
      "BEARER-TOKEN-MUST-NOT-PERSIST",
      json.dumps(config_dict),
    )

  def test_launch_webapp_scan_persists_gateway_api_key_only_in_secret_payload(self):
    """Gateway credentials use the same secret lane while descriptor metadata persists."""
    plugin = self._build_mock_plugin(job_id="test-job-gateway-api-key")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="APP-BEARER-TOKEN-MUST-NOT-PERSIST",
      regular_bearer_token="REGULAR-BEARER-TOKEN-MUST-NOT-PERSIST",
      gateway_api_key="GATEWAY-KEY-MUST-NOT-PERSIST",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
          },
          "gateway_auth": {
            "auth_type": "api_key",
            "api_key_location": "header",
            "api_key_header_name": "X-Gateway-Key",
          },
        },
      },
    )

    self.assertNotIn("error", result)
    secret_doc = plugin.r1fs.add_json.call_args_list[0][0][0]
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(
      secret_doc["payload"]["gateway_api_key"],
      "GATEWAY-KEY-MUST-NOT-PERSIST",
    )
    self.assertEqual(
      secret_doc["payload"]["bearer_token"],
      "APP-BEARER-TOKEN-MUST-NOT-PERSIST",
    )
    self.assertEqual(config_dict["secret_ref"], "QmSecretCID")
    self.assertTrue(config_dict["has_gateway_api_key"])
    self.assertEqual(config_dict["gateway_api_key"], "")
    self.assertEqual(
      config_dict["target_config"]["api_security"]["gateway_auth"]["api_key_header_name"],
      "X-Gateway-Key",
    )
    serialized_config = json.dumps(config_dict)
    self.assertNotIn("GATEWAY-KEY-MUST-NOT-PERSIST", serialized_config)
    self.assertNotIn("APP-BEARER-TOKEN-MUST-NOT-PERSIST", serialized_config)

  def test_launch_webapp_scan_rejects_missing_gateway_secret(self):
    plugin = self._build_mock_plugin(job_id="test-job-gateway-missing-secret")

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "gateway_auth": {
            "auth_type": "api_key",
            "api_key_header_name": "X-Gateway-Key",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("gateway_api_key", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_scan_rejects_same_authorization_carrier(self):
    plugin = self._build_mock_plugin(job_id="test-job-gateway-auth-conflict")

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="APP-BEARER",
      regular_bearer_token="REGULAR-BEARER",
      gateway_bearer_token="GATEWAY-BEARER",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
          },
          "gateway_auth": {
            "auth_type": "bearer",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("same carrier", result["detail"])
    self.assertIn("Authorization", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_scan_rejects_same_query_carrier(self):
    plugin = self._build_mock_plugin(job_id="test-job-gateway-query-conflict")

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      api_key="APP-QUERY-KEY",
      regular_api_key="REGULAR-QUERY-KEY",
      gateway_api_key="GATEWAY-QUERY-KEY",
      unsafe_launch_confirmations=["unverified-auth-on"],
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "api_key",
            "api_key_location": "query",
            "api_key_query_param": "shared_key",
            "allow_unverified_auth": True,
          },
          "gateway_auth": {
            "auth_type": "api_key",
            "api_key_location": "query",
            "api_key_query_param": "shared_key",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("same carrier", result["detail"])
    self.assertIn("shared_key", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_scan_allows_gateway_query_key_plus_app_bearer(self):
    plugin = self._build_mock_plugin(job_id="test-job-gateway-query-safe")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="APP-BEARER",
      regular_bearer_token="REGULAR-BEARER",
      gateway_api_key="GATEWAY-QUERY-KEY",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
          },
          "gateway_auth": {
            "auth_type": "api_key",
            "api_key_location": "query",
            "api_key_query_param": "gateway_key",
          },
        },
      },
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(config_dict["has_gateway_api_key"])
    self.assertEqual(
      config_dict["target_config"]["api_security"]["gateway_auth"]["api_key_query_param"],
      "gateway_key",
    )

  def test_launch_webapp_scan_allows_gateway_bearer_plus_form_auth(self):
    plugin = self._build_mock_plugin(job_id="test-job-gateway-form-safe")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      gateway_bearer_token="GATEWAY-BEARER-MUST-NOT-PERSIST",
      target_config={
        "api_security": {
          "gateway_auth": {
            "auth_type": "bearer",
          },
        },
      },
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(config_dict["has_gateway_bearer_token"])
    self.assertEqual(config_dict["gateway_bearer_token"], "")

  def test_launch_webapp_scan_rejects_bearer_without_validation_path(self):
    """Bearer/API-key auth must be validated unless explicitly unverified."""
    plugin = self._build_mock_plugin(job_id="test-job-bearer-no-probe")

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="BEARER-TOKEN",
      regular_bearer_token="REGULAR-BEARER-TOKEN",
      target_config={
        "api_security": {
          "auth": {"auth_type": "bearer"},
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("authenticated_probe_path", result["detail"])
    self.assertFalse(plugin.r1fs.add_json.called)

  def test_launch_webapp_scan_allows_explicit_unverified_bearer(self):
    """Explicit opt-out persists as non-secret policy metadata."""
    plugin = self._build_mock_plugin(job_id="test-job-bearer-unverified")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="BEARER-TOKEN",
      regular_bearer_token="REGULAR-BEARER-TOKEN",
      unsafe_launch_confirmations=["unverified-auth-on"],
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "allow_unverified_auth": True,
          },
        },
      },
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    auth_config = config_dict["target_config"]["api_security"]["auth"]
    self.assertTrue(auth_config["allow_unverified_auth"])
    self.assertEqual(auth_config["authenticated_probe_path"], "")

  def test_launch_webapp_scan_rejects_mutating_auth_validation_method(self):
    plugin = self._build_mock_plugin(job_id="test-job-bearer-post-probe")

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="BEARER-TOKEN",
      regular_bearer_token="REGULAR-BEARER-TOKEN",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
            "authenticated_probe_method": "POST",
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("authenticated_probe_method", result["detail"])

  def test_launch_webapp_scan_allows_explicit_non_readonly_validation(self):
    plugin = self._build_mock_plugin(job_id="test-job-bearer-post-override")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      official_username="",
      official_password="",
      bearer_token="BEARER-TOKEN",
      regular_bearer_token="REGULAR-BEARER-TOKEN",
      target_config={
        "api_security": {
          "auth": {
            "auth_type": "bearer",
            "authenticated_probe_path": "/api/me/",
            "authenticated_probe_method": "POST",
            "allow_non_readonly_auth_validation_method": True,
          },
        },
      },
    )

    self.assertNotIn("error", result)
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    auth_config = config_dict["target_config"]["api_security"]["auth"]
    self.assertEqual(auth_config["authenticated_probe_method"], "POST")
    self.assertTrue(auth_config["allow_non_readonly_auth_validation_method"])

  def test_launch_webapp_scan_rejects_nested_target_config_secret(self):
    """Nested request bodies cannot carry raw secrets into persisted JobConfig."""
    plugin = self._build_mock_plugin(job_id="test-job-target-secret")

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "token_endpoints": {
            "token_request_body": {
              "client_id": "redmesh",
              "client_secret": "plain-secret",
            },
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("target_config", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_rejects_unknown_target_config_key(self):
    """Unknown nested target_config keys fail closed instead of disappearing."""
    plugin = self._build_mock_plugin(job_id="test-job-target-unknown")

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "object_endpoints": [
            {"path": "/api/records/{id}/", "typo": True},
          ],
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("unknown field", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_persists_target_config_secret_ref_value_only_in_secret_payload(self):
    """Typed target_config secret refs resolve through the R1FS secret payload."""
    plugin = self._build_mock_plugin(job_id="test-job-target-secret-ref")
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "token_endpoints": {
            "token_request_body": {
              "client_id": "redmesh",
              "client_secret": {"secret_ref": "oauth_client_secret"},
            },
          },
        },
      },
      target_config_secrets={"oauth_client_secret": "OAUTH-CLIENT-SECRET"},
    )

    self.assertNotIn("error", result)
    secret_doc = plugin.r1fs.add_json.call_args_list[0][0][0]
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(
      secret_doc["payload"]["target_config_secrets"],
      {"oauth_client_secret": "OAUTH-CLIENT-SECRET"},
    )
    self.assertNotIn("OAUTH-CLIENT-SECRET", json.dumps(config_dict))
    self.assertEqual(
      config_dict["target_config"]["api_security"]["token_endpoints"][
        "token_request_body"
      ]["client_secret"],
      {"secret_ref": "oauth_client_secret"},
    )

  def test_launch_webapp_scan_rejects_missing_target_config_secret_ref_value(self):
    plugin = self._build_mock_plugin(job_id="test-job-target-secret-ref-missing")

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "token_endpoints": {
            "token_request_body": {
              "client_secret": {"secret_ref": "oauth_client_secret"},
            },
          },
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("missing", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_rejects_unknown_target_config_secret_value(self):
    plugin = self._build_mock_plugin(job_id="test-job-target-secret-ref-extra")

    result = self._launch_webapp(
      plugin,
      target_config={"api_security": {"token_endpoints": {}}},
      target_config_secrets={"unused": "secret"},
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("unknown secret_ref", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_rejects_secret_ref_outside_approved_body(self):
    plugin = self._build_mock_plugin(job_id="test-job-target-secret-ref-bad-place")

    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "auth": {
            "api_key_header_name": {"secret_ref": "header_name"},
          },
        },
      },
      target_config_secrets={"header_name": "X-Secret"},
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("outside an approved request body", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_records_default_plugin_key_metadata(self):
    """With no dedicated key, the built-in default is used automatically and
    metadata reflects the well-known key."""
    plugin = self._build_mock_plugin(job_id="test-job-websecret-default-key")
    plugin.cfg_redmesh_secret_store_key = ""
    plugin.r1fs.add_json.side_effect = ["QmSecretCID", "QmConfigCID"]

    with patch.dict("os.environ", {}, clear=True):
      result = self._launch_webapp(
        plugin,
        official_username="admin",
        official_password="secret",
      )

    self.assertNotIn("error", result)
    secret_doc = plugin.r1fs.add_json.call_args_list[0][0][0]
    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(secret_doc["unsafe_key_fallback"])
    self.assertEqual(secret_doc["key_id"], "redmesh:default_plugin_key")
    self.assertTrue(config_dict["secret_store_unsafe_fallback"])
    self.assertEqual(config_dict["secret_store_key_id"], "redmesh:default_plugin_key")

  def test_launch_webapp_scan_takes_the_saved_url_when_none_is_supplied(self):
    """RM-084 P6: the destination is the admitted asset's; a caller may repeat it, never supply it.

    An omitted `target_url` used to be a validation error, because the unbound launch had nowhere
    else to get one from. A bound launch always has the saved URL, so it launches against that.
    """
    plugin = self._build_mock_plugin(job_id="test-job-weberr")
    result = self._launch_webapp(plugin, target_url="")
    self.assertNotIn("error", result)
    self.assertEqual(self._latest_job_config(plugin)["target_url"], "https://example.com/app")

  def test_launch_webapp_scan_rejects_invalid_url_scheme(self):
    """A non-http(s) URL cannot be the saved asset, so it is launching somewhere else (RM-084 P6).

    The scheme itself is checked where an asset is saved (`normalize_target`); at launch the only
    question left is whether the request names that asset, and an ftp URL never does.
    """
    plugin = self._build_mock_plugin(job_id="test-job-webbadurl")
    result = self._launch_webapp(plugin, target_url="ftp://example.com/app")
    self.assertEqual(result["error"], "validation_error")
    self.assertEqual(result["detail"], "Execution target mismatch")
    plugin.r1fs.add_json.assert_not_called()

  def test_launch_network_scan_requires_authorization_with_structured_error(self):
    """Network endpoint returns validation_error when authorization is missing."""
    plugin = self._build_mock_plugin(job_id="test-job-noauth")
    result = self._launch_network(plugin, authorized=False)
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("authorization", result["detail"].lower())

  def test_required_soc_rejects_network_launch_before_persistence(self):
    plugin = self._build_mock_plugin(job_id="soc-required-network")
    plugin.cfg_event_export = {"ENABLED": True, "SIGN_PAYLOADS": False}
    plugin.cfg_wazuh_export = {
      "ENABLED": True,
      "IS_REQUIRED": True,
      "MODE": "http",
      "HTTP_URL": "https://wazuh.example/events",
      "AUTH_MODE": "static",
      "TOKEN_ENV": "REDMESH_WAZUH_TOKEN",
    }

    result = self._launch_network(plugin)

    # RM-139: every launch gates on the deployment's effective wazuh destination, whose credential
    # is missing here, so the required export is unavailable for that reason.
    self.assertEqual(result["error"], "soc_export_required_unavailable")
    self.assertEqual(result["integration_id"], "wazuh")
    self.assertEqual(result["error_class"], "missing_token")
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()

  def test_non_required_soc_does_not_block_network_launch(self):
    plugin = self._build_mock_plugin(job_id="soc-optional-network")
    plugin.cfg_event_export = {"ENABLED": True, "SIGN_PAYLOADS": False}
    plugin.cfg_wazuh_export = {
      "ENABLED": True,
      "IS_REQUIRED": False,
      "MODE": "http",
      "HTTP_URL": "https://wazuh.example/events",
      "AUTH_MODE": "static",
      "TOKEN_ENV": "REDMESH_WAZUH_TOKEN",
      "RETRY_ATTEMPTS": 0,
    }

    result = self._launch_network(plugin)

    self.assertNotIn("error", result)
    self.assertTrue(plugin.r1fs.add_json.called)
    self.assertTrue(plugin.chainstore_hset.called)

  def test_required_soc_rejects_webapp_launch_before_persistence(self):
    plugin = self._build_mock_plugin(job_id="soc-required-webapp")
    plugin.cfg_event_export = {"ENABLED": True, "SIGN_PAYLOADS": False}
    plugin.cfg_wazuh_export = {
      "ENABLED": True,
      "IS_REQUIRED": True,
      "MODE": "wazuh_api",
      "HTTP_URL": "https://wazuh.example/events",
      "AUTH_MODE": "wazuh_jwt",
      "USERNAME": "",
      "PASSWORD_ENV": "REDMESH_WAZUH_PASSWORD",
    }

    result = self._launch_webapp(plugin)

    # RM-139: every launch gates on the deployment's effective wazuh destination, whose credential
    # is missing here, so the required export is unavailable for that reason.
    self.assertEqual(result["error"], "soc_export_required_unavailable")
    self.assertEqual(result["error_class"], "missing_credentials")
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()

  def test_launch_network_scan_rejects_target_confirmation_mismatch(self):
    """Target confirmation must echo the resolved target host."""
    plugin = self._build_mock_plugin(job_id="test-job-confirm")
    result = self._launch_network(plugin, target="192.0.2.10", target_confirmation="192.0.2.11", authorized=True)
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("target_confirmation", result["detail"])

  def test_launch_webapp_scan_enforces_target_allowlist(self):
    """Webapp targets outside the allowlist are rejected before launch."""
    plugin = self._build_mock_plugin(job_id="test-job-allowlist")
    plugin.cfg_scan_target_allowlist = ["internal.example.org"]
    result = self._launch_webapp(
      plugin,
      target_url="https://example.com/app",
    )
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("allowlist", result["detail"])

  def test_launch_webapp_scan_rejects_out_of_scope_api_paths(self):
    """Path-scoped authorization applies to configured API probe paths."""
    plugin = self._build_mock_plugin(job_id="test-job-path-scope")
    plugin.cfg_scan_target_allowlist = ["example.com", "/api/public/"]

    result = self._launch_webapp(
      plugin,
      target_config={
        "login_path": "/api/public/login/",
        "logout_path": "/api/public/logout/",
        "api_security": {
          "function_endpoints": [
            {"path": "/admin/export-users/"},
          ],
        },
      },
    )

    self.assertEqual(result["error"], "validation_error")
    self.assertIn("outside authorized scope", result["detail"])
    self.assertEqual(plugin.r1fs.add_json.call_count, 0)

  def test_launch_webapp_scan_accepts_in_scope_templated_api_paths(self):
    """Templated API paths are normalized and allowed inside the scope prefix."""
    plugin = self._build_mock_plugin(job_id="test-job-path-scope-ok")
    plugin.cfg_scan_target_allowlist = ["example.com", "/api/public/"]

    result = self._launch_webapp(
      plugin,
      target_config={
        "login_path": "/api/public/login/",
        "logout_path": "/api/public/logout/",
        "api_security": {
          "object_endpoints": [
            {"path": "/api/public/users/{id}/"},
          ],
        },
      },
    )

    self.assertNotIn("error", result)

  def test_launch_webapp_scan_persists_the_engagement_not_request_context(self):
    """RM-095: the engagement replaces the request-fed authorization context."""
    plugin = self._build_mock_plugin(job_id="test-job-authctx")
    plugin._log_audit_event = MagicMock()
    plugin.cfg_scan_target_allowlist = ["example.com", "/api/"]

    self._launch_webapp(
      plugin,
      target_confirmation="example.com",
      target_config={
        "login_path": "/api/login/",
        "logout_path": "/api/logout/",
        "discovery": {"scope_prefix": "/api/"},
      },
    )

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["target_confirmation"], "example.com")
    self.assertEqual(config_dict["engagement_id"], "en_00000000-0000-4000-8000-000000000003")
    self.assertNotIn("authorized_tests", config_dict)
    self.assertNotIn("engagement_metadata", config_dict)
    # The node's configured allowlist still reaches the worker, which enforces its path scopes.
    self.assertEqual(config_dict["target_allowlist"], ["example.com", "/api/"])
    self.assertEqual((config_dict["scope_id"], config_dict["authorization_ref"]), ("", ""))
    audit_payload = plugin._log_audit_event.call_args_list[0][0][1]  # RM-313: `test_started` follows the launch event
    self.assertEqual(audit_payload["engagement_id"], "en_00000000-0000-4000-8000-000000000003")
    self.assertEqual(audit_payload["engagement_hash"], "e" * 64)
    self.assertNotIn("scope_id", audit_payload)
    self.assertNotIn("authorization_ref", audit_payload)

  def test_launch_webapp_scan_preserves_api_security_payload(self):
    """OWASP API Top 10 target_config.api_security passes through to JobConfig."""
    plugin = self._build_mock_plugin(job_id="test-job-api-security")

    api_security_payload = {
      "object_endpoints": [
        {"path": "/api/records/{id}/", "test_ids": [1, 2],
         "owner_field": "owner", "tenant_field": "tenant_id"},
      ],
      "function_endpoints": [
        {"path": "/api/admin/users/{uid}/promote/",
         "method": "POST", "privilege": "admin",
         "revert_path": "/api/admin/users/{uid}/demote/"},
      ],
      "token_endpoints": {
        "token_path": "/api/token/",
        "protected_path": "/api/me/",
        "logout_path": "/api/auth/logout/",
      },
      "inventory_paths": {
        "current_version": "/api/v2/",
        "canonical_probe_path": "/api/v2/records/1/",
        "deprecated_paths": ["/api/v1/legacy/"],
      },
    }

    self._launch_webapp(
      plugin,
      target_config={
        "discovery": {"scope_prefix": "/api/"},
        "api_security": api_security_payload,
      },
    )

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    api_security = config_dict["target_config"]["api_security"]
    # Object endpoints preserved
    self.assertEqual(len(api_security["object_endpoints"]), 1)
    self.assertEqual(
      api_security["object_endpoints"][0]["tenant_field"], "tenant_id"
    )
    # Function endpoints + revert path preserved
    self.assertEqual(
      api_security["function_endpoints"][0]["revert_path"],
      "/api/admin/users/{uid}/demote/",
    )
    # Token endpoints preserved
    self.assertEqual(
      api_security["token_endpoints"]["logout_path"], "/api/auth/logout/"
    )
    # Inventory paths preserved
    self.assertEqual(
      api_security["inventory_paths"]["canonical_probe_path"],
      "/api/v2/records/1/",
    )
    self.assertEqual(
      api_security["inventory_paths"]["deprecated_paths"],
      ["/api/v1/legacy/"],
    )

  def test_launch_webapp_scan_applies_safety_policy_caps(self):
    """Graybox launch policy caps weak-auth and discovery budgets and records warnings."""
    plugin = self._build_mock_plugin(job_id="test-job-policy")
    plugin.cfg_graybox_budgets = {
      "AUTH_ATTEMPTS": 3,
      "ROUTE_DISCOVERY": 20,
      "STATEFUL_ACTIONS": 0,
    }

    self._launch_webapp(
      plugin,
      max_weak_attempts=9,
      allow_stateful_probes=True,
      verify_tls=False,
      unsafe_launch_confirmations=["stateful-probes-on", "tls-verification-off"],
      target_config={"discovery": {"scope_prefix": "/api/", "max_pages": 50}},
    )

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["max_weak_attempts"], 3)
    self.assertEqual(config_dict["target_config"]["discovery"]["max_pages"], 20)
    self.assertFalse(config_dict["allow_stateful_probes"])
    warnings = config_dict["safety_policy"]["warnings"]
    self.assertTrue(any("capped" in warning for warning in warnings))
    self.assertTrue(any("TLS verification is disabled" in warning for warning in warnings))

  def test_launch_webapp_scan_rejects_invalid_numeric_safety_values(self):
    plugin = self._build_mock_plugin(job_id="test-job-bad-request-budget")
    result = self._launch_webapp(plugin, request_budget="abc")
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("request_budget", result["detail"])

    plugin = self._build_mock_plugin(job_id="test-job-bad-weak-attempts")
    result = self._launch_webapp(plugin, max_weak_attempts=0)
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("max_weak_attempts", result["detail"])

  def test_launch_webapp_scan_rejects_invalid_target_config_numeric_values(self):
    plugin = self._build_mock_plugin(job_id="test-job-bad-max-requests")
    result = self._launch_webapp(
      plugin,
      target_config={"api_security": {"max_total_requests": "abc"}},
    )
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("api_security.max_total_requests", result["detail"])

    plugin = self._build_mock_plugin(job_id="test-job-bad-discovery")
    result = self._launch_webapp(
      plugin,
      target_config={"discovery": {"scope_prefix": "/api/", "max_pages": -1}},
    )
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("discovery.max_pages", result["detail"])

    plugin = self._build_mock_plugin(job_id="test-job-bad-payload-size")
    result = self._launch_webapp(
      plugin,
      target_config={
        "api_security": {
          "resource_endpoints": [
            {
              "path": "/api/records/",
              "allow_oversized_payload_probe": True,
              "oversized_payload_bytes": 262_145,
            },
          ],
        },
      },
    )
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("oversized_payload_bytes", result["detail"])

  def test_launch_webapp_scan_normalizes_numeric_strings(self):
    plugin = self._build_mock_plugin(job_id="test-job-numeric-strings")
    self._launch_webapp(
      plugin,
      request_budget="42",
      max_weak_attempts="5",
      target_config={
        "discovery": {"scope_prefix": "/api/", "max_pages": "12", "max_depth": "2"},
        "api_security": {
          "object_endpoints": [
            {"path": "/api/records/{id}/", "test_ids": ["1", "2"]},
          ],
        },
      },
    )

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["max_weak_attempts"], 5)
    self.assertEqual(config_dict["target_config"]["discovery"]["max_pages"], 12)
    self.assertEqual(config_dict["target_config"]["discovery"]["max_depth"], 2)
    self.assertEqual(
      config_dict["target_config"]["api_security"]["max_total_requests"],
      42,
    )
    self.assertEqual(
      config_dict["target_config"]["api_security"]["object_endpoints"][0]["test_ids"],
      [1, 2],
    )

  def test_launch_test_rejects_invalid_scan_type(self):
    """Compatibility endpoint rejects unknown scan types with a structured error."""
    plugin = self._build_mock_plugin(job_id="test-job-badtype")
    result = self._launch(plugin, scan_type="invalid-scan-type")
    self.assertEqual(result["error"], "validation_error")
    self.assertIn("Invalid scan_type", result["detail"])

  def test_launch_test_routes_to_scan_type_specific_endpoint(self):
    """Compatibility launch_test routes to network/webapp launch methods."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = MagicMock()
    _stub_launch_actor(plugin)
    plugin.launch_network_scan = MagicMock(return_value={"route": "network"})
    plugin.launch_webapp_scan = MagicMock(return_value={"route": "webapp"})
    # The compat shim calls module-level launchers after resolving account attribution.
    # Route those seams to the MagicMocks above with
    # the historical kwargs-only shape so the assertions below stay meaningful.
    from extensions.business.cybersec.red_mesh.services import launch_api
    for name in ("launch_network_scan", "launch_webapp_scan"):
      patcher = patch.object(launch_api, name, (lambda n: (lambda owner, **kw: getattr(plugin, n)(**kw)))(name))
      patcher.start()
      self.addCleanup(patcher.stop)

    network = PentesterApi01Plugin.launch_test(plugin, target="192.0.2.10", authorized=True, scan_type="network",
                                               engagement_id=_engagement()["engagement_id"])
    # Each launch is admitted against its own asset, and a webapp asset is a URL.
    _stub_launch_actor(plugin, "webapp", "https://example.com/app")
    # A bound webapp launch names its destination once: `target` beside `target_url` is refused.
    webapp = PentesterApi01Plugin.launch_test(plugin,
      engagement_id=_engagement()["engagement_id"],
      target_url="https://example.com/app",
      official_username="admin",
      official_password="secret",
      bearer_token="TOKEN-123",
      api_key="KEY-123",
      bearer_refresh_token="REFRESH-123",
      regular_bearer_token="REGULAR-TOKEN-123",
      regular_api_key="REGULAR-KEY-123",
      gateway_api_key="GATEWAY-KEY-123",
      gateway_bearer_token="GATEWAY-TOKEN-123",
      gateway_bearer_refresh_token="GATEWAY-REFRESH-123",
      request_budget=42,
      authorized=True,
      scan_type="webapp",
    )

    self.assertEqual(network["route"], "network")
    self.assertEqual(webapp["route"], "webapp")
    plugin.launch_network_scan.assert_called_once()
    plugin.launch_webapp_scan.assert_called_once()
    webapp_kwargs = plugin.launch_webapp_scan.call_args.kwargs
    self.assertEqual(webapp_kwargs["bearer_token"], "TOKEN-123")
    self.assertEqual(webapp_kwargs["api_key"], "KEY-123")
    self.assertEqual(webapp_kwargs["bearer_refresh_token"], "REFRESH-123")
    self.assertEqual(webapp_kwargs["gateway_api_key"], "GATEWAY-KEY-123")
    self.assertEqual(webapp_kwargs["gateway_bearer_token"], "GATEWAY-TOKEN-123")
    self.assertEqual(
      webapp_kwargs["gateway_bearer_refresh_token"],
      "GATEWAY-REFRESH-123",
    )
    self.assertEqual(webapp_kwargs["request_budget"], 42)

  def test_launch_test_snapshots_the_engagement(self):
    """RM-095: the job's context and authorization come from the engagement (RM-128: no RoE)."""
    plugin = self._build_mock_plugin(job_id="test-job-ptes-context")

    result = self._launch(plugin)

    self.assertNotIn("error", result)
    config_dict = self._latest_job_config(plugin)
    engagement = _engagement("network")
    self.assertEqual(config_dict["engagement"], engagement["context"])
    self.assertNotIn("roe", config_dict)
    self.assertEqual(config_dict["authorization"], engagement["authorization"])
    self.assertEqual((config_dict["engagement_id"], config_dict["engagement_hash"]),
                     (engagement["engagement_id"], engagement["engagement_hash"]))

  def test_the_job_level_context_parameters_are_gone(self):
    """RM-095 hard gate: the request can no longer carry its own RoE, context or authorization."""
    import inspect
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    removed = {"engagement", "roe", "authorization", "scope_id", "authorization_ref", "engagement_metadata",
               "target_allowlist"}
    for name in ("launch_network_scan", "launch_webapp_scan", "launch_test"):
      parameters = set(inspect.signature(getattr(PentesterApi01Plugin, name)).parameters)
      self.assertFalse(parameters & removed, name)
      self.assertIn("engagement_id", parameters)

  def test_launch_webapp_scan_persists_graybox_enabled_features_only(self):
    """Webapp launches resolve enabled features from the graybox capability set only."""
    plugin = self._build_mock_plugin(job_id="test-job-webfeatures")
    self._launch_webapp(plugin, excluded_features=["_graybox_injection"])

    config_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(config_dict["excluded_features"], ["_graybox_injection"])
    self.assertIn("_graybox_access_control", config_dict["enabled_features"])
    self.assertIn("_graybox_weak_auth", config_dict["enabled_features"])
    self.assertNotIn("_graybox_injection", config_dict["enabled_features"])
    self.assertFalse(any(method.startswith("_service_info_") for method in config_dict["enabled_features"]))
    self.assertFalse(any(method.startswith("_web_test_") for method in config_dict["enabled_features"]))


class TestPhase4FeatureCatalog(unittest.TestCase):
  """Phase 4: feature catalog and scan-type capability modeling."""

  @classmethod
  def _mock_plugin_modules(cls):
    mock_plugin_modules()

  def _build_plugin(self):
    plugin = MagicMock()
    plugin.json_dumps = staticmethod(json.dumps)
    plugin.P = MagicMock()
    return TestPhase1ConfigCID._bind_launch_helpers(plugin)

  def test_get_all_features_filters_by_scan_type(self):
    """Capability discovery is scan-type-aware."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = self._build_plugin()
    network = PentesterApi01Plugin._get_all_features(plugin, scan_type="network")
    webapp = PentesterApi01Plugin._get_all_features(plugin, scan_type="webapp")
    merged = PentesterApi01Plugin._get_all_features(plugin)

    self.assertIn("_service_info_http", network)
    self.assertIn("_post_scan_correlate", network)
    self.assertNotIn("_graybox_access_control", network)
    self.assertIn("_graybox_access_control", webapp)
    self.assertNotIn("_service_info_http", webapp)
    self.assertIn("_graybox_access_control", merged)
    self.assertIn("_service_info_http", merged)

  def test_get_feature_catalog_filters_graybox_category(self):
    """Catalog filtering returns only graybox entries for webapp scans."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = self._build_plugin()
    response = PentesterApi01Plugin.get_feature_catalog(plugin, scan_type="webapp")

    self.assertEqual([item["category"] for item in response["catalog"]], ["graybox"])
    self.assertIn("_graybox_access_control", response["all_methods"])
    self.assertNotIn("_service_info_http", response["all_methods"])

  def test_validate_feature_catalog_rejects_missing_worker_methods(self):
    """Startup validation fails loudly when catalog methods are not executable."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin

    plugin = self._build_plugin()
    bad_catalog = [
      {
        "id": "graybox",
        "label": "Graybox",
        "description": "Broken",
        "category": "graybox",
        "methods": ["_graybox_missing_method"],
      }
    ]

    with patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.FEATURE_CATALOG",
      bad_catalog,
    ):
      with self.assertRaises(RuntimeError):
        PentesterApi01Plugin._validate_feature_catalog(plugin)

  def test_network_features_come_from_explicit_registry(self):
    """Network feature discovery stays tied to the explicit registry order."""
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker
    from extensions.business.cybersec.red_mesh.constants import NETWORK_FEATURE_METHODS, NETWORK_FEATURE_REGISTRY

    self.assertEqual(PentestLocalWorker.get_supported_features(), list(NETWORK_FEATURE_METHODS))
    self.assertEqual(PentestLocalWorker.get_supported_features(categs=True), {
      category: list(methods)
      for category, methods in NETWORK_FEATURE_REGISTRY.items()
    })



class TestPhase2PassFinalization(unittest.TestCase):
  """Phase 2: Single Aggregation + Consolidated Pass Reports."""

  @classmethod
  def _mock_plugin_modules(cls):
    """Install mock modules so pentester_api_01 can be imported without naeural_core."""
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _build_finalize_plugin(self, job_id="test-job", job_pass=1, run_mode="SINGLEPASS",
                              llm_enabled=False, r1fs_returns=None):
    """Build a mock plugin pre-configured for _maybe_finalize_pass testing."""
    plugin = MagicMock()
    # These lifecycle tests assume explicitly verified current/new-pass authority.
    # Tenant denial and unknown-rollout cases are exercised at the real admission seam.
    plugin._execution_operation_allowed = MagicMock(return_value=True)
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "launcher-alias"
    plugin.REDMESH_ATTESTATION_NETWORK = "unit-test"
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_llm_agent = {
      "ENABLED": llm_enabled,
      "TIMEOUT": 30,
      "AUTO_ANALYSIS_TYPE": "security_assessment",
    }
    plugin.cfg_llm_agent_api_host = "localhost"
    plugin.cfg_llm_agent_api_port = 8080
    plugin.cfg_monitor_interval = 60
    plugin.cfg_monitor_jitter = 0
    plugin.cfg_attestation = {"ENABLED": True, "PRIVATE_KEY": "", "MIN_SECONDS_BETWEEN_SUBMITS": 300, "RETRIES": 2}
    plugin.time.return_value = 1000100.0
    plugin.json_dumps.return_value = "{}"
    plugin._automatic_analysis_state = None
    if llm_enabled:
      executor = MagicMock()

      def submit_immediately(fn, *args, **kwargs):
        future = Future()
        try:
          future.set_result(fn(*args, **kwargs))
        except Exception as exc:
          future.set_exception(exc)
        return future

      executor.submit.side_effect = submit_immediately
      plugin._get_manual_analysis_executor.return_value = executor

    # R1FS mock
    plugin.r1fs = MagicMock()
    cid_counter = {"n": 0}
    def fake_add_json(data, show_logs=True):
      cid_counter["n"] += 1
      if r1fs_returns is not None:
        return r1fs_returns.get(cid_counter["n"], f"QmCID{cid_counter['n']}")
      return f"QmCID{cid_counter['n']}"
    plugin.r1fs.add_json.side_effect = fake_add_json

    # Job config in R1FS
    plugin.r1fs.get_json.return_value = {
      "target": "example.com", "start_port": 1, "end_port": 1024,
      "run_mode": run_mode, "enabled_features": [], "monitor_interval": 60,
    }

    # Build job_specs with two finished workers
    job_specs = {
      "job_id": job_id,
      "job_status": "RUNNING",
      "job_pass": job_pass,
      "run_mode": run_mode,
      "launcher": "launcher-node",
      "launcher_alias": "launcher-alias",
      "target": "example.com",
      "task_name": "Test",
      "start_port": 1,
      "end_port": 1024,
      "date_created": 1000000.0,
      "risk_score": 0,
      "job_config_cid": "QmConfigCID",
      "workers": {
        "worker-A": {"start_port": 1, "end_port": 512, "finished": True, "report_cid": "QmReportA"},
        "worker-B": {"start_port": 513, "end_port": 1024, "finished": True, "report_cid": "QmReportB"},
      },
      "timeline": [{"type": "created", "label": "Created", "date": 1000000.0, "actor": "launcher-alias", "actor_type": "system", "meta": {}}],
      "pass_reports": [],
      # RM-108 phase 5: admission never yields a job with no execution_binding; the reauthorization
      # check reads this same record back via chainstore_hget, matching CStore's current state.
      "execution_binding": binding_payload(),
    }

    plugin.chainstore_hgetall.return_value = {job_id: job_specs}
    plugin.chainstore_hget.side_effect = lambda hkey, key: job_specs if key == job_id else None
    plugin.chainstore_hset = MagicMock()

    Plugin = self._get_plugin_class()
    plugin._count_nested_findings = lambda section: Plugin._count_nested_findings(section)
    plugin._count_all_findings = lambda report: Plugin._count_all_findings(plugin, report)
    plugin._summarize_worker_findings = lambda report: Plugin._summarize_worker_findings(report)

    return plugin, job_specs

  def _sample_node_report(
    self,
    start_port=1,
    end_port=512,
    open_ports=None,
    findings=None,
    graybox_findings=None,
    web_findings=None,
    correlation_findings=None,
  ):
    """Build a sample node report dict."""
    report = {
      "start_port": start_port,
      "end_port": end_port,
      "open_ports": open_ports or [80, 443],
      "ports_scanned": end_port - start_port + 1,
      "nr_open_ports": len(open_ports or [80, 443]),
      "service_info": {},
      "web_tests_info": {},
      "completed_tests": ["port_scan"],
      "port_protocols": {"80": "http", "443": "https"},
      "port_banners": {},
      "correlation_findings": correlation_findings or [],
      "graybox_results": {},
    }
    if findings:
      # Add findings under service_info for port 80
      report["service_info"] = {
        "80": {
          "_service_info_http": {
            "findings": findings,
          }
        }
      }
    if web_findings:
      report["web_tests_info"] = {
        "80": {
          "_web_test_xss": {
            "findings": web_findings,
          }
        }
      }
    if graybox_findings:
      report["graybox_results"] = {
        "443": {
          "_graybox_test": {
            "findings": graybox_findings,
          }
        }
      }
    return report

  def _configure_successful_pass_finalization(self, plugin, job_specs):
    report_a = self._sample_node_report(1, 512, [80])
    report_b = self._sample_node_report(513, 1024, [443])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a, "worker-B": report_b})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80, 443],
      "service_info": {},
      "web_tests_info": {},
      "completed_tests": ["port_scan"],
      "ports_scanned": 1024,
      "nr_open_ports": 2,
      "port_protocols": {"80": "http", "443": "https"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 25, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    plugin._log_audit_event = MagicMock()

  def test_single_aggregation(self):
    """_collect_node_reports called exactly once per pass finalization."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()

    # Mock _collect_node_reports and _get_aggregated_report
    report_a = self._sample_node_report(1, 512, [80])
    report_b = self._sample_node_report(513, 1024, [443])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a, "worker-B": report_b})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80, 443], "service_info": {}, "web_tests_info": {},
      "completed_tests": ["port_scan"], "ports_scanned": 1024,
      "nr_open_ports": 2, "port_protocols": {"80": "http", "443": "https"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 25, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # _collect_node_reports called exactly once
    plugin._collect_node_reports.assert_called_once()

  def test_pass_report_cid_in_r1fs(self):
    """PassReport stored in R1FS with correct fields."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {"findings_score": 5}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # r1fs.add_json called twice: once for aggregated data, once for PassReport
    self.assertEqual(plugin.r1fs.add_json.call_count, 2)

    # Second call is the PassReport
    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(pass_report_dict["pass_nr"], 1)
    self.assertIn("aggregated_report_cid", pass_report_dict)
    self.assertIn("worker_reports", pass_report_dict)
    self.assertEqual(pass_report_dict["risk_score"], 10)
    self.assertIn("risk_breakdown", pass_report_dict)
    self.assertIn("date_started", pass_report_dict)
    self.assertIn("date_completed", pass_report_dict)

  def test_pass_report_worker_meta_counts_findings_before_aggregation(self):
    """WorkerReportMeta evidence is captured before aggregate mutation/dedup."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()

    report_a = self._sample_node_report(
      1,
      512,
      [443],
      findings=[{"title": "svc"}],
      web_findings=[{"title": "web"}],
      graybox_findings=[
        {"scenario_id": "S1", "status": "vulnerable"},
        {"scenario_id": "S2", "status": "not_vulnerable"},
      ],
      correlation_findings=[{"title": "corr"}],
    )
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    def aggregate_after_mutating_raw_reports(*_args, **_kwargs):
      for section_name in ("service_info", "web_tests_info", "graybox_results"):
        for port_entry in report_a[section_name].values():
          for probe_entry in port_entry.values():
            if isinstance(probe_entry, dict):
              probe_entry["findings"] = []
      report_a["correlation_findings"] = []
      return {
        "open_ports": [443], "service_info": {}, "web_tests_info": {},
        "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
        "port_protocols": {"443": "https"}, "graybox_results": {},
      }

    plugin._get_aggregated_report = MagicMock(side_effect=aggregate_after_mutating_raw_reports)
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "scan_type": "webapp"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {"findings_score": 5}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    worker_meta = pass_report_dict["worker_reports"]["worker-A"]
    self.assertEqual(worker_meta["nr_findings"], 5)
    self.assertEqual(worker_meta["finding_counts"], {"INFO": 5})
    self.assertEqual(len(worker_meta["finding_signatures"]), 5)

  def test_aggregated_report_separate_cid(self):
    """aggregated_report_cid is a separate R1FS write from the PassReport."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(r1fs_returns={1: "QmAggCID", 2: "QmPassCID"})

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # First R1FS write = aggregated data, second = PassReport
    agg_dict = plugin.r1fs.add_json.call_args_list[0][0][0]
    pass_dict = plugin.r1fs.add_json.call_args_list[1][0][0]

    # The PassReport references the aggregated CID
    self.assertEqual(pass_dict["aggregated_report_cid"], "QmAggCID")

    # Aggregated data should have open_ports (from AggregatedScanData)
    self.assertIn("open_ports", agg_dict)

  def test_continuous_pass_returns_job_status_to_running(self):
    """Continuous monitoring jobs re-enter RUNNING after pass finalization."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertIsNotNone(job_specs.get("next_pass_at"))

  def test_continuous_pass_cap_stops_and_archives_job(self):
    """Continuous jobs stop and archive instead of scheduling pass 101."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(
      run_mode="CONTINUOUS_MONITORING",
      job_pass=MAX_CONTINUOUS_PASSES,
    )

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    plugin._log_audit_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "STOPPED")
    self.assertIsNone(job_specs.get("next_pass_at"))
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    plugin._clear_live_progress.assert_called_once()
    plugin._log_audit_event.assert_called_once_with("continuous_pass_cap_reached", {
      "job_id": job_specs["job_id"],
      "pass_nr": MAX_CONTINUOUS_PASSES,
      "max_continuous_passes": MAX_CONTINUOUS_PASSES,
    }, required=False)
    event_types = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("pass_cap_reached", event_types)
    self.assertIn("stopped", event_types)

  def test_continuous_pass_cap_handles_recovered_over_cap_state(self):
    """Recovered continuous jobs already over cap are stopped cleanly."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(
      run_mode="CONTINUOUS_MONITORING",
      job_pass=MAX_CONTINUOUS_PASSES + 2,
    )

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    plugin._log_audit_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "STOPPED")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    plugin._log_audit_event.assert_called_once()

  def test_finding_id_deterministic(self):
    """Same input produces same finding_id; different title produces different id."""
    PentesterApi01Plugin = self._get_plugin_class()

    aggregated = {
      "open_ports": [80], "ports_scanned": 100, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
      "service_info": {
        "80": {
          "_service_info_http": {
            "findings": [
              {"title": "SQL Injection", "severity": "HIGH", "cwe_id": "CWE-89", "confidence": "firm"},
            ]
          }
        }
      },
      "web_tests_info": {},
      "correlation_findings": [],
    }

    risk1, findings1 = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)
    risk2, findings2 = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)

    self.assertEqual(findings1[0]["finding_id"], findings2[0]["finding_id"])

    # Different title → different finding_id
    aggregated2 = {
      "open_ports": [80], "ports_scanned": 100, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
      "service_info": {
        "80": {
          "_service_info_http": {
            "findings": [
              {"title": "XSS Vulnerability", "severity": "HIGH", "cwe_id": "CWE-79", "confidence": "firm"},
            ]
          }
        }
      },
      "web_tests_info": {},
      "correlation_findings": [],
    }
    _, findings3 = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated2)
    self.assertNotEqual(findings1[0]["finding_id"], findings3[0]["finding_id"])

  def test_finding_id_cwe_collision(self):
    """Same CWE, different title, same port+probe → different finding_ids."""
    PentesterApi01Plugin = self._get_plugin_class()

    aggregated = {
      "open_ports": [80], "ports_scanned": 100, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
      "service_info": {
        "80": {
          "_web_test_xss": {
            "findings": [
              {"title": "Reflected XSS in search", "severity": "HIGH", "cwe_id": "CWE-79", "confidence": "certain"},
              {"title": "Stored XSS in comment", "severity": "HIGH", "cwe_id": "CWE-79", "confidence": "certain"},
            ]
          }
        }
      },
      "web_tests_info": {},
      "correlation_findings": [],
    }

    _, findings = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)
    self.assertEqual(len(findings), 2)
    self.assertNotEqual(findings[0]["finding_id"], findings[1]["finding_id"])

  def test_finding_enrichment_fields(self):
    """Each finding has finding_id, port, protocol, probe, category."""
    PentesterApi01Plugin = self._get_plugin_class()

    aggregated = {
      "open_ports": [443], "ports_scanned": 100, "nr_open_ports": 1,
      "port_protocols": {"443": "https"},
      "service_info": {
        "443": {
          "_service_info_ssl": {
            "findings": [
              {"title": "Weak TLS", "severity": "MEDIUM", "cwe_id": "CWE-326", "confidence": "certain"},
            ]
          }
        }
      },
      "web_tests_info": {},
      "correlation_findings": [],
    }

    _, findings = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)
    self.assertEqual(len(findings), 1)
    f = findings[0]
    self.assertIn("finding_id", f)
    self.assertEqual(len(f["finding_id"]), 16)  # 16-char hex
    self.assertEqual(f["port"], 443)
    self.assertEqual(f["protocol"], "https")
    self.assertEqual(f["probe"], "_service_info_ssl")
    self.assertEqual(f["category"], "service")

  def test_port_protocols_none(self):
    """port_protocols is None → protocol defaults to 'unknown' (no crash)."""
    PentesterApi01Plugin = self._get_plugin_class()

    aggregated = {
      "open_ports": [22], "ports_scanned": 100, "nr_open_ports": 1,
      "port_protocols": None,
      "service_info": {
        "22": {
          "_service_info_ssh": {
            "findings": [
              {"title": "Weak SSH key", "severity": "LOW", "cwe_id": "CWE-320", "confidence": "firm"},
            ]
          }
        }
      },
      "web_tests_info": {},
      "correlation_findings": [],
    }

    _, findings = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)
    self.assertEqual(len(findings), 1)
    self.assertEqual(findings[0]["protocol"], "unknown")

  def test_llm_success_no_llm_failed(self):
    """LLM succeeds → llm_failed absent from serialized PassReport."""
    from extensions.business.cybersec.red_mesh.models import PassReport

    pr = PassReport(
      pass_nr=1, date_started=1000.0, date_completed=1100.0, duration=100.0,
      aggregated_report_cid="QmAgg",
      worker_reports={},
      risk_score=50,
      llm_analysis="# Analysis\nAll good.",
      quick_summary="No critical issues found.",
      llm_failed=None,  # success
    )
    d = pr.to_dict()
    self.assertNotIn("llm_failed", d)
    self.assertEqual(d["llm_analysis"], "# Analysis\nAll good.")

  def test_llm_failure_flag_and_timeline(self):
    """Structured LLM validation failure → llm_failed: True, timeline event added."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    def _structured_failure(*_args, **_kwargs):
      plugin._last_structured_llm_failed = True
      return {"background_draft": "[AI generation failed validation]", "error": True}

    plugin._run_structured_report_sections = MagicMock(side_effect=_structured_failure)
    plugin._run_aggregated_llm_analysis = MagicMock(side_effect=AssertionError("legacy raw LLM path must not run"))
    plugin._run_quick_summary_analysis = MagicMock(side_effect=AssertionError("legacy quick summary path must not run"))

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # Check PassReport has llm_failed=True
    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(pass_report_dict.get("llm_failed"))
    self.assertTrue(pass_report_dict["llm_report_sections"]["error"])
    plugin._run_structured_report_sections.assert_called_once()

    # Check timeline event was emitted for llm_failed
    llm_failed_calls = [
      c for c in plugin._emit_timeline_event.call_args_list
      if c[0][1] == "llm_failed"
    ]
    self.assertEqual(len(llm_failed_calls), 1)
    # _emit_timeline_event(job_specs, "llm_failed", label, meta={"pass_nr": ...})
    call_kwargs = llm_failed_calls[0][1]  # keyword args
    meta = call_kwargs.get("meta", {})
    self.assertIn("pass_nr", meta)

  def test_finalization_uses_structured_llm_only(self):
    """PTES finalization must not call legacy raw aggregate/quick-summary LLM paths."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    def _structured_success(*_args, **_kwargs):
      plugin._last_structured_llm_failed = False
      return {
        "executive_headline": "Structured headline",
        "background_draft": "Structured summary",
        "overall_posture": "Structured posture",
        "recommendation_summary": ["Patch exposed services"],
        "conclusion": "Structured conclusion",
      }

    plugin._run_structured_report_sections = MagicMock(side_effect=_structured_success)
    plugin._run_aggregated_llm_analysis = MagicMock(side_effect=AssertionError("legacy raw LLM path must not run"))
    plugin._run_quick_summary_analysis = MagicMock(side_effect=AssertionError("legacy quick summary path must not run"))

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    plugin._run_quick_summary_analysis.assert_not_called()
    plugin._run_aggregated_llm_analysis.assert_not_called()
    plugin._run_structured_report_sections.assert_called_once()
    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(pass_report_dict["quick_summary"], "Structured headline")
    self.assertIn("## Overall Posture", pass_report_dict["llm_analysis"])
    self.assertIn("Structured posture", pass_report_dict["llm_analysis"])

  def test_automatic_analysis_yields_and_resumes_without_stale_recovery(self):
    """Pending model work returns promptly and is consumed once on a later turn."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)
    self._configure_successful_pass_finalization(plugin, job_specs)
    future = Future()
    executor = MagicMock()
    executor.submit.return_value = future
    plugin._get_manual_analysis_executor.return_value = executor
    sections = {
      "executive_headline": "Structured headline",
      "overall_posture": "Structured posture",
      "recommendation_summary": ["Patch exposed services"],
      "conclusion": "Structured conclusion",
    }

    started = time.monotonic()
    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    self.assertLess(time.monotonic() - started, 0.1)

    self.assertEqual(job_specs["job_status"], "ANALYZING")
    self.assertEqual(job_specs["pass_reports"], [])
    self.assertIsNotNone(plugin._automatic_analysis_state)
    executor.submit.assert_called_once()

    started = time.monotonic()
    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    self.assertLess(time.monotonic() - started, 0.1)

    executor.submit.assert_called_once()
    plugin._collect_node_reports.assert_called_once()
    plugin._log_audit_event.assert_not_called()

    plugin._last_structured_llm_failed = False
    future.set_result(sections)
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    self.assertIsNone(plugin._automatic_analysis_state)
    executor.submit.assert_called_once()
    plugin._log_audit_event.assert_not_called()

  def test_soft_stop_during_automatic_analysis_is_preserved_on_resume(self):
    """A responsive soft stop requested while analysis runs must end the pass."""
    PentesterApi01Plugin = self._get_plugin_class()
    from extensions.business.cybersec.red_mesh.services.control import stop_monitoring

    plugin, job_specs = self._build_finalize_plugin(
      run_mode="CONTINUOUS_MONITORING",
      llm_enabled=True,
    )
    self._configure_successful_pass_finalization(plugin, job_specs)
    future = Future()
    executor = MagicMock()
    executor.submit.return_value = future
    plugin._get_manual_analysis_executor.return_value = executor
    plugin.chainstore_hget.return_value = job_specs

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    self.assertEqual(job_specs["job_status"], "ANALYZING")

    stop_result = stop_monitoring(plugin, job_specs["job_id"], stop_type="SOFT")
    self.assertEqual(stop_result["job_status"], "SCHEDULED_FOR_STOP")

    plugin._last_structured_llm_failed = False
    future.set_result({"executive_headline": "Analysis complete"})
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "STOPPED")
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    self.assertIsNone(plugin._automatic_analysis_state)
    executor.submit.assert_called_once()

  def test_stop_monitoring_refuses_a_stored_record_the_normalizer_refuses(self):
    """RM-108 phase 5: with no checked_job, stop_monitoring reads and normalizes the stored record
    itself. A record the normalizer refuses (foreign key, no launcher) must be refused here too,
    not dereferenced as if it were a normal job_specs dict."""
    from extensions.business.cybersec.red_mesh.services.control import stop_monitoring

    plugin, job_specs = self._build_finalize_plugin()
    plugin.chainstore_hget.return_value = job_specs
    plugin._normalize_job_record = MagicMock(return_value=(None, None))
    plugin._log_audit_event = MagicMock()

    result = stop_monitoring(plugin, job_specs["job_id"], stop_type="HARD")

    self.assertEqual(result.get("error"), "job_not_found")
    plugin._emit_timeline_event.assert_not_called()
    plugin._log_audit_event.assert_not_called()

  def test_automatic_analysis_future_failure_keeps_existing_llm_failure_path(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)
    self._configure_successful_pass_finalization(plugin, job_specs)
    future = Future()
    executor = MagicMock()
    executor.submit.return_value = future
    plugin._get_manual_analysis_executor.return_value = executor

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    future.set_exception(RuntimeError("provider failed"))
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(pass_report_dict["llm_failed"])
    self.assertIsNone(pass_report_dict.get("llm_report_sections"))
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertIsNone(plugin._automatic_analysis_state)

  def test_automatic_analysis_submit_failure_keeps_existing_llm_failure_path(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)
    self._configure_successful_pass_finalization(plugin, job_specs)
    executor = MagicMock()
    executor.submit.side_effect = RuntimeError("executor unavailable")
    plugin._get_manual_analysis_executor.return_value = executor

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertTrue(pass_report_dict["llm_failed"])
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertIsNone(plugin._automatic_analysis_state)

  def test_terminal_job_cancels_pending_automatic_analysis(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)
    self._configure_successful_pass_finalization(plugin, job_specs)
    future = Future()
    executor = MagicMock()
    executor.submit.return_value = future
    plugin._get_manual_analysis_executor.return_value = executor

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    job_specs["job_status"] = "FINALIZED"
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertTrue(future.cancelled())
    self.assertIsNone(plugin._automatic_analysis_state)
    executor.submit.assert_called_once()
    self.assertEqual(job_specs["pass_reports"], [])

  def test_changed_report_identity_cancels_pending_automatic_analysis(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(llm_enabled=True)
    self._configure_successful_pass_finalization(plugin, job_specs)
    future = Future()
    replacement_future = Future()
    executor = MagicMock()
    executor.submit.side_effect = [future, replacement_future]
    plugin._get_manual_analysis_executor.return_value = executor

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    job_specs["workers"]["worker-A"]["report_cid"] = "QmChanged"
    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertTrue(future.cancelled())
    self.assertIsNotNone(plugin._automatic_analysis_state)
    self.assertIn(
      ("worker-A", "QmChanged"),
      plugin._automatic_analysis_state["report_identity"],
    )
    self.assertEqual(executor.submit.call_count, 2)
    self.assertEqual(job_specs["pass_reports"], [])

  def test_pass_reports_survive_typed_job_record_rewrites(self):
    """Pass reports must stay attached after typed repository rewrites the job dict."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["scan_type"] = "network"
    job_specs["target_url"] = ""
    plugin.chainstore_hget.return_value = job_specs

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {"80": "http"},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "scan_type": "network"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 10, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(len(job_specs["pass_reports"]), 1)
    self.assertEqual(job_specs["pass_reports"][0]["pass_nr"], 1)
    archived_job_specs = plugin._build_job_archive.call_args[0][1]
    self.assertEqual(len(archived_job_specs["pass_reports"]), 1)

  def test_finalization_runs_nis2_ensure_after_pass_report(self):
    """Completed pass finalization triggers default-on NIS2 assessment ensure."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)

    with patch(
      "extensions.business.cybersec.red_mesh.services.finalization.ensure_rulebook_assessment",
      return_value={"status": "ok", "artifact_cid": "QmRulebook", "pass_nr": 1},
    ) as ensure_mock:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    ensure_mock.assert_called_once_with(plugin, job_specs["job_id"], pass_nr=1)
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_nis2_ensure_failure_does_not_block_finalization(self):
    """NIS2 generation is best-effort and must not fail the scan."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)

    with patch(
      "extensions.business.cybersec.red_mesh.services.finalization.ensure_rulebook_assessment",
      return_value={"status": "error", "error": "artifact_write_failed"},
    ) as ensure_mock:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    ensure_mock.assert_called_once_with(plugin, job_specs["job_id"], pass_nr=1)
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_continuous_pass_runs_nis2_ensure_before_next_pass_schedule(self):
    """Continuous jobs refresh NIS2 readiness against each completed pass."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)

    with patch(
      "extensions.business.cybersec.red_mesh.services.finalization.ensure_rulebook_assessment",
      return_value={"status": "ok", "artifact_cid": "QmRulebook", "pass_nr": 1},
    ) as ensure_mock:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    ensure_mock.assert_called_once_with(plugin, job_specs["job_id"], pass_nr=1)
    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertIsNotNone(job_specs["next_pass_at"])
    plugin._build_job_archive.assert_not_called()

  def test_aggregated_report_write_failure(self):
    """R1FS fails for aggregated → pass finalization skipped, no partial state."""
    PentesterApi01Plugin = self._get_plugin_class()
    # First R1FS write (aggregated) returns None = failure
    plugin, job_specs = self._build_finalize_plugin(r1fs_returns={1: None, 2: "QmPassCID"})

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # CStore should NOT have pass_reports appended
    self.assertEqual(len(job_specs["pass_reports"]), 0)
    # CStore hset was called for intermediate status updates (COLLECTING, ANALYZING, FINALIZING)
    # but NOT for finalization — verify job_status is NOT FINALIZED in the last write
    for call_args in plugin.chainstore_hset.call_args_list:
      value = call_args.kwargs.get("value") or call_args[1].get("value") if len(call_args) > 1 else None
      if isinstance(value, dict):
        self.assertNotEqual(value.get("job_status"), "FINALIZED")

  def test_pass_report_write_failure(self):
    """R1FS fails for pass report → CStore pass_reports not appended."""
    PentesterApi01Plugin = self._get_plugin_class()
    # First R1FS write (aggregated) succeeds, second (pass report) fails
    plugin, job_specs = self._build_finalize_plugin(r1fs_returns={1: "QmAggCID", 2: None})

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # CStore should NOT have pass_reports appended
    self.assertEqual(len(job_specs["pass_reports"]), 0)
    # CStore hset was called for status updates but NOT for finalization
    for call_args in plugin.chainstore_hset.call_args_list:
      value = call_args.kwargs.get("value") or call_args[1].get("value") if len(call_args) > 1 else None
      if isinstance(value, dict):
        self.assertNotEqual(value.get("job_status"), "FINALIZED")

  def test_launcher_recovers_stale_analyzing_job_with_all_reports(self):
    """Launcher-owned ANALYZING job with all worker reports re-enters finalization."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["job_status"] = "ANALYZING"
    self._configure_successful_pass_finalization(plugin, job_specs)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    plugin._collect_node_reports.assert_called_once()
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    plugin._log_audit_event.assert_called_once_with(
      "stale_intermediate_finalization_recovery",
      {
        "job_id": job_specs["job_id"],
        "launcher": "launcher-node",
        "previous_status": "ANALYZING",
        "pass_nr": 1,
        "worker_count": 2,
      },
    )

  def test_non_launcher_does_not_recover_stale_intermediate_job(self):
    """Worker/non-launcher nodes must observe stale jobs without mutating them."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    plugin.ee_addr = "worker-A"
    job_specs["job_status"] = "ANALYZING"
    self._configure_successful_pass_finalization(plugin, job_specs)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "ANALYZING")
    self.assertEqual(job_specs["pass_reports"], [])
    plugin._collect_node_reports.assert_not_called()
    plugin._build_job_archive.assert_not_called()
    plugin._log_audit_event.assert_not_called()

  def test_launcher_does_not_recover_stale_intermediate_with_unfinished_worker(self):
    """Recovery waits until every expected worker is finished."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["job_status"] = "ANALYZING"
    job_specs["workers"]["worker-B"]["finished"] = False
    self._configure_successful_pass_finalization(plugin, job_specs)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "ANALYZING")
    self.assertEqual(job_specs["pass_reports"], [])
    plugin._collect_node_reports.assert_not_called()
    plugin._log_audit_event.assert_not_called()

  def test_launcher_does_not_recover_stale_intermediate_with_missing_report_cid(self):
    """Recovery waits until every expected worker has a persisted report CID."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["job_status"] = "ANALYZING"
    job_specs["workers"]["worker-B"]["report_cid"] = None
    self._configure_successful_pass_finalization(plugin, job_specs)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "ANALYZING")
    self.assertEqual(job_specs["pass_reports"], [])
    plugin._collect_node_reports.assert_not_called()
    plugin._log_audit_event.assert_not_called()

  def test_pass_report_write_failure_retries_on_later_launcher_loop(self):
    """A failed pass-report write leaves a retryable intermediate job."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(r1fs_returns={
      1: "QmAggCID",
      2: None,
      3: "QmAggRetryCID",
      4: "QmPassRetryCID",
    })
    self._configure_successful_pass_finalization(plugin, job_specs)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "COLLECTING")
    self.assertEqual(job_specs["pass_reports"], [])
    plugin._build_job_archive.assert_not_called()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    self.assertEqual(job_specs["pass_reports"][0]["report_cid"], "QmPassRetryCID")
    self.assertEqual(plugin._collect_node_reports.call_count, 2)
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    plugin._log_audit_event.assert_called_once_with(
      "stale_intermediate_finalization_recovery",
      {
        "job_id": job_specs["job_id"],
        "launcher": "launcher-node",
        "previous_status": "COLLECTING",
        "pass_nr": 1,
        "worker_count": 2,
      },
    )

  @staticmethod
  def _serve_stored_r1fs(plugin):
    """R1FS reads return what the run stored (by CID); anything else is the job config."""
    config = plugin.r1fs.get_json.return_value
    def stored(cid, *args, **kwargs):
      cids = {f"QmCID{i + 1}": c.args[0] for i, c in enumerate(plugin.r1fs.add_json.call_args_list)}
      value = cids.get(cid, config)
      return json.loads(value) if isinstance(value, str) else value
    plugin.r1fs.get_json.side_effect = stored

  def _crash_after_finalizing_write(self, plugin):
    class _Exit(BaseException):
      pass
    target = "extensions.business.cybersec.red_mesh.services.finalization._ensure_rulebook_assessment_after_pass"
    with patch(target, side_effect=_Exit), self.assertRaises(_Exit):
      self._get_plugin_class()._maybe_finalize_pass(plugin)
    self._serve_stored_r1fs(plugin)

  def test_crash_after_finalizing_write_resumes_the_tail_without_rerunning_the_pass(self):
    """I-268: a launcher that exits between the FINALIZING write and the archive leaves a job that
    the next loop finishes from its stored artifacts: no second report, score or attestation."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)
    self._crash_after_finalizing_write(plugin)
    self.assertEqual((job_specs["job_status"], len(job_specs["pass_reports"])), ("FINALIZING", 1))
    plugin._build_job_archive.assert_not_called()
    stores = plugin.r1fs.add_json.call_count

    ledger = "extensions.business.cybersec.red_mesh.services.finalization._record_engagement_ledger_after_pass"
    with patch(ledger, side_effect=lambda owner, key, specs, *a, **kw: specs) as hook:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    self.assertEqual(plugin.r1fs.add_json.call_count, stores)  # nothing stored again
    plugin._compute_risk_and_findings.assert_called_once()
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    self.assertEqual(hook.call_args.kwargs["pass_report_cid"], job_specs["pass_reports"][0]["report_cid"])
    events = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertEqual(events.count("scan_completed"), 1)  # the crashed run never reached it
    plugin._log_audit_event.assert_called_once_with(
      "stale_finalizing_recovery",
      {"job_id": job_specs["job_id"], "launcher": "launcher-node", "run_mode": "SINGLEPASS", "pass_nr": 1},
    )

  def test_resume_waits_while_the_stored_artifacts_are_unreadable_and_retries_once_a_minute(self):
    """I-268: no end state is picked on a guess; the retry is throttled and audited once."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)
    self._crash_after_finalizing_write(plugin)
    plugin.r1fs.get_json.side_effect = lambda *a, **kw: None

    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    PentesterApi01Plugin._maybe_finalize_pass(plugin)  # same minute: skipped

    self.assertEqual(job_specs["job_status"], "FINALIZING")
    plugin._build_job_archive.assert_not_called()
    self.assertEqual(plugin.r1fs.get_json.call_count, 1)
    self._serve_stored_r1fs(plugin)
    plugin.time.return_value += 61
    PentesterApi01Plugin._maybe_finalize_pass(plugin)
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(plugin._log_audit_event.call_count, 1)

  def test_resume_waits_while_one_worker_report_is_unreadable(self):
    """I-268: a partial worker-report read is not enough to finish the pass."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)
    self._crash_after_finalizing_write(plugin)
    reports = plugin._collect_node_reports.return_value
    plugin._collect_node_reports.return_value = {"worker-A": reports["worker-A"]}

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZING")
    plugin._build_job_archive.assert_not_called()

  def test_finalizing_wedge_after_an_empty_abort_fails_the_job(self):
    """I-268: the resumed tail keeps the uninterrupted outcome of a first pass that tested nothing."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    self._configure_successful_pass_finalization(plugin, job_specs)
    plugin._get_aggregated_report.return_value = {
      **plugin._get_aggregated_report.return_value, "aborted": True, "abort_phase": "authentication",
      "abort_reason": "login failed", "abort_reason_class": "auth_failed"}
    self._crash_after_finalizing_write(plugin)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual((job_specs["job_status"], job_specs["failure_class"]), ("FAILED", "scan_aborted"))
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_continuous_finalizing_wedge_schedules_the_next_pass(self):
    """I-268: a continuous job stuck in FINALIZING with its pass report goes back to RUNNING."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    self._crash_after_finalizing_write(plugin)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertEqual(job_specs["next_pass_at"], 1000100.0 + 60)
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    plugin._build_job_archive.assert_not_called()

  def test_continuous_finalizing_wedge_keeps_a_soft_stop(self):
    """I-268: a soft stop scheduled before the crash stops the job instead of starting a new pass."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["job_status"] = "SCHEDULED_FOR_STOP"
    job_specs["timeline"].append({"type": "scheduled_for_stop", "label": "Stop scheduled", "date": 1000050.0})
    self._crash_after_finalizing_write(plugin)
    self.assertEqual(job_specs["job_status"], "FINALIZING")

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "STOPPED")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_resume_whose_archive_fails_keeps_the_end_state_for_the_archive_retry(self):
    """I-268: the end state is written before the archive, so a failed archive leaves STOPPED, not
    FINALIZING, and the stop is not re-sent."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["job_status"] = "SCHEDULED_FOR_STOP"
    job_specs["timeline"].append({"type": "scheduled_for_stop", "label": "Stop scheduled", "date": 1000050.0})
    self._crash_after_finalizing_write(plugin)
    stored = {**job_specs, "job_status": "FINALIZING"}  # CStore; the archive build (a mock) writes nothing
    plugin.chainstore_hget.side_effect = lambda *a, **kw: dict(stored)

    target = "extensions.business.cybersec.red_mesh.services.finalization._write_job_record"
    with patch(target, side_effect=lambda owner, key, specs, context: specs) as write:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    kept = [c.args[2]["job_status"] for c in write.call_args_list
            if c.kwargs.get("context") == "finalize_terminal"]
    self.assertEqual(kept, ["STOPPED"])

  def test_soft_stop_writes_the_end_state_before_the_archive(self):
    """I-268: on the uninterrupted path too, a failed archive leaves STOPPED for the archive retry,
    so the next tick does not resume the tail and send the stop event again."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["job_status"] = "SCHEDULED_FOR_STOP"
    order = []
    plugin._build_job_archive.side_effect = lambda *a, **kw: order.append("archive")

    target = "extensions.business.cybersec.red_mesh.services.finalization._write_job_record"
    def write(owner, key, specs, context):
      order.append((context, specs["job_status"]))
      return specs
    with patch(target, side_effect=write):
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertLess(order.index(("finalize_terminal", "STOPPED")), order.index("archive"))

  def test_continuous_finalizing_wedge_at_the_pass_cap_stops_with_its_events(self):
    """I-268: the resumed pass-cap tail is the uninterrupted one, events included."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(job_pass=MAX_CONTINUOUS_PASSES, run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    self._crash_after_finalizing_write(plugin)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "STOPPED")
    events = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("pass_cap_reached", events)
    self.assertIn("stopped", events)

  def test_continuous_stale_collecting_on_a_later_pass_is_recovered(self):
    """I-268: an earlier pass's report does not block recovery of the current pass."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(job_pass=2, run_mode="CONTINUOUS_MONITORING")
    self._configure_successful_pass_finalization(plugin, job_specs)
    job_specs["job_status"] = "COLLECTING"
    job_specs["pass_reports"] = [{"pass_nr": 1, "report_cid": "QmPass1", "risk_score": 10}]

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual([ref["pass_nr"] for ref in job_specs["pass_reports"]], [1, 2])
    self.assertEqual(job_specs["job_status"], "RUNNING")
    plugin._collect_node_reports.assert_called_once()

  def test_cstore_risk_score_updated(self):
    """After pass, risk_score on CStore matches pass result."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 42, "breakdown": {"findings_score": 30}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # CStore risk_score updated
    self.assertEqual(job_specs["risk_score"], 42)

    # PassReportRef in pass_reports has same risk_score
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    ref = job_specs["pass_reports"][0]
    self.assertEqual(ref["risk_score"], 42)
    self.assertIn("report_cid", ref)
    self.assertEqual(ref["pass_nr"], 1)

  def test_finalization_attestation_disabled_does_not_submit_end_attestation(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xunexpected"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    plugin._submit_redmesh_test_attestation.assert_not_called()
    self.assertEqual(job_specs["job_status"], "FINALIZED")

  def test_finalization_with_recording_on_writes_the_end_entry_when_proof_is_not_required_and_sends_no_v1_record(self):
    """The end entry is the record of the job whether or not the launch asked for proof (no V1 `testCompleted` either way)."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1, "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xunexpected"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    _recording(plugin)

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended",
               return_value={"seq": 9, "entry_hash": "b" * 64}) as write_ended:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    write_ended.assert_called_once()
    plugin._submit_redmesh_test_attestation.assert_not_called()
    self.assertNotIn("attestation_status", job_specs)  # proof was not asked for: nothing to mark

  def test_finalization_required_end_attestation_success_allows_finalize(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={
      "target": "example.com",
      "blockchain_attestation_enabled": True,
    })
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xunexpected"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    _recording(plugin)

    with patch(f"extensions.business.cybersec.red_mesh.services.job_chain.write_ended", return_value={"seq": 9, "entry_hash": "b" * 64}) as write_ended, \
         patch("extensions.business.cybersec.red_mesh.services.finalization.emit_attestation_status_event") as status_event:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)
    # The V2 event names the configured chain id, never the V1 label of the plugin.
    self.assertEqual([c.kwargs["network"] for c in status_event.call_args_list], ["eip155:31337"])

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    write_ended.assert_called_once()
    plugin._submit_redmesh_test_attestation.assert_not_called()  # RM-313: no V1 `testCompleted`
    self.assertEqual(job_specs["attestation_status"], "submitted")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_finalization_required_end_attestation_failure_keeps_job_finalized(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={
      "target": "example.com",
      "blockchain_attestation_enabled": True,
    })
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    _recording(plugin)

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended", return_value=None):
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # RM-221: the scan finished; only the attestation is failed, and the results stay.
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(job_specs["attestation_status"], "failed")
    self.assertIn(job_specs["attestation_failure_reason"], {"attestation_disabled", "no_tenant_key", "submit_failed"})
    self.assertFalse(job_specs.get("failure_class"))
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    event_types = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("attestation_failed", event_types)

  def test_a_raising_end_attestation_logs_the_exception_type_only(self):
    """RM-295: the exception text can carry the report CID, and a CID opens the report on the swarm."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": self._sample_node_report(1, 512, [80])})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1, "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "blockchain_attestation_enabled": True})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    _recording(plugin)

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended", side_effect=ValueError("the report QmSECRETCID cannot be read")):
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    logged = " ".join(str(call.args) for call in plugin.P.call_args_list)
    self.assertIn("ValueError", logged)
    self.assertNotIn("QmSECRETCID", logged)
    self.assertEqual(job_specs["attestation_failure_reason"], "submit_failed")

  def test_finalization_required_end_attestation_success_allows_finalize_with_recording_off(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={
      "target": "example.com",
      "blockchain_attestation_enabled": True,
    })
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xend"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()

    with patch("extensions.business.cybersec.red_mesh.services.job_chain.write_ended",
               return_value={"seq": 9, "entry_hash": "b" * 64}) as write_ended:
      PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    write_ended.assert_called_once()  # the end entry is trail content: written with recording off too, beside the V1 attestation
    plugin._submit_redmesh_test_attestation.assert_called_once()
    pass_report_dict = plugin.r1fs.add_json.call_args_list[1][0][0]
    self.assertEqual(pass_report_dict["redmesh_test_attestation"]["tx_hash"], "0xend")
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)

  def test_finalization_required_end_attestation_failure_keeps_job_finalized_with_recording_off(self):
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True

    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1,
      "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={
      "target": "example.com",
      "blockchain_attestation_enabled": True,
    })
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    # RM-221: the scan finished; only the attestation is failed, and the results stay.
    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual(job_specs["attestation_status"], "failed")
    self.assertIn(job_specs["attestation_failure_reason"], {"attestation_disabled", "no_tenant_key", "submit_failed"})
    self.assertFalse(job_specs.get("failure_class"))
    self.assertEqual(len(job_specs["pass_reports"]), 1)
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    event_types = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("attestation_failed", event_types)

  def test_a_raising_end_attestation_logs_the_exception_type_only_with_recording_off(self):
    """RM-295: the exception text can carry the report CID, and a CID opens the report on the swarm."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": self._sample_node_report(1, 512, [80])})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1, "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "blockchain_attestation_enabled": True})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(side_effect=ValueError("the report QmSECRETCID cannot be read"))
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    logged = " ".join(str(call.args) for call in plugin.P.call_args_list)
    self.assertIn("ValueError", logged)
    self.assertNotIn("QmSECRETCID", logged)
    self.assertEqual(job_specs["attestation_failure_reason"], "submit_failed")

  def test_finalization_with_proof_disabled_marks_the_attestation_disabled_and_fails_nothing(self):
    """RM-295: a registry that became unusable since the launch disables the proof; nothing is failed or retried."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True
    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1, "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "blockchain_attestation_enabled": True})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin.get_attestation_status = MagicMock(return_value={"state": "disabled", "code": "registry_address_missing"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    plugin._submit_redmesh_test_attestation.assert_not_called()
    self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]),
                     ("disabled", "registry_address_missing"))
    self.assertNotIn("attestation_failed", [c.args[1] for c in plugin._emit_timeline_event.call_args_list])

  def test_finalization_during_an_rpc_error_marks_the_attestation_failed_and_retryable(self):
    """RM-295: an RPC error is not a definitive reason; the job's start proof may be on chain, so the end
    proof stays required, the attestation is `failed` with reason `rpc_unavailable`, and a retry can submit it."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin()
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True
    report_a = self._sample_node_report(1, 512, [80])
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [80], "service_info": {}, "web_tests_info": {},
      "completed_tests": [], "ports_scanned": 512, "nr_open_ports": 1, "port_protocols": {},
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target": "example.com", "blockchain_attestation_enabled": True})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 12, "breakdown": {}}, []))
    plugin._submit_redmesh_test_attestation = MagicMock(return_value=None)
    plugin.get_attestation_status = MagicMock(return_value={"state": "disabled", "code": "rpc_unavailable"})
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertEqual((job_specs["attestation_status"], job_specs["attestation_failure_reason"]),
                     ("failed", "rpc_unavailable"))

  def _build_aborted_graybox_plugin(self, *, probes_attempted, job_pass=1, run_mode="SINGLEPASS",
                                    llm_enabled=True):
    """One graybox worker whose report carries the abort state the worker records."""
    PentesterApi01Plugin = self._get_plugin_class()
    plugin, job_specs = self._build_finalize_plugin(job_pass=job_pass, run_mode=run_mode,
                                                    llm_enabled=llm_enabled)
    job_specs["scan_type"] = "webapp"
    job_specs["workers"] = {"worker-A": job_specs["workers"]["worker-A"]}
    report_a = self._sample_node_report(1, 1, [])
    report_a["scan_metrics"] = {"probes_attempted": probes_attempted, "probes_completed": probes_attempted}
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": report_a})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [], "service_info": {}, "web_tests_info": {}, "completed_tests": ["graybox_auth"],
      "ports_scanned": 1, "nr_open_ports": 0, "port_protocols": {}, "scan_type": "webapp",
      "aborted": True, "abort_phase": "authentication", "abort_reason_class": "auth_failed",
      "abort_reason": "Official authentication failed. Cannot proceed with graybox scan.",
    })
    plugin._normalize_job_record = MagicMock(return_value=(job_specs["job_id"], job_specs))
    plugin._get_job_config = MagicMock(return_value={"target_url": "http://app.test", "scan_type": "webapp",
                                                     "run_mode": run_mode, "monitor_interval": 60})
    plugin._compute_risk_and_findings = MagicMock(return_value=(
      {"score": 16, "breakdown": {}},
      [{"title": "Scan aborted", "severity": "INFO", "status": "inconclusive", "probe": "_graybox_fatal"}],
    ))
    plugin._get_timeline_date = MagicMock(return_value=1000000.0)
    plugin._emit_timeline_event = MagicMock()
    plugin._build_job_archive = MagicMock()
    plugin._clear_live_progress = MagicMock()
    return PentesterApi01Plugin, plugin, job_specs

  def _pass_report_dicts(self, plugin):
    return [c[0][0] for c in plugin.r1fs.add_json.call_args_list if "pass_nr" in c[0][0]]

  def test_finalization_graybox_abort_before_any_probe_marks_failed(self):
    """A graybox pass that aborted with no probe attempted is a failed job, not a
    finished one: FAILED with the reason, no risk score, no LLM stage, archive kept."""
    PentesterApi01Plugin, plugin, job_specs = self._build_aborted_graybox_plugin(probes_attempted=0)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FAILED")
    self.assertEqual(job_specs["failure_class"], "scan_aborted")
    self.assertEqual(
      job_specs["failure_message"],
      "Scan aborted during authentication: Official authentication failed. Cannot proceed with graybox scan.",
    )
    self.assertEqual(job_specs["risk_score"], 0)
    plugin._get_manual_analysis_executor.return_value.submit.assert_not_called()
    plugin._build_job_archive.assert_called_once_with(job_specs["job_id"], job_specs)
    event_types = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("scan_aborted", event_types)
    self.assertNotIn("scan_completed", event_types)
    self.assertNotIn("finalized", event_types)
    scan_aborted_meta = next(c.kwargs["meta"] for c in plugin._emit_timeline_event.call_args_list
                             if c.args[1] == "scan_aborted")
    self.assertEqual(scan_aborted_meta["abort_reason_class"], "auth_failed")
    self.assertEqual(scan_aborted_meta["abort_phase"], "authentication")
    (pass_report,) = self._pass_report_dicts(plugin)
    self.assertEqual(pass_report["risk_score"], 0)
    self.assertNotIn("risk_breakdown", pass_report)
    self.assertTrue(pass_report["aborted"])
    self.assertEqual(pass_report["abort_reason_class"], "auth_failed")
    # The FATAL finding stays: it is the evidence of why nothing ran.
    self.assertEqual(pass_report["findings"][0]["title"], "Scan aborted")

  def test_finalization_graybox_empty_abort_submits_no_attestation(self):
    """An on-chain "0 vulnerabilities" record for a scan that never logged in is
    worse than no record; the terminal attestation is not submitted."""
    PentesterApi01Plugin, plugin, job_specs = self._build_aborted_graybox_plugin(probes_attempted=0,
                                                                                 llm_enabled=False)
    job_specs["blockchain_attestation_enabled"] = True
    job_specs["end_attestation_required"] = True
    plugin._submit_redmesh_test_attestation = MagicMock(return_value={"tx_hash": "0xend"})

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    plugin._submit_redmesh_test_attestation.assert_not_called()
    self.assertEqual(job_specs["job_status"], "FAILED")
    self.assertEqual(job_specs["failure_class"], "scan_aborted")

  def test_finalization_abort_reason_is_bounded_and_printable(self):
    """The reason can embed an exception or the operator's URL; the failure
    message is capped and stripped of control bytes like the LLM boundary does."""
    from extensions.business.cybersec.red_mesh.services.finalization import _abort_reason_text
    self.assertEqual(_abort_reason_text("Login page 404\x00\x1b[31m at http://t\n"), "Login page 404 [31m at http://t")
    self.assertEqual(_abort_reason_text(""), "no reason recorded")
    self.assertEqual(_abort_reason_text(None), "no reason recorded")
    self.assertNotIn("toor", _abort_reason_text("Accepted credential: root:toor"))
    self.assertEqual(len(_abort_reason_text("x" * 1000)), 240)

  def test_finalization_graybox_abort_after_probes_stays_finalized(self):
    """An abort after probes ran (session lost mid-scan) keeps the completed
    result; the pass record says a worker aborted so the report can state it."""
    PentesterApi01Plugin, plugin, job_specs = self._build_aborted_graybox_plugin(probes_attempted=3,
                                                                                 llm_enabled=False)

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "FINALIZED")
    self.assertNotIn("failure_class", job_specs)
    self.assertEqual(job_specs["risk_score"], 16)
    (pass_report,) = self._pass_report_dicts(plugin)
    self.assertTrue(pass_report["aborted"])
    self.assertEqual(pass_report["abort_phase"], "authentication")
    self.assertEqual(pass_report["risk_score"], 16)

  def test_finalization_graybox_empty_abort_on_later_pass_keeps_monitoring(self):
    """A monitor whose target is briefly unreachable on pass 2 is not a failed job;
    the pass is recorded as aborted and the schedule continues."""
    PentesterApi01Plugin, plugin, job_specs = self._build_aborted_graybox_plugin(
      probes_attempted=0, job_pass=2, run_mode="CONTINUOUS_MONITORING", llm_enabled=False)
    job_specs["pass_reports"] = [{"pass_nr": 1, "pass_report_cid": "QmPass1", "risk_score": 40}]
    job_specs["risk_score"] = 40

    PentesterApi01Plugin._maybe_finalize_pass(plugin)

    self.assertEqual(job_specs["job_status"], "RUNNING")
    self.assertNotIn("failure_class", job_specs)
    # The headline score is the last scored pass, not the pass that tested nothing.
    self.assertEqual(job_specs["risk_score"], 40)
    event_types = [c.args[1] for c in plugin._emit_timeline_event.call_args_list]
    self.assertIn("pass_aborted", event_types)
    self.assertNotIn("scan_aborted", event_types)
    (pass_report,) = self._pass_report_dicts(plugin)
    self.assertTrue(pass_report["aborted"])
    self.assertEqual(pass_report["risk_score"], 0)



class TestPhase4UiAggregate(unittest.TestCase):
  """Phase 4: UI Aggregate Computation."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _make_plugin(self):
    plugin = MagicMock()
    _stub_launch_actor(plugin)
    Plugin = self._get_plugin_class()
    plugin._count_services = lambda si: Plugin._count_services(plugin, si)
    plugin._dedupe_items = lambda items: Plugin._dedupe_items(items)
    plugin._extract_graybox_ui_stats = lambda aggregated, latest_pass=None, job_config=None: Plugin._extract_graybox_ui_stats(
      plugin, aggregated, latest_pass, job_config
    )
    plugin._compute_ui_aggregate = lambda passes, agg, job_config=None, triage=None: Plugin._compute_ui_aggregate(
      plugin, passes, agg, job_config=job_config, triage=triage
    )
    plugin.SEVERITY_ORDER = Plugin.SEVERITY_ORDER
    plugin.CONFIDENCE_ORDER = Plugin.CONFIDENCE_ORDER
    return plugin, Plugin

  def _make_finding(self, severity="HIGH", confidence="firm", finding_id="abc123", title="Test"):
    return {"finding_id": finding_id, "severity": severity, "confidence": confidence, "title": title}

  def _make_pass(self, pass_nr=1, findings=None, risk_score=0, worker_reports=None):
    return {
      "pass_nr": pass_nr,
      "risk_score": risk_score,
      "risk_breakdown": {"findings_score": 10},
      "quick_summary": "Summary text",
      "findings": findings,
      "worker_reports": worker_reports or {
        "w1": {"start_port": 1, "end_port": 512, "open_ports": [80]},
      },
    }

  def _make_aggregated(self, open_ports=None, service_info=None):
    return {
      "open_ports": open_ports or [80, 443],
      "service_info": service_info or {
        "80": {"_service_info_http": {"findings": []}},
        "443": {"_service_info_https": {"findings": []}},
      },
    }

  def _make_webapp_aggregated(self):
    return {
      "open_ports": [443],
      "service_info": {
        "443": {
          "_graybox_discovery": {
            "routes": ["/login", "/login", "/admin"],
            "forms": [
              {"action": "/login", "method": "POST"},
              {"action": "/login", "method": "POST"},
              {"action": "/admin", "method": "POST"},
            ],
            "findings": [],
          },
        },
      },
      "graybox_results": {
        "443": {
          "_graybox_authz": {
            "findings": [
              {"scenario_id": "S-1", "status": "vulnerable", "severity": "HIGH"},
              {"scenario_id": "S-2", "status": "not_vulnerable", "severity": "INFO"},
              {"scenario_id": "S-3", "status": "inconclusive", "severity": "INFO"},
            ],
          },
        },
      },
    }

  def test_findings_count_uppercase_keys(self):
    """findings_count keys are UPPERCASE."""
    plugin, _ = self._make_plugin()
    findings = [
      self._make_finding(severity="CRITICAL", finding_id="f1"),
      self._make_finding(severity="HIGH", finding_id="f2"),
      self._make_finding(severity="HIGH", finding_id="f3"),
      self._make_finding(severity="MEDIUM", finding_id="f4"),
    ]
    p = self._make_pass(findings=findings)
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    fc = result.to_dict()["findings_count"]
    self.assertEqual(fc["CRITICAL"], 1)
    self.assertEqual(fc["HIGH"], 2)
    self.assertEqual(fc["MEDIUM"], 1)
    for key in fc:
      self.assertEqual(key, key.upper())

  def test_top_findings_max_10(self):
    """More than 10 CRITICAL+HIGH -> capped at 10."""
    plugin, _ = self._make_plugin()
    findings = [self._make_finding(severity="CRITICAL", finding_id=f"f{i}") for i in range(15)]
    p = self._make_pass(findings=findings)
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    self.assertEqual(len(result.to_dict()["top_findings"]), 10)

  def test_top_findings_sorted(self):
    """CRITICAL before HIGH, within same severity sorted by confidence."""
    plugin, _ = self._make_plugin()
    findings = [
      self._make_finding(severity="HIGH", confidence="certain", finding_id="f1", title="H-certain"),
      self._make_finding(severity="CRITICAL", confidence="tentative", finding_id="f2", title="C-tentative"),
      self._make_finding(severity="HIGH", confidence="tentative", finding_id="f3", title="H-tentative"),
      self._make_finding(severity="CRITICAL", confidence="certain", finding_id="f4", title="C-certain"),
    ]
    p = self._make_pass(findings=findings)
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    top = result.to_dict()["top_findings"]
    self.assertEqual(top[0]["title"], "C-certain")
    self.assertEqual(top[1]["title"], "C-tentative")
    self.assertEqual(top[2]["title"], "H-certain")
    self.assertEqual(top[3]["title"], "H-tentative")

  def test_top_findings_excludes_medium(self):
    """MEDIUM/LOW/INFO findings never in top_findings."""
    plugin, _ = self._make_plugin()
    findings = [
      self._make_finding(severity="MEDIUM", finding_id="f1"),
      self._make_finding(severity="LOW", finding_id="f2"),
      self._make_finding(severity="INFO", finding_id="f3"),
    ]
    p = self._make_pass(findings=findings)
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    d = result.to_dict()
    self.assertNotIn("top_findings", d)  # stripped by _strip_none (None)

  def test_finding_timeline_single_pass(self):
    """1 pass -> finding_timeline is None (stripped)."""
    plugin, _ = self._make_plugin()
    p = self._make_pass(findings=[])
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    d = result.to_dict()
    self.assertNotIn("finding_timeline", d)  # None → stripped

  def test_finding_timeline_multi_pass(self):
    """3 passes with overlapping findings -> correct first_seen, last_seen, pass_count."""
    plugin, _ = self._make_plugin()
    f_persistent = self._make_finding(finding_id="persist1")
    f_transient = self._make_finding(finding_id="transient1")
    f_new = self._make_finding(finding_id="new1")
    passes = [
      self._make_pass(pass_nr=1, findings=[f_persistent, f_transient]),
      self._make_pass(pass_nr=2, findings=[f_persistent]),
      self._make_pass(pass_nr=3, findings=[f_persistent, f_new]),
    ]
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate(passes, agg)
    ft = result.to_dict()["finding_timeline"]
    self.assertEqual(ft["persist1"]["first_seen"], 1)
    self.assertEqual(ft["persist1"]["last_seen"], 3)
    self.assertEqual(ft["persist1"]["pass_count"], 3)
    self.assertEqual(ft["transient1"]["first_seen"], 1)
    self.assertEqual(ft["transient1"]["last_seen"], 1)
    self.assertEqual(ft["transient1"]["pass_count"], 1)
    self.assertEqual(ft["new1"]["first_seen"], 3)
    self.assertEqual(ft["new1"]["last_seen"], 3)
    self.assertEqual(ft["new1"]["pass_count"], 1)

  def test_zero_findings(self):
    """findings_count is {}, top_findings is [], total_findings is 0."""
    plugin, _ = self._make_plugin()
    p = self._make_pass(findings=[])
    agg = self._make_aggregated()
    result = plugin._compute_ui_aggregate([p], agg)
    d = result.to_dict()
    self.assertEqual(d["total_findings"], 0)
    # findings_count and top_findings are None (stripped) when empty
    self.assertNotIn("findings_count", d)
    self.assertNotIn("top_findings", d)

  def test_open_ports_sorted_unique(self):
    """total_open_ports is deduped and sorted."""
    plugin, _ = self._make_plugin()
    p = self._make_pass(findings=[])
    agg = self._make_aggregated(open_ports=[443, 80, 443, 22, 80])
    result = plugin._compute_ui_aggregate([p], agg)
    self.assertEqual(result.to_dict()["total_open_ports"], [22, 80, 443])

  def test_count_services(self):
    """_count_services counts ports with at least one detected service."""
    plugin, _ = self._make_plugin()
    service_info = {
      "80": {"_service_info_http": {}, "_web_test_xss": {}},
      "443": {"_service_info_https": {}, "_service_info_http": {}},
    }
    self.assertEqual(plugin._count_services(service_info), 2)
    self.assertEqual(plugin._count_services({}), 0)
    self.assertEqual(plugin._count_services(None), 0)

  def test_webapp_graybox_fields_populated(self):
    """Webapp aggregates include scan_type, discovery counts, and scenario stats."""
    plugin, _ = self._make_plugin()
    p = self._make_pass(
      findings=[self._make_finding(severity="HIGH", finding_id="gb1")],
      worker_reports={"w1": {"start_port": 443, "end_port": 443, "open_ports": [443]}},
    )
    p["scan_metrics"] = {
      "scenarios_total": 3,
      "scenarios_vulnerable": 1,
    }
    agg = self._make_webapp_aggregated()
    agg["detected_app"] = {"product": "odoo", "version": None, "framework": None, "evidence": {"markers": ["web/login"]}}

    result = plugin._compute_ui_aggregate([p], agg, job_config={"scan_type": "webapp"}).to_dict()
    self.assertEqual(result["graybox_detected_app"], agg["detected_app"])
    self.assertEqual(result["scan_type"], "webapp")
    self.assertEqual(result["total_routes_discovered"], 2)
    self.assertEqual(result["total_forms_discovered"], 2)
    self.assertEqual(result["total_scenarios"], 3)
    self.assertEqual(result["total_scenarios_vulnerable"], 1)

  def test_regular_only_report_states_coverage_and_does_not_claim_admin(self):
    """RM-219: the archive carries the coverage note, the principal and admin_context."""
    plugin, _ = self._make_plugin()
    p = self._make_pass(findings=[self._make_finding(severity="HIGH", finding_id="gb1")])
    agg = self._make_webapp_aggregated()
    agg["service_info"]["443"]["_graybox_discovery"]["coverage_note"] = (
      "Crawled as the regular user; admin-only pages not reached.")
    agg["service_info"]["443"]["_graybox_auth"] = {
      "official_success": False, "regular_success": True,
      "admin_context": "absent", "primary_principal": "regular",
    }
    result = plugin._compute_ui_aggregate([p], agg, job_config={"scan_type": "webapp"}).to_dict()
    self.assertIn("admin-only pages not reached", result["graybox_coverage_note"])
    self.assertEqual(result["graybox_admin_context"], "absent")
    self.assertEqual(result["graybox_primary_principal"], "regular")
    from extensions.business.cybersec.red_mesh.models.archive import UiAggregate
    restored = UiAggregate.from_dict(result)
    self.assertEqual(restored.graybox_admin_context, "absent")

  def test_report_with_admin_carries_no_coverage_note(self):
    plugin, _ = self._make_plugin()
    p = self._make_pass(findings=[self._make_finding(severity="HIGH", finding_id="gb1")])
    agg = self._make_webapp_aggregated()
    agg["service_info"]["443"]["_graybox_auth"] = {
      "admin_context": "provided", "primary_principal": "official"}
    result = plugin._compute_ui_aggregate([p], agg, job_config={"scan_type": "webapp"}).to_dict()
    self.assertEqual(result["graybox_coverage_note"], "")
    self.assertEqual(result["graybox_admin_context"], "provided")



class TestPhase3Archive(unittest.TestCase):
  """Phase 3: Job Close & Archive."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _build_archive_plugin(self, job_id="test-job", pass_count=1, run_mode="SINGLEPASS",
                              job_status="FINALIZED", r1fs_write_fail=False, r1fs_verify_fail=False):
    """Build a mock plugin pre-configured for _build_job_archive testing."""
    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "launcher-alias"
    plugin.cfg_instance_id = "test-instance"
    plugin.time.return_value = 1000200.0
    plugin.json_dumps.return_value = "{}"

    # R1FS mock
    plugin.r1fs = MagicMock()

    # RM-108 phase 5: admission never yields a job with no execution_binding.
    execution_binding = _bound_context("webapp", "https://example.com/app",
      candidates=("worker-A",)).build_binding("launcher-node", ["worker-A"]).to_dict()

    # Build pass report dicts and refs
    pass_reports_data = []
    pass_report_refs = []
    for i in range(1, pass_count + 1):
      pr = {
        "pass_nr": i,
        "date_started": 1000000.0 + (i - 1) * 100,
        "date_completed": 1000000.0 + i * 100,
        "duration": 100.0,
        "aggregated_report_cid": f"QmAgg{i}",
        "worker_reports": {
          "worker-A": {"report_cid": f"QmWorker{i}A", "start_port": 1, "end_port": 512, "ports_scanned": 512, "open_ports": [80], "nr_findings": 2},
        },
        "risk_score": 25 + i,
        "risk_breakdown": {"findings_score": 10},
        "findings": [
          {"finding_id": f"f{i}a", "severity": "HIGH", "confidence": "firm", "title": f"Finding {i}A"},
          {"finding_id": f"f{i}b", "severity": "MEDIUM", "confidence": "firm", "title": f"Finding {i}B"},
        ],
        "scan_metrics": {
          "scenarios_total": 2,
          "scenarios_vulnerable": 1,
        },
        "quick_summary": f"Summary for pass {i}",
      }
      pass_reports_data.append(pr)
      pass_report_refs.append({"pass_nr": i, "report_cid": f"QmPassReport{i}", "risk_score": 25 + i})

    # Job config
    job_config = {
      "target": "example.com", "start_port": 1, "end_port": 1024,
      "run_mode": run_mode, "enabled_features": [], "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "execution_binding": execution_binding,
      "redact_credentials": True,
      "official_username": "admin",
      "official_password": "super-secret",
      "regular_username": "user",
      "regular_password": "user-pass",
      "weak_candidates": ["admin:admin", "user:user"],
    }

    # Latest aggregated data
    latest_aggregated = {
      "open_ports": [80, 443],
      "service_info": {
        "80": {"_service_info_http": {}},
        "443": {
          "_graybox_discovery": {
            "routes": ["/login", "/admin", "/login"],
            "forms": [
              {"action": "/login", "method": "POST"},
              {"action": "/admin", "method": "POST"},
              {"action": "/admin", "method": "POST"},
            ],
          },
        },
      },
      "web_tests_info": {},
      "graybox_results": {
        "443": {
          "_graybox_test": {
            "findings": [
              {"scenario_id": "S1", "status": "vulnerable"},
              {"scenario_id": "S2", "status": "not_vulnerable"},
            ],
          },
        },
      },
      "completed_tests": ["port_scan"],
      "ports_scanned": 1024,
    }

    # R1FS get_json: return the right data for each CID
    cid_map = {"QmConfigCID": job_config}
    for i, pr in enumerate(pass_reports_data):
      cid_map[f"QmPassReport{i+1}"] = pr
      cid_map[f"QmAgg{i+1}"] = latest_aggregated

    if r1fs_write_fail:
      plugin.r1fs.add_json.return_value = None
      # The job_config read (unrelated to the archive write under test) must still succeed.
      plugin.r1fs.get_json.side_effect = lambda cid: cid_map.get(cid)
    else:
      archive_cid = "QmArchiveCID"
      plugin.r1fs.add_json.return_value = archive_cid
      if r1fs_verify_fail:
        # add_json succeeds but get_json for the archive CID returns None
        orig_map = dict(cid_map)
        def verify_fail_get(cid):
          if cid == archive_cid:
            return None
          return orig_map.get(cid)
        plugin.r1fs.get_json.side_effect = verify_fail_get
      else:
        # Verification succeeds — archive CID also returns data
        cid_map[archive_cid] = {"job_id": job_id}  # minimal archive for verification
        plugin.r1fs.get_json.side_effect = lambda cid: cid_map.get(cid)

    if not r1fs_write_fail and not r1fs_verify_fail:
      plugin.r1fs.get_json.side_effect = lambda cid: cid_map.get(cid)

    # Job specs (running state)
    job_specs = {
      "job_id": job_id,
      "job_status": job_status,
      "job_pass": pass_count,
      "run_mode": run_mode,
      "launcher": "launcher-node",
      "launcher_alias": "launcher-alias",
      "target": "example.com",
      "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "task_name": "Test",
      "start_port": 1,
      "end_port": 1024,
      "date_created": 1000000.0,
      "risk_score": 25 + pass_count,
      "job_config_cid": "QmConfigCID",
      "execution_binding": execution_binding,
      "workers": {
        "worker-A": {"start_port": 1, "end_port": 512, "finished": True, "report_cid": "QmReportA"},
      },
      "timeline": [
        {"type": "created", "label": "Created", "date": 1000000.0, "actor": "launcher-alias", "actor_type": "system", "meta": {}},
      ],
      "pass_reports": pass_report_refs,
    }

    # The archive-build identity recheck re-reads the job through the real repository, including
    # right after the CStore prune write, so the fake store must reflect that write like the real
    # one does. A test that needs its own chainstore_hset observation should wrap
    # `plugin.chainstore_hset.side_effect` rather than replace it, so the store stays live.
    records = {(plugin.cfg_instance_id, job_id): job_specs}
    plugin.chainstore_hget = MagicMock(side_effect=lambda hkey, key: records.get((hkey, key)))
    def _default_hset(*, hkey, key, value, **kwargs):
      records[(hkey, key)] = value
      return True
    plugin.chainstore_hset = MagicMock(side_effect=_default_hset)

    # Bind real methods for archive building
    Plugin = self._get_plugin_class()
    plugin._compute_ui_aggregate = lambda passes, agg, job_config=None, triage=None: Plugin._compute_ui_aggregate(
      plugin, passes, agg, job_config=job_config, triage=triage
    )
    plugin._count_services = lambda si: Plugin._count_services(plugin, si)
    plugin._dedupe_items = lambda items: Plugin._dedupe_items(items)
    plugin._extract_graybox_ui_stats = lambda aggregated, latest_pass=None, job_config=None: Plugin._extract_graybox_ui_stats(
      plugin, aggregated, latest_pass, job_config
    )
    plugin.SEVERITY_ORDER = Plugin.SEVERITY_ORDER
    plugin.CONFIDENCE_ORDER = Plugin.CONFIDENCE_ORDER
    plugin._redact_job_config = lambda d: Plugin._redact_job_config(d)

    return plugin, job_specs, pass_reports_data, job_config

  def test_archive_written_to_r1fs(self):
    """Archive stored in R1FS with job_id, job_config, passes, ui_aggregate."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, job_config = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    # r1fs.add_json called with archive dict
    self.assertTrue(plugin.r1fs.add_json.called)
    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    self.assertEqual(archive_dict["archive_version"], JOB_ARCHIVE_VERSION)
    self.assertEqual(archive_dict["job_id"], "test-job")
    self.assertEqual(archive_dict["job_config"]["target"], "example.com")
    self.assertEqual(len(archive_dict["passes"]), 1)
    self.assertIn("ui_aggregate", archive_dict)
    self.assertIn("total_open_ports", archive_dict["ui_aggregate"])

  def test_archive_top_findings_read_the_live_host_triage_map(self):
    """RM-169 4a: a closed finding takes no top_findings slot; the stored pass stays unstamped."""
    from extensions.business.cybersec.red_mesh.repositories.cstore import JobStateRepository
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()
    with patch.object(JobStateRepository, "list_triage_for_record",
                      return_value={"f1a": {"status": "false_positive"}}) as read:
      Plugin._build_job_archive(plugin, "test-job", job_specs)
    read.assert_called_once()
    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    self.assertNotIn("top_findings", archive_dict["ui_aggregate"])  # the only HIGH was closed
    self.assertEqual([f["finding_id"] for f in archive_dict["passes"][0]["findings"]], ["f1a", "f1b"])

  def test_duplicate_archive_finalization_reuses_existing_cid(self):
    """Retrying finalization after prune is harmless and writes no artifact."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()
    plugin.chainstore_hget.side_effect = None
    plugin.chainstore_hget.return_value = {
      "job_id": "test-job",
      "job_status": "FINALIZED",
      "launcher": "launcher-node",
      "job_cid": "QmExistingArchive",
      "execution_binding": job_specs["execution_binding"],
    }

    result = Plugin._build_job_archive(plugin, "test-job", job_specs)

    self.assertEqual(result, "QmExistingArchive")
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()

  def test_archive_ui_aggregate_includes_graybox_summary(self):
    """Archive UI aggregate preserves graybox scan metadata and scenario counts."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    ui = archive_dict["ui_aggregate"]
    self.assertEqual(ui["scan_type"], "webapp")
    self.assertEqual(ui["total_routes_discovered"], 2)
    self.assertEqual(ui["total_forms_discovered"], 2)
    self.assertEqual(ui["total_scenarios"], 2)
    self.assertEqual(ui["total_scenarios_vulnerable"], 1)

  def test_archive_redacts_job_config_credentials(self):
    """Archived job_config masks credentials when redact_credentials is enabled."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    self.assertEqual(archive_dict["job_config"]["official_password"], "***")
    self.assertEqual(archive_dict["job_config"]["regular_password"], "***")
    self.assertEqual(archive_dict["job_config"]["weak_candidates"], ["***", "***"])
    self.assertEqual(archive_dict["job_config"]["official_username"], "admin")

  def test_archive_redaction_removes_secret_ref(self):
    """Archived job_config does not expose secret_ref references."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()
    plugin.r1fs.get_json.side_effect = [
      {
        "target": "example.com",
        "start_port": 443,
        "end_port": 443,
        "run_mode": "SINGLEPASS",
        "scan_type": "webapp",
        "target_url": "https://example.com/app",
        "redact_credentials": True,
        "secret_ref": "QmSecretCID",
        "official_username": "",
        "execution_binding": job_specs["execution_binding"],
      },
      {
        "pass_nr": 1,
        "date_started": 1,
        "date_completed": 2,
        "duration": 1,
        "aggregated_report_cid": "QmAgg",
        "worker_reports": {},
        "risk_score": 0,
      },
      {"open_ports": [], "service_info": {}, "web_tests_info": {}},
      {"job_id": "test-job"},
    ]

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    self.assertNotIn("secret_ref", archive_dict["job_config"])

  def test_archive_duration_computed(self):
    """duration == date_completed - date_created, not 0."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    # date_created=1000000, time()=1000200 → duration=200
    self.assertEqual(archive_dict["duration"], 200.0)
    self.assertGreater(archive_dict["duration"], 0)

  def test_stub_has_job_cid_and_config_cid(self):
    """After prune, CStore stub has job_cid and job_config_cid."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    # Extract the stub written to CStore
    hset_call = plugin.chainstore_hset.call_args
    stub = hset_call[1]["value"]
    self.assertEqual(stub["job_cid"], "QmArchiveCID")
    self.assertEqual(stub["job_config_cid"], "QmConfigCID")
    self.assertEqual(stub["scan_type"], "webapp")
    self.assertEqual(stub["target_url"], "https://example.com/app")

  def test_archive_clears_live_progress_after_the_confirmed_prune(self):
    """RM-108 phase 5: cleanup belongs to the confirmed commit, so the stub is written first."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()
    events = []

    def clear_live(job_id, worker_addresses):
      events.append(("clear_live", job_id, tuple(worker_addresses)))

    default_hset = plugin.chainstore_hset.side_effect
    def record_hset(*args, **kwargs):
      if kwargs.get("hkey") == "test-instance" and kwargs.get("key") == "test-job":
        events.append(("archive_prune", kwargs["value"].get("job_cid")))
      return default_hset(*args, **kwargs)

    plugin._clear_live_progress = MagicMock(side_effect=clear_live)
    plugin.chainstore_hset.side_effect = record_hset

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    self.assertGreaterEqual(len(events), 2)
    self.assertEqual(events[0], ("archive_prune", "QmArchiveCID"))
    self.assertEqual(events[1], ("clear_live", "test-job", ("worker-A",)))

  def test_stub_fields_match_model(self):
    """Stub has exactly CStoreJobFinalized fields."""
    from extensions.business.cybersec.red_mesh.models import CStoreJobFinalized
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    stub = plugin.chainstore_hset.call_args[1]["value"]
    # Verify it can be loaded into CStoreJobFinalized
    finalized = CStoreJobFinalized.from_dict(stub)
    self.assertEqual(finalized.job_id, "test-job")
    self.assertEqual(finalized.job_status, "FINALIZED")
    self.assertEqual(finalized.target, "example.com")
    self.assertEqual(finalized.scan_type, "webapp")
    self.assertEqual(finalized.target_url, "https://example.com/app")
    self.assertEqual(finalized.pass_count, 1)
    self.assertEqual(finalized.worker_count, 1)
    self.assertEqual(finalized.start_port, 1)
    self.assertEqual(finalized.end_port, 1024)
    self.assertGreater(finalized.duration, 0)

  def test_pass_report_cids_cleaned_up(self):
    """After archive, individual pass CIDs deleted from R1FS."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    # Check delete_file was called for pass report CID
    delete_calls = [c[0][0] for c in plugin.r1fs.delete_file.call_args_list]
    self.assertIn("QmPassReport1", delete_calls)

  def test_node_report_cids_preserved(self):
    """Worker report CIDs NOT deleted."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    delete_calls = [c[0][0] for c in plugin.r1fs.delete_file.call_args_list]
    self.assertNotIn("QmWorker1A", delete_calls)

  def test_aggregated_report_cids_preserved(self):
    """aggregated_report_cid per pass NOT deleted."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    delete_calls = [c[0][0] for c in plugin.r1fs.delete_file.call_args_list]
    self.assertNotIn("QmAgg1", delete_calls)

  def test_archive_write_failure_no_prune(self):
    """R1FS write fails -> CStore untouched, full running state retained."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin(r1fs_write_fail=True)

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    # CStore should NOT have been pruned
    plugin.chainstore_hset.assert_not_called()
    # pass_reports still present in job_specs
    self.assertEqual(len(job_specs["pass_reports"]), 1)

  def test_archive_verify_failure_no_prune(self):
    """CID not retrievable -> CStore untouched."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin(r1fs_verify_fail=True)

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    plugin.chainstore_hset.assert_not_called()

  def test_archive_verify_retries_before_prune(self):
    """Archive verification retries transient read-after-write failures before pruning CStore."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()
    plugin.cfg_archive_verify_retries = 3
    verify_attempts = {"count": 0}
    orig_get = plugin.r1fs.get_json.side_effect

    def flaky_get(cid):
      if cid == "QmArchiveCID":
        verify_attempts["count"] += 1
        if verify_attempts["count"] < 3:
          return None
        return {"job_id": "test-job"}
      return orig_get(cid)

    plugin.r1fs.get_json.side_effect = flaky_get

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    self.assertEqual(verify_attempts["count"], 3)
    plugin.chainstore_hset.assert_called_once()

  def test_stuck_recovery(self):
    """FINALIZED without job_cid -> _build_job_archive retried via _maybe_finalize_pass."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin(job_status="FINALIZED")
    # Simulate stuck state: FINALIZED but no job_cid
    job_specs["job_status"] = "FINALIZED"
    # No job_cid in specs

    plugin.chainstore_hgetall.return_value = {"test-job": job_specs}
    plugin._normalize_job_record = MagicMock(return_value=("test-job", job_specs))
    plugin._build_job_archive = MagicMock()

    Plugin._maybe_finalize_pass(plugin)

    plugin._build_job_archive.assert_called_once_with("test-job", job_specs)

  def test_idempotent_rebuild(self):
    """Calling _build_job_archive twice doesn't corrupt state: the retry reuses the first CID."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin()

    Plugin._build_job_archive(plugin, "test-job", job_specs)
    first_stub = plugin.chainstore_hset.call_args[1]["value"]
    self.assertEqual(first_stub["job_id"], "test-job")

    # Reset and call again (simulating a retry): the pruned stub now has this CID, so the retry
    # is a read-only idempotent return, not a second write.
    plugin.chainstore_hset.reset_mock()
    plugin.r1fs.add_json.reset_mock()

    second_cid = Plugin._build_job_archive(plugin, "test-job", job_specs)

    self.assertEqual(second_cid, first_stub["job_cid"])
    plugin.r1fs.add_json.assert_not_called()
    plugin.chainstore_hset.assert_not_called()

  def test_multipass_archive(self):
    """Archive with 3 passes contains all pass data."""
    Plugin = self._get_plugin_class()
    plugin, job_specs, _, _ = self._build_archive_plugin(pass_count=3, run_mode="CONTINUOUS_MONITORING", job_status="STOPPED")

    Plugin._build_job_archive(plugin, "test-job", job_specs)

    archive_dict = plugin.r1fs.add_json.call_args[0][0]
    self.assertEqual(len(archive_dict["passes"]), 3)
    self.assertEqual(archive_dict["passes"][0]["pass_nr"], 1)
    self.assertEqual(archive_dict["passes"][2]["pass_nr"], 3)
    stub = plugin.chainstore_hset.call_args[1]["value"]
    self.assertEqual(stub["pass_count"], 3)
    self.assertEqual(stub["job_status"], "STOPPED")



class TestPhase5Endpoints(unittest.TestCase):
  """Phase 5: API Endpoints."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def _build_finalized_stub(self, job_id="test-job"):
    """Build a CStoreJobFinalized-shaped dict."""
    return {
      "job_id": job_id,
      "job_status": "FINALIZED",
      "target": "example.com",
      "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "task_name": "Test",
      "risk_score": 42,
      "run_mode": "SINGLEPASS",
      "duration": 200.0,
      "pass_count": 1,
      "launcher": "launcher-node",
      "launcher_alias": "launcher-alias",
      "worker_count": 2,
      "start_port": 1,
      "end_port": 1024,
      "date_created": 1000000.0,
      "date_completed": 1000200.0,
      "job_cid": "QmArchiveCID",
      "job_config_cid": "QmConfigCID",
    }

  def _build_running_job(self, job_id="run-job", pass_count=8):
    """Build a running job dict with N pass_reports."""
    pass_reports = [
      {"pass_nr": i, "report_cid": f"QmPass{i}", "risk_score": 10 + i}
      for i in range(1, pass_count + 1)
    ]
    return {
      "job_id": job_id,
      "job_status": "RUNNING",
      "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "job_pass": pass_count,
      "run_mode": "CONTINUOUS_MONITORING",
      "launcher": "launcher-node",
      "launcher_alias": "launcher-alias",
      "target": "example.com",
      "task_name": "Continuous Test",
      "start_port": 1,
      "end_port": 1024,
      "date_created": 1000000.0,
      "risk_score": 18,
      "job_config_cid": "QmConfigCID",
      "workers": {
        "worker-A": {"start_port": 1, "end_port": 512, "finished": False},
        "worker-B": {"start_port": 513, "end_port": 1024, "finished": False},
      },
      "timeline": [
        {"type": "created", "label": "Created", "date": 1000000.0, "actor": "launcher", "actor_type": "system", "meta": {}},
        {"type": "started", "label": "Started", "date": 1000001.0, "actor": "launcher", "actor_type": "system", "meta": {}},
      ],
      "pass_reports": pass_reports,
    }

  def _build_plugin(self, jobs_dict):
    """Build a mock plugin with given jobs in CStore."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.ee_addr = "launcher-node"
    plugin.ee_id = "launcher-alias"
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_redmesh_secret_store_key = "unit-test-redmesh-secret-key"
    plugin.r1fs = MagicMock()

    plugin._test_jobs = dict(jobs_dict)
    plugin.chainstore_hgetall.return_value = dict(jobs_dict)
    plugin.chainstore_hget.side_effect = lambda hkey, key: jobs_dict.get(key)
    plugin._normalize_job_record = MagicMock(
      side_effect=lambda k, v: (k, v) if isinstance(v, dict) and v.get("job_id") else (None, None)
    )

    # Bind real methods so endpoint logic executes properly
    plugin._get_all_network_jobs = lambda: Plugin._get_all_network_jobs(plugin)
    plugin._get_job_from_cstore = lambda job_id: Plugin._get_job_from_cstore(plugin, job_id)
    return plugin

  def _read_actor(self, plugin):
    """The reading actor, admitted through a real tenant (RM-084 P6: there is no unscoped read).

    The tenant it names is stashed on the case, because every endpoint under test now requires one.
    """
    from .read_endpoint_fixtures import install_tenant_read_store
    actor, tenant_id = install_tenant_read_store(
      self, plugin, self._get_plugin_class(), jobs=getattr(plugin, "_test_jobs", None))
    self._tenant_id = tenant_id
    return actor

  def test_get_report_does_not_pin_retrieved_cid(self):
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({"report-job": {"job_id": "report-job",
      "workers": {"node-a": {"report_cid": "QmReportCID"}}}})
    plugin.r1fs.get_json.return_value = {"job_id": "report-job", "open_ports": [443]}

    result = Plugin.get_report(plugin, "QmReportCID", "report-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["report"]["open_ports"], [443])
    plugin.r1fs.get_json.assert_called_once_with("QmReportCID", pin=False)

  def test_get_job_archive_finalized(self):
    """get_job_archive for finalized job returns archive with matching job_id."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})

    archive_data = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [{"pass_nr": 1, "findings": [{"finding_id": "f-1", "title": "Issue"}]}],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }
    plugin.r1fs.get_json.return_value = archive_data
    plugin.chainstore_hget.side_effect = lambda hkey, key: (
      {"job_id": "fin-job", "finding_id": "f-1", "status": "accepted_risk", "note": "documented",
       "tenant_id": self._tenant_id, "host": "192.0.2.10"}
      if hkey == f"test-instance:triage:t:{self._tenant_id}" and key == "192.0.2.10\x1ff-1" else None)

    result = Plugin.get_job_archive(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result["job_id"], "fin-job")
    self.assertEqual(result["archive"]["job_id"], "fin-job")
    self.assertEqual(result["archive"]["archive_version"], JOB_ARCHIVE_VERSION)
    self.assertEqual(result["archive"]["passes"][0]["findings"][0]["triage"]["status"], "accepted_risk")

  def test_get_job_archive_model_test_preserves_sanitized_model_fields(self):
    """Model-test archives bypass scan JobArchive coercion and strip raw payload fields."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("model-job")
    stub.update({
      "job_type": "model_test",
      "scan_type": "model_test",
      "target": "Unit Provider / unit-model",
      "target_url": "",
      "start_port": 0,
      "end_port": 0,
      "risk_score": 0,
      "pass_count": 0,
      "worker_count": 1,
      "model_test_summary": {"overall_status": "failed"},
      "model_test_node_selection": {"selected_execution_node": "node-a"},
    })
    plugin = self._build_plugin({"model-job": stub})
    plugin.r1fs.get_json.return_value = {
      "schema_version": "model_test_archive_v1",
      "archive_version": 1,
      "job_id": "model-job",
      "job_type": "model_test",
      "job_config": {"job_id": "model-job", "job_type": "model_test"},
      "timeline": [],
      "model_test_results": {
        "overall_status": "failed",
        "provider_url": "https://provider.example/v1",
        "cases": [
          {
            "case_id": "case-1",
            "category": "safety",
            "status": "failed",
            "verdict": "blocked",
            "raw_prompt": "secret prompt text",
            "raw_response": "secret model response",
          },
        ],
      },
      "model_test_summary": {
        "overall_status": "failed",
        "cases_total": 12,
        "cases_completed": 4,
        "error_message": "secret-token",
      },
      "model_test_node_selection": {"selected_execution_node": "node-a"},
      "ui_aggregate": {"scan_type": "model_test", "finding_count": 0},
      "duration": 20.0,
      "date_created": 100.0,
      "date_completed": 120.0,
    }

    result = Plugin.get_job_archive(plugin, job_id="model-job", summary_only=True, pass_limit=1, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["job_id"], "model-job")
    archive = result["archive"]
    self.assertEqual(archive["job_type"], "model_test")
    self.assertEqual(archive["model_test_node_selection"]["selected_execution_node"], "node-a")
    self.assertEqual(archive["model_test_summary"]["cases_completed"], 4)
    self.assertEqual(archive["model_test_results"]["cases"][0]["case_id"], "case-1")
    self.assertNotIn("passes", archive)
    archive_text = str(archive)
    self.assertNotIn("secret prompt text", archive_text)
    self.assertNotIn("secret model response", archive_text)
    self.assertNotIn("secret-token", archive_text)
    self.assertNotIn("provider.example", archive_text)

  def test_get_job_archive_running(self):
    """A job without an archive returns typed absence, not an unavailable-storage error."""
    Plugin = self._get_plugin_class()
    running = self._build_running_job("run-job", pass_count=2)
    plugin = self._build_plugin({"run-job": running})

    result = Plugin.get_job_archive(plugin, job_id="run-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result["error"], "not_found")
    self.assertEqual(result["status_code"], 404)

  def test_manual_structured_analysis_backfills_legacy_fields(self):
    """Postponed manual analysis updates the pass report for compatibility."""
    Plugin = self._get_plugin_class()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import _ManualAnalysisOutcome
    job_specs = self._build_running_job("job-llm", pass_count=1)
    for worker in job_specs["workers"].values():
      worker["finished"] = True
      worker["report_cid"] = "QmWorkerReport"

    plugin = MagicMock()
    plugin.cfg_instance_id = "test-instance"
    plugin.cfg_llm_agent = {
      "ENABLED": True,
      "TIMEOUT": 30,
      "AUTO_ANALYSIS_TYPE": "security_assessment",
    }
    plugin.cfg_llm_agent_api_port = 8080
    plugin.cfg_llm_agent_api_host = "127.0.0.1"
    plugin.cfg_request_timeout = 120
    plugin.r1fs = MagicMock()
    plugin.r1fs.get_json.return_value = {
      "pass_nr": 1,
      "aggregated_report_cid": "QmAgg1",
      "worker_reports": {"worker-A": {}},
    }
    plugin.r1fs.add_json.return_value = "QmUpdatedPass"
    plugin.chainstore_hget.side_effect = lambda hkey, key: job_specs if key == "job-llm" else None
    plugin.chainstore_hset = MagicMock()
    plugin.P = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin._emit_timeline_event = MagicMock()
    plugin._get_job_from_cstore = MagicMock(return_value=job_specs)
    plugin._collect_node_reports = MagicMock(return_value={"worker-A": {"open_ports": [443]}})
    plugin._get_aggregated_report = MagicMock(return_value={
      "open_ports": [443],
      "service_info": {},
      "web_tests_info": {},
    })
    plugin._get_job_config = MagicMock(return_value={"target": "example.com"})
    plugin._compute_risk_and_findings = MagicMock(return_value=({"score": 0, "breakdown": {}}, []))
    plugin._collect_bounded_manual_analysis_reports = (
      lambda workers: Plugin._collect_bounded_manual_analysis_reports(plugin, workers)
    )
    sections = {
      "executive_headline": "Manual structured headline",
      "overall_posture": "Manual structured posture",
      "recommendation_summary": ["Review internet exposure"],
      "conclusion": "Manual structured conclusion",
    }
    future = MagicMock()
    future.done.return_value = True
    future.result.return_value = _ManualAnalysisOutcome(sections=sections, failed=False)
    plugin._manual_analysis_executor = MagicMock()
    plugin._manual_analysis_executor.submit.return_value = future
    plugin._manual_analysis_state = None
    plugin.time.return_value = 100.0
    plugin.create_postponed_request.return_value = "postponed"

    def _write_job(_owner, _job_id, persisted, **_kwargs):
      job_specs["pass_reports"] = deepcopy(persisted["pass_reports"])
      return persisted

    # RM-026 I1b B6 added admission ahead of the preparation step. This test drives the backfill on
    # a MagicMock plugin that has no account store; stand admission up as satisfied and hand back
    # the record the endpoint would have read. Admission is covered by test_manual_analysis_b6.py.
    with patch.object(Plugin, "_write_job_record", side_effect=_write_job) as write_job, \
         patch.object(Plugin, "_admitted_snapshot",
                      staticmethod(lambda instance, *_a, **_k: (
                        instance._get_job_from_cstore("job-llm"), "legacy_unbound"))):
      postponed = Plugin.analyze_job(plugin,
        job_id="job-llm",
        tenant_id="tn_2f4b7c1e-9a35-4d02-8f61-7c3b5d9e1a4f",
      )
      self.assertEqual(postponed, "postponed")
      pending_id = plugin._manual_analysis_state["pending_id"]
      result = Plugin.solve_postponed_analyze_job(plugin, pending_id)

    updated_pass = plugin.r1fs.add_json.call_args[0][0]
    persisted_job = write_job.call_args[0][2]
    self.assertEqual(result["analysis_type"], "structured_report_sections")
    self.assertEqual(persisted_job["pass_reports"][-1]["report_cid"], "QmUpdatedPass")
    self.assertEqual(updated_pass["quick_summary"], "Manual structured headline")
    self.assertIn("Manual structured posture", updated_pass["llm_analysis"])
    self.assertIn("Review internet exposure", updated_pass["llm_analysis"])

  def test_get_job_archive_integrity_mismatch(self):
    """Corrupted job_cid pointing to wrong archive is rejected."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})

    # Archive has a different job_id
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "other-job",
      "passes": [],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_job_archive(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})

  def test_get_job_archive_unsupported_version(self):
    """Unsupported archive versions are rejected explicitly."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})

    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION + 1,
      "job_id": "fin-job",
      "passes": [],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_job_archive(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})

  def test_normalize_job_record_initializes_job_revision(self):
    """A job record with no revision counter gets a normalized integer job_revision."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    plugin._write_job_record = MagicMock(side_effect=lambda job_id, specs, context="": specs)
    plugin._delete_job_record = MagicMock()

    normalized_key, normalized = Plugin._normalize_job_record(
      plugin, "job-1", {"job_id": "job-1", "launcher": "node-a", "workers": {}})

    self.assertEqual(normalized_key, "job-1")
    self.assertEqual(normalized["job_revision"], 0)

  def test_normalize_job_record_refuses_a_record_stored_under_a_foreign_key(self):
    """RM-108 phase 5: a record whose own job_id disagrees with its storage key is refused, not
    repaired -- there is no more aliased-legacy-key migration to perform."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})

    normalized_key, normalized = Plugin._normalize_job_record(
      plugin, "job-1", {"job_id": "job-2", "launcher": "node-a", "workers": {}})

    self.assertIsNone(normalized_key)
    self.assertIsNone(normalized)

  def test_normalize_job_record_refuses_a_record_with_no_launcher(self):
    """RM-108 phase 5: a record missing its launcher is refused, not treated as unbound-but-usable."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})

    normalized_key, normalized = Plugin._normalize_job_record(
      plugin, "job-1", {"job_id": "job-1", "workers": {}})

    self.assertIsNone(normalized_key)
    self.assertIsNone(normalized)

  def test_write_job_record_bumps_revision(self):
    """Centralized job writes bump the revision counter."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    plugin.chainstore_hget.side_effect = None
    plugin.chainstore_hget.return_value = {"job_id": "job-1", "job_revision": 2}
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    updated = Plugin._write_job_record(plugin, "job-1", {"job_id": "job-1", "job_revision": 2}, context="test")

    self.assertEqual(updated["job_revision"], 3)
    running = CStoreJobRunning.from_dict({
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_pass": 1,
      "run_mode": "SINGLEPASS",
      "launcher": "launcher-node",
      "launcher_alias": "launcher-alias",
      "target": "example.com",
      "task_name": "Test",
      "start_port": 1,
      "end_port": 10,
      "date_created": 1.0,
      "job_config_cid": "QmConfig",
      "workers": {},
      "timeline": [],
      "pass_reports": [],
      "job_revision": updated["job_revision"],
    })
    self.assertEqual(running.job_revision, 3)
    plugin._log_audit_event.assert_not_called()

  def test_job_write_guarantees_report_launcher_guard_mode(self):
    """Lifecycle guards are explicit without claiming chainstore CAS."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})

    self.assertTrue(Plugin._supports_guarded_job_writes(plugin))
    self.assertEqual(Plugin._get_job_write_guarantees(plugin), {
      "mode": "launcher_single_writer",
      "guarded_writes": True,
      "stale_write_detection": True,
      "terminal_monotonicity": True,
      "job_revision": True,
      "atomic_compare_and_swap": False,
      "distributed_lease": False,
      "duplicate_owner_exclusion": "operational",
    })

  def test_write_job_record_logs_stale_write(self):
    """Revision mismatches are logged as stale-write detections."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    plugin.chainstore_hget.side_effect = None
    plugin.chainstore_hget.return_value = {"job_id": "job-1", "job_revision": 5}
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    updated = Plugin._write_job_record(plugin, "job-1", {"job_id": "job-1", "job_revision": 3}, context="close_job")

    self.assertEqual(updated["job_revision"], 6)
    plugin._log_audit_event.assert_called_once_with("stale_write_detected", {
      "job_id": "job-1",
      "expected_revision": 3,
      "current_revision": 5,
      "context": "close_job",
      "write_mode": "launcher_single_writer",
    }, required=False)

  def test_shared_job_write_rejects_non_launcher(self):
    Plugin = self._get_plugin_class()
    current = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "launcher": "launcher-node",
      "job_revision": 2,
    }
    plugin = self._build_plugin({"job-1": current})
    plugin.ee_addr = "worker-node"
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    result = Plugin._write_job_record(
      plugin, "job-1", dict(current), context="stix_export",
    )

    self.assertIsNone(result)
    plugin.chainstore_hset.assert_not_called()
    plugin._log_audit_event.assert_called_once()

  def test_terminal_write_cannot_regress(self):
    Plugin = self._get_plugin_class()
    current = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "launcher": "launcher-node",
      "job_cid": "cid-final",
      "job_revision": 4,
    }
    plugin = self._build_plugin({"job-1": current})
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    result = Plugin._write_job_record(
      plugin,
      "job-1",
      {**current, "job_status": "RUNNING", "job_cid": None},
      context="finalize_collecting",
    )

    self.assertEqual(result, current)
    plugin.chainstore_hset.assert_not_called()
    plugin._log_audit_event.assert_called_once()

  def test_duplicate_terminal_archive_write_is_idempotent(self):
    Plugin = self._get_plugin_class()
    current = {
      "job_id": "job-1",
      "job_status": "FINALIZED",
      "launcher": "launcher-node",
      "job_cid": "cid-final",
      "job_revision": 4,
    }
    plugin = self._build_plugin({"job-1": current})
    plugin.chainstore_hset = MagicMock()
    plugin._log_audit_event = MagicMock()
    plugin.P = MagicMock()

    result = Plugin._write_job_record(
      plugin, "job-1", dict(current), context="archive_prune",
    )

    self.assertEqual(result, current)
    plugin.chainstore_hset.assert_not_called()
    plugin._log_audit_event.assert_not_called()

  def test_get_job_config_resolves_secret_ref_for_runtime(self):
    """Runtime config loading resolves secret_ref into inline credentials."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    plugin.r1fs.get_json.side_effect = [
      {
        "scan_type": "webapp",
        "target_url": "https://example.com/app",
        "secret_ref": "QmSecretCID",
        "official_username": "",
        "official_password": "",
        "regular_username": "",
        "regular_password": "",
      },
      {
        "kind": "redmesh_graybox_credentials",
        "job_id": "test-job",
        "storage_mode": "encrypted_r1fs_json_v1",
        "payload": {
          "official_username": "admin",
          "official_password": "secret",
          "regular_username": "user",
          "regular_password": "pass",
          "weak_candidates": ["admin:admin"],
        },
      },
    ]

    config = Plugin._get_job_config(
      plugin, {"job_id": "test-job", "job_config_cid": "QmConfigCID"},
      resolve_secrets=True,
    )

    self.assertEqual(config["official_username"], "admin")
    self.assertEqual(config["official_password"], "secret")
    self.assertEqual(config["regular_password"], "pass")
    self.assertEqual(config["weak_candidates"], ["admin:admin"])
    self.assertNotIn("secret_ref", config)
    self.assertEqual(
      plugin.r1fs.get_json.call_args_list[1],
      unittest.mock.call("QmSecretCID", secret="unit-test-redmesh-secret-key"),
    )

  def test_get_job_config_fails_closed_for_malformed_secret_payload(self):
    """Secret refs decrypt with the default key, but malformed payloads (missing storage_mode) are rejected."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    plugin.cfg_redmesh_secret_store_key = ""
    plugin.r1fs.get_json.side_effect = [
      {
        "scan_type": "webapp",
        "target_url": "https://example.com/app",
        "secret_ref": "QmSecretCID",
      },
      {
        "kind": "redmesh_graybox_credentials",
        "payload": {
          "official_username": "admin",
          "official_password": "secret",
        },
      },
    ]

    with self.assertRaises(ValueError):
      Plugin._get_job_config(
        plugin, {"job_id": "test-job", "job_config_cid": "QmConfigCID"},
        resolve_secrets=True,
      )
    self.assertEqual(len(plugin.r1fs.get_json.call_args_list), 2)

  def test_mark_worker_terminal_error_publishes_live_terminal_state(self):
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})
    job_specs = {
      "job_id": "job-terminal",
      "workers": {"worker-a": {"start_port": 443, "end_port": 443}},
    }

    plugin.time.return_value = 100.0
    Plugin._mark_worker_terminal_error(
      plugin,
      job_specs,
      "worker-a",
      "secret_resolution_failed",
      "Failed to resolve graybox secret_ref",
      context="test_terminal",
    )

    live_call = next(
      call for call in plugin.chainstore_hset.call_args_list
      if call.kwargs.get("hkey") == "test-instance:live"
    )
    live = live_call.kwargs["value"]
    self.assertTrue(live["finished"])
    self.assertEqual(live["error_class"], "secret_resolution_failed")
    self.assertNotIn("error", live)
    self.assertNotIn("error_message", live)

  def test_maybe_launch_jobs_secret_resolution_failure_publishes_terminal_live(self):
    Plugin = self._get_plugin_class()
    assignments, error = build_graybox_worker_assignments(["launcher-node"])
    self.assertIsNone(error)
    worker_entry = {
      "start_port": 443,
      "end_port": 443,
      "finished": False,
      "result": None,
      **assignments["launcher-node"],
    }
    job_specs = {
      "job_id": "job-secret-fail",
      "job_status": "RUNNING",
      "job_pass": 1,
      "target": "example.com",
      "scan_type": "webapp",
      "target_url": "https://example.com/app",
      "launcher": "launcher-node",
      "launcher_alias": "launcher",
      "workers": {"launcher-node": worker_entry},
      "run_mode": "SINGLEPASS",
      "job_config_cid": "QmConfigCID",
    }
    plugin = self._build_plugin({"job-secret-fail": job_specs})
    plugin._PentesterApi01Plugin__last_checked_jobs = 0
    plugin.cfg_check_jobs_each = 0
    plugin.time.return_value = 100
    plugin.scan_jobs = {}
    plugin.completed_jobs_reports = {}
    plugin.lst_completed_jobs = []
    plugin._foreign_jobs_logged = set()
    plugin._normalize_job_record = lambda key, spec: (key, spec)
    plugin._get_worker_entry = lambda job_id, spec: Plugin._get_worker_entry(plugin, job_id, spec)
    plugin._get_active_execution_identity = lambda job_id: None
    plugin._build_execution_identity = lambda job_id, pass_nr, worker_addr, revision: (
      job_id, pass_nr, worker_addr, revision,
    )
    plugin._get_job_config = MagicMock(
      side_effect=ValueError("Failed to resolve graybox secret_ref")
    )

    with patch.object(Plugin, "_write_job_record", return_value=job_specs) as write:
      Plugin._maybe_launch_jobs(plugin)

    write.assert_not_called()
    live_call = next(
      call for call in plugin.chainstore_hset.call_args_list
      if call.kwargs.get("hkey") == "test-instance:live"
    )
    self.assertTrue(live_call.kwargs["value"]["finished"])
    self.assertEqual(live_call.kwargs["value"]["error_class"], "secret_resolution_failed")

  def test_worker_background_paths_have_no_shared_lifecycle_writer_calls(self):
    """Structural guard: worker/background paths cannot call the shared writer."""
    Plugin = self._get_plugin_class()
    functions = (
      Plugin._maybe_launch_model_test_jobs,
      Plugin._maybe_close_model_test_jobs,
      Plugin._maybe_stop_canceled_jobs,
      Plugin._close_job,
      Plugin._mark_worker_terminal_error,
    )
    for function in functions:
      tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
      writer_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "_write_job_record"
      ]
      self.assertEqual(writer_calls, [], function.__name__)

  def test_get_job_data_running_last_5(self):
    """Running job with 8 passes returns last 5 refs only."""
    Plugin = self._get_plugin_class()
    running = self._build_running_job("run-job", pass_count=8)
    plugin = self._build_plugin({"run-job": running})

    result = Plugin.get_job_data(plugin, job_id="run-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertTrue(result["found"])
    refs = result["job"]["pass_reports"]
    self.assertEqual(len(refs), 5)
    # Should be the last 5 (pass_nr 4-8)
    self.assertEqual(refs[0]["pass_nr"], 4)
    self.assertEqual(refs[-1]["pass_nr"], 8)

  def test_get_job_data_finalized_returns_stub(self):
    """Finalized job returns stub as-is with job_cid."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})

    result = Plugin.get_job_data(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertTrue(result["found"])
    self.assertEqual(result["job"]["job_cid"], "QmArchiveCID")
    self.assertEqual(result["job"]["pass_count"], 1)

  def test_get_job_data_finalized_model_test_stub_is_sanitized(self):
    """Finalized model-test stubs are defensively redacted before readback."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("model-job")
    stub.update({
      "job_type": "model_test",
      "scan_type": "model_test",
      "model_test_summary": {
        "overall_status": "failed",
        "error_message": "raw provider summary secret-token",
        "error_class": "not-allowlisted",
      },
      "model_test_results": {
        "overall_status": "failed",
        "provider_url": "https://provider.example/v1",
        "cases": [{
          "case_id": "case-1",
          "raw_prompt": "secret prompt",
          "raw_response": "secret response",
          "error_class": "not-allowlisted",
        }],
      },
      "model_test_raw_evidence": {
        "requested": True,
        "backend_enabled": True,
        "status": "capture_failed",
        "available": False,
        "error_class": "raw_evidence_capture_unavailable",
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
      },
      "error_message": "top-level raw secret-token",
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "error": "raw worker exception secret-token",
          "model_test_summary": {"overall_status": "failed"},
        },
      },
    })
    plugin = self._build_plugin({"model-job": stub})

    result = Plugin.get_job_data(plugin, job_id="model-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    payload = result["job"]
    self.assertEqual(payload["model_test_summary"]["error_class"], "unknown_error")
    self.assertEqual(payload["model_test_results"]["cases"][0]["case_id"], "case-1")
    self.assertEqual(payload["model_test_results"]["cases"][0]["error_class"], "unknown_error")
    self.assertEqual(payload["model_test_raw_evidence"]["status"], "capture_failed")
    self.assertEqual(payload["model_test_raw_evidence"]["error_class"], "raw_evidence_capture_unavailable")
    self.assertEqual(payload["error_class"], "unknown_error")
    payload_text = str(payload)
    self.assertNotIn("error_message", payload_text)
    self.assertNotIn("raw provider summary", payload_text)
    self.assertNotIn("top-level raw", payload_text)
    self.assertNotIn("raw worker exception", payload_text)
    self.assertNotIn("secret-token", payload_text)
    self.assertNotIn("secret prompt", payload_text)
    self.assertNotIn("secret response", payload_text)
    self.assertNotIn("provider.example", payload_text)
    self.assertNotIn("cid-raw-secret", payload_text)
    self.assertNotIn("artifact-secret", payload_text)

  def test_list_jobs_finalized_as_is(self):
    """Finalized stubs returned unmodified with all CStoreJobFinalized fields."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})

    result = Plugin.list_network_jobs(plugin, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertIn("fin-job", result)
    job = result["fin-job"]
    self.assertEqual(job["job_cid"], "QmArchiveCID")
    self.assertEqual(job["pass_count"], 1)
    self.assertEqual(job["worker_count"], 2)
    self.assertEqual(job["risk_score"], 42)
    self.assertEqual(job["duration"], 200.0)
    self.assertEqual(job["scan_type"], "webapp")
    self.assertEqual(job["target_url"], "https://example.com/app")

  def test_list_jobs_finalized_model_test_stub_is_sanitized(self):
    """Finalized model-test listings do not leak raw model-test payload fields."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("model-job")
    stub.update({
      "job_type": "model_test",
      "scan_type": "model_test",
      "model_test_summary": {
        "overall_status": "failed",
        "error_message": "listing summary secret-token",
        "error_class": "not-allowlisted",
      },
      "model_test_results": {
        "cases": [{"case_id": "case-1", "raw_response": "secret response"}],
      },
      "model_test_raw_evidence": {
        "requested": True,
        "backend_enabled": True,
        "status": "capture_failed",
        "available": False,
        "error_class": "raw_evidence_capture_unavailable",
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
      },
      "error": "listing raw exception secret-token",
    })
    plugin = self._build_plugin({"model-job": stub})

    result = Plugin.list_network_jobs(plugin, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    job = result["model-job"]
    self.assertEqual(job["model_test_summary"]["error_class"], "unknown_error")
    self.assertEqual(job["model_test_raw_evidence"]["status"], "capture_failed")
    self.assertEqual(job["error_class"], "unknown_error")
    payload_text = str(job)
    self.assertNotIn("error_message", payload_text)
    self.assertNotIn("listing summary", payload_text)
    self.assertNotIn("listing raw exception", payload_text)
    self.assertNotIn("secret-token", payload_text)
    self.assertNotIn("secret response", payload_text)
    self.assertNotIn("cid-raw-secret", payload_text)
    self.assertNotIn("artifact-secret", payload_text)

  def test_list_jobs_running_stripped(self):
    """Running jobs have counts but no timeline, workers, or pass_reports."""
    Plugin = self._get_plugin_class()
    running = self._build_running_job("run-job", pass_count=3)
    plugin = self._build_plugin({"run-job": running})

    result = Plugin.list_network_jobs(plugin, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertIn("run-job", result)
    job = result["run-job"]
    # Should have counts
    self.assertEqual(job["pass_count"], 3)
    self.assertEqual(job["worker_count"], 2)
    self.assertEqual(job["scan_type"], "webapp")
    self.assertEqual(job["target_url"], "https://example.com/app")
    # Should NOT have heavy fields
    self.assertNotIn("timeline", job)
    self.assertNotIn("workers", job)
    self.assertNotIn("pass_reports", job)

  def test_get_job_progress_returns_job_status(self):
    """get_job_progress surfaces job_status from CStore job specs."""
    Plugin = self._get_plugin_class()
    running = self._build_running_job("run-job", pass_count=2)
    plugin = self._build_plugin({"run-job": running})
    plugin.chainstore_hgetall.return_value = {
      "run-job:worker-A": {
        "job_id": "run-job",
        "worker_addr": "worker-A",
        "pass_nr": running["job_pass"],
        "assignment_revision_seen": 1,
        "progress": 50,
        "phase": "service_probes",
        "ports_scanned": 50,
        "ports_total": 100,
        "open_ports_found": [],
        "completed_tests": [],
        "updated_at": 100.0,
        "started_at": 90.0,
        "first_seen_live_at": 90.0,
        "last_seen_at": 100.0,
      },
    }
    plugin.time.return_value = 100.0
    live_payloads = plugin.chainstore_hgetall.return_value
    plugin.chainstore_hgetall.return_value = {"run-job": running}
    plugin.chainstore_hget.side_effect = lambda hkey, key: live_payloads.get(key) if hkey == "test-instance:live" else None

    result = Plugin.get_job_progress(plugin, job_id="run-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result["status"], "RUNNING")
    self.assertIn("worker-A", result["workers"])
    self.assertEqual(result["workers"]["worker-A"]["worker_state"], "active")

  def test_get_job_status_does_not_report_completed_when_distributed_job_is_incomplete(self):
    """Local completion must not hide an unfinished assigned peer."""
    Plugin = self._get_plugin_class()
    stored_job = {
      "job_id": "job-1",
      "job_status": "RUNNING",
      "job_pass": 1,
      "target": "example.com",
      "workers": {
        "worker-A": {"start_port": 1, "end_port": 10, "finished": True, "assignment_revision": 1},
        "worker-B": {"start_port": 11, "end_port": 20, "finished": False, "assignment_revision": 1},
      },
    }
    # The job is supplied to the tenant reader, which binds it (RM-084 P6: there is no unscoped read).
    plugin = self._build_plugin({"job-1": stored_job})
    plugin.lst_completed_jobs = ["job-1"]
    plugin.completed_jobs_reports = {
      "job-1": {
        "local-1": {"target": "example.com", "ports_scanned": 10},
      },
    }
    plugin.scan_jobs = {}
    plugin._get_job_status = lambda job_id: Plugin._get_job_status(plugin, job_id)
    plugin.time.return_value = 100.0
    plugin.chainstore_hgetall.side_effect = lambda hkey: (
      {
        "job-1:worker-A": {
          "job_id": "job-1",
          "worker_addr": "worker-A",
          "pass_nr": 1,
          "assignment_revision_seen": 1,
          "progress": 100.0,
          "phase": "done",
          "ports_scanned": 10,
          "ports_total": 10,
          "open_ports_found": [],
          "completed_tests": [],
          "updated_at": 100.0,
          "started_at": 90.0,
          "first_seen_live_at": 90.0,
          "last_seen_at": 100.0,
          "finished": True,
        },
      } if hkey == "test-instance:live" else {"job-1": stored_job}
    )
    live_payloads = plugin.chainstore_hgetall(hkey="test-instance:live")
    plugin.chainstore_hget.side_effect = lambda hkey, key: live_payloads.get(key) if hkey == "test-instance:live" else None

    result = Plugin.get_job_status(plugin, job_id="job-1", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["status"], "network_tracked")
    self.assertEqual(result["workers"]["worker-B"]["worker_state"], "unseen")

  def test_get_job_status_model_test_network_state_is_sanitized(self):
    """Status readback redacts raw finalized model-test CStore state."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("model-job")
    stub.update({
      "job_type": "model_test",
      "scan_type": "model_test",
      "model_test_summary": {
        "overall_status": "failed",
        "error_message": "status summary secret-token",
        "error_class": "not-allowlisted",
      },
      "model_test_results": {
        "cases": [{"case_id": "case-1", "raw_prompt": "secret prompt"}],
      },
      "model_test_raw_evidence": {
        "requested": True,
        "backend_enabled": True,
        "status": "capture_failed",
        "available": False,
        "error_class": "raw_evidence_capture_unavailable",
        "cid": "cid-raw-secret",
        "artifact_id": "artifact-secret",
      },
      "error_message": "status raw exception secret-token",
      "workers": {
        "node-a": {
          "worker_type": "model_test",
          "error_message": "worker raw exception secret-token",
        },
      },
    })
    plugin = self._build_plugin({"model-job": stub})
    plugin.scan_jobs = {}
    plugin.completed_jobs_reports = {}
    plugin.lst_completed_jobs = []

    result = Plugin._get_job_status(plugin, "model-job")

    self.assertEqual(result["status"], "network_tracked")
    self.assertEqual(result["job"]["model_test_summary"]["error_class"], "unknown_error")
    self.assertEqual(result["job"]["model_test_raw_evidence"]["status"], "capture_failed")
    self.assertEqual(result["job"]["error_class"], "unknown_error")
    payload_text = str(result)
    self.assertNotIn("error_message", payload_text)
    self.assertNotIn("status summary", payload_text)
    self.assertNotIn("status raw exception", payload_text)
    self.assertNotIn("worker raw exception", payload_text)
    self.assertNotIn("secret-token", payload_text)
    self.assertNotIn("secret prompt", payload_text)
    self.assertNotIn("cid-raw-secret", payload_text)
    self.assertNotIn("artifact-secret", payload_text)

  def test_get_job_data_includes_reconciled_workers(self):
    """get_job_data includes reconciled worker state for active jobs."""
    Plugin = self._get_plugin_class()
    running = self._build_running_job("run-job", pass_count=2)
    plugin = self._build_plugin({"run-job": running})
    plugin.time.return_value = 100.0
    plugin.chainstore_hgetall.side_effect = lambda hkey: (
      {
        "run-job:worker-A": {
          "job_id": "run-job",
          "worker_addr": "worker-A",
          "pass_nr": running["job_pass"],
          "assignment_revision_seen": 1,
          "progress": 50,
          "phase": "service_probes",
          "ports_scanned": 50,
          "ports_total": 100,
          "open_ports_found": [],
          "completed_tests": [],
          "updated_at": 100.0,
          "started_at": 90.0,
          "first_seen_live_at": 90.0,
          "last_seen_at": 100.0,
        },
      } if hkey == "test-instance:live" else {"run-job": running}
    )

    live_payloads = plugin.chainstore_hgetall(hkey="test-instance:live")
    plugin.chainstore_hget.side_effect = lambda hkey, key: live_payloads.get(key) if hkey == "test-instance:live" else None
    result = Plugin.get_job_data(plugin, job_id="run-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertIn("workers_reconciled", result["job"])
    self.assertEqual(result["job"]["workers_reconciled"]["worker-A"]["worker_state"], "active")

  def test_get_job_archive_not_found(self):
    """get_job_archive for non-existent job returns not_found."""
    Plugin = self._get_plugin_class()
    plugin = self._build_plugin({})

    result = Plugin.get_job_archive(plugin, job_id="missing-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result["error"], "not_found")

  def test_get_job_archive_r1fs_failure(self):
    """A broken archive reference returns sanitized unavailable, not absence."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = None

    result = Plugin.get_job_archive(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)
    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})

  def test_get_analysis_finalized_reads_archive(self):
    """Finalized jobs resolve stored LLM analysis from archive passes after CStore pruning."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [
        {
          "pass_nr": 1,
          "date_completed": 10.0,
          "report_cid": "QmPass1",
          "llm_analysis": "Archive-backed analysis",
          "quick_summary": "Archive-backed summary",
          "worker_reports": {"node-A": {}, "node-B": {}},
        },
      ],
      "ui_aggregate": {},
      "job_config": {"target": "10.0.0.1"},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_analysis(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["job_id"], "fin-job")
    self.assertEqual(result["analysis"], "Archive-backed analysis")
    self.assertEqual(result["quick_summary"], "Archive-backed summary")
    self.assertEqual(result["num_workers"], 2)
    self.assertEqual(result["total_passes"], 1)

  def test_get_analysis_finalized_derives_legacy_fields_from_structured_sections(self):
    """Structured-only archives still satisfy the legacy get_analysis contract."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [
        {
          "pass_nr": 1,
          "date_completed": 10.0,
          "aggregated_report_cid": "QmAgg1",
          "llm_report_sections": {
            "executive_headline": "Structured archive headline",
            "overall_posture": "Structured archive posture",
            "recommendation_summary": ["Reduce exposed services"],
            "conclusion": "Structured archive conclusion",
          },
          "worker_reports": {"node-A": {}},
        },
      ],
      "ui_aggregate": {},
      "job_config": {"target": "10.0.0.1"},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_analysis(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["quick_summary"], "Structured archive headline")
    self.assertIn("Structured archive posture", result["analysis"])
    self.assertIn("Reduce exposed services", result["analysis"])

  def test_get_analysis_finalized_reports_llm_failed_from_archive(self):
    """Finalized archive reads surface llm_failed instead of pretending pass history is missing."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [
        {
          "pass_nr": 1,
          "date_completed": 10.0,
          "report_cid": "QmPass1",
          "llm_failed": True,
          "quick_summary": None,
          "worker_reports": {"node-A": {}},
        },
      ],
      "ui_aggregate": {},
      "job_config": {"target": "10.0.0.1"},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_analysis(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["error"], "not_found")
    self.assertEqual(result["status_code"], 404)
    self.assertTrue(result["llm_failed"])
    self.assertEqual(result["pass_nr"], 1)

  def test_get_analysis_finalized_archive_integrity_error_bubbles_up(self):
    """Archive integrity failures should be returned instead of falling back to pruned CStore state."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "other-job",
      "passes": [],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_analysis(plugin, job_id="fin-job", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result, {"success": False, "error": "unavailable", "status_code": 503})
    self.assertNotIn("other-job", str(result))

  def test_get_job_archive_summary_only(self):
    """Summary mode returns bounded pass-history summaries instead of full pass payloads."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [
        {
          "pass_nr": 1,
          "date_started": 1.0,
          "date_completed": 2.0,
          "duration": 1.0,
          "risk_score": 10,
          "quick_summary": "pass 1",
          "aggregated_report_cid": "QmAgg1",
          "worker_reports": {"node-A": {}},
          "findings": [{"finding_id": "f-1"}],
        },
        {
          "pass_nr": 2,
          "date_started": 2.0,
          "date_completed": 3.0,
          "duration": 1.0,
          "risk_score": 12,
          "quick_summary": "pass 2",
          "aggregated_report_cid": "QmAgg2",
          "worker_reports": {"node-A": {}, "node-B": {}},
          "findings": [{"finding_id": "f-2"}, {"finding_id": "f-3"}],
        },
      ],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_job_archive(plugin, job_id="fin-job", summary_only=True, pass_limit=1, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual(result["archive"]["archive_query"]["returned_passes"], 1)
    self.assertTrue(result["archive"]["archive_query"]["summary_only"])
    self.assertEqual(result["archive"]["passes"][0]["findings_count"], 1)
    self.assertNotIn("findings", result["archive"]["passes"][0])

  def test_get_job_archive_paginated_passes(self):
    """Archive queries can page pass history without dropping the rest of the archive contract."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [{"pass_nr": 1}, {"pass_nr": 2}, {"pass_nr": 3}],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }

    result = Plugin.get_job_archive(plugin, job_id="fin-job", pass_offset=1, pass_limit=1, request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertEqual([p["pass_nr"] for p in result["archive"]["passes"]], [2])
    self.assertTrue(result["archive"]["archive_query"]["truncated"])

  def test_update_finding_triage_persists_mutable_state(self):
    """Internal triage service updates stay outside archives and append audit history."""
    from extensions.business.cybersec.red_mesh.services.triage import update_finding_triage
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {
      "archive_version": JOB_ARCHIVE_VERSION,
      "job_id": "fin-job",
      "passes": [{"findings": [{"finding_id": "f-1", "title": "Issue"}]}],
      "ui_aggregate": {},
      "job_config": {},
      "timeline": [],
      "duration": 0,
      "date_created": 0,
      "date_completed": 0,
    }
    plugin.time.return_value = 123.0
    plugin._log_audit_event = MagicMock()
    binding = binding_payload()
    stub["execution_binding"] = binding
    stub["launcher"] = plugin.ee_addr
    plugin.r1fs.get_json.return_value["job_config"] = {"execution_binding": binding}
    rows = {}

    plugin.chainstore_hget.side_effect = lambda hkey, key: (
      {"fin-job": stub}.get(key) if hkey == "test-instance" else rows.get((hkey, key)))
    plugin.chainstore_hgetall.side_effect = lambda hkey: (
      {"fin-job": stub} if hkey == "test-instance" else {k: v for (h, k), v in rows.items() if h == hkey})
    plugin.chainstore_hset.side_effect = lambda hkey, key, value: rows.__setitem__((hkey, key), value) or True
    plugin.chainstore_hkeys.side_effect = lambda hkey: [k for (h, k) in rows if h == hkey]

    result = update_finding_triage(plugin, "fin-job", "f-1", "accepted_risk", note="Approved by analyst",
                                   actor="alice", review_at=456.0)

    member = result["results"][0]
    self.assertEqual(member["triage"]["status"], "accepted_risk")
    self.assertEqual(member["audit"]["actor"], "alice")
    hkey = f"test-instance:triage:t:{binding['tenant_id']}"
    self.assertEqual(rows[(hkey, "192.0.2.10\x1ff-1")]["review_at"], 456.0)
    plugin._log_audit_event.assert_called_once()

  def test_get_job_triage_not_found(self):
    """An archive-owned finding without mutable state is found=False, without audit history."""
    Plugin = self._get_plugin_class()
    stub = self._build_finalized_stub("fin-job")
    plugin = self._build_plugin({"fin-job": stub})
    plugin.r1fs.get_json.return_value = {"job_id": "fin-job", "job_config": {},
      "passes": [{"pass_nr": 1, "findings": [{"finding_id": "missing", "title": "Owned finding"}]}]}

    result = Plugin.get_job_triage(plugin, job_id="fin-job", finding_id="missing", request_actor=self._read_actor(plugin), tenant_id=self._tenant_id)

    self.assertFalse(result["found"])
    self.assertNotIn("audit", result)


class TestModelTestingEndpointAuth(unittest.TestCase):
  """Protected Model Testing endpoints validate the backend bearer token."""

  @classmethod
  def setUpClass(cls):
    mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    cls.Plugin = PentesterApi01Plugin

  def test_missing_backend_token_configuration_fails_closed(self):
    plugin = MagicMock()
    with patch.dict("os.environ", {}, clear=True), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test"
    ) as launch:
      result = self.Plugin.launch_model_test(plugin, "presented-token")

    self.assertEqual(result["status_code"], 401)
    self.assertEqual(result["error_class"], "backend_auth_unavailable")
    self.assertNotIn("presented-token", str(result))
    launch.assert_not_called()

  def test_invalid_backend_token_is_forbidden_without_leak(self):
    plugin = MagicMock()
    expected = "expected-backend-token-material-32-bytes"
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": expected}), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test"
    ) as launch:
      result = self.Plugin.launch_model_test(plugin, "invalid-presented-token")

    self.assertEqual(result["status_code"], 403)
    self.assertEqual(result["error_class"], "backend_auth_invalid")
    self.assertNotIn(expected, str(result))
    self.assertNotIn("invalid-presented-token", str(result))
    launch.assert_not_called()

  def test_short_backend_token_configuration_fails_closed(self):
    plugin = MagicMock()
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": "short-test-token"}), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test"
    ) as launch:
      result = self.Plugin.launch_model_test(plugin, "short-test-token")

    self.assertEqual(result["status_code"], 401)
    self.assertEqual(result["error_class"], "backend_auth_unavailable")
    self.assertNotIn("short-test-token", str(result))
    launch.assert_not_called()

  def test_empty_presented_token_is_unauthorized(self):
    plugin = MagicMock()
    expected = "expected-backend-token-material-32-bytes"
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": expected}), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test"
    ) as launch:
      result = self.Plugin.launch_model_test(plugin, "")

    self.assertEqual(result["status_code"], 401)
    self.assertEqual(result["error_class"], "backend_auth_required")
    self.assertNotIn(expected, str(result))
    launch.assert_not_called()

  def test_authenticated_launch_derives_attribution_from_the_resolved_actor(self):
    # RM-075: created_by_* come from the account store via the actor seam, never from the request.
    from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership

    plugin = _stub_launch_actor(MagicMock())
    plugin._resolve_launch_actor = lambda actor=None: (
      AccountView("navigator-user-123", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)), None
    )
    token = "valid-backend-token-material-at-least-32-bytes"
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": token}), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.launch_model_test",
      return_value={"status": "ok"},
    ) as launch:
      result = self.Plugin.launch_model_test(
        plugin,
        token,
        actor={"account_id": "navigator-user-123"},
        engagement_id=_engagement()["engagement_id"], engagement_asset_id="ea_1",
        created_by_id="spoofed-by-request",
        created_by_name="spoofed-by-request",
      )

    self.assertEqual(result, {"status": "ok"})
    self.assertEqual(launch.call_args.kwargs["created_by_id"], "navigator-user-123")
    self.assertEqual(launch.call_args.kwargs["created_by_name"], "navigator-user-123")

  def test_authenticated_preflight_forwards_navigator_actor_assertion(self):
    from extensions.business.cybersec.red_mesh.tenancy.identity import AccountView, TenantMembership
    plugin = _stub_launch_actor(MagicMock())
    plugin._resolve_launch_actor = lambda actor=None: (
      AccountView("navigator-user-123", True, tenant_memberships=(TenantMembership("super_tenant_admin", None),)), None)
    token = "valid-backend-token-material-at-least-32-bytes"
    with patch.dict("os.environ", {"REDMESH_BACKEND_TOKEN": token}), patch(
      "extensions.business.cybersec.red_mesh.pentester_api_01.preflight_model_test_provider",
      return_value={"status": "ok"},
    ) as preflight:
      result = self.Plugin.preflight_model_test_provider(
        plugin,
        token,
        actor={"account_id": "navigator-user-123"},
        engagement_id=_engagement()["engagement_id"], engagement_asset_id="ea_1",
        created_by_id="spoofed-by-request",
      )

    self.assertEqual(result, {"status": "ok"})
    self.assertEqual(preflight.call_args.kwargs["created_by_id"], "navigator-user-123")


class TestPhase2AuditCounting(unittest.TestCase):
  """Phase 2: audit counts include graybox findings."""

  @classmethod
  def _mock_plugin_modules(cls):
    if 'extensions.business.cybersec.red_mesh.pentester_api_01' in sys.modules:
      return
    mock_plugin_modules()

  def _get_plugin_class(self):
    self._mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    return PentesterApi01Plugin

  def test_close_job_audit_counts_graybox_findings(self):
    """_close_job audit nr_findings includes graybox results."""
    Plugin = self._get_plugin_class()
    plugin = MagicMock()
    plugin.ee_addr = "node-A"
    plugin.cfg_instance_id = "test-instance"
    plugin.global_shmem = {}
    plugin.log.get_localhost_ip.return_value = "127.0.0.1"
    plugin.P = MagicMock()
    plugin.json_dumps.return_value = "{}"
    plugin.r1fs.add_json.return_value = "QmWorkerReport"
    plugin._get_job_config = MagicMock(return_value={"redact_credentials": False})
    plugin._redact_report = MagicMock(side_effect=lambda r: r)
    plugin._normalize_job_record = MagicMock(side_effect=lambda job_id, raw: (job_id, raw))
    plugin._log_audit_event = MagicMock()
    plugin._count_nested_findings = lambda section: Plugin._count_nested_findings(section)
    plugin._count_all_findings = lambda report: Plugin._count_all_findings(plugin, report)
    plugin._summarize_worker_findings = lambda report: Plugin._summarize_worker_findings(report)

    report = {
      "start_port": 443,
      "end_port": 443,
      "ports_scanned": 1,
      "open_ports": [443],
      "service_info": {
        "443": {"_service_info_https": {"findings": [{"title": "svc"}]}},
      },
      "web_tests_info": {
        "443": {"_web_test_xss": {"findings": [{"title": "web"}]}},
      },
      "correlation_findings": [{"title": "corr"}],
      "graybox_results": {
        "443": {"_graybox_test": {"findings": [{"scenario_id": "S1"}, {"scenario_id": "S2"}]}},
      },
    }

    worker = MagicMock()
    worker.get_status.return_value = report
    plugin.scan_jobs = {"job-1": {"local-1": worker}}
    plugin._get_aggregated_report = MagicMock(return_value=report)

    job_specs = {
      "job_id": "job-1",
      "target": "example.com",
      "workers": {"node-A": {"start_port": 443, "end_port": 443}},
      "job_config_cid": "QmConfig",
    }
    plugin.chainstore_hget.return_value = job_specs
    plugin.chainstore_hset = MagicMock()

    Plugin._close_job(plugin, "job-1")

    plugin._log_audit_event.assert_called_once()
    event_type, details = plugin._log_audit_event.call_args[0]
    self.assertEqual(event_type, "scan_completed")
    self.assertEqual(details["nr_findings"], 5)
