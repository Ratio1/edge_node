"""Tests for GrayboxLocalWorker."""

import unittest
from unittest.mock import ANY, MagicMock, patch, PropertyMock

from extensions.business.cybersec.red_mesh.graybox.models.target_config import GrayboxTargetConfig
from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxLocalWorker
from extensions.business.cybersec.red_mesh.worker.base import BaseLocalWorker
from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxEvidenceArtifact, GrayboxFinding
from extensions.business.cybersec.red_mesh.graybox.models import (
  DiscoveryResult,
  InjectionCandidate,
  GrayboxCredentialSet,
  GrayboxProbeContext,
  GrayboxProbeDefinition,
  GrayboxProbeRunResult,
)
from extensions.business.cybersec.red_mesh.graybox.scenario_runtime import (
  build_graybox_worker_assignments,
)
from extensions.business.cybersec.red_mesh.constants import (
  ScanType, GRAYBOX_PROBE_REGISTRY,
)


def _make_job_config(**overrides):
  cfg = MagicMock()
  cfg.scan_type = "webapp"
  cfg.target_url = "http://testapp.local:8000"
  cfg.official_username = "admin"
  cfg.official_password = "secret"
  cfg.regular_username = "alice"
  cfg.regular_password = "pass"
  cfg.weak_candidates = None
  cfg.max_weak_attempts = 5
  cfg.app_routes = None
  cfg.verify_tls = True
  cfg.target_config = None
  cfg.allow_stateful_probes = False
  cfg.excluded_features = []
  cfg.scan_min_delay = 0.0
  cfg.scan_max_delay = 0.0
  cfg.authorized = True
  cfg.auth_mode = "required"
  cfg.execution_binding = None
  cfg.engagement_credential_attempts = None  # RM-281: a job from before the key
  assignments, error = build_graybox_worker_assignments(["node-1"])
  if error is None:
    for key, value in assignments["node-1"].items():
      setattr(cfg, key, value)
  for k, v in overrides.items():
    setattr(cfg, k, v)
  return cfg


def _make_worker(**overrides):
  owner = MagicMock()
  owner.P = MagicMock()
  cfg = _make_job_config(**overrides)
  with patch("extensions.business.cybersec.red_mesh.graybox.worker.SafetyControls"):
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.AuthManager"):
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.DiscoveryModule"):
        worker = GrayboxLocalWorker(
          owner=owner,
          job_id="test-job-1",
          target_url=cfg.target_url,
          job_config=cfg,
          local_id="1",
          initiator="test-node",
        )
  return worker


class TestTheWorkerHandsItsControlsToTheClient(unittest.TestCase):
  """Structurally the same defect as the `initiator` fixture omission.

  Every budget and throttle test builds `GrayboxHttpClient` directly and passes
  the controls itself, so all of them pass whether or not the worker — the only
  thing that constructs the client in production — actually hands them over.
  The `safety=` parameter was in fact dead: the worker built `SafetyControls`
  *after* the client and passed only `request_budget`, so `self._safety` was
  `None` on every production path and redirect hops were counted but never
  throttled.
  """

  def _client(self, **overrides):
    owner = MagicMock()
    owner.P = MagicMock()
    cfg = _make_job_config(**overrides)
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.AuthManager"):
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.DiscoveryModule"):
        worker = GrayboxLocalWorker(
          owner=owner, job_id="test-job-1", target_url=cfg.target_url,
          job_config=cfg, local_id="1", initiator="test-node",
        )
    return worker

  def test_the_shared_request_budget_reaches_the_client(self):
    worker = self._client()
    self.assertIsNotNone(worker.http_client._request_budget)
    self.assertIs(worker.http_client._request_budget, worker.request_budget)

  def test_the_safety_controls_reach_the_client(self):
    worker = self._client()
    self.assertIsNotNone(
      worker.http_client._safety,
      "the client was built without safety controls, so redirect hops are "
      "budgeted but never throttled",
    )
    self.assertIs(worker.http_client._safety, worker.safety)

  def test_the_engagement_private_target_flag_reaches_the_client(self):
    # RM-273 (D30): only a literal True in the engagement snapshot lifts the refusal.
    for engagement, expected in (({"allow_private_targets": True}, True),
                                 ({"allow_private_targets": "yes"}, False), ({}, False), (None, False)):
      with self.subTest(engagement=engagement):
        self.assertIs(self._client(engagement=engagement).http_client._allow_private_targets, expected)


class TestBaseLocalWorkerIntegration(unittest.TestCase):

  def test_inherits_base(self):
    """GrayboxLocalWorker inherits from BaseLocalWorker."""
    self.assertTrue(issubclass(GrayboxLocalWorker, BaseLocalWorker))

  def test_start_inherited(self):
    """start() is not redefined."""
    self.assertNotIn("start", GrayboxLocalWorker.__dict__)

  def test_stop_inherited(self):
    """stop() is not redefined."""
    self.assertNotIn("stop", GrayboxLocalWorker.__dict__)

  def test_check_stopped_inherited(self):
    """_check_stopped() is not redefined."""
    self.assertNotIn("_check_stopped", GrayboxLocalWorker.__dict__)

  def test_local_worker_id_format(self):
    """local_worker_id starts with RM-."""
    worker = _make_worker()
    self.assertTrue(worker.local_worker_id.startswith("RM-"))

  def test_initial_ports_is_list(self):
    """initial_ports is a list."""
    worker = _make_worker()
    self.assertIsInstance(worker.initial_ports, list)
    self.assertEqual(worker.initial_ports, [8000])

  def test_ports_scanned_is_list(self):
    """state['ports_scanned'] is a list."""
    worker = _make_worker()
    self.assertIsInstance(worker.state["ports_scanned"], list)

  def test_safety_receives_dune_delay_range(self):
    """Graybox worker passes scan_min_delay/scan_max_delay to SafetyControls."""
    owner = MagicMock()
    cfg = _make_job_config(scan_min_delay=3.0, scan_max_delay=10.0)
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.SafetyControls") as safety_cls:
      safety_cls.is_local_target.return_value = False
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.AuthManager"):
        with patch("extensions.business.cybersec.red_mesh.graybox.worker.DiscoveryModule"):
          GrayboxLocalWorker(
            owner=owner,
            job_id="test-job-1",
            target_url=cfg.target_url,
            job_config=cfg,
            local_id="1",
            initiator="test-node",
          )

    safety_cls.assert_called_once_with(
      request_delay=3.0,
      request_delay_max=10.0,
      target_is_local=False,
      stop_check=ANY,
    )


class TestStateShape(unittest.TestCase):

  def test_state_shape(self):
    """State dict has all required keys."""
    worker = _make_worker()
    required = [
      "job_id", "initiator", "target", "scan_type", "target_url",
      "open_ports", "ports_scanned", "port_protocols", "service_info",
      "web_tests_info", "correlation_findings", "graybox_results",
      "completed_tests", "done", "canceled",
    ]
    for key in required:
      self.assertIn(key, worker.state, f"Missing state key: {key}")

  def test_state_has_scan_type(self):
    """state['scan_type'] == 'webapp'."""
    worker = _make_worker()
    self.assertEqual(worker.state["scan_type"], "webapp")

  def test_graybox_results_populated(self):
    """Findings stored in graybox_results, not web_tests_info."""
    worker = _make_worker()
    finding = GrayboxFinding(
      scenario_id="TEST-01",
      title="Test",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    worker._store_findings("_test_probe", [finding])
    self.assertIn("8000", worker.state["graybox_results"])
    self.assertIn("_test_probe", worker.state["graybox_results"]["8000"])
    self.assertEqual(worker.state["web_tests_info"], {})

  def test_store_findings_redacts_configured_api_key_names(self):
    worker = _make_worker(target_config={
      "api_security": {
        "auth": {
          "auth_type": "api_key",
          "api_key_location": "query",
          "api_key_query_param": "customer_key",
          "api_key_header_name": "X-Customer-Api-Key",
        },
      },
    })
    finding = GrayboxFinding(
      scenario_id="PT-OAPI1-01",
      title="API object-level authorization bypass (BOLA)",
      status="vulnerable",
      severity="HIGH",
      owasp="API1:2023",
      evidence=[
        "endpoint=https://api.example/users?customer_key=SECRET99&page=1",
        "X-Customer-Api-Key: SECRET-HEADER",
      ],
    )

    worker._store_findings("_graybox_api_access", [finding])

    stored = worker.state["graybox_results"]["8000"]["_graybox_api_access"]
    haystack = str(stored)
    self.assertNotIn("SECRET99", haystack)
    self.assertNotIn("SECRET-HEADER", haystack)
    self.assertIn("customer_key=<redacted>", haystack)
    self.assertIn("X-Customer-Api-Key: <redacted>", haystack)


class TestEvidenceCid(unittest.TestCase):
  """RM-060 Phase F: redacted snapshots are hashed and stored; cid set on success."""

  def setUp(self):
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin
    self._patch = patch(
      "extensions.business.cybersec.red_mesh.services.secrets.R1fsSecretStore")
    store = self._patch.start()
    self.addCleanup(self._patch.stop)
    self.secret_store = store.return_value
    self.secret_store.resolve_secret_store_key.return_value = ("key-1", {})
    self._redact = lambda report: _ReportMixin._redact_report(None, report)

  def _worker(self, **overrides):
    worker = _make_worker(**overrides)
    worker.owner._redact_report = self._redact
    worker.owner.time.return_value = 1000.0
    self.put = worker.owner._get_artifact_repository.return_value.put_json
    self.put.return_value = "QmCid1"
    return worker

  def _finding(self, status="vulnerable", request="GET /x", response="HTTP 200\nbody"):
    from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxEvidenceArtifact
    artifacts = []
    if request or response:
      artifacts = [GrayboxEvidenceArtifact(
        summary="s", request_snapshot=request, response_snapshot=response,
      )]
    return GrayboxFinding(
      scenario_id="T-01", title="T", status=status, severity="HIGH",
      owasp="A01:2021", evidence_artifacts=artifacts,
    )

  def _stored(self, worker, finding):
    worker._store_findings("_p", [finding])
    return worker.state["graybox_results"]["8000"]["_p"]["findings"][0]

  def test_cid_set_when_store_succeeds(self):
    worker = self._worker()
    art = self._stored(worker, self._finding())["evidence_artifacts"][0]
    self.assertEqual(art["raw_evidence_cid"], "QmCid1")
    self.assertEqual(len(art["content_sha256"]), 64)

  def test_cid_empty_when_store_fails_hash_kept(self):
    worker = self._worker()
    self.put.side_effect = RuntimeError("down")
    art = self._stored(worker, self._finding())["evidence_artifacts"][0]
    self.assertEqual(art["raw_evidence_cid"], "")
    self.assertEqual(len(art["content_sha256"]), 64)

  def test_cid_empty_when_store_returns_none(self):
    worker = self._worker()
    self.put.return_value = None
    art = self._stored(worker, self._finding(status="inconclusive"))["evidence_artifacts"][0]
    self.assertEqual(art["raw_evidence_cid"], "")
    self.assertEqual(len(art["content_sha256"]), 64)

  def test_hash_stable_and_content_sensitive(self):
    from extensions.business.cybersec.red_mesh.graybox.findings import evidence_content_sha256 as h
    self.assertEqual(h("a", "b"), h("a", "b"))
    self.assertNotEqual(h("a", "b"), h("a", "c"))
    self.assertNotEqual(h("a", "b"), h("ab", ""))

  def test_no_snapshot_or_not_vulnerable_unchanged(self):
    worker = self._worker()
    self._stored(worker, self._finding(request="", response=""))
    self._stored(worker, self._finding(status="not_vulnerable"))
    self.put.assert_not_called()

  # -- fix round 1 --

  def test_blob_gets_the_report_level_redaction(self):
    worker = self._worker()
    request = ("GET https://bob:Hunter2pw@app.test/x\n"
               "DB mysql://root:toor@db:3306/x\nlogin password: hunter2")
    stored = self._stored(worker, self._finding(request=request))
    blob = str(self.put.call_args[0][0])
    state = str(stored["evidence_artifacts"])
    for secret in ("Hunter2pw", "toor", "hunter2"):
      self.assertNotIn(secret, blob)
      self.assertNotIn(secret, state)

  def test_hash_matches_the_stored_redacted_snapshot(self):
    from extensions.business.cybersec.red_mesh.graybox.findings import evidence_content_sha256
    worker = self._worker()
    art = self._stored(
      worker, self._finding(request="GET https://bob:Hunter2pw@app.test/x"),
    )["evidence_artifacts"][0]
    self.assertEqual(art["content_sha256"], evidence_content_sha256(
      art["request_snapshot"], art["response_snapshot"]))

  def test_redact_credentials_false_is_honoured(self):
    worker = self._worker(redact_credentials=False)
    self._stored(worker, self._finding(request="DB mysql://root:toor@db:3306/x"))
    self.assertIn("toor", str(self.put.call_args[0][0]))

  def test_blob_is_encrypted_with_the_secret_store_key(self):
    worker = self._worker()
    self._stored(worker, self._finding())
    self.assertEqual(self.put.call_args.kwargs.get("secret"), "key-1")
    blob = self.put.call_args[0][0]
    self.assertTrue(blob.get("retention_until"))
    self.assertEqual(blob.get("job_id"), "test-job-1")

  def test_no_key_means_no_blob_but_hash_kept(self):
    worker = self._worker()
    self.secret_store.resolve_secret_store_key.return_value = ("", {})
    art = self._stored(worker, self._finding())["evidence_artifacts"][0]
    self.put.assert_not_called()
    self.assertEqual(art["raw_evidence_cid"], "")
    self.assertEqual(len(art["content_sha256"]), 64)

  def test_blobs_capped_per_worker_then_hash_only(self):
    from extensions.business.cybersec.red_mesh.graybox import worker as worker_module
    worker = self._worker()
    cap = worker_module.MAX_EVIDENCE_BLOBS_PER_WORKER
    findings = [self._finding(request=f"GET /{i}") for i in range(cap + 3)]
    worker._store_findings("_p", findings)
    stored = worker.state["graybox_results"]["8000"]["_p"]["findings"]
    self.assertEqual(self.put.call_count, cap)
    last = stored[-1]["evidence_artifacts"][0]
    self.assertEqual(last["raw_evidence_cid"], "")
    self.assertEqual(len(last["content_sha256"]), 64)

  def test_configured_login_field_names_are_secret(self):
    worker = self._worker(target_config={"password_field": "pw_field", "csrf_field": "csrf_x"})
    worker.auth.detected_csrf_field = "hidden_tok"
    names = worker._configured_secret_field_names()
    for name in ("pw_field", "csrf_x", "hidden_tok"):
      self.assertIn(name, names)


class TestStatus(unittest.TestCase):

  def test_get_status_scan_metrics_key(self):
    """Status includes scan_metrics key."""
    worker = _make_worker()
    status = worker.get_status()
    self.assertIn("scan_metrics", status)

  def test_get_status_includes_scenario_stats(self):
    """Status includes scenario_stats."""
    worker = _make_worker()
    status = worker.get_status()
    self.assertIn("scenario_stats", status)

  def test_get_status_merges_scenario_stats_into_scan_metrics(self):
    """scan_metrics includes graybox scenario counters."""
    worker = _make_worker()
    worker._store_findings("_test_probe", [GrayboxFinding(
      scenario_id="TEST-01",
      title="Test",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )])
    status = worker.get_status()
    self.assertEqual(status["scan_metrics"]["scenarios_total"], 1)
    self.assertEqual(status["scan_metrics"]["scenarios_vulnerable"], 1)

  def test_get_status_for_aggregations(self):
    """for_aggregations=True omits local_worker_id."""
    worker = _make_worker()
    status = worker.get_status(for_aggregations=True)
    self.assertNotIn("local_worker_id", status)
    status_full = worker.get_status(for_aggregations=False)
    self.assertIn("local_worker_id", status_full)


class TestLifecycle(unittest.TestCase):

  def test_start_creates_thread(self):
    """start() creates thread and stop_event."""
    worker = _make_worker()
    # Patch execute_job to avoid actual execution
    worker.execute_job = MagicMock()
    worker.start()
    self.assertIsNotNone(worker.thread)
    self.assertIsNotNone(worker.stop_event)
    worker.thread.join(timeout=1)

  def test_stop_sets_events(self):
    """stop() sets stop_event and state['canceled']."""
    worker = _make_worker()
    worker.execute_job = MagicMock()
    worker.start()
    worker.stop()
    self.assertTrue(worker.stop_event.is_set())
    self.assertTrue(worker.state["canceled"])
    worker.thread.join(timeout=1)

  def test_check_stopped_after_stop(self):
    """_check_stopped() returns True after stop()."""
    worker = _make_worker()
    worker.execute_job = MagicMock()
    worker.start()
    worker.stop()
    self.assertTrue(worker._check_stopped())
    worker.thread.join(timeout=1)


class TestExecution(unittest.TestCase):

  def test_metrics_phase_timing(self):
    """Phase durations populated after execute_job."""
    worker = _make_worker()
    # Mock auth to succeed
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.safety.validate_target.return_value = None

    # Mock discovery
    worker.discovery.discover.return_value = ([], [])

    # Mock probe registry to be empty for fast execution
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", []):
      worker.execute_job()

    self.assertTrue(worker.state["done"])
    metrics = worker.metrics.build()
    self.assertTrue(len(metrics.phase_durations) > 0)

  def test_authentication_phase_adopts_the_detected_login_config(self):
    """Probes read the login page and fields the auth manager detected."""
    worker = _make_worker()
    detected = GrayboxTargetConfig(login_path="/signin", username_field="user_login")
    worker.auth = MagicMock()
    worker.auth.authenticate.return_value = True
    worker.auth.target_config = detected
    worker._run_authentication_phase()
    self.assertIs(worker.target_config, detected)

  def test_worker_builds_typed_credentials(self):
    worker = _make_worker(regular_username="alice", regular_password="pass", weak_candidates=["admin:admin"])
    self.assertIsInstance(worker._credentials, GrayboxCredentialSet)
    self.assertEqual(worker._credentials.official.username, "admin")
    self.assertEqual(worker._credentials.regular.username, "alice")
    self.assertEqual(worker._credentials.weak_candidates, ["admin:admin"])

  def test_discovery_phase_returns_typed_result(self):
    worker = _make_worker()
    worker.auth.ensure_sessions = MagicMock()
    worker.discovery.discover_result = MagicMock(return_value=DiscoveryResult(routes=["/a"], forms=["/f"]))

    result = worker._run_discovery_phase()

    self.assertIsInstance(result, DiscoveryResult)
    self.assertEqual(result.routes, ["/a"])

  def test_discovery_phase_aborts_when_refresh_fails(self):
    """Phase-level session refresh failure raises GrayboxAbort.

    Previously the discovery phase soft-failed (returned empty
    DiscoveryResult, recorded a fatal finding, scan continued into
    probes). Phase 1 of the PR 388 remediation makes this a real
    abort — the scan cannot continue safely without an authenticated
    session.
    """
    from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxAbort
    worker = _make_worker()
    worker.auth.ensure_sessions = MagicMock(return_value=False)

    with self.assertRaises(GrayboxAbort) as ctx:
      worker._run_discovery_phase()

    self.assertEqual(ctx.exception.reason_class, "session_refresh_failed")
    self.assertIn("_graybox_fatal", worker.state["graybox_results"]["8000"])

  def test_build_probe_context_returns_typed_context(self):
    worker = _make_worker(regular_username="alice")
    context = worker._build_probe_kwargs(DiscoveryResult(routes=["/r"], forms=["/f"]))
    self.assertIsInstance(context, GrayboxProbeContext)
    self.assertEqual(context.discovered_routes, ["/r"])
    self.assertEqual(context.discovered_forms, ["/f"])
    self.assertEqual(context.regular_username, "alice")

  def test_base_path_routes_reach_probes_relative_to_the_target(self):
    # RM-274 lab scan 411b20bd: probes join a path onto target_url, so /team/api/notes/1/
    # was requested as /team/team/api/notes/1/; a route outside the base is not the target's.
    worker = _make_worker(target_url="http://h:8000/team")
    context = worker._build_probe_kwargs(DiscoveryResult(
      routes=["/team/", "/team/api/notes/1/", "/dashboard", "/teamx/a"], forms=["/team/portal/enter", "/x"]))
    self.assertEqual(context.discovered_routes, ["/", "/api/notes/1/"])
    self.assertEqual(context.discovered_forms, ["/portal/enter"])

  def test_probe_context_carries_discovered_candidates(self):
    worker = _make_worker()
    cand = InjectionCandidate(path="/s/", param="q")
    context = worker._build_probe_kwargs(DiscoveryResult(candidates=[cand]))
    self.assertEqual(context.discovered_candidates, [cand])
    self.assertEqual(context.to_kwargs()["discovered_candidates"], [cand])

  def test_supported_features_come_from_typed_probe_definitions(self):
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
      [{"key": "_graybox_alpha", "cls": "fake.Alpha"}],
    ):
      self.assertEqual(
        GrayboxLocalWorker.get_supported_features(),
        ["_graybox_alpha", "_graybox_weak_auth"],
      )

  def test_supported_features_include_api_top10_families(self):
    """All five OWASP API Top 10 probe families dispatch via the worker."""
    features = GrayboxLocalWorker.get_supported_features()
    for key in (
      "_graybox_api_access", "_graybox_api_auth", "_graybox_api_data",
      "_graybox_api_config", "_graybox_api_abuse",
    ):
      with self.subTest(key=key):
        self.assertIn(key, features)

  def test_api_family_skeletons_dispatch_cleanly(self):
    """Skeleton run() returns an empty finding list on each new family.

    Confirms the worker registry can resolve each module-relative dotted
    path and the class can be instantiated against a minimal context.
    """
    import importlib
    pkg = "extensions.business.cybersec.red_mesh.graybox.probes"
    new_entries = [
      e for e in GRAYBOX_PROBE_REGISTRY
      if e["key"] in {
        "_graybox_api_access", "_graybox_api_auth", "_graybox_api_data",
        "_graybox_api_config", "_graybox_api_abuse",
      }
    ]
    self.assertEqual(len(new_entries), 5)
    for entry in new_entries:
      with self.subTest(key=entry["key"]):
        module_name, class_name = entry["cls"].split(".", 1)
        mod = importlib.import_module(f"{pkg}.{module_name}")
        cls = getattr(mod, class_name)
        auth = MagicMock()
        auth.regular_session = None
        safety = MagicMock()
        # Skeleton instantiates with the base ProbeBase signature.
        probe = cls(
          target_url="http://testapp.local",
          auth_manager=auth,
          target_config=MagicMock(),
          safety=safety,
        )
        result = probe.run()
        # Result must be iterable; the actual content depends on which
        # subphase has wired probe methods. Subphase 1.3 acceptance was
        # "dispatches cleanly without exception"; once Phase 2 lands real
        # probes, MagicMock target_config produces inconclusive findings
        # (which still satisfies the contract).
        self.assertIsNotNone(result)
        for f in result:
          # Every emitted finding must at least carry a recognised status.
          self.assertIn(f.status, ("vulnerable", "not_vulnerable", "inconclusive"))

  def test_scenario_stats(self):
    """Scenario stats count findings by status."""
    worker = _make_worker()
    worker._store_findings("_test", [
      GrayboxFinding(
        scenario_id="T1", title="Vuln", status="vulnerable",
        severity="HIGH", owasp="A01:2021",
      ),
      GrayboxFinding(
        scenario_id="T2", title="Clean", status="not_vulnerable",
        severity="INFO", owasp="A01:2021",
      ),
    ])
    stats = worker._compute_scenario_stats()
    self.assertEqual(stats["total"], 2)
    self.assertEqual(stats["vulnerable"], 1)
    self.assertEqual(stats["not_vulnerable"], 1)

  def test_registered_probe_records_auth_refresh_failure(self):
    """Per-probe auth refresh failure soft-fails the probe, not the scan.

    This preserves the contract that one flaky re-auth mid-loop does
    not kill all remaining probes. Phase-level session checks use
    _ensure_active_sessions (which aborts); per-probe checks use
    self.auth.ensure_sessions directly (which returns bool).
    """
    worker = _make_worker()
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth.ensure_sessions = MagicMock(return_value=False)
    worker.auth._auth_errors = []
    probe_context = worker._build_probe_kwargs(DiscoveryResult())
    mock_cls = MagicMock()
    mock_cls.requires_regular_session = False
    mock_cls.requires_auth = True
    mock_cls.is_stateful = False

    with patch.object(worker, "_import_probe", return_value=mock_cls):
      worker._run_registered_probe({"key": "_graybox_test", "cls": "fake.Probe"}, probe_context)

    self.assertEqual(worker.metrics.build().probes_failed, 1)
    self.assertEqual(worker.metrics.build().probe_breakdown["_graybox_test"], "failed:auth_refresh")
    # Per-probe soft-fail does not record a scan-wide fatal.
    self.assertFalse(worker.state["aborted"])

  def test_store_findings_accepts_typed_probe_run_result(self):
    worker = _make_worker()
    finding = GrayboxFinding(
      scenario_id="TEST-01",
      title="Typed result",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    run_result = GrayboxProbeRunResult(findings=[finding], outcome="completed")

    worker._store_findings("_typed_probe", run_result)

    stored = worker.state["graybox_results"]["8000"]["_typed_probe"]
    self.assertEqual(stored["outcome"], "completed")
    self.assertEqual(len(stored["findings"]), 1)

  def test_store_findings_persists_typed_probe_artifacts(self):
    worker = _make_worker()
    finding = GrayboxFinding(
      scenario_id="TEST-ART",
      title="Artifact result",
      status="inconclusive",
      severity="INFO",
      owasp="A01:2021",
    )
    run_result = GrayboxProbeRunResult(
      findings=[finding],
      artifacts=[
        GrayboxEvidenceArtifact(
          summary="GET /admin -> 403",
          request_snapshot="GET /admin",
          response_snapshot="403 Forbidden",
          raw_evidence_cid="QmArtifact",
        ),
      ],
      outcome="completed",
    )

    worker._store_findings("_typed_probe", run_result)

    stored = worker.state["graybox_results"]["8000"]["_typed_probe"]
    self.assertEqual(stored["artifacts"][0]["summary"], "GET /admin -> 403")
    self.assertEqual(stored["artifacts"][0]["raw_evidence_cid"], "QmArtifact")

  def test_registered_probe_accepts_typed_probe_definition(self):
    worker = _make_worker()
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth.ensure_sessions = MagicMock(return_value=True)
    worker.auth._auth_errors = []
    probe_context = worker._build_probe_kwargs(DiscoveryResult())
    finding = GrayboxFinding(
      scenario_id="TEST-02",
      title="Registry typed",
      status="not_vulnerable",
      severity="INFO",
      owasp="A01:2021",
    )
    mock_probe = MagicMock()
    mock_probe.run.return_value = GrayboxProbeRunResult(findings=[finding], outcome="completed")
    mock_cls = MagicMock(return_value=mock_probe)
    mock_cls.requires_regular_session = False
    mock_cls.requires_auth = True
    mock_cls.is_stateful = False

    with patch.object(worker, "_import_probe", return_value=mock_cls):
      worker._run_registered_probe(
        GrayboxProbeDefinition(key="_typed", cls_path="fake.Probe"),
        probe_context,
      )

    stored = worker.state["graybox_results"]["8000"]["_typed"]
    self.assertEqual(stored["outcome"], "completed")
    self.assertEqual(worker.metrics.build().probe_breakdown["_typed"], "completed")

  def test_auth_failure_aborts(self):
    """Official login fails → fatal finding, done=True."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = False
    worker.auth.official_session = None
    worker.auth._auth_errors = ["Login failed"]
    worker.auth._auth_diagnostics = [{
      "classification": "gateway_block_likely",
      "stage": "authenticated_probe_rejected",
      "status": 403,
    }]
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertTrue(worker.state["done"])
    results = worker.state["graybox_results"]
    fatal = results.get("8000", {}).get("_graybox_fatal", {}).get("findings", [])
    self.assertEqual(len(fatal), 1)
    self.assertEqual(fatal[0]["status"], "inconclusive")
    self.assertIn("authentication failed", fatal[0]["evidence"][0].lower())
    auth_info = worker.state["service_info"]["8000"]["_graybox_auth"]
    self.assertEqual(
      auth_info["auth_diagnostics"][0]["classification"],
      "gateway_block_likely",
    )

  def test_preflight_failure_aborts(self):
    """Bad URL → fatal finding, done=True."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = "Target not authorized"
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertTrue(worker.state["done"])
    fatal = worker.state["graybox_results"].get("8000", {}).get("_graybox_fatal", {}).get("findings", [])
    self.assertEqual(len(fatal), 1)

  def test_cancel_before_discovery(self):
    """Routes/forms default to [] when canceled before discovery."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.cleanup = MagicMock()

    # Cancel after auth
    worker.state["canceled"] = True

    worker.execute_job()
    self.assertTrue(worker.state["done"])

  def test_cancel_stops_probes(self):
    """stop() skips remaining probes."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    call_count = [0]
    original_import = GrayboxLocalWorker._import_probe

    def counting_import(cls_path):
      call_count[0] += 1
      if call_count[0] >= 2:
        worker.state["canceled"] = True
      return original_import(cls_path)

    with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(counting_import)):
      worker.execute_job()

    self.assertTrue(worker.state["done"])

  def test_cleanup_always_runs(self):
    """Sessions closed even on error."""
    worker = _make_worker()
    worker.safety.validate_target.side_effect = RuntimeError("boom")
    worker.safety.sanitize_error.return_value = "boom"
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    worker.auth.cleanup.assert_called_once_with(final=True)
    self.assertTrue(worker.state["done"])


class TestProbeDispatch(unittest.TestCase):

  def test_probe_kwargs_include_forms(self):
    """discovered_forms passed to probes."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = (["/route1/"], ["/form1/"])

    probe_instances = []

    def mock_registry_probe(**kwargs):
      mock_probe = MagicMock()
      mock_probe.run.return_value = []
      probe_instances.append(kwargs)
      return mock_probe

    mock_cls = MagicMock(side_effect=mock_registry_probe)
    mock_cls.is_stateful = False
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = False

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_test", "cls": "test.TestProbe"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: mock_cls)):
        worker.execute_job()

    self.assertTrue(len(probe_instances) > 0)
    self.assertEqual(probe_instances[0]["discovered_forms"], ["/form1/"])

  def test_excluded_features_skips_probes(self):
    """'graybox' in excluded → no probes run."""
    worker = _make_worker(excluded_features=["graybox"])
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch.object(GrayboxLocalWorker, '_import_probe') as mock_import:
      worker.execute_job()
      mock_import.assert_not_called()

  def test_excluded_probe_key_skips_only_that_probe(self):
    """Per-probe exclusions suppress only the disabled graybox probe."""
    worker = _make_worker(excluded_features=["_graybox_injection"])
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    imported = []
    mock_probe = MagicMock()
    mock_probe.run.return_value = []
    mock_cls = MagicMock(return_value=mock_probe)
    mock_cls.is_stateful = False
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = False

    def track_import(cls_path):
      imported.append(cls_path)
      return mock_cls

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", [
      {"key": "_graybox_injection", "cls": "inj.Probe"},
      {"key": "_graybox_access_control", "cls": "acc.Probe"},
    ]):
      with patch.object(GrayboxLocalWorker, "_import_probe", staticmethod(track_import)):
        worker.execute_job()

    self.assertEqual(imported, ["acc.Probe"])
    metrics = worker.get_status()["scan_metrics"]
    self.assertEqual(metrics["probe_breakdown"]["_graybox_injection"], "skipped:disabled")
    self.assertEqual(metrics["probe_breakdown"]["_graybox_access_control"], "completed")

  def test_excluded_weak_auth_probe_records_skip(self):
    """Weak-auth probe is skipped cleanly when disabled by feature control."""
    worker = _make_worker(
      weak_candidates=["admin:admin"],
      excluded_features=["_graybox_weak_auth"],
    )
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.BusinessLogicProbes") as mock_probe:
      worker.execute_job()
      mock_probe.assert_not_called()

    metrics = worker.get_status()["scan_metrics"]
    self.assertEqual(metrics["probe_breakdown"]["_graybox_weak_auth"], "skipped:disabled")

  def test_get_worker_specific_result_fields(self):
    """Includes graybox_results."""
    fields = GrayboxLocalWorker.get_worker_specific_result_fields()
    self.assertIn("graybox_results", fields)
    self.assertEqual(fields["graybox_results"], dict)

  def test_ports_scanned_aggregation_type(self):
    """ports_scanned uses list aggregation type."""
    fields = GrayboxLocalWorker.get_worker_specific_result_fields()
    self.assertEqual(fields["ports_scanned"], list)

  def test_probe_error_isolation(self):
    """One probe crash doesn't kill the scan."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])
    worker.safety.sanitize_error.return_value = "test error"

    crash_cls = MagicMock(side_effect=RuntimeError("probe crashed"))
    crash_cls.is_stateful = False
    crash_cls.requires_auth = False
    crash_cls.requires_regular_session = False

    ok_cls = MagicMock()
    ok_probe = MagicMock()
    ok_probe.run.return_value = [GrayboxFinding(
      scenario_id="OK-1", title="OK", status="not_vulnerable",
      severity="INFO", owasp="",
    )]
    ok_cls.return_value = ok_probe
    ok_cls.is_stateful = False
    ok_cls.requires_auth = False
    ok_cls.requires_regular_session = False

    imports = iter([crash_cls, ok_cls])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_crash", "cls": "crash.CrashProbe"}, {"key": "_ok", "cls": "ok.OkProbe"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: next(imports))):
        worker.execute_job()

    self.assertTrue(worker.state["done"])
    # Crash probe recorded error finding
    crash_findings = worker.state["graybox_results"]["8000"]["_crash"]["findings"]
    self.assertEqual(len(crash_findings), 1)
    self.assertEqual(crash_findings[0]["status"], "inconclusive")
    # OK probe still ran
    ok_findings = worker.state["graybox_results"]["8000"]["_ok"]["findings"]
    self.assertEqual(len(ok_findings), 1)
    metrics = worker.get_status()["scan_metrics"]
    self.assertEqual(metrics["probe_breakdown"]["_crash"], "failed")
    self.assertEqual(metrics["probe_breakdown"]["_ok"], "completed")
    self.assertEqual(metrics["probes_failed"], 1)
    # _ok plus the lockout checks that run after every probe (RM-219).
    self.assertEqual(metrics["probe_breakdown"]["_graybox_lockout_checks"], "completed")
    self.assertEqual(metrics["probes_completed"], 2)

  def test_probe_error_records_finding(self):
    """Crashed probe emits inconclusive finding."""
    worker = _make_worker()
    worker.safety.sanitize_error.return_value = "sanitized error"
    worker._record_probe_error("_test_probe", RuntimeError("fail"))
    findings = worker.state["graybox_results"]["8000"]["_test_probe"]["findings"]
    self.assertEqual(len(findings), 1)
    self.assertEqual(findings[0]["status"], "inconclusive")
    self.assertIn("sanitized error", findings[0]["evidence"][0])

  def test_verify_tls_false_emits_warning_for_https_target(self):
    """TLS disabled on an https:// target → PREFLIGHT-TLS finding."""
    worker = _make_worker(verify_tls=False, target_url="https://testapp.local:8000")
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", []):
      worker.execute_job()

    preflight = worker.state["graybox_results"]["8000"].get("_graybox_preflight", {}).get("findings", [])
    self.assertEqual(len(preflight), 1)
    self.assertEqual(preflight[0]["scenario_id"], "PREFLIGHT-TLS")
    self.assertEqual(preflight[0]["severity"], "LOW")

  def test_verify_tls_false_suppressed_for_http_target(self):
    """TLS disabled on an http:// target → no PREFLIGHT-TLS noise.

    The flag is a no-op for plaintext targets; emitting a finding just
    pollutes the report against intentionally-plaintext honeypots.
    """
    worker = _make_worker(verify_tls=False, target_url="http://testapp.local:8000")
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", []):
      worker.execute_job()

    # No probes ran (registry is empty) AND no preflight finding was stored,
    # so the per-port slot may not even exist. Either shape is acceptable —
    # what we care about is that PREFLIGHT-TLS isn't in the findings.
    port_results = worker.state["graybox_results"].get("8000", {})
    preflight = port_results.get("_graybox_preflight", {}).get("findings", [])
    self.assertEqual(len(preflight), 0,
                     "PREFLIGHT-TLS must not fire on http:// targets")

  def test_probe_registry_iteration(self):
    """Probes loaded from GRAYBOX_PROBE_REGISTRY."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    imported_paths = []

    def tracking_import(cls_path):
      imported_paths.append(cls_path)
      mock_cls = MagicMock()
      mock_cls.is_stateful = False
      mock_cls.requires_auth = False
      mock_cls.requires_regular_session = False
      mock_probe = MagicMock()
      mock_probe.run.return_value = []
      mock_cls.return_value = mock_probe
      return mock_cls

    with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(tracking_import)):
      worker.execute_job()

    # Should have imported all registry entries
    expected = [entry["cls"] for entry in GRAYBOX_PROBE_REGISTRY]
    self.assertEqual(imported_paths, expected)

  def test_capability_introspection(self):
    """Worker reads probe_cls.is_stateful, not registry dict."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    mock_cls = MagicMock()
    mock_cls.is_stateful = True  # Stateful
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = False
    mock_probe = MagicMock()
    mock_probe.run.return_value = []
    mock_cls.return_value = mock_probe

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_stateful", "cls": "test.StatefulProbe"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: mock_cls)):
        worker.execute_job()

    # Probe was skipped (stateful disabled by default)
    skip = worker.state["graybox_results"]["8000"].get("_stateful", {}).get("findings", [])
    self.assertEqual(len(skip), 1)
    self.assertEqual(skip[0]["status"], "inconclusive")
    self.assertIn("stateful_probes_disabled", skip[0]["evidence"][0])

  def test_capability_skip_no_regular(self):
    """Probe requiring regular_session skipped when no regular session."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = None  # No regular session
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    mock_cls = MagicMock()
    mock_cls.is_stateful = False
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = True
    mock_probe = MagicMock()
    mock_probe.run.return_value = []
    mock_cls.return_value = mock_probe

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_needs_regular", "cls": "test.NeedsRegular"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: mock_cls)):
        worker.execute_job()

    # Probe was silently skipped (no finding, no error)
    self.assertNotIn("_needs_regular", worker.state["graybox_results"].get("8000", {}))

  def test_capability_skip_stateful(self):
    """Stateful probe emits skip finding when disabled."""
    worker = _make_worker(allow_stateful_probes=False)
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    mock_cls = MagicMock()
    mock_cls.is_stateful = True
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = False

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_stateful_probe", "cls": "test.Stateful"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: mock_cls)):
        worker.execute_job()

    skip = worker.state["graybox_results"]["8000"].get("_stateful_probe", {}).get("findings", [])
    self.assertEqual(len(skip), 1)
    self.assertIn("stateful_probes_disabled=True", skip[0]["evidence"])

  def test_business_logic_stateful_skip_sets_owasp_category(self):
    """Probe-level business-logic skip is still OWASP-classified."""
    worker = _make_worker(allow_stateful_probes=False)
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    mock_cls = MagicMock()
    mock_cls.is_stateful = True
    mock_cls.requires_auth = True
    mock_cls.requires_regular_session = True

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_graybox_business_logic", "cls": "test.BusinessLogic"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cls_path: mock_cls)):
        worker.execute_job()

    skip = worker.state["graybox_results"]["8000"].get("_graybox_business_logic", {}).get("findings", [])
    self.assertEqual(len(skip), 1)
    self.assertEqual(skip[0]["scenario_id"], "SKIP-_graybox_business_logic")
    self.assertEqual(skip[0]["owasp"], "A04:2021")

  def test_import_probe(self):
    """_import_probe resolves cls_path to class."""
    cls = GrayboxLocalWorker._import_probe("access_control.AccessControlProbes")
    from extensions.business.cybersec.red_mesh.graybox.probes.access_control import AccessControlProbes
    self.assertIs(cls, AccessControlProbes)

  def test_weak_auth_direct_import(self):
    """BusinessLogicProbes used directly for weak auth, not via registry."""
    worker = _make_worker(weak_candidates=["admin:admin"])
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", []):
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.BusinessLogicProbes") as mock_bl:
        mock_instance = MagicMock()
        mock_instance.run_weak_auth.return_value = []
        mock_bl.return_value = mock_instance
        worker.execute_job()

        mock_bl.assert_called_once()
        mock_instance.run_weak_auth.assert_called_once()


class TestGrayboxAbortBehavior(unittest.TestCase):
  """Phase 1 of PR 388 remediation: fail-closed aborts + bookkeeping."""

  def test_unauthorized_target_aborts_before_authenticate(self):
    """safety.validate_target returning a string aborts the scan
    before auth.authenticate is ever called. state["aborted"] is True,
    abort_reason and abort_phase are populated, one fatal finding
    recorded, authenticate is never invoked.
    """
    worker = _make_worker()
    worker.safety.validate_target.return_value = "Target not in authorized list"
    worker.auth.authenticate = MagicMock()
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertTrue(worker.state["done"])
    self.assertTrue(worker.state["aborted"])
    self.assertIn("Target not in authorized", worker.state["abort_reason"])
    self.assertEqual(worker.state["abort_phase"], "preflight")
    worker.auth.authenticate.assert_not_called()
    fatal = (worker.state["graybox_results"]
             .get("8000", {}).get("_graybox_fatal", {}).get("findings", []))
    self.assertEqual(len(fatal), 1)

  def test_preflight_check_error_sets_abort_state(self):
    """auth.preflight_check returning an error string aborts the scan."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = "Login page 404"
    worker.auth.authenticate = MagicMock()
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertTrue(worker.state["aborted"])
    self.assertIn("Login page 404", worker.state["abort_reason"])
    self.assertEqual(worker.state["abort_phase"], "preflight")
    worker.auth.authenticate.assert_not_called()

  def test_auth_failure_sets_abort_state(self):
    """Official authentication failure aborts the scan with auth_failed."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = False
    worker.auth.official_session = None
    worker.auth._auth_errors = ["Login failed"]
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertTrue(worker.state["aborted"])
    self.assertEqual(worker.state["abort_phase"], "authentication")
    self.assertIn("authentication failed", worker.state["abort_reason"].lower())
    # The class travels on the report, not only in metrics: finalization needs
    # it to name the failure without parsing the reason text.
    self.assertEqual(worker.state["abort_reason_class"], "auth_failed")

  def test_abort_records_metric_counter(self):
    """record_abort is called exactly once on abort."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = "nope"
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    self.assertEqual(worker.metrics.abort_count, 1)
    self.assertEqual(worker.metrics._aborts[0]["reason_class"], "unauthorized_target")
    self.assertEqual(worker.metrics._aborts[0]["phase"], "preflight")

  def test_abort_emits_audit_log_line(self):
    """Every abort emits a [ABORT-ATTESTATION] log line for grep."""
    owner_messages = []
    worker = _make_worker()
    worker.owner.P = lambda msg, **kw: owner_messages.append(msg)
    worker.safety.validate_target.return_value = "nope"
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    audit_lines = [m for m in owner_messages if "[ABORT-ATTESTATION]" in m]
    self.assertEqual(len(audit_lines), 1)
    self.assertIn("reason_class=unauthorized_target", audit_lines[0])
    self.assertIn("phase=preflight", audit_lines[0])

  def test_clean_completion_leaves_abort_state_default(self):
    """Normal scan: aborted=False, abort_reason=empty, abort_phase=empty."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock(return_value=True)
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    with patch("extensions.business.cybersec.red_mesh.graybox.worker.GRAYBOX_PROBE_REGISTRY", []):
      worker.execute_job()

    self.assertTrue(worker.state["done"])
    self.assertFalse(worker.state["aborted"])
    self.assertEqual(worker.state["abort_reason"], "")
    self.assertEqual(worker.state["abort_phase"], "")
    self.assertEqual(worker.metrics.abort_count, 0)

  def test_get_status_surfaces_abort_fields(self):
    """get_status() includes aborted/abort_reason/abort_phase."""
    worker = _make_worker()
    worker.safety.validate_target.return_value = "bad"
    worker.auth.cleanup = MagicMock()
    worker.execute_job()

    status = worker.get_status()
    self.assertTrue(status["aborted"])
    self.assertIn("bad", status["abort_reason"])
    self.assertEqual(status["abort_phase"], "preflight")

    agg_status = worker.get_status(for_aggregations=True)
    self.assertTrue(agg_status["aborted"])
    self.assertIn("bad", agg_status["abort_reason"])

  def test_phase_end_not_double_called_on_abort(self):
    """finally block does not double-close a phase_end already closed.

    Each phase method closes its phase in its own finally. The
    execute_job finally only closes if _phase_open is True.
    """
    worker = _make_worker()
    worker.safety.validate_target.return_value = "nope"
    worker.auth.cleanup = MagicMock()

    phase_end_calls = []
    orig_phase_end = worker.metrics.phase_end
    def tracker(phase):
      phase_end_calls.append(phase)
      orig_phase_end(phase)
    worker.metrics.phase_end = tracker

    worker.execute_job()

    self.assertEqual(phase_end_calls, ["preflight"])

  def test_cleanup_exception_does_not_mask_abort(self):
    """_safe_cleanup swallows auth.cleanup errors so the abort state
    is preserved and surfaced to consumers.
    """
    worker = _make_worker()
    worker.safety.validate_target.return_value = "nope"
    worker.auth.cleanup.side_effect = RuntimeError("logout kaboom")
    worker.safety.sanitize_error.return_value = "logout kaboom"

    worker.execute_job()

    self.assertTrue(worker.state["aborted"])
    self.assertTrue(worker.state["done"])

  def test_registered_aggregation_fields_include_abort_state(self):
    """Phase 1 registration: aborted/abort_reason/abort_phase merge
    rules are present in get_worker_specific_result_fields. Phase 3
    depends on this registration already being in place.
    """
    fields = GrayboxLocalWorker.get_worker_specific_result_fields()
    self.assertIn("aborted", fields)
    self.assertIn("abort_reason", fields)
    self.assertIn("abort_phase", fields)
    self.assertIs(fields["aborted"], any)
    # abort_reason/abort_phase use the first-non-empty helper.
    from extensions.business.cybersec.red_mesh.graybox.worker import _first_non_empty_str
    self.assertIs(fields["abort_reason"], _first_non_empty_str)
    self.assertIs(fields["abort_phase"], _first_non_empty_str)
    # First-non-empty semantics round-trip.
    self.assertEqual(_first_non_empty_str(["", "preflight"]), "preflight")
    self.assertEqual(_first_non_empty_str(["preflight", "auth"]), "preflight")
    self.assertEqual(_first_non_empty_str(["", ""]), "")

  def test_auth_errors_contain_no_plaintext_credentials(self):
    """Secure logging audit: AuthManager records stable error codes,
    never raw password or token strings. A known password used for
    authentication does not end up anywhere in the serialized worker
    state after an auth failure abort.
    """
    import json
    from dataclasses import replace
    secret = "TOPSECRET_PASSWORD_VALUE_123"
    worker = _make_worker()
    # Mutate the credential via dataclass replace (frozen).
    worker._credentials = replace(
      worker._credentials,
      official=replace(worker._credentials.official, password=secret),
    )
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = False
    worker.auth.official_session = None
    # AuthManager writes stable codes like "official_login_failed";
    # no raw credential fields should end up here.
    worker.auth._auth_errors = ["official_login_failed"]
    worker.auth.cleanup = MagicMock()

    worker.execute_job()

    serialized = json.dumps(worker.state, default=str)
    self.assertNotIn(secret, serialized)


class TestRegularOnlyWorker(unittest.TestCase):
  """RM-219: the worker scans with regular credentials when admin is absent."""

  def _worker_with_real_auth(self, post_ok=True):
    from extensions.business.cybersec.red_mesh.graybox.auth import AuthManager
    worker = _make_worker(
      official_username="", official_password="", bearer_token="",
      bearer_refresh_token="", api_key="", regular_bearer_token="",
      regular_bearer_refresh_token="", regular_api_key="",
    )
    worker.auth = AuthManager(worker.target_url, worker.target_config, verify_tls=False)
    session = MagicMock()
    session.get.return_value = MagicMock(
      status_code=200, text="", url="http://testapp.local:8000/auth/login/",
      history=[], headers={"content-type": "text/html"},
    )
    if post_ok:
      session.post.return_value = MagicMock(
        status_code=200, text="", url="http://testapp.local:8000/dashboard/",
        history=[MagicMock()], headers={"content-type": "text/html"},
      )
      session.cookies.get_dict.return_value = {"sessionid": "s"}
    else:
      session.post.return_value = MagicMock(
        status_code=200, text='<input type="password" name="password">',
        url="http://testapp.local:8000/auth/login/", history=[],
        headers={"content-type": "text/html"},
      )
      session.cookies.get_dict.return_value = {}
    return worker, session

  def test_authentication_passes_and_records_regular_principal(self):
    worker, session = self._worker_with_real_auth()
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests",
    ) as mock_requests:
      mock_requests.Session.return_value = session
      worker._run_authentication_phase()

    auth_info = worker.state["service_info"]["8000"]["_graybox_auth"]
    self.assertFalse(auth_info["official_success"])
    self.assertTrue(auth_info["regular_success"])
    self.assertEqual(auth_info["admin_context"], "absent")
    self.assertEqual(auth_info["primary_principal"], "regular")
    # Only the regular principal logged in.
    self.assertEqual(session.post.call_count, 1)
    self.assertEqual(session.post.call_args.kwargs["data"]["username"], "alice")

    mock_probe = MagicMock()
    mock_probe.run.return_value = GrayboxProbeRunResult(findings=[], outcome="completed")
    mock_cls = MagicMock(return_value=mock_probe)
    mock_cls.requires_regular_session = False
    mock_cls.requires_auth = True
    mock_cls.is_stateful = False
    with patch.object(worker, "_import_probe", return_value=mock_cls):
      worker._run_registered_probe(
        GrayboxProbeDefinition(key="_authed", cls_path="fake.Probe"),
        worker._build_probe_kwargs(DiscoveryResult()),
      )
    self.assertEqual(worker.metrics.build().probe_breakdown["_authed"], "completed")
    self.assertEqual(worker.auth._refresh_count, 0)

  def test_rejected_regular_login_aborts_naming_the_principal(self):
    from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxAbort
    worker, session = self._worker_with_real_auth(post_ok=False)
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.auth_strategies.requests",
    ) as mock_requests:
      mock_requests.Session.return_value = session
      with self.assertRaises(GrayboxAbort) as ctx:
        worker._run_authentication_phase()

    self.assertIn("Regular login rejected", str(ctx.exception))
    self.assertEqual(ctx.exception.reason_class, "auth_failed")
    auth_info = worker.state["service_info"]["8000"]["_graybox_auth"]
    self.assertIn("Regular login rejected", auth_info["failure_reason"])


class TestLockoutOrdering(unittest.TestCase):
  """RM-219: no wrong-password login for a configured principal before the
  last step that needs that principal's session."""

  def test_enumeration_checks_run_after_probes_and_weak_auth(self):
    worker = _make_worker(weak_candidates=["guest:guest"])
    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.ensure_sessions.return_value = True
    worker.auth._auth_errors = []
    worker.auth._auth_diagnostics = []
    worker.discovery.discover_result.return_value = DiscoveryResult()
    order = []
    worker._run_probe_phase = lambda result: order.append("probes")
    worker._run_weak_auth_phase = lambda result: order.append("weak_auth")
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.worker.MisconfigProbes",
    ) as mock_cls:
      mock_cls.return_value.run_lockout_checks.side_effect = (
        lambda: order.append("lockout_checks") or []
      )
      worker.execute_job()

    self.assertEqual(order, ["probes", "weak_auth", "lockout_checks"])

  def test_registered_misconfig_run_sends_no_enumeration_login(self):
    from extensions.business.cybersec.red_mesh.graybox.probes.misconfig import MisconfigProbes
    probe = MisconfigProbes.__new__(MisconfigProbes)
    probe.findings = []
    called = []
    for name in dir(MisconfigProbes):
      if name.startswith("_test_"):
        setattr(probe, name, (lambda n: lambda: called.append(n))(name))
    probe.run()
    self.assertNotIn("_test_account_enumeration_timing", called)
    self.assertNotIn("_test_account_enumeration", called)
    probe.run_lockout_checks()
    self.assertEqual(
      called[-2:],
      ["_test_account_enumeration_timing", "_test_account_enumeration"],
    )

  def test_weak_auth_skips_configured_principals(self):
    worker = _make_worker(
      weak_candidates=["admin:admin", "alice:alice", "guest:guest"],
    )
    worker.auth.ensure_sessions.return_value = True
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.worker.BusinessLogicProbes",
    ) as mock_cls:
      mock_cls.return_value.run_weak_auth.return_value = []
      worker._run_weak_auth_phase(DiscoveryResult())

    candidates = mock_cls.return_value.run_weak_auth.call_args.args[0]
    self.assertEqual(candidates, ["guest:guest"])

  def test_weak_auth_compares_usernames_case_and_space_insensitively(self):
    worker = _make_worker(
      weak_candidates=["Admin:x", " ALICE :y", "guest:guest"],
    )
    worker.auth.ensure_sessions.return_value = True
    with patch(
      "extensions.business.cybersec.red_mesh.graybox.worker.BusinessLogicProbes",
    ) as mock_cls:
      mock_cls.return_value.run_weak_auth.return_value = []
      worker._run_weak_auth_phase(DiscoveryResult())

    candidates = mock_cls.return_value.run_weak_auth.call_args.args[0]
    self.assertEqual(candidates, ["guest:guest"])


class TestDiscoveryCoverageNote(unittest.TestCase):
  """RM-219: a regular-only report states what the crawl could not reach."""

  def _stored(self, admin_context, principal):
    worker = _make_worker()
    worker.auth.admin_context = admin_context
    worker.auth.primary_principal = principal
    worker._store_discovery_results(["/a/"], ["/f/"])
    return worker.state["service_info"]["8000"]["_graybox_discovery"]

  def test_fetch_failures_are_persisted(self):
    worker = _make_worker()
    worker._store_discovery_results(["/a/"], ["/f/"], fetch_failures=3)
    info = worker.state["service_info"]["8000"]["_graybox_discovery"]
    self.assertEqual(info["fetch_failures"], 3)

  def test_regular_only_scan_states_its_coverage(self):
    info = self._stored("absent", "regular")
    self.assertEqual(info["crawled_as"], "regular")
    self.assertIn("admin-only pages not reached", info["coverage_note"])

  def test_scan_with_admin_carries_no_coverage_note(self):
    info = self._stored("provided", "official")
    self.assertEqual(info["crawled_as"], "official")
    self.assertEqual(info["coverage_note"], "")


# The 34 scenarios that work with a regular session only (assessment
# 2026-11-19_graybox-probes-without-admin, section 4).
REGULAR_ONLY_WORKS_IDS = frozenset({
  # Regular as attacker
  "PT-A01-01", "PT-A01-02", "PT-A01-03", "PT-A01-05", "PT-A01-06", "PT-A04-02",
  "PT-OAPI1-01", "PT-OAPI5-03", "PT-OAPI5-04", "PT-OAPI3-01", "PT-OAPI3-02",
  "PT-OAPI6-01", "PT-OAPI6-02",
  # Anonymous or credential-only
  "PT-A02-01", "PT-A02-02", "PT-A02-03", "PT-A02-07", "PT-A02-12", "PT-A02-17",
  "PT-A02-18", "PT-A05-01", "PT-A07-01", "PT-A07-02", "PT-A07-04", "PT-OAPI9-01",
  # Any logged-in session
  "PT-A02-04", "PT-A02-06", "PT-A07-03", "PT-OAPI2-02", "PT-OAPI2-03",
  "PT-OAPI4-01", "PT-OAPI8-03", "PT-OAPI9-02", "PT-OAPI9-03",
})


class TestRegularOnlyScanEmitsTheWorksScenarios(unittest.TestCase):
  """RM-219 AC2: official credentials blank, a real AuthManager and discovery,
  a URL+method router standing in for the target, every probe family configured."""

  def _run(self):
    from extensions.business.cybersec.red_mesh.graybox.auth import AuthManager
    from extensions.business.cybersec.red_mesh.graybox.discovery import DiscoveryModule
    from extensions.business.cybersec.red_mesh.graybox.safety import SafetyControls
    from extensions.business.cybersec.red_mesh.graybox.models.target_config import (
      GrayboxTargetConfig, AccessControlConfig, IdorEndpoint, AdminEndpoint,
      BusinessLogicConfig, WorkflowEndpoint, RecordEndpoint, InjectionConfig,
      SsrfEndpoint, ReflectiveEndpoint, JsonLookupEndpoint, MisconfigConfig,
      JwtEndpoint, ApiSecurityConfig, ApiObjectEndpoint, ApiPropertyEndpoint,
      ApiFunctionEndpoint, ApiResourceEndpoint, ApiBusinessFlow, ApiTokenEndpoint,
      ApiInventoryPaths,
    )
    from . import graybox_app_fixture as fx

    cfg = GrayboxTargetConfig(
      access_control=AccessControlConfig(
        idor_endpoints=[IdorEndpoint(path="/api/records/{id}/", test_ids=[2], owner_field="owner")],
        admin_endpoints=[AdminEndpoint(
          path="/manage/users/", method="GET", content_markers=["all users"])],
      ),
      misconfig=MisconfigConfig(jwt_endpoints=JwtEndpoint(
        token_path="/api/token/", protected_path="/api/me/",
        username="alice", password="pw")),
      injection=InjectionConfig(
        ssrf_endpoints=[SsrfEndpoint(path="/api/fetch/", param="url")],
        xss_endpoints=[ReflectiveEndpoint(path="/api/echo/", param="q")],
        ssti_endpoints=[ReflectiveEndpoint(path="/api/echo/", param="q")],
        cmd_endpoints=[ReflectiveEndpoint(path="/api/echo/", param="q")],
        header_endpoints=[ReflectiveEndpoint(path="/redirect/", param="next")],
        json_type_endpoints=[JsonLookupEndpoint(path="/api/records/1/", field="id")],
      ),
      business_logic=BusinessLogicConfig(
        workflow_endpoints=[WorkflowEndpoint(path="/admin/force-pay/", method="POST", expected_guard="403")],
        record_endpoints=[RecordEndpoint(path="/records/1/")],
      ),
      api_security=ApiSecurityConfig(
        object_endpoints=[ApiObjectEndpoint(
          path="/api/records/{id}/", test_ids=[2], owner_field="owner")],
        property_endpoints=[ApiPropertyEndpoint(path="/api/profile/{id}/", test_id=1)],
        function_endpoints=[
          ApiFunctionEndpoint(path="/api/admin/export/", method="GET", privilege="admin"),
          ApiFunctionEndpoint(path="/api/admin/users/7/promote/", method="POST",
                              privilege="admin",
                              revert_path="/api/admin/users/7/demote/"),
        ],
        resource_endpoints=[ApiResourceEndpoint(path="/api/list/", rate_limit_expected=True)],
        business_flows=[ApiBusinessFlow(
          path="/api/auth/signup/", flow_name="signup",
          body_template={"email": "{test_account}"}, test_account="probe@example.test",
          allow_static_test_account_body=True,
          revert_path="/api/auth/signup/revert/")],
        token_endpoints=ApiTokenEndpoint(
          token_path="/api/token/", protected_path="/api/me/",
          logout_path="/api/auth/logout/"),
        inventory_paths=ApiInventoryPaths(
          current_version="/api/v1/", canonical_probe_path="/api/v1/me/",
          deprecated_paths=["/api/v0/"]),
      ),
      password_reset_path="/auth/password-reset/",
    )
    app = fx.FakeApp()
    worker = _make_worker(
      official_username="", official_password="", bearer_token="",
      bearer_refresh_token="", api_key="", regular_bearer_token="",
      regular_bearer_refresh_token="", regular_api_key="",
      regular_username="alice", regular_password="pw",
      allow_stateful_probes=True, weak_candidates=["guest:guest"],
      target_config=cfg.to_dict(),
    )
    worker.safety = SafetyControls(request_delay=0.0, target_is_local=True)
    worker.auth = AuthManager(worker.target_url, worker.target_config, verify_tls=False)
    worker.discovery = DiscoveryModule(
      target_url=worker.target_url, auth_manager=worker.auth,
      safety=worker.safety, target_config=worker.target_config)
    with patch("requests.Session", side_effect=app.session_factory), \
         patch("time.sleep"):
      worker._run_authentication_phase()
      self.discovery_from = len(app.log)
      result = worker._run_discovery_phase()
      self.discovery_to = len(app.log)
      worker._run_probe_phase(result)
      worker._run_weak_auth_phase(result)
      worker._run_lockout_checks(result)
    return worker, app

  def test_every_works_scenario_emits_on_the_regular_session(self):
    worker, app = self._run()
    emitted = {
      f["scenario_id"]
      for probes in worker.state["graybox_results"].values()
      for probe in probes.values()
      for f in probe["findings"]
    }
    missing = sorted(REGULAR_ONLY_WORKS_IDS - emitted)
    self.assertEqual(missing, [], f"emitted: {sorted(emitted)}")
    # A "Works" id must be tested, not reported as denied for the regular user.
    denied = sorted(
      f["scenario_id"]
      for probes in worker.state["graybox_results"].values()
      for probe in probes.values()
      for f in probe["findings"]
      if f["scenario_id"] in REGULAR_ONLY_WORKS_IDS and any(
        r in str(f.get("evidence", ""))
        for r in ("reason=endpoint_denied", "reason=admin_context_absent")
      )
    )
    self.assertEqual(denied, [])
    # The sessions are reused: nothing re-authenticated during the scan.
    self.assertEqual(worker.auth._refresh_count, 0)
    # No login was ever sent for the unconfigured admin principal.
    self.assertNotIn("", [name for name, _ in app.login_attempts])
    # Discovery crawled with the regular session, not an anonymous one.
    regular_id = worker.auth.regular_session.id
    crawled = app.log[self.discovery_from:self.discovery_to]
    self.assertTrue(crawled)
    self.assertEqual({sid for sid, _, _ in crawled}, {regular_id})
    # And never fetched the logout URL.
    self.assertFalse(any(method == "GET" and path == "/auth/logout/"
                         for _, method, path in app.log))


if __name__ == '__main__':
  unittest.main()
