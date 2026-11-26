"""Tests for graybox normalization, dispatch, and redaction."""

import unittest
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.graybox.findings import GrayboxFinding
from extensions.business.cybersec.red_mesh.graybox.worker import GrayboxLocalWorker
from extensions.business.cybersec.red_mesh.graybox.scenario_runtime import (
  build_graybox_worker_assignments,
)
from extensions.business.cybersec.red_mesh.worker import PentestLocalWorker
from extensions.business.cybersec.red_mesh.constants import ScanType


def _make_graybox_report(findings_dicts, port="443"):
  """Build a minimal aggregated report with graybox_results."""
  return {
    "open_ports": [int(port)],
    "port_protocols": {port: "https"},
    "service_info": {},
    "web_tests_info": {},
    "correlation_findings": [],
    "graybox_results": {
      port: {
        "_graybox_test": {"findings": findings_dicts},
      },
    },
  }


def _make_mixin():
  """Create a mock host with risk scoring mixin."""
  from extensions.business.cybersec.red_mesh.mixins.risk import _RiskScoringMixin

  class MockHost(_RiskScoringMixin):
    pass

  return MockHost()


class TestGrayboxNormalization(unittest.TestCase):

  def test_graybox_results_normalized(self):
    """GrayboxFinding dicts → flat finding dicts."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="IDOR detected",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
      cwe=["CWE-639"],
      evidence=["endpoint=/api/records/99/", "owner=bob"],
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    risk, flat_findings = host._compute_risk_and_findings(report)

    self.assertEqual(len(flat_findings), 1)
    f = flat_findings[0]
    self.assertEqual(f["scenario_id"], "PT-A01-01")
    self.assertEqual(f["severity"], "HIGH")
    self.assertEqual(f["category"], "graybox")
    self.assertIn("finding_id", f)

  def test_not_vulnerable_zero_score(self):
    """status=not_vulnerable contributes zero risk."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="No IDOR",
      status="not_vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    risk, flat_findings = host._compute_risk_and_findings(report)

    # not_vulnerable → severity overridden to INFO → zero weight
    f = flat_findings[0]
    self.assertEqual(f["severity"], "INFO")
    self.assertEqual(f["confidence"], "firm")
    # Score should be minimal (only open_ports and breadth contribute)
    self.assertLess(risk["breakdown"]["findings_score"], 0.1)

  def test_vulnerable_certain_confidence(self):
    """status=vulnerable → confidence=certain."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="IDOR",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["confidence"], "certain")

  def test_inconclusive_tentative(self):
    """status=inconclusive → confidence=tentative."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Might be IDOR",
      status="inconclusive",
      severity="MEDIUM",
      owasp="A01:2021",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["confidence"], "tentative")

  def test_evidence_joined(self):
    """List evidence joined with '; '."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Test",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
      evidence=["a=1", "b=2"],
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["evidence"], "a=1; b=2")

  def test_typed_evidence_artifacts_survive_normalization(self):
    """Graybox typed evidence artifacts survive into the flat finding contract."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Typed evidence",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
      evidence=[],
      evidence_artifacts=[{"summary": "GET /admin -> 403", "raw_evidence_cid": "QmEvidence"}],
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["evidence"], "GET /admin -> 403")
    self.assertEqual(flat_findings[0]["evidence_artifacts"][0]["raw_evidence_cid"], "QmEvidence")

  def test_graybox_cvss_metadata_survives_normalization(self):
    """Graybox CVSS metadata survives flat finding normalization.

    The score is derived from the vector, and the vector's band is the label
    (RM-087): a disagreeing vector is withheld, `test_graybox_cvss.py`.
    """
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Typed CVSS",
      status="vulnerable",
      severity="CRITICAL",
      owasp="A01:2021",
      cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["cvss_score"], 9.4)
    self.assertEqual(flat_findings[0]["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L")

  def test_cwe_joined(self):
    """List CWEs joined with ', '."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Test",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
      cwe=["CWE-639", "CWE-862"],
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["cwe_id"], "CWE-639, CWE-862")

  def test_blackbox_and_graybox_combined(self):
    """Both sections walked, all in flat_findings."""
    gf = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="IDOR",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    report = {
      "open_ports": [443],
      "port_protocols": {"443": "https"},
      "service_info": {
        "443": {
          "_service_info_https": {
            "findings": [
              {"title": "Weak TLS", "severity": "MEDIUM", "confidence": "firm"},
            ],
          },
        },
      },
      "web_tests_info": {},
      "correlation_findings": [],
      "graybox_results": {
        "443": {
          "_graybox_test": {"findings": [gf.to_dict()]},
        },
      },
    }
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    # Should have 2 findings: one service, one graybox
    self.assertEqual(len(flat_findings), 2)
    categories = {f["category"] for f in flat_findings}
    self.assertIn("service", categories)
    self.assertIn("graybox", categories)

  def test_probe_type_discriminator(self):
    """Flat finding has probe_type='graybox'."""
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="Test",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    _, flat_findings = host._compute_risk_and_findings(report)
    self.assertEqual(flat_findings[0]["probe_type"], "graybox")


class TestGrayboxRedaction(unittest.TestCase):

  def test_graybox_redaction(self):
    """Credential evidence redacted in graybox_results."""
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    host = MockHost()
    report = {
      "service_info": {},
      "graybox_results": {
        "443": {
          "_graybox_weak_auth": {
            "findings": [
              {
                "scenario_id": "PT-A07-01",
                "title": "Weak cred found",
                "status": "vulnerable",
                "severity": "HIGH",
                "evidence": ["admin:password123 accepted"],
              },
            ],
          },
        },
      },
    }
    redacted = host._redact_report(report)
    finding = redacted["graybox_results"]["443"]["_graybox_weak_auth"]["findings"][0]
    self.assertNotIn("password123", finding["evidence"][0])

  def test_redaction_handles_special_characters_and_multiple_credential_formats(self):
    """Credential redaction masks special-character passwords in both blackbox and graybox evidence."""
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    host = MockHost()
    report = {
      "service_info": {
        "22": {
          "_service_info_22": {
            "findings": [
              {"evidence": "Accepted credential: admin:p@$$:w0rd!"},
              {"evidence": "Accepted random creds service-user:s3cr3t/with/slash"},
            ],
            "accepted_credentials": [
              "admin:p@$$:w0rd!",
              "service-user:s3cr3t/with/slash",
            ],
          },
        },
      },
      "graybox_results": {
        "443": {
          "_graybox_weak_auth": {
            "findings": [
              {
                "evidence": [
                  "accepted=admin:p@$$:w0rd!",
                  "candidate service-user:s3cr3t/with/slash worked",
                ],
              },
            ],
          },
        },
      },
    }

    redacted = host._redact_report(report)
    service_findings = redacted["service_info"]["22"]["_service_info_22"]["findings"]
    service_creds = redacted["service_info"]["22"]["_service_info_22"]["accepted_credentials"]
    graybox_evidence = redacted["graybox_results"]["443"]["_graybox_weak_auth"]["findings"][0]["evidence"]

    self.assertNotIn("p@$$:w0rd!", service_findings[0]["evidence"])
    self.assertNotIn("s3cr3t/with/slash", service_findings[1]["evidence"])
    self.assertEqual(service_creds, ["admin:***", "service-user:***"])
    self.assertTrue(all("***" in item for item in graybox_evidence))

  def test_redaction_masks_graybox_evidence_artifacts(self):
    """Typed graybox evidence artifacts are redacted alongside legacy evidence strings."""
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    host = MockHost()
    report = {
      "service_info": {},
      "graybox_results": {
        "443": {
          "_graybox_weak_auth": {
            "findings": [
              {
                "evidence": ["accepted=admin:password123"],
                "evidence_artifacts": [
                  {
                    "summary": "accepted=admin:password123",
                    "request_snapshot": "POST /login username=admin password=password123",
                    "response_snapshot": "accepted admin:password123",
                  },
                ],
              },
            ],
            "artifacts": [
              {
                "summary": "candidate=admin:password123",
                "request_snapshot": "POST /login password=password123",
                "response_snapshot": "200 admin:password123",
              },
            ],
          },
        },
      },
    }

    redacted = host._redact_report(report)
    finding = redacted["graybox_results"]["443"]["_graybox_weak_auth"]["findings"][0]
    artifact = finding["evidence_artifacts"][0]
    probe_artifact = redacted["graybox_results"]["443"]["_graybox_weak_auth"]["artifacts"][0]

    self.assertNotIn("password123", artifact["summary"])
    self.assertNotIn("password123", artifact["request_snapshot"])
    self.assertNotIn("password123", artifact["response_snapshot"])
    self.assertNotIn("password123", probe_artifact["summary"])

  def test_redaction_masks_configured_graybox_api_secret_names(self):
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    host = MockHost()
    report = {
      "target_config": {
        "api_security": {
          "auth": {
            "api_key_query_param": "customer_key",
            "api_key_header_name": "X-Customer-Api-Key",
          },
        },
      },
      "service_info": {},
      "graybox_results": {
        "443": {
          "_graybox_api_access": {
            "findings": [
              {
                "title": "X-Customer-Api-Key: SECRET-HEADER",
                "evidence": [
                  "GET /v1/users?customer_key=SECRET99&page=1",
                ],
                "replay_steps": [
                  "curl /v1/users?customer_key=SECRET99",
                ],
                "evidence_artifacts": [
                  {
                    "request_snapshot": (
                      "GET /v1/users?customer_key=SECRET99 "
                      "X-Customer-Api-Key: SECRET-HEADER"
                    ),
                  },
                ],
              },
            ],
          },
        },
      },
    }

    redacted = host._redact_report(report)

    haystack = str(redacted)
    self.assertNotIn("SECRET99", haystack)
    self.assertNotIn("SECRET-HEADER", haystack)
    self.assertIn("customer_key=<redacted>", haystack)
    self.assertIn("X-Customer-Api-Key: <redacted>", haystack)


class TestBlackboxCredentialRedaction(unittest.TestCase):
  """
  Default-credential probes interpolate the plaintext pair into `title`, and
  `_redact_report` only ever touched `evidence` and `accepted_credentials`.

  Measured on the client job `6cc55610`, which carried `redactCredentials: true`:
  25 finding titles and 19 `vulnerabilities` entries still held a credential
  pair. The title also reaches the customer's SIEM verbatim, so this is a
  credential-egress event rather than only a rendering defect.
  """

  # Exactly the strings the probes emit — worker/service/common.py:480, 751,
  # 932, 1620 and worker/service/database.py:239, 928, 954.
  PROBE_OUTPUT = (
    ("HTTP Basic Auth default credential: admin:hunter2",
     "GET http://t/adm with admin:hunter2 -> HTTP 200", "hunter2"),
    ("FTP default credential accepted: ftpuser:s3cr3t",
     "Accepted credential: ftpuser:s3cr3t", "s3cr3t"),
    ("SSH default credential accepted: root:toor",
     "Accepted credential: root:toor", "toor"),
    ("Telnet default credential accepted: admin:admin1234",
     "Accepted credential: admin:admin1234", "admin1234"),
    ("MySQL default credential accepted: root:mysqlpw",
     "Auth response OK for root:mysqlpw", "mysqlpw"),
    ("PostgreSQL default credential accepted: postgres:pgpw99",
     "Auth OK for postgres:pgpw99", "pgpw99"),
    # Trust-auth path, worker/service/database.py:909 — a phrasing the first
    # version of the table missed entirely.
    ("PostgreSQL default credential accepted: postgres:trustpw",
     "Auth code 0 for postgres:trustpw", "trustpw"),
    # Punctuated secrets. Every password in the probes' own default lists is
    # punctuation-free, so a terminator that stopped at `.` truncated the mask
    # and published the tail without any test noticing.
    ("SSH default credential accepted: admin:P@ssw0rd.1",
     "Accepted credential: admin:P@ssw0rd.1", "P@ssw0rd.1"),
    ("SSH default credential accepted: admin:my.secret.pass",
     "Accepted credential: admin:my.secret.pass", "my.secret.pass"),
  )

  @staticmethod
  def _host():
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    return MockHost()

  @staticmethod
  def _report(title, evidence, description):
    return {
      "service_info": {
        "22": {
          "default_creds": {
            "findings": [{
              "title": title,
              "description": description,
              "remediation": "Rotate the credential.",
              "evidence": evidence,
            }],
            "accepted": ["root:toor"],
            "accepted_credentials": ["root:toor"],
            # `findings.py:269` writes this into each *probe result*. An
            # earlier fixture put it at the top level of the report, a shape
            # the system never produces, so the regression test passed while
            # 19 plaintext pairs survived in the real client job.
            "vulnerabilities": [title],
          },
        },
      },
      "graybox_results": {},
    }

  def test_no_probe_leaves_a_password_anywhere_in_the_report(self):
    for title, evidence, secret in self.PROBE_OUTPUT:
      with self.subTest(title=title):
        host = self._host()
        pair = title.split(": ")[-1]
        description = f"MySQL on 10.0.0.5:3306 accepts {pair}."
        redacted = host._redact_report(self._report(title, evidence, description))
        self.assertNotIn(secret, str(redacted), f"{secret} survived redaction")

  def test_the_host_and_port_are_not_mistaken_for_a_credential(self):
    # `MySQL on {target}:{port} accepts {cred}` puts a host:port pair in the same
    # sentence as the credential. Redacting that too would destroy the field
    # saying which service was affected.
    host = self._host()
    redacted = host._redact_report(self._report(
      "MySQL default credential accepted: root:mysqlpw",
      "Auth response OK for root:mysqlpw",
      "MySQL on 10.0.0.5:3306 accepts root:mysqlpw.",
    ))
    description = redacted["service_info"]["22"]["default_creds"]["findings"][0]["description"]
    self.assertIn("10.0.0.5:3306", description)
    self.assertNotIn("mysqlpw", description)

  def test_the_parallel_vulnerabilities_title_list_is_redacted(self):
    # `result["vulnerabilities"]` is built from finding titles (findings.py:269)
    # and redaction never saw it. 19 entries leaked on the client job.
    host = self._host()
    redacted = host._redact_report(self._report(
      "SSH default credential accepted: root:toor",
      "Accepted credential: root:toor",
      "The SSH server accepted a well-known default credential.",
    ))
    self.assertNotIn("toor", str(redacted.get("vulnerabilities", [])))

  def test_a_pair_under_a_field_redaction_never_enumerated_is_masked(self):
    # Deny-by-default (RM-064 Phase 1). Every field-allowlist in this method
    # carries a comment naming a field that leaked because it was not on the
    # list. The property under test is "any string, any key", not today's list.
    host = self._host()
    report = self._report(
      "SSH default credential accepted: root:toor",
      "Accepted credential: root:toor",
      "The SSH server accepted a well-known default credential.",
    )
    finding = report["service_info"]["22"]["default_creds"]["findings"][0]
    finding["novel_field"] = "Accepted credential: root:toor"
    finding["evidence_items"] = [{"note": "Auth OK for root:toor"}]
    report["service_info"]["22"]["default_creds"]["novel_probe_field"] = "with root:toor"
    report["never_seen_section"] = {"x": ["Weak credentials root:toor"]}
    redacted = host._redact_report(report)
    self.assertNotIn("toor", str(redacted))

  def test_the_http_basic_accepted_key_is_redacted(self):
    # The probe writes `accepted` (common.py:438,477); redaction read only
    # `accepted_credentials` — a key-name mismatch, so that list was archived raw.
    host = self._host()
    redacted = host._redact_report(self._report(
      "HTTP Basic Auth default credential: admin:hunter2",
      "GET http://t/adm with admin:hunter2 -> HTTP 200",
      "The web server accepted a default credential.",
    ))
    accepted = redacted["service_info"]["22"]["default_creds"]["accepted"]
    self.assertNotIn("toor", str(accepted))


class TestFindingCounting(unittest.TestCase):

  def test_count_all_findings_walks_all_published_paths(self):
    """Counting covers nested/flat service, web, graybox, correlation, and top-level paths."""
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    host = MockHost()
    report = {
      "service_info": {
        "80": {
          "findings": [{"title": "legacy-flat-service"}],
          "_service_info_http": {"findings": [{"title": "svc-1"}, {"title": "svc-2"}]},
        },
      },
      "web_tests_info": {
        "80": {
          "findings": [{"title": "legacy-flat-web"}],
          "_web_test_xss": {"findings": [{"title": "web-1"}]},
        },
      },
      "correlation_findings": [{"title": "corr-1"}],
      "findings": [{"title": "top-1"}],
      "graybox_results": {
        "443": {
          "_graybox_test": {"findings": [{"title": "gb-1"}, {"title": "gb-2"}]},
        },
      },
    }

    self.assertEqual(host._count_all_findings(report), 9)


class TestLaunchValidation(unittest.TestCase):

  def test_launch_invalid_scan_type(self):
    """Unknown scan_type returns error."""
    try:
      ScanType("invalid")
      self.fail("Should have raised ValueError")
    except ValueError:
      pass

  def test_worker_dispatch_table(self):
    """ScanType.WEBAPP maps to GrayboxLocalWorker in WORKER_DISPATCH."""
    # Verify the dispatch mapping without importing pentester_api_01
    # (which requires naeural_core). The mapping is:
    dispatch = {
      ScanType.NETWORK: PentestLocalWorker,
      ScanType.WEBAPP: GrayboxLocalWorker,
    }
    self.assertIs(dispatch[ScanType.WEBAPP], GrayboxLocalWorker)

  def test_worker_dispatch_network(self):
    """ScanType.NETWORK maps to PentestLocalWorker in WORKER_DISPATCH."""
    dispatch = {
      ScanType.NETWORK: PentestLocalWorker,
      ScanType.WEBAPP: GrayboxLocalWorker,
    }
    self.assertIs(dispatch[ScanType.NETWORK], PentestLocalWorker)

  def test_dispatch_uses_local_worker_id(self):
    """Worker stored in scan_jobs by local_worker_id (not local_id)."""
    from unittest.mock import patch
    with patch("extensions.business.cybersec.red_mesh.graybox.worker.SafetyControls"):
      with patch("extensions.business.cybersec.red_mesh.graybox.worker.AuthManager"):
        with patch("extensions.business.cybersec.red_mesh.graybox.worker.DiscoveryModule"):
          cfg = MagicMock()
          cfg.execution_binding = None
          cfg.auth_mode = "required"
          cfg.target_url = "http://test.local:8000"
          cfg.target_config = None
          cfg.verify_tls = True
          cfg.scan_min_delay = 0
          assignments, _error = build_graybox_worker_assignments(["node-1"])
          for key, value in assignments["node-1"].items():
            setattr(cfg, key, value)
          worker = GrayboxLocalWorker(
            owner=MagicMock(),
            job_id="j1",
            target_url="http://test.local:8000",
            job_config=cfg,
          )
    self.assertTrue(worker.local_worker_id.startswith("RM-"))
    self.assertNotEqual(worker.local_worker_id, "1")

  def test_probe_kwargs_include_allow_stateful(self):
    """allow_stateful passed to all probes."""
    # Verified by testing that probe_kwargs dict is built correctly
    from unittest.mock import patch
    worker_module = "extensions.business.cybersec.red_mesh.graybox.worker"

    with patch(f"{worker_module}.SafetyControls"):
      with patch(f"{worker_module}.AuthManager"):
        with patch(f"{worker_module}.DiscoveryModule"):
          cfg = MagicMock()
          cfg.execution_binding = None
          cfg.auth_mode = "required"
          cfg.engagement_credential_attempts = None
          cfg.target_url = "http://test.local:8000"
          cfg.target_config = None
          cfg.verify_tls = True
          cfg.scan_min_delay = 0
          cfg.allow_stateful_probes = True
          cfg.excluded_features = []
          cfg.authorized = True
          cfg.official_username = "admin"
          cfg.official_password = "pass"
          cfg.regular_username = ""
          cfg.regular_password = ""
          cfg.weak_candidates = None
          cfg.app_routes = None
          assignments, _error = build_graybox_worker_assignments(["node-1"])
          for key, value in assignments["node-1"].items():
            setattr(cfg, key, value)

          worker = GrayboxLocalWorker(
            owner=MagicMock(),
            job_id="j1",
            target_url="http://test.local:8000",
            job_config=cfg,
          )

    worker.safety.validate_target.return_value = None
    worker.auth.preflight_check.return_value = None
    worker.auth.authenticate.return_value = True
    worker.auth.official_session = MagicMock()
    worker.auth.regular_session = None
    worker.auth._auth_errors = []
    worker.auth.ensure_sessions = MagicMock()
    worker.auth.cleanup = MagicMock()
    worker.discovery.discover.return_value = ([], [])

    captured_kwargs = {}

    def capturing_cls(**kwargs):
      captured_kwargs.update(kwargs)
      mock = MagicMock()
      mock.run.return_value = []
      return mock

    mock_cls = MagicMock(side_effect=capturing_cls)
    mock_cls.is_stateful = False
    mock_cls.requires_auth = False
    mock_cls.requires_regular_session = False

    with patch(f"{worker_module}.GRAYBOX_PROBE_REGISTRY",
               [{"key": "_test", "cls": "test.T"}]):
      with patch.object(GrayboxLocalWorker, '_import_probe', staticmethod(lambda cp: mock_cls)):
        worker.execute_job()

    self.assertTrue(captured_kwargs.get("allow_stateful"))


class TestRiskScoreGraybox(unittest.TestCase):

  def test_risk_score_includes_graybox(self):
    """The scoring walk covers graybox_results, not just service_info.

    Repointed from `_compute_risk_score`, a second scoring implementation with
    no non-test caller that had drifted from this one — it kept this test alive
    while answering differently for the same report.
    """
    finding = GrayboxFinding(
      scenario_id="PT-A01-01",
      title="IDOR",
      status="vulnerable",
      severity="HIGH",
      owasp="A01:2021",
    )
    report = _make_graybox_report([finding.to_dict()])
    host = _make_mixin()
    result, _flat = host._compute_risk_and_findings(report)
    # Should have non-zero findings_score
    self.assertGreater(result["breakdown"]["findings_score"], 0)
    self.assertGreater(result["breakdown"]["finding_counts"]["HIGH"], 0)


class TestRiskScoreDynamicRange(unittest.TestCase):
  """
  The logistic curve pinned at 100 once raw_total passed ~300 — about eight
  CRITICAL findings — while raw_total grows linearly with finding count. Three
  real archived runs spanning 46 to 600 findings all scored exactly 100, so a
  remediation cycle could remove hundreds of findings without moving the number.
  """

  # (label, raw_total) from the archived runs named in the task.
  ARCHIVED = (
    ("R1 blackbox, 46 findings", 609.1),
    ("client job 6cc55610", 1123.5),
    ("phase-a-v3, 600 findings", 9006.9),
  )

  def test_real_runs_that_all_scored_100_are_now_distinguishable(self):
    from extensions.business.cybersec.red_mesh.mixins.risk import normalize_risk_score
    scores = [normalize_risk_score(raw) for _label, raw in self.ARCHIVED]
    self.assertEqual(
      len(set(scores)), len(scores),
      f"archived runs still collide: {list(zip([l for l, _ in self.ARCHIVED], scores))}",
    )
    for score in scores:
      self.assertLess(score, 100, "a real run still pins at the ceiling")

  def test_the_score_keeps_rising_past_eight_critical_findings(self):
    from extensions.business.cybersec.red_mesh.mixins.risk import normalize_risk_score
    # One CRITICAL/certain finding contributes 40 to raw_total.
    eight = normalize_risk_score(8 * 40)
    twenty = normalize_risk_score(20 * 40)
    hundred = normalize_risk_score(100 * 40)
    self.assertLess(eight, twenty)
    self.assertLess(twenty, hundred)

  def test_the_score_is_monotonic_and_bounded(self):
    from extensions.business.cybersec.red_mesh.mixins.risk import normalize_risk_score
    previous = -1
    for raw in (0, 1, 10, 40, 100, 320, 1000, 5000, 20000, 100000):
      score = normalize_risk_score(raw)
      self.assertGreaterEqual(score, previous)
      self.assertGreaterEqual(score, 0)
      self.assertLessEqual(score, 100)
      previous = score

  def test_a_single_critical_finding_stays_where_it_was(self):
    # The low end is anchored so small scans stay comparable with historical
    # reports: one CRITICAL finding scored 38 under the logistic curve.
    from extensions.business.cybersec.red_mesh.mixins.risk import normalize_risk_score
    self.assertAlmostEqual(normalize_risk_score(40), 38, delta=3)

  def test_a_malformed_raw_total_scores_zero_rather_than_raising(self):
    from extensions.business.cybersec.red_mesh.mixins.risk import normalize_risk_score
    for bad in (None, "", "abc", float("nan"), float("inf"), float("-inf"), -1):
      with self.subTest(raw=bad):
        # `isinstance(..., int)` alone passes for any constant; the contract is
        # that unusable input scores zero rather than inventing a risk level.
        self.assertEqual(normalize_risk_score(bad), 0)



class TestGrayboxCredentialRedactionIsNarrow(unittest.TestCase):
  """
  `_CRED_RE` was `(\\S+?):(\\S+)` — any `a:b` at all — replaced with `a:***`.
  It therefore destroyed exactly the data RM-060 Phase 5 exists to add:

      curl -i -H 'Accept: */*' https://app.test/api/records/99
        -> curl -i -H 'Accept: */*' https:***
      endpoint=https://app.test/api/records/99  ->  endpoint=https:***
      ... at 12:04:33                           ->  ... at 12:***

  Every reproduction command, every endpoint URL and every timestamp. It also
  took the host along with the secret in a userinfo URL, losing the one field
  that says which service was affected.

  RM-060's invariant is that narrowing must not reduce credential coverage, so
  this asserts both directions.
  """

  SURVIVE = (
    "curl -i -H 'Accept: */*' https://app.test/api/records/99",
    "curl -i -X POST --data-raw '{\"id\": 99}' https://app.test/x",
    "endpoint=https://app.test/api/records/99",
    "GET /api/v1/users returned 200 at 12:04:33",
    "Scenario PT-A01-01: IDOR detected",
    "Content-Type: application/json",
    "baseline_size_bytes=1024",
  )

  REDACT = (
    ("admin:hunter2 accepted", "hunter2"),
    ("root:toor", "toor"),
    ("Accepted credential: ftpuser:s3cr3t", "s3cr3t"),
  )

  @staticmethod
  def _host():
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    return MockHost()

  def _redact(self, text):
    report = {
      "service_info": {},
      "graybox_results": {
        "443": {"_graybox_test": {"findings": [{
          "title": "t", "description": text, "status": "vulnerable",
        }]}}},
    }
    out = self._host()._redact_report(report)
    return out["graybox_results"]["443"]["_graybox_test"]["findings"][0]["description"]

  def test_reproductions_urls_and_timestamps_survive(self):
    for text in self.SURVIVE:
      with self.subTest(text=text):
        self.assertEqual(self._redact(text), text)

  def test_credential_pairs_are_still_redacted(self):
    for text, secret in self.REDACT:
      with self.subTest(text=text):
        self.assertNotIn(secret, self._redact(text))

  def test_url_userinfo_loses_the_secret_and_keeps_the_host(self):
    out = self._redact("https://user:secret@app.test/x")
    self.assertNotIn("secret", out)
    self.assertIn("app.test", out,
                  "the host was taken along with the secret, losing the field "
                  "that says which service was affected")



class TestGrayboxRedactionCoverageFloor(unittest.TestCase):
  """
  RM-060's invariant: narrowing `_CRED_RE` must not reduce credential coverage.

  Verified by measuring the same matrix against pre-branch `da9920c0` and the
  narrowed rule: both mask exactly these three shapes and leak exactly the same
  nine. The narrowing removed over-redaction without removing coverage.

  The nine that leak are RM-051's stated key families (`credential`,
  `credentials`, `client_credentials`, `csrf_token`, `github_token`,
  `x_api_key`, `aws_secret_access_key`, `cookie`) plus the I-014 gateway key.
  They are pre-existing and out of scope here — this class pins the *floor* so a
  future narrowing cannot quietly drop below it, rather than asserting the gaps
  are acceptable.
  """

  MUST_STAY_MASKED = (
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", "eyJhbGciOiJIUzI1NiJ9"),
    ("password=Tr0ub4dor", "Tr0ub4dor"),
    ("admin:hunter2 accepted", "hunter2"),
    ("https://user:secret@app.test/x", "secret"),
    ("Accepted credential: ftpuser:s3cr3t", "s3cr3t"),
    ("candidate service-user:s3cr3t/with/slash worked", "s3cr3t/with/slash"),
    ("accepted=admin:p@$$:w0rd!", "p@$$:w0rd!"),
    # Digit-leading secrets. A guard written as "the secret does not start with
    # a digit" reads as a reasonable way to spare ports, and it silently emptied
    # this whole family — the five below all went out in plaintext while this
    # class was green, because every case above happens to begin with a letter.
    ("could not connect as dbuser:1SecretPass", "1SecretPass"),
    ("admin:1Password! accepted", "1Password!"),
    ("root:2024summer worked", "2024summer"),
    ("user:007bond accepted", "007bond"),
    ("backup:99RedBalloons accepted", "99RedBalloons"),
  )

  # The other half of the invariant: the narrowing exists to stop destroying
  # these, and a fix for the family above must not take them back out.
  MUST_STAY_INTACT = (
    "endpoint https://app.test/api/records/99",
    "service reachable at app.test:8443",
    "health probe app.test:8443/health",
    "Content-Type: application/json",
    "PT-A01-01: IDOR on /records",
    "observed at 12:04:33 UTC",
  )

  @staticmethod
  def _host():
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    return MockHost()

  def test_the_covered_shapes_stay_covered(self):
    host = self._host()
    for text, secret in self.MUST_STAY_MASKED:
      with self.subTest(text=text):
        report = {
          "service_info": {},
          "graybox_results": {"443": {"_p": {"findings": [
            {"title": "t", "description": text, "status": "vulnerable"},
          ]}}},
        }
        out = host._redact_report(report)
        described = out["graybox_results"]["443"]["_p"]["findings"][0]["description"]
        self.assertNotIn(
          secret, described,
          "credential coverage dropped below the pre-branch floor",
        )

  def test_a_long_secret_is_masked_to_the_end(self):
    # `{3,64}` on the secret published the tail of anything longer:
    # `user:***AAAA…`. `assertNotIn(secret, …)` alone cannot catch that, because
    # the surviving tail is a substring of the secret, not the whole of it.
    host = self._host()
    secret = "A" * 100
    report = {
      "service_info": {},
      "graybox_results": {"443": {"_p": {"findings": [
        {"title": "t", "description": f"could not connect as dbuser:{secret}", "status": "vulnerable"},
      ]}}},
    }
    out = host._redact_report(report)
    described = out["graybox_results"]["443"]["_p"]["findings"][0]["description"]
    self.assertEqual(described, "could not connect as dbuser:***")

  def test_the_narrowing_still_spares_what_it_was_written_for(self):
    host = self._host()
    for text in self.MUST_STAY_INTACT:
      with self.subTest(text=text):
        report = {
          "service_info": {},
          "graybox_results": {"443": {"_p": {"findings": [
            {"title": "t", "description": text, "status": "vulnerable"},
          ]}}},
        }
        out = host._redact_report(report)
        described = out["graybox_results"]["443"]["_p"]["findings"][0]["description"]
        self.assertEqual(
          text, described,
          "the redaction rule destroyed non-credential data again",
        )


class TestGrayboxLocationRedactionAtTheReportLayer(unittest.TestCase):
  """A userinfo credential was masked in `evidence` and shipped in `url`.

  `_redact_report` gained `_USERINFO_RE` for exactly this shape, but only walked
  the text fields — so the same secret was masked in the sibling `evidence`
  string and left intact one key over, in `url` and in the `affected_assets`
  copy the PDF and the exports read.
  """

  @staticmethod
  def _host():
    from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin

    class MockHost(_ReportMixin):
      pass

    return MockHost()

  def _redact(self, finding):
    report = {
      "service_info": {},
      "graybox_results": {"443": {"_p": {"findings": [finding]}}},
    }
    out = self._host()._redact_report(report)
    return out["graybox_results"]["443"]["_p"]["findings"][0]

  def test_a_userinfo_secret_is_masked_in_every_location_copy(self):
    secret = "supersecretpw"
    out = self._redact({
      "title": "t", "status": "vulnerable",
      "url": f"https://admin:{secret}@app.test/x",
      "evidence": [f"endpoint=https://admin:{secret}@app.test/x"],
      "affected_assets": [{
        "host": "app.test", "port": 443,
        "url": f"https://admin:{secret}@app.test/x",
        "parameter": None, "method": "GET",
      }],
    })
    self.assertNotIn(secret, out["url"])
    self.assertNotIn(secret, out["evidence"][0])
    self.assertNotIn(secret, out["affected_assets"][0]["url"])
    # The host survives: it is the one field saying which service was affected.
    self.assertIn("app.test", out["affected_assets"][0]["url"])

  def test_an_ordinary_location_survives_the_walk(self):
    out = self._redact({
      "title": "t", "status": "vulnerable",
      "url": "https://app.test/api/records/99",
      "affected_assets": [{
        "host": "app.test", "port": 443,
        "url": "https://app.test/api/records/99",
        "parameter": "id", "method": "GET",
      }],
    })
    self.assertEqual(out["url"], "https://app.test/api/records/99")
    self.assertEqual(out["affected_assets"][0]["url"], "https://app.test/api/records/99")
    self.assertEqual(out["affected_assets"][0]["parameter"], "id")



class TestAnAcceptedCredentialFloorsTheScore(unittest.TestCase):
  """An accepted default credential is direct access. Log-compressed against a
  20000 ceiling it moved 0f1a2559's score by one point (59 -> 60, HIGH), which
  read as "barely matters". Owner decision 2026-09-23: floor at 80 (CRITICAL).
  """

  def _risk(self, findings):
    report = {
      "target": "app.test", "port_protocols": {"22": "ssh"},
      "service_info": {"22": {"_service_info_ssh": {"findings": findings}}},
    }
    risk, _flat = _make_mixin()._compute_risk_and_findings(report)
    return risk

  _CRED = {
    "title": "SSH default credential accepted: root:<redacted>",
    "severity": "CRITICAL", "confidence": "certain",
  }

  def test_one_accepted_credential_scores_critical(self):
    risk = self._risk([dict(self._CRED)])
    # 40 (finding) + 15 (penalty) + 2.2 (port, breadth) = 57.2, which alone
    # normalises to 41.
    self.assertEqual(risk["breakdown"]["raw_total"], 57.2)
    self.assertEqual(risk["score"], 80)
    self.assertTrue(risk["breakdown"]["credential_floor_applied"])

  def test_without_a_credential_the_score_is_unchanged(self):
    risk = self._risk([{
      "title": "Outdated OpenSSH", "severity": "CRITICAL", "confidence": "certain",
    }])
    # raw 42.2: 100 * log10(43.2) / log10(20001) = 38.0.
    self.assertEqual(risk["breakdown"]["raw_total"], 42.2)
    self.assertEqual(risk["score"], 38)
    self.assertFalse(risk["breakdown"]["credential_floor_applied"])

  def test_the_breakdown_states_the_constants_it_scored_with(self):
    constants = self._risk([dict(self._CRED)])["breakdown"]["constants"]
    self.assertEqual(
      constants["severity_weights"],
      {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 2, "INFO": 0},
    )
    self.assertEqual(
      constants["confidence_multipliers"],
      {"certain": 1.0, "firm": 0.8, "tentative": 0.5},
    )
    self.assertEqual(constants["raw_total_ceiling"], 20000.0)
    self.assertEqual(constants["credential_penalty_per"], 15)
    self.assertEqual(constants["credential_penalty_cap"], 30)
    self.assertEqual(constants["credential_score_floor"], 80)

  def test_the_archived_breakdown_keeps_the_new_fields(self):
    from extensions.business.cybersec.red_mesh.models.shared import RiskBreakdown
    breakdown = self._risk([dict(self._CRED)])["breakdown"]
    restored = RiskBreakdown.from_dict(breakdown).to_dict()
    self.assertTrue(restored["credential_floor_applied"])
    self.assertEqual(restored["constants"]["credential_score_floor"], 80)


if __name__ == '__main__':
  unittest.main()
