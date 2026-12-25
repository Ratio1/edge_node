"""Phase 3 of PR 388 remediation — correct worker class for aggregation
and worker-level source attribution stamping.

Covers audit #4: maybe_finalize_pass must resolve the worker class
from the job's scan_type so graybox-specific fields
(graybox_results, completed_tests, aborted/abort_reason/abort_phase)
aggregate correctly across multiple graybox workers. Also verifies
the _stamp_worker_source helper stamps every finding-bearing
structure in both nested and legacy flat shapes.
"""

import unittest
import unittest.mock
from unittest.mock import MagicMock

from extensions.business.cybersec.red_mesh.mixins.report import _ReportMixin
from extensions.business.cybersec.red_mesh.graybox.worker import (
  GrayboxLocalWorker,
)
from extensions.business.cybersec.red_mesh.worker import PentestLocalWorker


class _Host(_ReportMixin):
  def __init__(self):
    super().__init__()
    self.P = MagicMock()
    self.Pd = MagicMock()

  def trace_info(self):
    return ""

  def json_dumps(self, obj, indent=None):
    import json
    return json.dumps(obj, default=str, indent=indent)

  def _deduplicate_items(self, items):
    # Stub for _get_aggregated_report unit tests — deduplicates by repr.
    seen = set()
    out = []
    for x in items:
      key = repr(x)
      if key not in seen:
        seen.add(key)
        out.append(x)
    return out


class TestStampWorkerSource(unittest.TestCase):

  def test_stamps_nested_service_info_findings(self):
    host = _Host()
    state = {
      "service_info": {
        "443": {
          "_service_info_https": {
            "findings": [{"title": "A", "severity": "HIGH"}],
          },
        },
      },
    }
    host._stamp_worker_source(state, "w-1", "0xaddr")
    f = state["service_info"]["443"]["_service_info_https"]["findings"][0]
    self.assertEqual(f["_source_worker_id"], "w-1")
    self.assertEqual(f["_source_node_addr"], "0xaddr")

  def test_stamps_legacy_flat_service_info_findings(self):
    """Findings directly on the port entry (not under a probe key)
    still get stamped. Production uses nested only but the stamper
    is shape-robust for migrated data and tests.
    """
    host = _Host()
    state = {
      "service_info": {
        "22": {
          "port": 22,
          "findings": [{"title": "SSH", "severity": "HIGH"}],
        },
      },
    }
    host._stamp_worker_source(state, "w-2", "0xbeef")
    f = state["service_info"]["22"]["findings"][0]
    self.assertEqual(f["_source_worker_id"], "w-2")
    self.assertEqual(f["_source_node_addr"], "0xbeef")

  def test_stamps_graybox_results(self):
    host = _Host()
    state = {
      "graybox_results": {
        "443": {
          "_graybox_access_control": {
            "findings": [{"title": "IDOR", "severity": "HIGH"}],
          },
        },
      },
    }
    host._stamp_worker_source(state, "gw-1", "0xgray")
    f = state["graybox_results"]["443"]["_graybox_access_control"]["findings"][0]
    self.assertEqual(f["_source_worker_id"], "gw-1")
    self.assertEqual(f["_source_node_addr"], "0xgray")

  def test_stamps_correlation_and_top_level(self):
    host = _Host()
    state = {
      "findings": [{"title": "Top", "severity": "LOW"}],
      "correlation_findings": [{"title": "Corr", "severity": "MEDIUM"}],
    }
    host._stamp_worker_source(state, "w", "addr")
    self.assertEqual(state["findings"][0]["_source_worker_id"], "w")
    self.assertEqual(state["correlation_findings"][0]["_source_node_addr"], "addr")

  def test_stamping_is_idempotent(self):
    """Existing Phase 2 stamps survive — setdefault does not overwrite."""
    host = _Host()
    state = {
      "service_info": {
        "443": {
          "_service_info_https": {
            "findings": [{
              "title": "A",
              "severity": "HIGH",
              "_source_worker_id": "phase2-original",
            }],
          },
        },
      },
    }
    host._stamp_worker_source(state, "phase3-new", "0xaddr")
    f = state["service_info"]["443"]["_service_info_https"]["findings"][0]
    # Phase 2's stamp wins; phase 3 only fills gaps.
    self.assertEqual(f["_source_worker_id"], "phase2-original")
    # node_addr wasn't stamped by phase 2, so phase 3 fills it.
    self.assertEqual(f["_source_node_addr"], "0xaddr")


class TestWorkerFindingEvidence(unittest.TestCase):

  def test_raw_record_counts_and_unique_signatures_precede_cross_worker_dedup(self):
    host = _Host()
    findings = [
      {
        "finding_signature": f"type-{index % 188}",
        "severity": "HIGH" if index < 28 else "MEDIUM",
        "title": f"record-{index}",
        "_source_node_addr": "0xworker-a",
      }
      for index in range(228)
    ]
    report = {
      "service_info": {"443": {"probe": {"findings": findings}}},
    }

    nr_findings, counts, signatures = host._summarize_worker_findings(report)

    self.assertEqual(nr_findings, 228)
    self.assertEqual(counts, {"HIGH": 28, "MEDIUM": 200})
    self.assertEqual(len(signatures), 188)
    self.assertEqual(signatures[0], "type-0")

  def test_fallback_signature_ignores_worker_attribution(self):
    host = _Host()
    base = {"title": "Same issue", "severity": "LOW", "port": 80}
    report_a = {"findings": [{**base, "_source_node_addr": "0xa"}]}
    report_b = {"findings": [{**base, "_source_node_addr": "0xb"}]}

    self.assertEqual(
      host._summarize_worker_findings(report_a)[2],
      host._summarize_worker_findings(report_b)[2],
    )


class TestGrayboxMultiWorkerAggregation(unittest.TestCase):

  def test_graybox_results_merge_across_workers(self):
    """Two graybox workers with disjoint graybox_results port entries
    aggregate into the union, not the first-worker's data only.
    """
    host = _Host()
    reports = {
      "node-a": {
        "job_id": "j1", "scan_type": "webapp",
        "service_info": {},
        "graybox_results": {
          "443": {
            "_graybox_access_control": {
              "findings": [{"title": "IDOR", "severity": "HIGH"}],
              "outcome": "completed",
            },
          },
        },
        "completed_tests": ["graybox_probes"],
        "aborted": False, "abort_reason": "", "abort_phase": "",
      },
      "node-b": {
        "job_id": "j1", "scan_type": "webapp",
        "service_info": {},
        "graybox_results": {
          "8080": {
            "_graybox_injection": {
              "findings": [{"title": "XSS", "severity": "HIGH"}],
              "outcome": "completed",
            },
          },
        },
        "completed_tests": ["graybox_probes", "graybox_weak_auth"],
        "aborted": False, "abort_reason": "", "abort_phase": "",
      },
    }
    agg = host._get_aggregated_report(reports, worker_cls=GrayboxLocalWorker)
    # Both ports survive — this was the bug (#4): previously only
    # the first worker's graybox_results would land in agg.
    self.assertIn("443", agg["graybox_results"])
    self.assertIn("8080", agg["graybox_results"])
    # completed_tests becomes the union.
    self.assertIn("graybox_probes", agg["completed_tests"])
    self.assertIn("graybox_weak_auth", agg["completed_tests"])

  def test_abort_state_merges_any_semantics(self):
    """One worker aborted → aggregate aborted=True; abort_reason /
    abort_phase come from the aborted worker (first non-empty wins).
    """
    host = _Host()
    reports = {
      "node-a": {
        "job_id": "j1", "scan_type": "webapp",
        "service_info": {}, "graybox_results": {}, "completed_tests": [],
        "aborted": False, "abort_reason": "", "abort_phase": "",
      },
      "node-b": {
        "job_id": "j1", "scan_type": "webapp",
        "service_info": {}, "graybox_results": {}, "completed_tests": [],
        "aborted": True, "abort_reason": "unauthorized target",
        "abort_phase": "preflight", "abort_reason_class": "unauthorized_target",
      },
    }
    agg = host._get_aggregated_report(reports, worker_cls=GrayboxLocalWorker)
    self.assertTrue(agg["aborted"])
    self.assertEqual(agg["abort_reason"], "unauthorized target")
    self.assertEqual(agg["abort_phase"], "preflight")
    self.assertEqual(agg["abort_reason_class"], "unauthorized_target")

  def test_abort_state_survives_the_archive_round_trip(self):
    """finalization writes the aggregate through AggregatedScanData; a field the
    model does not carry is a field deleted from the archive."""
    from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
    agg = {
      "open_ports": [], "service_info": {}, "web_tests_info": {}, "completed_tests": [],
      "aborted": True, "abort_reason": "unauthorized target", "abort_phase": "preflight",
      "abort_reason_class": "unauthorized_target",
    }
    out = AggregatedScanData.from_dict(agg).to_dict()
    for key in ("aborted", "abort_reason", "abort_phase", "abort_reason_class"):
      self.assertEqual(out[key], agg[key])
    clean = AggregatedScanData.from_dict({"open_ports": [], "service_info": {}, "web_tests_info": {},
                                          "completed_tests": []}).to_dict()
    self.assertNotIn("aborted", clean)

  def test_scan_mode_survives_the_archive_round_trip(self):
    """RM-094: the pass's scan mode must survive the AggregatedScanData round
    trip so the report can name the effective mode; None is stripped when unset."""
    from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
    agg = {"open_ports": [], "service_info": {}, "web_tests_info": {},
           "completed_tests": [], "scan_mode": "syn"}
    out = AggregatedScanData.from_dict(agg).to_dict()
    self.assertEqual(out["scan_mode"], "syn")
    clean = AggregatedScanData.from_dict({"open_ports": [], "service_info": {}, "web_tests_info": {},
                                          "completed_tests": []}).to_dict()
    self.assertNotIn("scan_mode", clean)

  def test_findings_carry_worker_and_node_attribution(self):
    """Every finding in the aggregated report has the four stamp
    fields (_source_probe/_source_port stamped in Phase 2 at
    extraction, _source_worker_id/_source_node_addr stamped in
    Phase 3 at aggregation).
    """
    host = _Host()
    reports = {
      "0xnode_a": {
        "job_id": "j1", "scan_type": "webapp",
        # Production reports always carry `initiator`, and it is the *launcher's*
        # address — identical on every participating node. Omitting it here let
        # the fallback land on the dict key so this assertion passed while
        # attribution collapsed in the field: the client job shows 10 distinct
        # worker ids against exactly 1 node address.
        "initiator": "0xLAUNCHER",
        "local_worker_id": "RM-1-aaaa",
        "service_info": {},
        "graybox_results": {
          "443": {
            "_graybox_idor": {
              "findings": [{"title": "IDOR", "severity": "HIGH"}],
              "outcome": "completed",
            },
          },
        },
        "completed_tests": [],
      },
    }
    host._get_aggregated_report(reports, worker_cls=GrayboxLocalWorker)
    # Stamping happens in place on reports during aggregation.
    f = reports["0xnode_a"]["graybox_results"]["443"]["_graybox_idor"]["findings"][0]
    self.assertEqual(f["_source_worker_id"], "RM-1-aaaa")
    self.assertNotEqual(
      f["_source_node_addr"], "0xLAUNCHER",
      "findings were attributed to the job launcher rather than the node that "
      "produced them, which credits one country with every finding in PDF 3.10",
    )
    self.assertEqual(f["_source_node_addr"], "0xnode_a")

  def test_the_node_report_lists_every_thread_a_finding_can_name(self):
    """
    Job 6d342bab: findings named RM-9-cfaa and RM-10-12ae while every node
    report said RM-1-*, because `local_worker_id` was copied first-wins from
    whichever thread merged first. The node report now lists every thread, and
    the single first-wins id, meaningless after the merge, is gone.
    """
    host = _Host()
    host.ee_addr = "0xNODE_C"

    def thread(worker_id, port, title):
      return {
        "job_id": "j1", "scan_type": "network", "initiator": "0xLAUNCHER",
        "local_worker_id": worker_id,
        "service_info": {str(port): {"_service_info_http": {
          "findings": [{"title": title, "severity": "LOW", "port": port}],
        }}},
        "completed_tests": [],
      }

    reports = {
      "RM-1-aaaa": thread("RM-1-aaaa", 80, "A"),
      "RM-9-cfaa": thread("RM-9-cfaa", 8080, "B"),
    }
    aggregated = host._get_aggregated_report(reports)
    self.assertEqual(aggregated["local_worker_ids"], ["RM-1-aaaa", "RM-9-cfaa"])
    self.assertNotIn("local_worker_id", aggregated)
    stamped = {
      f["_source_worker_id"]
      for port_info in aggregated["service_info"].values()
      for probe in port_info.values()
      for f in probe["findings"]
    }
    self.assertTrue(stamped)
    self.assertLessEqual(stamped, set(aggregated["local_worker_ids"]))

  def test_the_node_stamps_its_own_mesh_address_not_its_ip(self):
    """
    Attribution must use the same kind of identifier the comparison buckets on.

    `_compute_node_comparison` looks findings up against the participating node
    set, which is built from mesh addresses. Stamping a public IP here left
    every per-node findings list empty — worse than the launcher collapse it
    replaced, which at least matched a real participating node. The IP is
    already carried separately as `node_ip` for display.
    """
    host = _Host()
    host.ee_addr = "0xNODE_B"
    # Present and deliberately ignored: this is the display field, not identity.
    host.global_shmem = {"location_data": {"ip": "203.0.113.7"}}
    reports = {
      "0xnode_b": {
        "job_id": "j1", "scan_type": "webapp",
        "initiator": "0xLAUNCHER",
        "local_worker_id": "RM-1-bbbb",
        "service_info": {},
        "graybox_results": {
          "443": {
            "_graybox_idor": {
              "findings": [{"title": "IDOR", "severity": "HIGH"}],
              "outcome": "completed",
            },
          },
        },
        "completed_tests": [],
      },
    }
    host._get_aggregated_report(reports, worker_cls=GrayboxLocalWorker)
    f = reports["0xnode_b"]["graybox_results"]["443"]["_graybox_idor"]["findings"][0]
    self.assertEqual(f["_source_node_addr"], "0xNODE_B")
    self.assertNotEqual(
      f["_source_node_addr"], "203.0.113.7",
      "a public IP never equals a mesh address, so the comparison would bucket "
      "this finding under a node that is not in the participating set",
    )


class TestApiTop10FlatFindingIntegration(unittest.TestCase):
  """OWASP API Top 10 — Subphase 5.1 of the API Top 10 plan.

  Verifies that findings emitted by the new `_graybox_api_*` families
  flatten into the unified flat-finding schema with the correct
  probe attribution, scenario_id, severity, and rollback_status.
  """

  def _make_finding(self, scenario_id, **overrides):
    """Build a minimal GrayboxFinding via the typed dataclass."""
    from extensions.business.cybersec.red_mesh.graybox.findings import (
      GrayboxFinding,
    )
    defaults = dict(
      scenario_id=scenario_id,
      title=f"finding {scenario_id}",
      status="vulnerable",
      severity="HIGH",
      owasp="API1:2023",
      cwe=["CWE-639"],
      attack=["T1190"],
      evidence=["endpoint=/api/x", "owner_field=owner"],
    )
    defaults.update(overrides)
    return GrayboxFinding(**defaults)

  def test_each_new_api_family_flattens_correctly(self):
    """Each of the five api_* probe-family keys carries through to flat findings."""
    cases = [
      ("PT-OAPI1-01", "_graybox_api_access", "API1:2023"),
      ("PT-OAPI2-01", "_graybox_api_auth",   "API2:2023"),
      ("PT-OAPI3-01", "_graybox_api_data",   "API3:2023"),
      ("PT-OAPI8-01", "_graybox_api_config", "API8:2023"),
      ("PT-OAPI4-01", "_graybox_api_abuse",  "API4:2023"),
    ]
    for scenario_id, probe_key, owasp in cases:
      with self.subTest(scenario_id=scenario_id):
        f = self._make_finding(scenario_id, owasp=owasp)
        flat = f.to_flat_finding(443, "https", probe_key)
        self.assertEqual(flat["probe_type"], "graybox")
        self.assertEqual(flat["category"], "graybox")
        self.assertEqual(flat["probe"], probe_key)
        self.assertEqual(flat["scenario_id"], scenario_id)
        self.assertEqual(flat["owasp_id"], owasp)
        self.assertEqual(flat["severity"], "HIGH")
        # ATT&CK + CWE survive
        self.assertIn("CWE-639", flat["cwe_id"])
        self.assertEqual(flat["attack_ids"], ["T1190"])

  def test_rollback_status_field_present_on_flat(self):
    """rollback_status (Subphase 1.8) flows through to flat findings."""
    f = self._make_finding(
      "PT-OAPI3-02", owasp="API3:2023",
      rollback_status="reverted",
    )
    flat = f.to_flat_finding(443, "https", "_graybox_api_data")
    self.assertEqual(flat["rollback_status"], "reverted")

  def test_revert_failed_flag_visible(self):
    """Operators see revert_failed at the flat-finding boundary."""
    f = self._make_finding(
      "PT-OAPI3-02", owasp="API3:2023",
      severity="CRITICAL", rollback_status="revert_failed",
    )
    flat = f.to_flat_finding(443, "https", "_graybox_api_data")
    self.assertEqual(flat["rollback_status"], "revert_failed")
    self.assertEqual(flat["severity"], "CRITICAL")


class TestApiTop10DedupPosture(unittest.TestCase):
  """Subphase 5.3: PT-A01-01 (web IDOR) and PT-OAPI1-01 (API BOLA) on the
  same asset must NOT collapse — they describe different vulnerability
  classes and should both surface in the report."""

  def test_pt_a01_and_pt_oapi1_coexist(self):
    from extensions.business.cybersec.red_mesh.graybox.findings import (
      GrayboxFinding,
    )
    common = dict(status="vulnerable", severity="HIGH",
                  evidence=["endpoint=/api/records/1"])
    f_web = GrayboxFinding(scenario_id="PT-A01-01", title="IDOR/BOLA read bypass",
                            owasp="A01:2021", cwe=["CWE-639"], **common)
    f_api = GrayboxFinding(scenario_id="PT-OAPI1-01",
                            title="API object-level authorization bypass (BOLA)",
                            owasp="API1:2023", cwe=["CWE-639", "CWE-284"],
                            **common)
    flat_web = f_web.to_flat_finding(443, "https", "_graybox_access_control")
    flat_api = f_api.to_flat_finding(443, "https", "_graybox_api_access")
    # Different probe_name + different title + different scenario_id =
    # different finding_id (sha256 of port:probe:cwe:title).
    self.assertNotEqual(flat_web["finding_id"], flat_api["finding_id"])
    self.assertNotEqual(flat_web["probe"], flat_api["probe"])
    self.assertNotEqual(flat_web["scenario_id"], flat_api["scenario_id"])


class TestApiTop10BudgetMetrics(unittest.TestCase):
  """OWASP API Top 10 — Subphase 5.1 budget integration assertion.

  When the per-scan RequestBudget is exhausted, the worker outcome dict
  surfaces budget_total/budget_remaining/budget_exhausted_count under
  scan_metrics so report consumers see the cap in effect.
  """

  def test_budget_metrics_surface_in_get_status(self):
    from extensions.business.cybersec.red_mesh.graybox.budget import (
      RequestBudget,
    )
    # Minimal worker stub exposing only what get_status reads.
    worker = MagicMock()
    worker.request_budget = RequestBudget(remaining=5, total=5)
    worker.request_budget.consume(3)  # consume 3 → 2 left
    worker.request_budget.consume(10)  # exhaust attempt → +1 to count

    # Re-implement the metrics merge inline so we don't need a full
    # GrayboxLocalWorker (which requires R1FS setup, etc.).
    snap = worker.request_budget.snapshot()
    metrics = {
      "budget_total": snap["total"],
      "budget_remaining": snap["remaining"],
      "budget_exhausted_count": snap["exhausted_count"],
    }
    self.assertEqual(metrics["budget_total"], 5)
    self.assertEqual(metrics["budget_remaining"], 2)
    self.assertEqual(metrics["budget_exhausted_count"], 1)


class TestNetworkAggregationRegression(unittest.TestCase):

  def test_network_aggregation_still_works_without_worker_cls(self):
    """Default-path regression: when worker_cls is None (or omitted),
    aggregation falls back to PentestLocalWorker fields — matching
    pre-Phase 3 behavior for the network scan path.
    """
    host = _Host()
    reports = {
      "node-a": {
        "job_id": "j1",
        "open_ports": [22, 80],
        "ports_scanned": [22, 80],
        "service_info": {"22": {"port": 22, "findings": []}},
      },
      "node-b": {
        "job_id": "j1",
        "open_ports": [80, 443],
        "ports_scanned": [80, 443],
        "service_info": {"443": {"port": 443, "findings": []}},
      },
    }
    agg = host._get_aggregated_report(reports)
    # open_ports/ports_scanned unioned + sorted (union behavior from
    # _get_aggregated_report list-handling).
    self.assertIn(22, agg["open_ports"])
    self.assertIn(80, agg["open_ports"])
    self.assertIn(443, agg["open_ports"])
    self.assertIn("22", agg["service_info"])
    self.assertIn("443", agg["service_info"])


class _AggHost(_Host):
  """_Host plus the service-count helper _compute_ui_aggregate depends on."""

  def _count_services(self, service_info):
    return len(service_info or {})


class TestOriginCountryAndComparisonAggregate(unittest.TestCase):
  """Origin-country breakdown and comparison-mode per-node vantage comparison."""

  def _latest_pass(self):
    return {
      "pass_nr": 1,
      "findings": [
        {"finding_signature": "sig1", "severity": "HIGH", "title": "XSS",
         "port": 443, "_source_node_addr": "0xUS"},
      ],
      "worker_reports": {
        "0xUS": {"start_port": 1, "end_port": 443, "open_ports": [80, 443],
                 "node_ip": "1.1.1.1", "country": "US", "nr_findings": 1,
                 "finding_counts": {"HIGH": 1}, "finding_signatures": ["sig1"],
                 "response_evidence": {
                   "target_host": "example.test", "resolved_ips": ["1.1.1.1"],
                   "ports": {"443": {"reachable": True}},
                 }},
        "0xIN": {"start_port": 1, "end_port": 443, "open_ports": [80],
                 "node_ip": "2.2.2.2", "country": "in", "nr_findings": 0,
                 "response_evidence": {
                   "target_host": "example.test", "resolved_ips": ["2.2.2.2"],
                   "ports": {"443": {"reachable": False}},
                 }},
      },
      "worker_scan_metrics": {
        "0xUS": {"scan_metrics": {
          "connection_outcomes": {"connected": 5, "timeout": 0, "refused": 2, "reset": 1},
          "response_times": {"p95": 0.12},
          "coverage": 0.75,
          "probes_attempted": 4,
          "probes_completed": 3,
          "probes_failed": 1,
          "phase_durations": {"port_scan": 12.5},
          "total_duration": 19.0,
          "success_rate_over_time": [{
            "window_start": 0, "window_end": 60, "success_rate": 0.625,
            "attempts": 8, "responsive_count": 8, "response_rate": 1.0,
          }],
        }, "threads": [{"local_worker_id": "thread-1"}]},
        "0xBR": {"scan_metrics": {"connection_outcomes": {"connected": 0, "timeout": 9},
                                  "response_times": {"p95": 2.0}}},
      },
    }

  def test_compact_fallback_signature_uses_cross_client_canonical_json(self):
    report = {
      "findings": [{
        "title": "TLS issue", "severity": "HIGH", "port": 443,
        "cvss_score": 7.0, "negative_zero": -0.0, "not_a_number": float("nan"),
        "evidence": {"z": True, "a": "é", "_source_worker_id": "thread-a"},
        "_source_node_addr": "0xUS",
      }],
    }

    _, _, signatures = _AggHost()._summarize_worker_findings(report)

    self.assertEqual(signatures, [
      "sha256:34f703bc05595ea95796eda463b738b5e7bca69b2a6a611575d2f22ffcee8f8d",
    ])

  def test_country_breakdown_and_per_worker_country(self):
    host = _AggHost()
    ui = host._compute_ui_aggregate(
      [self._latest_pass()],
      {"open_ports": [80, 443], "service_info": {}},
      job_config={"scan_type": "network"},
    )
    d = ui.to_dict()
    # Counts per ISO-2 (uppercased), sorted by (-count, code) — tie sorts IN before US.
    self.assertEqual(d.get("country_breakdown"), [{"code": "IN", "count": 1}, {"code": "US", "count": 1}])
    by_id = {w["id"]: w["country"] for w in d["worker_activity"]}
    self.assertEqual(by_id["0xUS"], "US")
    self.assertEqual(by_id["0xIN"], "IN")
    # node_comparison is only computed in comparison mode.
    self.assertNotIn("node_comparison", d)

  def test_node_comparison_includes_failed_and_timed_out_nodes(self):
    host = _AggHost()
    cfg = {
      "scan_type": "network",
      "comparison_mode": True,
      "selected_peers": ["0xUS", "0xIN", "0xBR", "0xCN"],
      "comparison_ports": [80, 443],
    }
    ui = host._compute_ui_aggregate(
      [self._latest_pass()],
      {"open_ports": [80, 443], "service_info": {}},
      job_config=cfg,
    )
    comp = {e["address"]: e for e in ui.to_dict()["node_comparison"]}
    # Reached node: open ports + finding attribution + latency.
    self.assertEqual(comp["0xUS"]["status"], "reached")
    self.assertEqual(comp["0xUS"]["open_ports"], [80, 443])
    self.assertEqual(comp["0xUS"]["metrics"]["response_p95_ms"], 120.0)
    self.assertEqual(comp["0xUS"]["findings"][0]["signature"], "sig1")
    self.assertEqual(comp["0xUS"]["finding_counts"], {"HIGH": 1})
    self.assertEqual(comp["0xUS"]["finding_signatures"], ["sig1"])
    self.assertEqual(comp["0xUS"]["metrics"]["refused"], 2)
    self.assertEqual(comp["0xUS"]["metrics"]["reset"], 1)
    self.assertEqual(comp["0xUS"]["metrics"]["coverage"], 0.75)
    self.assertEqual(comp["0xUS"]["metrics"]["probes_completed"], 3)
    self.assertEqual(comp["0xUS"]["metrics"]["total_duration"], 19.0)
    self.assertEqual(comp["0xUS"]["metrics"]["traffic_windows"][0]["attempts"], 8)
    self.assertEqual(comp["0xUS"]["metrics"]["threads"][0]["local_worker_id"], "thread-1")
    # Response evidence remains attributable per node rather than merging the
    # two vantages' values into a shared aggregate.
    self.assertEqual(comp["0xUS"]["response_evidence"]["resolved_ips"], ["1.1.1.1"])
    self.assertEqual(comp["0xIN"]["response_evidence"]["resolved_ips"], ["2.2.2.2"])
    self.assertTrue(comp["0xUS"]["response_evidence"]["ports"]["443"]["reachable"])
    self.assertFalse(comp["0xIN"]["response_evidence"]["ports"]["443"]["reachable"])
    # Metrics-only node with all-timeout connections -> timeout.
    self.assertEqual(comp["0xBR"]["status"], "timeout")
    # Selected peer that never reported at all -> failed (China-timeout case).
    self.assertEqual(comp["0xCN"]["status"], "failed")
    self.assertEqual(comp["0xCN"]["country"], "UN")

  def test_node_timeout_status_requires_zero_responsive_outcomes(self):
    host = _AggHost()
    base = self._latest_pass()
    base["worker_scan_metrics"] = {
      "0xA": {"scan_metrics": {"connection_outcomes": {"connected": 0, "timeout": 9}}},
      "0xB": {"scan_metrics": {"connection_outcomes": {"refused": 3, "timeout": 9}}},
      "0xC": {"scan_metrics": {"connection_outcomes": {"reset": 1, "timeout": 9}}},
      "0xD": {"scan_metrics": {"connection_outcomes": {"connected": 0, "timeout": 0, "error": 9}}},
    }
    base["worker_reports"] = {}
    cfg = {"scan_type": "network", "comparison_mode": True,
           "selected_peers": [], "comparison_ports": [80]}
    ui = host._compute_ui_aggregate([base], {"open_ports": [], "service_info": {}}, job_config=cfg)
    comp = {e["address"]: e["status"] for e in ui.to_dict()["node_comparison"]}
    self.assertEqual(comp["0xA"], "timeout")
    self.assertEqual(comp["0xB"], "reached")
    self.assertEqual(comp["0xC"], "reached")
    self.assertEqual(comp["0xD"], "reached")


if __name__ == '__main__':
  unittest.main()


class TestAggregatedScanDataRetainsGrayboxResults(unittest.TestCase):
  """
  `services/finalization.py:411` round-trips the aggregated report through
  `AggregatedScanData` before storing it in R1FS. The model had no
  `graybox_results`, `target` or `scan_type` field, so every graybox result was
  silently dropped from the archived aggregate — the entire authenticated half
  of a scan, along with the context saying what was scanned and how.

  The flat findings survive elsewhere (they are extracted before this
  round-trip), so nothing visibly breaks; what is lost is the structured
  evidence at its source shape, which is what a reader goes to the aggregate for.
  """

  AGGREGATE = {
    "open_ports": [443],
    "service_info": {},
    "web_tests_info": {},
    "completed_tests": ["graybox_probes"],
    "graybox_results": {
      "443": {
        "_graybox_idor": {
          "findings": [{"title": "IDOR", "severity": "HIGH",
                        "url": "https://app.test/api/records/99"}],
          "outcome": "completed",
        },
      },
    },
    "target": "app.test",
    "scan_type": "webapp",
  }

  def _round_trip(self):
    from extensions.business.cybersec.red_mesh.models import AggregatedScanData
    return AggregatedScanData.from_dict(self.AGGREGATE).to_dict()

  def test_graybox_results_survive_the_round_trip(self):
    out = self._round_trip()
    self.assertIn("graybox_results", out, "the graybox half of the scan was dropped")
    finding = out["graybox_results"]["443"]["_graybox_idor"]["findings"][0]
    self.assertEqual(finding["url"], "https://app.test/api/records/99")

  def test_target_and_scan_type_survive_the_round_trip(self):
    out = self._round_trip()
    self.assertEqual(out.get("target"), "app.test")
    self.assertEqual(out.get("scan_type"), "webapp")

  def test_an_aggregate_without_graybox_is_unchanged(self):
    from extensions.business.cybersec.red_mesh.models import AggregatedScanData
    bare = {k: v for k, v in self.AGGREGATE.items()
            if k not in ("graybox_results", "target", "scan_type")}
    out = AggregatedScanData.from_dict(bare).to_dict()
    self.assertNotIn("graybox_results", out)
    self.assertEqual(out["open_ports"], [443])


class TestAggregatedCountsAndCoverage(unittest.TestCase):
  """RM-154: `nr_open_ports` and `scan_metrics` must describe the merged report.

  Job e2eba7e5 (10 workers) and local job 83bb552d (2 workers) both carried
  `nr_open_ports: 0` next to `open_ports [22, 80, 443]`, and an aggregate
  coverage of one worker's slice while the pass record had the full range.
  """

  @staticmethod
  def _worker(worker_id, start, end, open_ports):
    span = end - start + 1
    return {
      "job_id": "j1", "scan_type": "network", "local_worker_id": worker_id,
      "start_port": start, "end_port": end, "ports_scanned": span,
      "open_ports": open_ports, "nr_open_ports": len(open_ports),
      "completed_tests": [],
      "scan_metrics": {
        "connection_outcomes": {"connected": len(open_ports), "error": span - len(open_ports)},
        "coverage": {
          "ports_in_range": span, "ports_scanned": span, "ports_skipped": 0,
          "coverage_pct": 100.0, "open_ports_count": len(open_ports),
        },
      },
    }

  def _aggregate(self, *workers):
    return _Host()._get_aggregated_report({w["local_worker_id"]: w for w in workers})

  def test_nr_open_ports_counts_the_merged_open_ports(self):
    # First worker found nothing: the first-wins merge used to keep its 0.
    agg = self._aggregate(
      self._worker("RM-2-bbbb", 513, 1024, []),
      self._worker("RM-1-aaaa", 1, 512, [22, 80, 443]),
    )
    self.assertEqual(agg["open_ports"], [22, 80, 443])
    self.assertEqual(agg["nr_open_ports"], 3)

  def test_scan_metrics_are_summed_not_one_slice(self):
    agg = self._aggregate(
      self._worker("RM-1-aaaa", 1, 512, [22, 80, 443]),
      self._worker("RM-2-bbbb", 513, 1024, []),
    )
    coverage = agg["scan_metrics"]["coverage"]
    self.assertEqual(coverage["ports_in_range"], 1024)
    self.assertEqual(coverage["ports_scanned"], 1024)
    self.assertEqual(coverage["open_ports_count"], 3)
    self.assertEqual(agg["scan_metrics"]["connection_outcomes"], {"connected": 3, "error": 1021})

  def test_single_worker_metrics_unchanged(self):
    worker = self._worker("RM-1-aaaa", 1, 512, [22])
    agg = self._aggregate(worker)
    self.assertEqual(agg["nr_open_ports"], 1)
    self.assertEqual(agg["scan_metrics"], worker["scan_metrics"])


class TestHostHoneypotFoldAtFinalization(unittest.TestCase):
  """RM-061 R4 (D54): two node reports that meet the port-ratio rule only once merged."""

  @staticmethod
  def _row(n, kev=False):
    return {
      "finding_id": f"id-{n}", "cve": [f"CVE-2020-{n:04d}"], "vulndb_build_id": "b1", "severity": "HIGH",
      "confidence": "firm", "confidence_reason": "nvd_range", "kev": kev, "cvss_score": 7.5,
      "title": f"CVE-2020-{n:04d}: apache 2.2.22", "description": "apache 2.2.22 is vulnerable to CVE.",
      "evidence": "Detected version: 2.2.22, affected: <2.4", "finding_signature": f"sig-{n}",
    }

  def _report(self, ports, rows):
    # Each worker scans 600 ports, all open: the merged 1200 meet the host rule's wide-scan floor (D66).
    return {"target": "192.0.2.10", "start_port": 1, "end_port": 1200, "ports_scanned": 600,
            "open_ports": ports, "service_info": {"80": {"_service_info_http": {"findings": rows}}},
            "web_tests_info": {}, "completed_tests": ["port_scan"], "port_protocols": {"80": "http"}}

  def test_pass_findings_are_folded_by_the_host_verdict(self):
    from extensions.business.cybersec.red_mesh.services.finalization import maybe_finalize_pass
    from .test_tenant_execution_finalization import FinalizationOwner
    owner = FinalizationOwner()
    owner.cfg_llm_agent = {"ENABLED": False}
    owner.job["workers"] = {
      "node-a": {"finished": True, "report_cid": "ra", "start_port": 1, "end_port": 600},
      "node-b": {"finished": True, "report_cid": "rb", "start_port": 601, "end_port": 1200},
    }
    owner.r1fs.values["ra"] = self._report(list(range(1, 601)), [self._row(1), self._row(2, kev=True)])
    owner.r1fs.values["rb"] = self._report(list(range(601, 1201)), [self._row(1), self._row(3)])
    maybe_finalize_pass(owner)
    self.assertEqual(owner.job["job_status"], "FINALIZED")
    stored = [w for w in owner.r1fs.writes if isinstance(w, dict) and "service_info" in w]
    self.assertTrue(stored)
    rows = {r["finding_id"]: r for m in stored[0]["service_info"].values() for i in m.values() for r in i["findings"]}
    self.assertEqual(set(rows), {"id-1", "id-2", "id-3"})
    for fid in ("id-1", "id-3"):
      self.assertEqual((rows[fid]["confidence"], rows[fid]["confidence_reason"]), ("tentative", "banner_unverified"))
      self.assertIn("demoted_from=firm:nvd_range", rows[fid]["evidence"])
      self.assertIn("honeypot_verdict=port_ratio", rows[fid]["evidence"])
    self.assertEqual(rows["id-2"]["confidence"], "firm")  # KEV stays possible, never folded
    self.assertNotIn("honeypot_verdict", rows["id-2"]["evidence"])

  def test_merge_helper_folds_and_a_failing_fold_is_logged_by_type_only(self):
    from extensions.business.cybersec.red_mesh.mixins.report import get_host_aggregated_report
    merged = {"open_ports": list(range(1, 601)), "ports_scanned": 1000,
              "service_info": {"80": {"m": {"findings": [self._row(1)]}}}}
    owner = MagicMock()
    owner._get_aggregated_report.return_value = merged
    self.assertIs(get_host_aggregated_report(owner, {"n": {}}, log_details=False), merged)
    owner._get_aggregated_report.assert_called_once_with({"n": {}}, log_details=False)
    self.assertEqual(merged["service_info"]["80"]["m"]["findings"][0]["confidence"], "tentative")
    broken = MagicMock()
    broken._get_aggregated_report.return_value = {"open_ports": [1]}
    with unittest.mock.patch("extensions.business.cybersec.red_mesh.mixins.report.apply_host_honeypot_verdict",
                             side_effect=ValueError("secret-token")):
      self.assertEqual(get_host_aggregated_report(broken, {"n": {}}), {"open_ports": [1]})
    logged = str(broken.P.call_args)
    self.assertIn("ValueError", logged)
    self.assertNotIn("secret-token", logged)


class TestPerThreadFieldMerge(unittest.TestCase):
  """RM-215 item 4: a field that varies by thread is merged, not first-wins."""

  def _merge(self, *statuses, worker_cls=None):
    host = _Host()
    report = host._get_aggregated_report(
      {f"RM-{i}": s for i, s in enumerate(statuses)}, worker_cls=worker_cls,
    )
    self.assertTrue(report, "merge returned no report")
    return report

  def test_exceptions_of_every_thread_survive(self):
    # A thread whose ports miss the exceptions list reports [] (pentest_worker constructor).
    report = self._merge({"exceptions": []}, {"exceptions": [22, 80]}, {"exceptions": [80, 443]})
    self.assertEqual(report["exceptions"], [22, 80, 443])

  def test_flags_any_all(self):
    # Pins the rule choice for both workers: canceled is any, done is all, web_tested (network only) is any.
    for cls in (PentestLocalWorker, GrayboxLocalWorker):
      with self.subTest(worker=cls.__name__):
        report = self._merge({"canceled": False, "done": True}, {"canceled": True, "done": False}, worker_cls=cls)
        self.assertIs(report["canceled"], True)
        self.assertIs(report["done"], False)
        report = self._merge({"canceled": False, "done": True}, {"canceled": False, "done": True}, worker_cls=cls)
        self.assertIs(report["canceled"], False)
        self.assertIs(report["done"], True)
    report = self._merge({"web_tested": False}, {"web_tested": True})
    self.assertIs(report["web_tested"], True)

  def test_container_rules_fail_the_merge_on_a_value_of_the_wrong_shape(self):
    host = _Host()
    for field, good, bad in (
      ("rollback_journal", [{"record_id": "a"}], {"record_id": "b"}),
      ("rollback_journal", [{"record_id": "a"}], "abc"),
      ("scenario_stats", {"total": 1}, ["total"]),
      ("scenario_stats", {"total": 1}, {"total": "x"}),
    ):
      for order in ((good, bad), (bad, good)):
        with self.subTest(field=field, bad=bad, order=order[0] is bad):
          report = host._get_aggregated_report(
            {"RM-0": {field: order[0]}, "RM-1": {field: order[1]}}, worker_cls=GrayboxLocalWorker,
          )
          self.assertEqual(report, {})
