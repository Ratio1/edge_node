"""
Scan report models — the aggregation pipeline.

  ThreadReport       — single PentestLocalWorker thread output (transient)
  NodeReport         — per-node aggregate stored in R1FS
  AggregatedScanData — network-wide pass aggregate stored in R1FS (CID ref in PassReport)

Pipeline:
  ThreadReport ──(merge threads)──> NodeReport ──(merge nodes)──> AggregatedScanData
    has: local_worker_id,            has: job_id, target,          has: just scan data
         progress, done, canceled         initiator                     (no identity)
    transient (in-memory only)       stored in R1FS (CID)          stored in R1FS (CID ref in PassReport)
"""

from __future__ import annotations

from dataclasses import dataclass, asdict

from extensions.business.cybersec.red_mesh.models.shared import _strip_none


@dataclass(frozen=True)
class ThreadReport:
  """
  Single PentestLocalWorker thread output (get_status).

  Transient — only exists while the job is running.  Multiple thread
  reports are merged into one NodeReport per node at close time.

  Loosely typed — port-keyed internals stay as plain dicts.
  """
  job_id: str
  target: str
  local_worker_id: str              # identifies this thread
  start_port: int
  end_port: int
  open_ports: list                  # [int]
  service_info: dict                # { "80/tcp": { "_service_info_http": { ... } } }
  web_tests_info: dict              # { "80/tcp": { "_web_test_xss": { ... } } }
  completed_tests: list             # [str]
  done: bool
  canceled: bool = False
  progress: str = ""                # e.g. "87.5%"
  initiator: str = ""
  ports_scanned: int = 0
  nr_open_ports: int = 0
  exceptions: list = None           # [int]
  web_tested: bool = False
  port_protocols: dict = None       # { "80": "http", "22": "ssh" }
  port_banners: dict = None         # { "22": "SSH-2.0-OpenSSH_8.9" }
  catch_all_withheld: dict = None   # { base_url: [ {probe, path} ] } (RM-086 item 1)
  cves_not_applicable: dict = None  # { "<port>/<cve_id>": entry } (RM-103 item 6)
  scan_metrics: dict = None         # ScanMetrics.to_dict() — raw thread-level metrics
  correlation_findings: list = None

  def to_dict(self) -> dict:
    return _strip_none(asdict(self))

  @classmethod
  def from_dict(cls, d: dict) -> ThreadReport:
    return cls(
      job_id=d.get("job_id", ""),
      target=d.get("target", ""),
      local_worker_id=d.get("local_worker_id", ""),
      start_port=d.get("start_port", 0),
      end_port=d.get("end_port", 0),
      open_ports=d.get("open_ports", []),
      service_info=d.get("service_info", {}),
      web_tests_info=d.get("web_tests_info", {}),
      completed_tests=d.get("completed_tests", []),
      done=d.get("done", False),
      canceled=d.get("canceled", False),
      progress=d.get("progress", ""),
      initiator=d.get("initiator", ""),
      ports_scanned=d.get("ports_scanned", 0),
      nr_open_ports=d.get("nr_open_ports", 0),
      exceptions=d.get("exceptions"),
      web_tested=d.get("web_tested", False),
      port_protocols=d.get("port_protocols"),
      port_banners=d.get("port_banners"),
      catch_all_withheld=d.get("catch_all_withheld"),
      cves_not_applicable=d.get("cves_not_applicable"),
      scan_metrics=d.get("scan_metrics"),
      correlation_findings=d.get("correlation_findings"),
    )


@dataclass(frozen=True)
class NodeReport:
  """
  Per-node aggregate stored in R1FS (one CID per node per pass).

  Produced by merging multiple ThreadReports on each worker node at close time.
  No single thread identity: `local_worker_ids` lists every merged thread, so a
  finding's `_source_worker_id` can be traced to this report.
  """
  job_id: str
  target: str
  initiator: str
  start_port: int
  end_port: int
  open_ports: list                  # [int] — merged from all threads
  service_info: dict                # merged across threads
  web_tests_info: dict              # merged across threads
  completed_tests: list             # [str] — union of all threads
  ports_scanned: int = 0
  nr_open_ports: int = 0
  exceptions: list = None           # [int]
  web_tested: bool = False
  port_protocols: dict = None
  port_banners: dict = None
  catch_all_withheld: dict = None
  cves_not_applicable: dict = None
  scan_metrics: dict = None         # ScanMetrics.to_dict() — aggregated across threads
  correlation_findings: list = None
  local_worker_ids: list = None     # [str] — every thread merged into this report

  def to_dict(self) -> dict:
    return _strip_none(asdict(self))

  @classmethod
  def from_dict(cls, d: dict) -> NodeReport:
    return cls(
      job_id=d.get("job_id", ""),
      target=d.get("target", ""),
      initiator=d.get("initiator", ""),
      start_port=d.get("start_port", 0),
      end_port=d.get("end_port", 0),
      open_ports=d.get("open_ports", []),
      service_info=d.get("service_info", {}),
      web_tests_info=d.get("web_tests_info", {}),
      completed_tests=d.get("completed_tests", []),
      ports_scanned=d.get("ports_scanned", 0),
      nr_open_ports=d.get("nr_open_ports", 0),
      exceptions=d.get("exceptions"),
      web_tested=d.get("web_tested", False),
      port_protocols=d.get("port_protocols"),
      port_banners=d.get("port_banners"),
      catch_all_withheld=d.get("catch_all_withheld"),
      cves_not_applicable=d.get("cves_not_applicable"),
      scan_metrics=d.get("scan_metrics"),
      correlation_findings=d.get("correlation_findings"),
      local_worker_ids=d.get("local_worker_ids"),
    )


@dataclass(frozen=True)
class AggregatedScanData:
  """
  Network-wide scan data aggregated across all nodes for a single pass.

  Produced by _get_aggregated_report on the launcher, merging multiple NodeReports.
  No node/thread identity — just the combined scan results.
  Stored in R1FS as a separate CID, referenced by PassReport.aggregated_report_cid.
  """
  open_ports: list                  # [int] — sorted unique across all nodes
  service_info: dict                # merged across all nodes
  web_tests_info: dict              # merged across all nodes
  completed_tests: list             # [str] — union across all nodes
  ports_scanned: int = 0
  nr_open_ports: int = 0
  port_protocols: dict = None
  port_banners: dict = None
  catch_all_withheld: dict = None
  cves_not_applicable: dict = None
  scan_metrics: dict = None         # ScanMetrics.to_dict() — aggregated across all nodes
  correlation_findings: list = None
  # `services/finalization.py` round-trips the aggregated report through this
  # model before writing it to R1FS, so a field missing here is a field deleted
  # from the archive. These three were absent, which silently dropped the entire
  # authenticated half of a scan plus the context saying what was scanned and
  # how. The flat findings survive because they are extracted before the
  # round-trip, so nothing visibly broke — what was lost is the structured
  # evidence at its source shape, which is what a reader goes to the aggregate
  # for. `_strip_none` keeps them out of the output when unset, so an aggregate
  # with no graybox stage is unchanged.
  graybox_results: dict = None
  target: str = None
  scan_type: str = None
  # RM-094: the port-discovery scan mode this pass ran (connect | syn). Same
  # round-trip caveat as the fields above — undeclared here means dropped from
  # the archive. Refuse-at-launch means it equals the requested mode, so it is
  # the effective mode of the pass.
  scan_mode: str = None
  # Graybox safety-gate abort state, merged across workers by
  # `GrayboxLocalWorker.get_worker_specific_result_fields`. None (stripped)
  # on a network scan or a clean graybox run; the same round-trip caveat as
  # above applies, which is why they are carried here.
  aborted: bool = None
  abort_reason: str = None
  abort_phase: str = None
  abort_reason_class: str = None
  # RM-164: roe_strict transport refusals (count, distinct reasons), merged by TRANSPORT_RESULT_FIELDS; None
  # (stripped) on a pass with none.
  transport_refused: int = None
  transport_refused_reasons: list = None
  # RM-164: the roe_strict rate cap, {"per_target", "node_share"} connects per second; None (stripped) when lax.
  transport_rate_cap: dict = None
  # RM-279: the per-worker detected_app records and the job record derived from them in
  # `_get_aggregated_report`. Same round-trip caveat: undeclared here means dropped.
  detected_apps: list = None
  detected_app: dict = None
  # RM-165: a CIDR job's results by host (open ports, protocols, banners, a failed host's error class).
  hosts: dict = None
  # RM-167: the credentialed host audit by host (facts, executed-command log, status). Same round-trip caveat.
  host_audit: dict = None

  def to_dict(self) -> dict:
    return _strip_none(asdict(self))

  @classmethod
  def from_dict(cls, d: dict) -> AggregatedScanData:
    return cls(
      open_ports=d.get("open_ports", []),
      service_info=d.get("service_info", {}),
      web_tests_info=d.get("web_tests_info", {}),
      completed_tests=d.get("completed_tests", []),
      ports_scanned=d.get("ports_scanned", 0),
      nr_open_ports=d.get("nr_open_ports", 0),
      port_protocols=d.get("port_protocols"),
      port_banners=d.get("port_banners"),
      catch_all_withheld=d.get("catch_all_withheld"),
      cves_not_applicable=d.get("cves_not_applicable"),
      scan_metrics=d.get("scan_metrics"),
      correlation_findings=d.get("correlation_findings"),
      graybox_results=d.get("graybox_results"),
      target=d.get("target"),
      scan_type=d.get("scan_type"),
      scan_mode=d.get("scan_mode"),
      aborted=d.get("aborted") or None,
      abort_reason=d.get("abort_reason") or None,
      abort_phase=d.get("abort_phase") or None,
      abort_reason_class=d.get("abort_reason_class") or None,
      transport_refused=d.get("transport_refused") or None,
      transport_refused_reasons=d.get("transport_refused_reasons") or None,
      transport_rate_cap=d.get("transport_rate_cap") or None,
      detected_apps=d.get("detected_apps") or None,
      detected_app=d.get("detected_app") or None,
      hosts=d.get("hosts") or None,
      host_audit=d.get("host_audit") or None,
    )
