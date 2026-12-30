"""
R1FS persistent models — job config, pass reports, and job archive.

  JobConfig        — immutable config written once at launch
  WorkerReportMeta — per-worker summary inside PassReport
  PassReport       — consolidated pass report (one CID per pass)
  UiAggregate      — pre-computed aggregate for frontend
  JobArchive       — complete job archive (the one CID)
"""

from __future__ import annotations

from dataclasses import dataclass, asdict, field

from extensions.business.cybersec.red_mesh.models.shared import _strip_none
from extensions.business.cybersec.red_mesh.models.finding_schema import read_archived_findings
from ..tenancy.execution import (
  ExecutionBinding, binding_from_record, binding_value, copy_bound_config, checked_archive_config,
)
from extensions.business.cybersec.red_mesh.constants import (
  DISTRIBUTION_SLICE, PORT_ORDER_SEQUENTIAL, RUN_MODE_SINGLEPASS, JOB_ARCHIVE_VERSION,
  TIMEOUT_PROFILE_STANDARD, normalize_timeout_profile,
)


def _auth_mode(value):
  """RM-273 Phase 3: `auth_mode` reads `required` or `none` only; anything else fails the read."""
  if value not in ("required", "none"):
    raise ValueError(f"unknown auth_mode: {value!r}")
  return value


def _safety_profile(value):
  """RM-164: `safety_profile` reads absent or `roe_strict` only; a profile this node does not know fails the read."""
  if value not in (None, "roe_strict"):
    raise ValueError(f"unknown safety_profile: {value!r}")
  return value


@dataclass(frozen=True)
class JobConfig:
  """
  Static job configuration stored in R1FS.

  Written once at launch, never modified. Referenced by job_config_cid.
  """
  target: str
  start_port: int
  end_port: int
  exceptions: list                  # [int]
  distribution_strategy: str        # SLICE | MIRROR
  port_order: str                   # SHUFFLE | SEQUENTIAL
  nr_local_workers: int
  enabled_features: list            # [str]
  excluded_features: list           # [str]
  run_mode: str                     # SINGLEPASS | CONTINUOUS_MONITORING
  timeout_profile: str = TIMEOUT_PROFILE_STANDARD  # STANDARD | THOROUGH (network scans)
  scan_min_delay: float = 0
  scan_max_delay: float = 0
  scan_mode: str = "connect"        # connect (full handshake) | syn (half-open)
  ics_safe_mode: bool = False
  redact_credentials: bool = True
  scanner_identity: str = ""
  scanner_user_agent: str = ""
  task_name: str = ""
  task_description: str = ""
  monitor_interval: int = 0
  selected_peers: list = None       # [str] or None
  # ── geographic vantage-point comparison mode ──
  comparison_mode: bool = False     # tiered mirror+slice; per-country comparison
  comparison_ports: list = None     # [int] ports mirrored to every node (comparison tier)
  created_by_name: str = ""
  created_by_id: str = ""
  authorized: bool = False
  target_confirmation: str = ""
  scope_id: str = ""
  authorization_ref: str = ""
  engagement_metadata: dict = None
  target_allowlist: list = None
  safety_policy: dict = None
  # ── Phase 3 PR-3.3: typed engagement context ──
  # The three legacy fields above (scope_id, authorization_ref,
  # engagement_metadata) remain for backward-compat with existing
  # archives in R1FS. New launches populate the typed fields below.
  # Both shapes serialize alongside each other; consumers prefer the
  # typed shape when present.
  engagement: dict = None        # EngagementContext.to_dict() output
  authorization: dict = None     # AuthorizationRef.to_dict() output
  # ── graybox fields ──
  scan_type: str = "network"          # "network" | "webapp"
  target_url: str = ""                # required when scan_type == "webapp"
  secret_ref: str = ""                # reference to separately persisted graybox secrets
  has_regular_credentials: bool = False
  has_admin_credentials: bool = False
  admin_context_status: str = ""      # "provided" | "absent" for webapp graybox probes
  has_weak_candidates: bool = False
  # OWASP API Top 10 (Subphase 1.5 commit #8) — non-secret capability flags.
  # Raw bearer_token / api_key / bearer_refresh_token values are blanked
  # before persistence by `_blank_graybox_secret_fields` and instead live
  # in the R1FS secret payload (resolved at worker startup via
  # `resolve_job_config_secrets`).
  has_bearer_token: bool = False
  has_api_key: bool = False
  has_bearer_refresh_token: bool = False
  has_regular_bearer_token: bool = False
  has_regular_api_key: bool = False
  has_regular_bearer_refresh_token: bool = False
  has_gateway_api_key: bool = False
  has_gateway_bearer_token: bool = False
  has_gateway_bearer_refresh_token: bool = False
  secret_store_key_id: str = ""
  secret_store_key_version: str = ""
  secret_store_key_source: str = ""
  secret_store_unsafe_fallback: bool = False
  official_username: str = ""
  official_password: str = ""
  regular_username: str = ""
  regular_password: str = ""
  bearer_token: str = ""              # blanked before persistence; runtime-only
  api_key: str = ""                   # blanked before persistence; runtime-only
  bearer_refresh_token: str = ""      # blanked before persistence; runtime-only
  regular_bearer_token: str = ""      # blanked before persistence; runtime-only
  regular_api_key: str = ""           # blanked before persistence; runtime-only
  regular_bearer_refresh_token: str = ""  # blanked before persistence; runtime-only
  gateway_api_key: str = ""           # blanked before persistence; runtime-only
  gateway_bearer_token: str = ""      # blanked before persistence; runtime-only
  gateway_bearer_refresh_token: str = ""  # blanked before persistence; runtime-only
  weak_candidates: list = None        # legacy inline payload; new launches use secret_ref
  max_weak_attempts: int = 5
  app_routes: list = None             # user-supplied known routes
  verify_tls: bool = True             # TLS cert verification
  target_config: dict = None          # GrayboxTargetConfig.to_dict()
  allow_stateful_probes: bool = False # gate for A06 workflow probes
  graybox_assignment_strategy: str = "MIRROR"
  # RM-273 Phase 3: `required` (default; an old config without the field) or `none` (never log in).
  auth_mode: str = "required"
  # RM-164: a launch parameter; `roe_strict` is the whole RoE profile (absent = none).
  safety_profile: str = None
  assigned_scenario_ids: list = None
  assigned_request_budget: int = 0
  budget_scope: str = ""
  assignment_revision: int = 0
  assignment_hash: str = ""
  stateful_policy: str = ""
  blockchain_attestation_enabled: bool = False
  start_attestation_required: bool = False
  end_attestation_required: bool = False
  # The release that produced the job: {"backend": <version>} of the launching node, plus the
  # console and report_pipeline versions the console reported at launch (each omitted when not
  # sent), so the report and exports name the scanner release.
  redmesh_release: dict = None
  # The signed engagement the job ran under (RM-095): its id and hash. `engagement` and
  # `authorization` above are its snapshot (RM-128: the rules of engagement are gone).
  # RM-107: the SHA-256 of the tenant contract the engagement extends (the signed basis).
  engagement_id: str = None
  engagement_hash: str = None
  contract_sha256: str = None
  # RM-251: the scope the engagement authorized at launch (`"all"` or ranges / catalogue ids). Named for the
  # engagement: an archive from before RM-128 may carry its own `authorized_ports` string, which is not this.
  engagement_authorized_ports: str | list = None
  engagement_authorized_tests: str | list = None
  # RM-281: the targeted asset's `credential_attempts` at launch; None before the key existed.
  # RM-164: under `roe_strict` the launcher writes the effective value (`auth_only`) here.
  engagement_credential_attempts: str = None
  # RM-281 Phase 2: the targeted asset's `allow_unauthenticated` at launch; False before the key existed.
  engagement_allow_unauthenticated: bool = False
  # RM-165: the engagement's exclusions and declared source IPs at launch, and the bound target's pin, vhosts
  # and (a CIDR asset) expanded hosts after exclusions; each None when absent. `validate_effective_config`
  # refuses a target field that differs from the binding.
  engagement_exclusions: dict = None
  engagement_declared_source_ips: list = None
  target_pin_ip: str = None
  target_vhosts: list = None
  target_hosts: list = None
  # RM-165 stop-all: the engagement's `stop_all_generation` at launch; None (absent) when it was 0.
  engagement_stop_generation: int = None
  # RM-382: `internal_authority` when the tenant tests on an internal authority record; None reads as a contract.
  engagement_authority_basis: str = None
  execution_binding: ExecutionBinding | None = None

  def __post_init__(self):
    object.__setattr__(self, "execution_binding", binding_value(self.execution_binding))

  def to_dict(self) -> dict:
    payload = asdict(self)
    if self.execution_binding is not None:
      payload["execution_binding"] = self.execution_binding.to_dict()
    return _strip_none(payload)

  @classmethod
  def from_dict(cls, d: dict) -> JobConfig:
    return cls(
      execution_binding=binding_from_record(d),
      target=d["target"],
      start_port=d["start_port"],
      end_port=d["end_port"],
      exceptions=d.get("exceptions", []),
      distribution_strategy=d.get("distribution_strategy", DISTRIBUTION_SLICE),
      port_order=d.get("port_order", PORT_ORDER_SEQUENTIAL),
      nr_local_workers=d.get("nr_local_workers", 2),
      enabled_features=d.get("enabled_features", []),
      excluded_features=d.get("excluded_features", []),
      run_mode=d.get("run_mode", RUN_MODE_SINGLEPASS),
      timeout_profile=normalize_timeout_profile(d.get("timeout_profile")),
      scan_min_delay=d.get("scan_min_delay", 0),
      scan_max_delay=d.get("scan_max_delay", 0),
      scan_mode=d.get("scan_mode", "connect"),
      ics_safe_mode=d.get("ics_safe_mode", False),
      redact_credentials=d.get("redact_credentials", True),
      scanner_identity=d.get("scanner_identity", ""),
      scanner_user_agent=d.get("scanner_user_agent", ""),
      task_name=d.get("task_name", ""),
      task_description=d.get("task_description", ""),
      monitor_interval=d.get("monitor_interval", 0),
      selected_peers=d.get("selected_peers"),
      comparison_mode=d.get("comparison_mode", False),
      comparison_ports=d.get("comparison_ports"),
      created_by_name=d.get("created_by_name", ""),
      created_by_id=d.get("created_by_id", ""),
      authorized=d.get("authorized", False),
      target_confirmation=d.get("target_confirmation", ""),
      scope_id=d.get("scope_id", ""),
      authorization_ref=d.get("authorization_ref", ""),
      engagement_metadata=d.get("engagement_metadata"),
      target_allowlist=d.get("target_allowlist"),
      safety_policy=d.get("safety_policy"),
      scan_type=d.get("scan_type", "network"),
      target_url=d.get("target_url", ""),
      secret_ref=d.get("secret_ref", ""),
      has_regular_credentials=d.get("has_regular_credentials", False),
      has_admin_credentials=d.get("has_admin_credentials", False),
      admin_context_status=d.get("admin_context_status", ""),
      has_weak_candidates=d.get("has_weak_candidates", False),
      has_bearer_token=d.get("has_bearer_token", False),
      has_api_key=d.get("has_api_key", False),
      has_bearer_refresh_token=d.get("has_bearer_refresh_token", False),
      has_regular_bearer_token=d.get("has_regular_bearer_token", False),
      has_regular_api_key=d.get("has_regular_api_key", False),
      has_regular_bearer_refresh_token=d.get("has_regular_bearer_refresh_token", False),
      has_gateway_api_key=d.get("has_gateway_api_key", False),
      has_gateway_bearer_token=d.get("has_gateway_bearer_token", False),
      has_gateway_bearer_refresh_token=d.get("has_gateway_bearer_refresh_token", False),
      secret_store_key_id=d.get("secret_store_key_id", ""),
      secret_store_key_version=d.get("secret_store_key_version", ""),
      secret_store_key_source=d.get("secret_store_key_source", ""),
      secret_store_unsafe_fallback=d.get("secret_store_unsafe_fallback", False),
      official_username=d.get("official_username", ""),
      official_password=d.get("official_password", ""),
      regular_username=d.get("regular_username", ""),
      regular_password=d.get("regular_password", ""),
      bearer_token=d.get("bearer_token", ""),
      api_key=d.get("api_key", ""),
      bearer_refresh_token=d.get("bearer_refresh_token", ""),
      regular_bearer_token=d.get("regular_bearer_token", ""),
      regular_api_key=d.get("regular_api_key", ""),
      regular_bearer_refresh_token=d.get("regular_bearer_refresh_token", ""),
      gateway_api_key=d.get("gateway_api_key", ""),
      gateway_bearer_token=d.get("gateway_bearer_token", ""),
      gateway_bearer_refresh_token=d.get("gateway_bearer_refresh_token", ""),
      weak_candidates=d.get("weak_candidates"),
      max_weak_attempts=d.get("max_weak_attempts", 5),
      app_routes=d.get("app_routes"),
      verify_tls=d.get("verify_tls", True),
      target_config=d.get("target_config"),
      allow_stateful_probes=d.get("allow_stateful_probes", False),
      graybox_assignment_strategy=d.get("graybox_assignment_strategy", "MIRROR"),
      auth_mode=_auth_mode(d.get("auth_mode", "required")),
      safety_profile=_safety_profile(d.get("safety_profile")),
      assigned_scenario_ids=d.get("assigned_scenario_ids"),
      assigned_request_budget=d.get("assigned_request_budget", 0),
      budget_scope=d.get("budget_scope", ""),
      assignment_revision=d.get("assignment_revision", 0),
      assignment_hash=d.get("assignment_hash", ""),
      stateful_policy=d.get("stateful_policy", ""),
      blockchain_attestation_enabled=d.get("blockchain_attestation_enabled", False),
      start_attestation_required=d.get("start_attestation_required", False),
      end_attestation_required=d.get("end_attestation_required", False),
      engagement=d.get("engagement"),
      authorization=d.get("authorization"),
      redmesh_release=d.get("redmesh_release"),
      engagement_id=d.get("engagement_id"),
      engagement_hash=d.get("engagement_hash"),
      contract_sha256=d.get("contract_sha256"),
      engagement_authorized_ports=d.get("engagement_authorized_ports"),
      engagement_authorized_tests=d.get("engagement_authorized_tests"),
      engagement_credential_attempts=d.get("engagement_credential_attempts"),
      engagement_allow_unauthenticated=d.get("engagement_allow_unauthenticated") is True,   # only a real true widens a scan
      engagement_exclusions=d.get("engagement_exclusions"),
      engagement_declared_source_ips=d.get("engagement_declared_source_ips"),
      target_pin_ip=d.get("target_pin_ip"),
      target_vhosts=d.get("target_vhosts"),
      target_hosts=d.get("target_hosts"),
      engagement_stop_generation=d.get("engagement_stop_generation"),
      engagement_authority_basis=d.get("engagement_authority_basis"),
    )

  # -- Phase 3 PR-3.3: convenience accessors for the typed shape --

  def get_engagement(self):
    """Return EngagementContext from the typed `engagement` field, or None.

    RM-108 phase 5: the pre-PR-3.3 free-form `engagement_metadata` fallback is gone; storage
    holds no archive that needs it.
    """
    from .engagement import EngagementContext
    return EngagementContext.from_dict(self.engagement) if self.engagement else None

  def get_authorization(self):
    """Return AuthorizationRef from the typed `authorization` field, or None.

    RM-108 phase 5: the pre-PR-3.3 bare `authorization_ref` CID-string fallback is gone; storage
    holds no archive that needs it.
    """
    from .engagement import AuthorizationRef
    return AuthorizationRef.from_dict(self.authorization) if self.authorization else None

  def get_kickoff_questionnaire(self):
    """Return a KickoffQuestionnaire bundling engagement/authorization
    or None when neither field carries data."""
    from .engagement import KickoffQuestionnaire
    eng = self.get_engagement()
    auth = self.get_authorization()
    if all(x is None or (hasattr(x, 'is_empty') and x.is_empty()) for x in (eng, auth)):
      return None
    return KickoffQuestionnaire(engagement=eng, authorization=auth)


@dataclass(frozen=True)
class WorkerReportMeta:
  """
  Per-worker summary inside a PassReport.

  Lightweight metadata for attribution. The full raw report
  is available via report_cid (Layer 3).
  """
  report_cid: str                   # nested CID -> WorkerReport in R1FS
  start_port: int
  end_port: int
  ports_scanned: int = 0
  open_ports: list = None           # [int]
  nr_findings: int = 0
  node_ip: str = ""                 # worker node's IP address
  country: str = ""                 # worker node's ISO-2 country (from location_data); "" when unknown
  finding_counts: dict = None       # compact raw record counts by severity
  finding_signatures: list = None   # unique raw finding-type signatures
  response_evidence: dict = None    # per-vantage target response fingerprint (comparison mode)

  def to_dict(self) -> dict:
    d = asdict(self)
    if d["open_ports"] is None:
      d["open_ports"] = []
    return _strip_none(d)

  @classmethod
  def from_dict(cls, d: dict) -> WorkerReportMeta:
    return cls(
      report_cid=d["report_cid"],
      start_port=d["start_port"],
      end_port=d["end_port"],
      ports_scanned=d.get("ports_scanned", 0),
      open_ports=d.get("open_ports", []),
      nr_findings=d.get("nr_findings", 0),
      node_ip=d.get("node_ip", ""),
      country=d.get("country", ""),
      finding_counts=d.get("finding_counts"),
      finding_signatures=d.get("finding_signatures"),
      response_evidence=d.get("response_evidence"),
    )


@dataclass(frozen=True)
class PassReport:
  """
  Consolidated pass report stored in R1FS (one CID per pass).

  Contains aggregated scan data from all workers, risk assessment,
  LLM analysis (inline), and per-worker attribution with nested CIDs.
  """
  pass_nr: int
  date_started: float
  date_completed: float
  duration: float

  # Aggregated scan data — stored as separate CID, not inline
  aggregated_report_cid: str        # CID -> AggregatedScanData in R1FS

  # Per-worker attribution
  worker_reports: dict              # { addr: WorkerReportMeta.to_dict() }

  # Risk
  risk_score: float = 0
  risk_breakdown: dict = None       # RiskBreakdown.to_dict()

  # LLM (inline text)
  llm_analysis: str = None          # markdown — legacy
  quick_summary: str = None         # 2-4 sentences
  llm_failed: bool = None           # True if LLM API was unavailable — absent on success (_strip_none)
  llm_failure_reason: str = None    # RM-221: why (execution_authority_denied, provider_error, ...); only with llm_failed

  # Phase 4 PR-4.1 structured LLM payload — LlmReportSections.to_dict()
  # output. Consumed by the Phase 6/7 PDF Executive Summary, Exploitation
  # attack-chain narratives, Coverage gaps, and Conclusion. Absent (None)
  # when the LLM Agent isn't enabled or when generate_exec_summary
  # produced a fallback skeleton on a validation failure.
  llm_report_sections: dict = None

  # Flat findings (enriched dicts extracted from service_info/web_tests_info/correlation_findings)
  findings: list = None             # [ { severity, confidence, port, protocol, probe, category, evidence, ... } ]

  # Scan metrics (pass-level aggregate across all nodes)
  scan_metrics: dict = None         # ScanMetrics.to_dict()

  # Per-node scan metrics (node_address -> ScanMetrics.to_dict())
  worker_scan_metrics: dict = None

  # Attestation
  redmesh_test_attestation: dict = None

  # Graybox abort state for this pass (from the aggregated report). Absent
  # (None, stripped) unless a worker raised GrayboxAbort. When it is set and
  # no probe was attempted, the job is FAILED with failure_class
  # "scan_aborted"; otherwise the pass is complete but partial.
  aborted: bool = None
  abort_reason: str = None
  abort_phase: str = None
  abort_reason_class: str = None

  def to_dict(self) -> dict:
    return _strip_none(asdict(self))

  @classmethod
  def from_dict(cls, d: dict) -> PassReport:
    return cls(
      pass_nr=d["pass_nr"],
      date_started=d["date_started"],
      date_completed=d["date_completed"],
      duration=d.get("duration", 0),
      aggregated_report_cid=d["aggregated_report_cid"],
      worker_reports=d.get("worker_reports", {}),
      risk_score=d.get("risk_score", 0),
      risk_breakdown=d.get("risk_breakdown"),
      llm_analysis=d.get("llm_analysis"),
      quick_summary=d.get("quick_summary"),
      llm_failed=d.get("llm_failed"),
      llm_failure_reason=d.get("llm_failure_reason"),
      llm_report_sections=d.get("llm_report_sections"),
      findings=read_archived_findings(d.get("findings")),
      scan_metrics=d.get("scan_metrics"),
      worker_scan_metrics=d.get("worker_scan_metrics"),
      redmesh_test_attestation=d.get("redmesh_test_attestation"),
      aborted=d.get("aborted") or None,
      abort_reason=d.get("abort_reason") or None,
      abort_phase=d.get("abort_phase") or None,
      abort_reason_class=d.get("abort_reason_class") or None,
    )


@dataclass(frozen=True)
class UiAggregate:
  """
  Pre-computed aggregate view for the frontend.

  Embedded inside JobArchive so the detail page renders
  without client-side recomputation.
  """
  total_open_ports: list            # sorted unique [int]
  total_services: int
  total_findings: int
  latest_risk_score: float = None     # None while scan is in progress
  latest_risk_breakdown: dict = None  # RiskBreakdown.to_dict()
  latest_quick_summary: str = None
  findings_count: dict = None       # { CRITICAL: int, HIGH: int, MEDIUM: int, LOW: int, INFO: int }
  top_findings: list = None         # top 10 CRITICAL+HIGH findings for dashboard display
  finding_timeline: dict = None     # { finding_id: { first_seen, last_seen, pass_count } }
  worker_activity: list = None      # [ { id, start_port, end_port, open_ports, country } ]
  country_breakdown: list = None    # [ { code, count } ] origin countries the pass ran from
  node_comparison: list = None      # per-node vantage-point comparison (comparison_mode only); see report.py
  unconfirmed_version_matches: int = 0  # RM-200: tentative CVE findings, outside total_findings and findings_count
  # ── graybox-aware ──
  scan_type: str = "network"
  total_routes_discovered: int = 0          # webapp: discovered routes
  total_forms_discovered: int = 0           # webapp: discovered forms
  total_scenarios: int = 0                  # webapp: probe scenarios run
  total_scenarios_vulnerable: int = 0       # webapp: vulnerable count
  graybox_coverage_note: str = ""           # webapp: discovery coverage (regular-only scan states what it could not reach)
  graybox_admin_context: str = ""           # webapp: "provided" or "absent"
  graybox_primary_principal: str = ""       # webapp: "official" or "regular", the principal the scan ran as
  graybox_auth_mode: str = "required"       # webapp: "required" or "none" (anonymous); old archives read "required"
  graybox_auth_outcome: str = "authenticated"  # webapp: "authenticated" or "anonymous_by_policy"
  graybox_detected_app: dict = None         # webapp: {product, version, framework, evidence}; old archives read None

  def to_dict(self) -> dict:
    return _strip_none(asdict(self))

  @classmethod
  def from_dict(cls, d: dict) -> UiAggregate:
    return cls(
      total_open_ports=d.get("total_open_ports", []),
      total_services=d.get("total_services", 0),
      total_findings=d.get("total_findings", 0),
      latest_risk_score=d.get("latest_risk_score", 0),
      latest_risk_breakdown=d.get("latest_risk_breakdown"),
      latest_quick_summary=d.get("latest_quick_summary"),
      findings_count=d.get("findings_count"),
      top_findings=d.get("top_findings"),
      finding_timeline=d.get("finding_timeline"),
      worker_activity=d.get("worker_activity"),
      country_breakdown=d.get("country_breakdown"),
      node_comparison=d.get("node_comparison"),
      unconfirmed_version_matches=d.get("unconfirmed_version_matches", 0),
      scan_type=d.get("scan_type", "network"),
      total_routes_discovered=d.get("total_routes_discovered", 0),
      total_forms_discovered=d.get("total_forms_discovered", 0),
      total_scenarios=d.get("total_scenarios", 0),
      total_scenarios_vulnerable=d.get("total_scenarios_vulnerable", 0),
      graybox_coverage_note=d.get("graybox_coverage_note", ""),
      graybox_admin_context=d.get("graybox_admin_context", ""),
      graybox_primary_principal=d.get("graybox_primary_principal", ""),
      graybox_auth_mode=d.get("graybox_auth_mode", "required"),
      graybox_auth_outcome=d.get("graybox_auth_outcome", "authenticated"),
      graybox_detected_app=d.get("graybox_detected_app"),
    )


def _read_archived_pass(pass_dict):
  """Gate an archived pass's findings without reshaping the pass (RM-062)."""
  if not isinstance(pass_dict, dict) or "findings" not in pass_dict:
    return pass_dict
  return {**pass_dict, "findings": read_archived_findings(pass_dict["findings"])}


@dataclass(frozen=True)
class JobArchive:
  """
  Complete job archive stored in R1FS.

  Written once when job reaches FINALIZED or STOPPED.
  The CStore stub holds only job_cid pointing here.
  One fetch gives the frontend everything it needs.
  """
  job_id: str
  job_config: dict                  # JobConfig.to_dict()
  timeline: list                    # [ TimelineEvent.to_dict() ]
  passes: list                      # [ PassReport.to_dict() ]
  ui_aggregate: dict                # UiAggregate.to_dict()
  duration: float
  date_created: float
  date_completed: float
  archive_version: int = JOB_ARCHIVE_VERSION
  start_attestation: dict = None
  failure_class: str = ""
  failure_message: str = ""
  attestation_status: str = None    # RM-221: submitted | failed | submitting; absent without an end attestation
  attestation_failure_reason: str = None
  soc_event_status: dict = None
  detection_correlation: dict = None
  stix_export: dict = None
  opencti_export: dict = None
  taxii_export: dict = None
  # RM-269 K: {reason, actor, at, progress} of a STOPPED job, recorded at the real stop site; absent otherwise.
  stop_info: dict = None
  _execution_binding: ExecutionBinding | None = field(init=False, repr=False)

  def __post_init__(self):
    object.__setattr__(self, "job_config", copy_bound_config(self.job_config))
    object.__setattr__(self, "_execution_binding", binding_from_record(self.job_config)
                       if isinstance(self.job_config, dict) else None)

  def to_dict(self) -> dict:
    payload = asdict(self)
    payload.pop("_execution_binding")
    payload["job_config"] = checked_archive_config(self.job_config, self._execution_binding)
    return _strip_none(payload)

  @classmethod
  def from_dict(cls, d: dict) -> JobArchive:
    archive_version = d.get("archive_version", JOB_ARCHIVE_VERSION)
    if archive_version != JOB_ARCHIVE_VERSION:
      raise ValueError(
        f"Unsupported archive_version {archive_version}; expected {JOB_ARCHIVE_VERSION}"
      )
    return cls(
      archive_version=archive_version,
      job_id=d["job_id"],
      job_config=d.get("job_config", {}),
      timeline=d.get("timeline", []),
      passes=[_read_archived_pass(p) for p in d.get("passes", [])],
      ui_aggregate=d.get("ui_aggregate", {}),
      duration=d.get("duration", 0),
      date_created=d.get("date_created", 0),
      date_completed=d.get("date_completed", 0),
      start_attestation=d.get("start_attestation"),
      failure_class=d.get("failure_class", ""),
      failure_message=d.get("failure_message", ""),
      attestation_status=d.get("attestation_status"),
      attestation_failure_reason=d.get("attestation_failure_reason"),
      soc_event_status=d.get("soc_event_status"),
      detection_correlation=d.get("detection_correlation"),
      stix_export=d.get("stix_export"),
      opencti_export=d.get("opencti_export"),
      taxii_export=d.get("taxii_export"),
      stop_info=d.get("stop_info"),
    )
