"""
Graybox (authenticated webapp) scan worker.

Inherits from BaseLocalWorker (Phase 0) and orchestrates:
Preflight → Authentication → Route Discovery → Probes → Weak Auth → Cleanup.
"""

import hashlib
import importlib
from urllib.parse import urlparse

import requests

from ..tenancy.engagements import ROE_STRICT, effective_credential_attempts
from ..worker.base import ABORT_RESULT_FIELDS, TRANSPORT_RESULT_FIELDS, BaseLocalWorker, first_non_empty_str as _first_non_empty_str
from ..constants import GRAYBOX_ANON_CUT_PATHS_KEPT, GRAYBOX_PROBE_REGISTRY
from .findings import (
  FindingRedactionContext,
  GrayboxEvidenceArtifact,
  GrayboxFinding,
  evidence_blob,
  evidence_content_sha256,
)
from .evidence_mask import MASKING_FAILED
from ..data_minimisation import minimise_finding
from ..worker.web.app_detection import detection_result
from ..worker.web import app_detection_rules as rules
from . import anonymous_runner, app_detection
from .auth import AuthManager
from .discovery import DiscoveryModule
from .budget import RequestRefused
from .http_client import GrayboxHttpClient
from .safety import GrayboxAbort, SafetyControls
from .rollback import RollbackJournalRepository
from .scenario_runtime import GrayboxWorkerAssignment
from .models import (
  DiscoveryResult,
  GrayboxCredential,
  GrayboxCredentialSet,
  GrayboxProbeContext,
  GrayboxProbeDefinition,
  GrayboxProbeRunResult,
  GrayboxTargetConfig,
)

# The evidence add is synchronous on the scan thread: past this many blobs a
# worker's findings keep their content hash only.
MAX_EVIDENCE_BLOBS_PER_WORKER = 200

# Weak auth uses a direct import (not the registry) because it is a
# distinct pipeline phase, not a generic probe.
from .probes.business_logic import BusinessLogicProbes
from .probes.misconfig import MisconfigProbes


PROBE_LEVEL_SKIP_OWASP = {
  "_graybox_business_logic": "A04:2021",
}


# GrayboxAbort lives in graybox.safety (the HTTP gate raises it); re-exported here.


def _container_rule(func):
  """Mark an aggregation rule that merges list or dict values itself (read by `_get_aggregated_report`)."""
  func.merges_containers = True
  return func


@_container_rule
def _sum_per_key(values):
  """Aggregation helper: sum each numeric key of the dicts in values."""
  total = {}
  for value in values:
    if not isinstance(value, dict):
      raise TypeError("cannot sum a value that is not a dict")  # a non-number count fails on the addition
    for key, count in value.items():
      total[key] = total.get(key, 0) + count
  return total


@_container_rule
def _concatenate(values):
  """Aggregation helper: join the lists in values, keeping repeated entries."""
  if not all(isinstance(value, list) for value in values):
    raise TypeError("cannot concatenate a value that is not a list")
  return [item for value in values for item in value]


class GrayboxLocalWorker(BaseLocalWorker):
  PHASE_PLAN = (
    ("preflight", "_run_preflight_phase"),
    ("authentication", "_run_authentication_phase"),
    ("discovery", "_run_discovery_phase"),
    ("graybox_probes", "_run_probe_phase"),
    ("weak_auth", "_run_weak_auth_phase"),
  )

  """
  Authenticated webapp probe worker.

  Inherits from BaseLocalWorker (Phase 0), which provides:
  - self.owner, self.job_id, self.initiator, self.target
  - self.local_worker_id (format "RM-{prefix}-{uuid[:4]}")
  - self.thread, self.stop_event (set by inherited start())
  - self.metrics (MetricsCollector instance)
  - self.initial_ports (declared, subclass populates)
  - self.state (declared as {}, subclass populates with full key set)
  - start(), stop(), _check_stopped(), P() — all inherited, not redefined

  Uses the two-layer finding architecture:
  - Probes create GrayboxFinding instances (layer 1)
  - Worker stores serialized findings in state["graybox_results"] (layer 2)
  - pentester_api_01.py normalizes them into flat finding dicts via
    _compute_risk_and_findings()
  """

  def __init__(self, owner, job_id, target_url, job_config,
               local_id="1", initiator="", execution_identity=None):
    parsed = urlparse(target_url)

    super().__init__(
      owner=owner,
      job_id=job_id,
      initiator=initiator,
      local_id_prefix=local_id,
      target=parsed.hostname,
    )

    self.target_url = target_url.rstrip("/")
    self.job_config = job_config
    self.auth_mode = getattr(job_config, "auth_mode", "required")
    self.anonymous_results = {}  # per-row raw results of the anonymous runner table (RM-273 3d2 reads them)
    self.app_detector = rules.detect_application  # RM-166's detector; tests inject a fake
    if self.auth_mode not in ("required", "none"):
      raise ValueError(f"unknown auth_mode: {self.auth_mode!r}")
    # RM-164: the profile and the one effective credential rule (the snapshot holds `auth_only` under roe_strict;
    # under `none` the worker derives it).
    self.roe_strict = getattr(job_config, "safety_profile", None) == ROE_STRICT
    self.credential_attempts = effective_credential_attempts(
      getattr(job_config, "safety_profile", None), self.auth_mode,
      getattr(job_config, "engagement_credential_attempts", None))
    self.suppressed_ids = (
      (anonymous_runner.ROE_SUPPRESSED if self.credential_attempts == "auth_only" else frozenset())
      | (anonymous_runner.ROE_STRICT_OFF if self.roe_strict else frozenset()))
    # RM-165: a pinned URL host or engagement exclusions also run under a policy (no `roe_strict`); the URL host
    # stays the Host header and SNI while the socket goes to the pin.
    from ..worker.transport_guard import policy_for
    self.transport_policy = policy_for(
      job_config, parsed.hostname, roe_strict=self.roe_strict,
      user_agent=getattr(job_config, "scanner_user_agent", "") or f"RedMesh (job {job_id})")
    self._execution_identity = execution_identity
    self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
    self._port_key = str(self._port)
    self._evidence_blobs_stored = 0

    self.initial_ports = [self._port]

    self.target_config = GrayboxTargetConfig.from_dict(
      job_config.target_config or {}
    )
    self.assignment = GrayboxWorkerAssignment.from_job_config(job_config)

    # OWASP API Top 10 — Subphase 1.7. Per-scan request budget shared by
    # every probe instance. Default 1000; configurable via
    # `target_config.api_security.max_total_requests`.
    from .budget import RequestBudget
    if self.assignment.is_valid:
      budget_total = self.assignment.assigned_request_budget
    else:
      budget_total = getattr(
        self.target_config.api_security, "max_total_requests", 1000,
      )
    budget_total = max(1, int(budget_total))
    self.request_budget = RequestBudget(
      remaining=budget_total, total=budget_total,
    )
    # Built before the client: the client charges the budget and paces every request.
    self.safety = SafetyControls(
      request_delay=job_config.scan_min_delay or None,
      request_delay_max=job_config.scan_max_delay or None,
      target_is_local=SafetyControls.is_local_target(target_url),
      # The stop_event is created in start(), after this client: pass the method.
      stop_check=self._check_stopped,
    )
    self.http_client = GrayboxHttpClient(
      self.target_url,
      allowlist=getattr(job_config, "target_allowlist", None) or [],
      target_config=self.target_config,
      gateway_api_key=getattr(job_config, "gateway_api_key", "") or "",
      gateway_bearer_token=getattr(job_config, "gateway_bearer_token", "") or "",
      gateway_bearer_refresh_token=getattr(
        job_config, "gateway_bearer_refresh_token", "",
      ) or "",
      # The client charges and paces every request it sends, redirect hops
      # included, so `budget_remaining` is the real request count.
      request_budget=self.request_budget,
      safety=self.safety,
      # RM-273 (D30): the engagement snapshot's flag; absent means private targets are refused.
      allow_private_targets=(
        isinstance(getattr(job_config, "engagement", None), dict)
        and job_config.engagement.get("allow_private_targets") is True),
      execution_binding=getattr(job_config, "execution_binding", None),
      auth_mode=self.auth_mode,
      credential_attempts=self.credential_attempts,
    )

    # Modules (composition)
    self.auth = AuthManager(
      target_url=self.target_url,
      target_config=self.target_config,
      verify_tls=job_config.verify_tls,
      http_client=self.http_client,
    )
    self.discovery = DiscoveryModule(
      target_url=self.target_url,
      auth_manager=self.auth,
      safety=self.safety,
      target_config=self.target_config,
    )

    self.state = {
      "job_id": job_id,
      "initiator": initiator,
      "target": parsed.hostname,
      "scan_type": "webapp",
      "auth_mode": self.auth_mode,  # top level, so a job that aborts before auth still reports its mode
      "target_url": self.target_url,
      "open_ports": [self._port],
      "ports_scanned": [self._port],
      "port_protocols": {self._port_key: parsed.scheme},
      "service_info": {},
      "web_tests_info": {},
      "correlation_findings": [],
      "graybox_results": {},
      "completed_tests": [],
      "done": False,
      "canceled": False,
      # Safety-gate abort state. Populated only when a preflight /
      # authorization / auth / session-refresh gate fails and raises
      # GrayboxAbort. Consumers (UI, archive, LLM analysis) use these
      # to distinguish a safety-aborted scan from a clean completion.
      "aborted": False,
      "abort_reason": "",
      "abort_phase": "",
      # The GrayboxAbort reason class (auth_failed, preflight_error, ...).
      # It used to reach only the metrics; finalization needs it on the
      # report to name a failed job without parsing the reason text.
      "abort_reason_class": "",
      "graybox_assignment": (
        self.assignment.to_dict() if self.assignment.is_valid else {}
      ),
      "rollback_journal": [],
      # RM-279: one detected_app record per worker; the job record is derived at aggregation.
      "detected_apps": [],
    }
    self.rollback_journal = RollbackJournalRepository(
      job_id=job_id,
      worker_id=self.local_worker_id,
      assignment_revision=self.assignment.assignment_revision
      if self.assignment.is_valid else 0,
      records=self.state["rollback_journal"],
    )
    # _phase_open is only touched on the worker thread — no cross-thread
    # reads. Guards the finally clause from double-closing a phase that
    # its owning method already closed explicitly.
    self._phase = ""
    self._phase_open = False
    # Under none the worker reads no credential field of the job config.
    self._credentials = (
      GrayboxCredentialSet(official=GrayboxCredential()) if self.auth_mode == "none"
      else GrayboxCredentialSet.from_job_config(job_config))

  @classmethod
  def get_feature_prefixes(cls):
    """Return feature prefixes for compatibility with capability discovery."""
    return ["_graybox_"]

  @classmethod
  def get_supported_features(cls, categs=False):
    """Return supported graybox features from the explicit probe registry."""
    features = [probe.key for probe in cls._iter_probe_definitions()] + ["_graybox_weak_auth"]
    if categs:
      return {"graybox": features}
    return features

  @staticmethod
  def _iter_probe_definitions():
    return [GrayboxProbeDefinition.from_entry(entry) for entry in GRAYBOX_PROBE_REGISTRY]

  # start(), stop(), _check_stopped(), P() are ALL inherited from
  # BaseLocalWorker. NOT redefined here.

  def get_status(self, for_aggregations=False):
    """Return worker state for aggregation by pentester_api_01.py."""
    status = dict(self.state)
    scenario_stats = self._compute_scenario_stats()
    metrics = self.metrics.build().to_dict()
    metrics.update({
      "scenarios_total": scenario_stats["total"],
      "scenarios_vulnerable": scenario_stats["vulnerable"],
      "scenarios_clean": scenario_stats["not_vulnerable"],
      "scenarios_inconclusive": scenario_stats["inconclusive"],
      "scenarios_error": scenario_stats["error"],
    })
    # OWASP API Top 10 — Subphase 1.7. Per-scan request budget snapshot
    # surfaces in scan_metrics so operators can see whether the scan was
    # budget-bound (and tune target_config.api_security.max_total_requests
    # accordingly).
    if self.request_budget is not None:
      snap = self.request_budget.snapshot()
      metrics["budget_total"] = snap["total"]
      metrics["budget_remaining"] = snap["remaining"]
      metrics["budget_exhausted_count"] = snap["exhausted_count"]
    status["scan_metrics"] = metrics
    status["scenario_stats"] = scenario_stats

    if not for_aggregations:
      status["local_worker_id"] = self.local_worker_id
      status["done"] = self.state["done"]
      status["canceled"] = self.state["canceled"]
      status["progress"] = self._phase or "initializing"

    # aborted / abort_reason / abort_phase are already present in
    # self.state and therefore in status via dict(self.state). They
    # remain available in both running and aggregation-facing
    # snapshots so finalization and live-progress can distinguish
    # safety aborts from clean completion.
    if self.transport_policy is not None:
      status.update(self.transport_policy.report_fields())

    return status

  def execute_job(self):
    """Preflight → Auth → Discover → Probes → Weak Auth → Cleanup → Done.

    Fail-closed: a GrayboxAbort from any phase (raised via _abort when a
    safety/authorization gate fails) bypasses remaining phases. The
    aborted state is recorded so downstream consumers can distinguish
    "scan finished cleanly" from "scan was terminated at a safety gate."
    """
    discovery_result = DiscoveryResult()
    # RM-108 phase 5: admission never yields a job with no execution_binding, so an absent one is
    # not authorized -- it is refused by the guard below like any other unavailable execution.
    execution_authorized = False
    self.metrics.start_scan(1)
    try:
      # Fail closed: a client with another mode would apply the wrong request rules to this job.
      if self.http_client.auth_mode != self.auth_mode:
        self._set_phase("admission")
        self._abort("Graybox client auth_mode does not match the job.", reason_class="auth_mode_mismatch")
      guard = getattr(self.owner, "_require_worker_execution", None)
      if not callable(guard):
        raise ValueError("Execution unavailable")
      from ..worker.transport_guard import exempt
      with exempt():  # the node's own record read, not scan traffic
        guard(self.job_id, self.job_config.to_dict(), execution_identity=self._execution_identity)
      execution_authorized = True
      self._run_preflight_phase()
      if self._check_stopped():
        return

      self._run_authentication_phase()
      if self._check_stopped():
        return

      discovery_result = self._run_discovery_phase()
      if self._check_stopped():
        return

      self._run_probe_phase(discovery_result)
      if self._check_stopped():
        return

      self._run_weak_auth_phase(discovery_result)
      if self._check_stopped():
        return

      self._run_lockout_checks(discovery_result)
      if self._check_stopped():
        return

      self._run_detection_pass()

    except GrayboxAbort as exc:
      if exc.reason_class == "stopped":
        # An operator stop seen at the HTTP gate: canceled, not aborted.
        self.state["canceled"] = True
        return
      self.state["aborted"] = True
      self.state["abort_reason"] = exc.reason
      self.state["abort_phase"] = self._phase
      self.state["abort_reason_class"] = exc.reason_class
      self.metrics.record_abort(
        phase=self._phase, reason_class=exc.reason_class,
      )
      # Auditable trail for compliance. Consistent [ABORT-ATTESTATION]
      # prefix so operators can grep /logs for every aborted scan.
      self.P(
        "[ABORT-ATTESTATION] job=%s worker=%s phase=%s reason_class=%s"
        % (self.job_id, self.local_worker_id,
           self._phase or "unknown", exc.reason_class),
        color='y',
      )
      # After a failed login the pass still runs, anonymously; abort_phase stays authentication.
      if exc.reason_class == "auth_failed" and not self._check_stopped():
        try:
          self._run_detection_pass()
        except GrayboxAbort as second:
          # The job stays aborted at authentication (the first abort state); the second
          # safety event is still attested, and the pass stored its record.
          self.P(
            "[ABORT-ATTESTATION] job=%s worker=%s phase=detection reason_class=%s"
            % (self.job_id, self.local_worker_id, second.reason_class),
            color='y',
          )
    except Exception as exc:
      self._record_fatal(self._sanitize_error(str(exc)))
    finally:
      if execution_authorized:
        self._store_not_run()  # on every end of the job, after whatever ran (the lockout checks included)
        self._safe_cleanup()
        self._store_missing_detection_record()  # a job refused before execution sent nothing: no record
      if self._phase_open and self._phase:
        self.metrics.phase_end(self._phase)
        self._phase_open = False
      self.state["done"] = True

  def _safe_cleanup(self):
    """Run auth.cleanup without letting its errors mask an earlier abort."""
    try:
      self.auth.cleanup(final=True)
    except Exception as exc:
      self.P(
        "[GRAYBOX] auth.cleanup raised during shutdown: %s"
        % self._sanitize_error(str(exc)),
        color='y',
      )

  def _abort(self, reason: str, reason_class: str = "unknown"):
    """Record a fatal finding and raise GrayboxAbort.

    Parameters
    ----------
    reason : str
      Human-readable explanation. MUST be a worker-produced string
      (from code we control) — never raw target content (banners,
      response bodies), because abort_reason is surfaced via
      get_status() and may reach the LLM payload. Phase 2 of the
      remediation adds a defense-in-depth sanitizer at the LLM
      boundary, but the contract here is: don't rely on it.
    reason_class : str
      Short stable identifier for metrics grouping (e.g.
      "unauthorized_target", "preflight_error", "auth_failed").
    """
    self._record_fatal(reason)
    raise GrayboxAbort(reason, reason_class=reason_class)

  def _abort_refused(self, exc, where):
    """Abort the scan because a request was refused (budget spent or target throttling)."""
    what = ("Request budget exhausted" if exc.reason == "budget_exhausted"
            else "Target kept throttling requests" if exc.reason == "target_throttled"
            else f"Request refused ({exc.reason})")
    self._abort(f"{what} during {where}.", reason_class=exc.reason)

  def _run_preflight_phase(self):
    self._set_phase("preflight")
    self.metrics.phase_start("preflight")
    self._phase_open = True
    try:
      if not self.assignment.is_valid:
        self._abort(
          "Invalid graybox worker assignment: "
          + self.assignment.validation_error,
          reason_class="assignment_invalid",
        )

      target_error = self.safety.validate_target(
        self.target_url, self.job_config.authorized,
      )
      if target_error:
        self._abort(target_error, reason_class="unauthorized_target")

      try:
        preflight_error = (
          self._anonymous_preflight() if self.auth_mode == "none" else self.auth.preflight_check())
      except RequestRefused as exc:
        self._abort_refused(exc, "preflight")
      if preflight_error:
        self._abort(preflight_error, reason_class="preflight_error")

      # Only warn about disabled TLS verification when the target is HTTPS —
      # for plaintext http:// targets the flag is a no-op and emitting a
      # PREFLIGHT-TLS finding is just noise.
      target_is_https = (self.target_url or "").lower().startswith("https://")
      if not self.job_config.verify_tls and target_is_https:
        self.P(
          f"WARNING: TLS verification disabled for {self.target_url}. "
          "Credentials may be intercepted by a MITM attacker.", color='y'
        )
        self._store_findings("_graybox_preflight", [GrayboxFinding(
          scenario_id="PREFLIGHT-TLS",
          title="TLS verification disabled",
          status="inconclusive",
          severity="LOW",
          owasp="A02:2021",
          cwe=["CWE-295"],
          evidence=[f"verify_tls=False", f"target={self.target_url}"],
          remediation="Enable TLS verification or use a trusted certificate.",
        )])
    finally:
      self.metrics.phase_end("preflight")
      self._phase_open = False

  def _anonymous_preflight(self):
    """Reachability only: one HEAD, no redirect followed; any HTTP response counts as reachable."""
    session = self.auth.make_anonymous_session()
    self.http_client.set_row("PREFLIGHT", 0)
    try:
      # throttle_retry=False: exactly one HEAD; a 429/503 reply is still a reply, so the target is reachable.
      # target_url + "/": the base path's own form; HEAD /team would answer outside /team/.
      session.head(self.target_url + "/", allow_redirects=False, timeout=10, throttle_retry=False)
    except requests.RequestException:
      return "Target is not reachable."
    finally:
      session.close()
      self.http_client.set_row("")  # back to the default row for discovery
    return None

  def _run_authentication_phase(self):
    self._set_phase("authentication")
    self.metrics.phase_start("authentication")
    self._phase_open = True
    try:
      try:
        auth_ok = (
          self.auth.start_anonymous() if self.auth_mode == "none"
          else self.auth.authenticate(self._credentials.official, self._credentials.regular))
      except RequestRefused as exc:
        self._abort_refused(exc, "authentication")
      # Probes read the login page and field names the form search detected. Under `none` no search runs:
      # the operator's values stay (RM-273).
      if self.auth_mode != "none":
        self.target_config = self.auth.target_config
      self._store_auth_results()
      self.state["completed_tests"].append("graybox_auth")
    finally:
      self.metrics.phase_end("authentication")
      self._phase_open = False

    if not auth_ok:
      reason = self.auth.failure_reason() or "Authentication failed"
      self._abort(
        f"Graybox authentication failed: {reason}. Cannot proceed with graybox scan.",
        reason_class="auth_failed",
      )

  def _run_discovery_phase(self) -> DiscoveryResult:
    self._set_phase("discovery")
    self.metrics.phase_start("discovery")
    self._phase_open = True
    try:
      self._ensure_active_sessions("discovery")
      result = None
      discover_result = getattr(self.discovery, "discover_result", None)
      if callable(discover_result):
        maybe_result = discover_result(known_routes=self.job_config.app_routes)
        if isinstance(maybe_result, DiscoveryResult):
          result = maybe_result
      if result is None:
        routes, forms = self.discovery.discover(
          known_routes=self.job_config.app_routes,
        )
        result = DiscoveryResult(routes=routes, forms=forms)
      self._store_discovery_results(
        result.routes, result.forms, fetch_failures=result.fetch_failures)
      self.state["completed_tests"].append("graybox_discovery")
      return result
    finally:
      self._publish_crawl_refused()  # also after a stop or an abort mid-crawl
      self.metrics.phase_end("discovery")
      self._phase_open = False

  def _base_relative(self, paths):
    """Discovered paths are origin-absolute; probes join a path onto target_url.
    Strip the target's base path and drop paths outside it, as the injection
    probe already does for candidates (RM-274: /team/team/... on a base path)."""
    base = urlparse(self.target_url).path.rstrip("/")
    if not base:
      return list(paths)
    return [p[len(base):] or "/" for p in paths if p == base or p.startswith(base + "/")]

  def _build_probe_kwargs(self, discovery_result: DiscoveryResult) -> dict:
    allowed_scenario_ids = getattr(self.job_config, "assigned_scenario_ids", None)
    return GrayboxProbeContext(
      target_url=self.target_url,
      auth_manager=self.auth,
      target_config=self.target_config,
      safety=self.safety,
      discovered_routes=self._base_relative(discovery_result.routes),
      discovered_forms=self._base_relative(discovery_result.forms),
      discovered_candidates=discovery_result.candidates,
      regular_username=self._credentials.regular.username if self._credentials.regular else "",
      allow_stateful=self.job_config.allow_stateful_probes and not self.roe_strict,  # RM-164: hard-off
      request_budget=self.request_budget,
      allowed_scenario_ids=(
        None if allowed_scenario_ids is None else tuple(allowed_scenario_ids)
      ),
      rollback_journal=self.rollback_journal,
      job_id=self.job_id,
      worker_id=self.local_worker_id,
      assignment_revision=self.assignment.assignment_revision
      if self.assignment.is_valid else 0,
    )

  def _run_probe_phase(self, discovery_result: DiscoveryResult):
    self._set_phase("graybox_probes")
    self.metrics.phase_start("graybox_probes")
    self._phase_open = True
    try:
      self._ensure_active_sessions("graybox_probes")

      probe_context = self._build_probe_kwargs(discovery_result)
      excluded_features = set(self.job_config.excluded_features or [])
      graybox_excluded = "graybox" in excluded_features

      if self.auth_mode == "none":
        # The table's methods only, never a family run(); 3d2 maps these raw per-row results to outcomes.
        self.anonymous_results = anonymous_runner.run_anonymous_rows(self, probe_context, excluded_features)
      elif not graybox_excluded:
        for probe_def in self._iter_probe_definitions():
          if self._check_stopped():
            break

          store_key = probe_def.key

          if store_key in excluded_features:
            self.metrics.record_probe(store_key, "skipped:disabled")
            continue

          self._run_registered_probe(probe_def, probe_context)
      else:
        for probe_def in self._iter_probe_definitions():
          self.metrics.record_probe(probe_def.key, "skipped:disabled")

      self.state["completed_tests"].append("graybox_probes")
    finally:
      self.metrics.phase_end("graybox_probes")
      self._phase_open = False

  def _run_weak_auth_phase(self, discovery_result: DiscoveryResult):
    # Under `none` or the effective `auth_only` (RM-164: a supplied candidate list is still spraying) nothing is
    # sent; the phase still completes and PT-A07-01 gets its suppressed row.
    if self.auth_mode == "none" or self.credential_attempts == "auth_only":
      self.state["completed_tests"].append("graybox_weak_auth")
      return
    # Single source of truth for the weak-auth gate — shared with
    # live-progress so the UI never reports "done" while weak-auth
    # still has work ahead.
    if GrayboxCredentialSet.weak_auth_enabled(self.job_config):
      self._set_phase("weak_auth")
      self.metrics.phase_start("weak_auth")
      self._phase_open = True
      try:
        self._ensure_active_sessions("weak_auth")
        probe_context = self._build_probe_kwargs(discovery_result)
        bl_probe = BusinessLogicProbes(
          **dict(probe_context.to_kwargs(), allow_stateful=False),
        )
        # A wrong password for a configured principal could lock the
        # account the scan logs in with, so those usernames are skipped.
        configured = {
          cred.username.strip().casefold()
          for cred in (self._credentials.official, self._credentials.regular)
          if cred is not None and cred.username
        }
        candidates = [
          cand for cand in self._credentials.weak_candidates
          if cand.split(":", 1)[0].strip().casefold() not in configured
        ]
        try:
          weak_findings = bl_probe.run_weak_auth(
            candidates,
            self._credentials.max_weak_attempts,
          )
          self._store_findings("_graybox_weak_auth", weak_findings)
          self.metrics.record_probe("_graybox_weak_auth", "completed")
        except GrayboxAbort:
          self._keep_partial("_graybox_weak_auth", bl_probe)
          raise
        except Exception as exc:
          self._record_probe_error("_graybox_weak_auth", exc)
          self.metrics.record_probe("_graybox_weak_auth", "failed")
        self.state["completed_tests"].append("graybox_weak_auth")
      finally:
        self.metrics.phase_end("weak_auth")
        self._phase_open = False
    elif self._credentials.weak_candidates and "_graybox_weak_auth" in (self.job_config.excluded_features or []):
      self.metrics.record_probe("_graybox_weak_auth", "skipped:disabled")

  def _run_lockout_checks(self, discovery_result: DiscoveryResult):
    """Run the checks that send wrong passwords for a configured username.

    They run last, after every probe and the weak_auth phase, because a
    lockout they trigger would make any later session refresh fail.
    """
    excluded = set(self.job_config.excluded_features or [])
    if (self.auth_mode == "none" or self.credential_attempts == "auth_only"  # RM-164: rows from _store_not_run
        or "graybox" in excluded or "_graybox_misconfig" in excluded):
      return
    store_key = "_graybox_lockout_checks"
    probe = None
    try:
      probe = MisconfigProbes(**self._build_probe_kwargs(discovery_result).to_kwargs())
      self._store_findings(store_key, probe.run_lockout_checks())
      self.metrics.record_probe(store_key, "completed")
    except GrayboxAbort:
      self._keep_partial(store_key, probe)
      raise
    except Exception as exc:
      self._record_probe_error(store_key, exc)
      self.metrics.record_probe(store_key, "failed")

  def _run_detection_pass(self):
    """Detect the application through the graybox client (design §12).

    Raises only a GrayboxAbort that is not a stop, after storing the record.
    """
    if self.request_budget is not None and self.request_budget.remaining <= 0:
      self._store_detection_record(app_detection.build_record(None, None, "budget"))  # skipped
      return
    # Before _set_phase, which resets the breaker: a target that is throttling us gets no pass.
    if getattr(self.safety, "breaker_open", False) is True:
      self._store_detection_record(app_detection.build_record(None, None, "blocked"))
      return
    self._set_phase("detection")
    self.metrics.phase_start("detection")
    self._phase_open = True
    fetch, result, reason, abort = None, None, None, None
    try:
      if self.auth_mode == "none":
        self.http_client.set_row(app_detection.DETECTION_ROW)
      # POST and query strings fail closed: only an explicit `required` job outside roe_strict (RM-164).
      writes_allowed = (getattr(self.job_config, "auth_mode", None) == "required"
                        and self.roe_strict is False)
      fetch = app_detection.DetectionFetch(
        self.auth.make_anonymous_session, self.target_url, self.request_budget,
        self._check_stopped, writes_allowed, anonymous=self.auth_mode == "none", roe_strict=self.roe_strict)
      result = self.app_detector(fetch)
    except GrayboxAbort as exc:
      reason = "stopped" if exc.reason_class == "stopped" else "aborted"
      abort = None if exc.reason_class == "stopped" else exc
    except Exception as exc:
      self.P("[GRAYBOX] detection pass failed: %s" % self._sanitize_error(str(exc)), color='y')
      reason = "error"
    finally:
      try:
        if fetch is not None:
          fetch.close()
        if self.auth_mode == "none":
          self.http_client.set_row("")
      except Exception:
        pass
      self.metrics.phase_end("detection")
      self._phase_open = False
    record = app_detection.build_record(result, fetch, reason)
    self._store_detection_record(record)
    self._store_product_checks(result, record)
    if abort is not None:
      raise abort

  def _store_product_checks(self, result, record):
    """The findings and CVE rows of a detector result (RM-166 builders, shared with the blackbox probe) under `web_tests_info`.

    A named product stores everything; `custom` and `unknown` store only the `server` stage's issues, never a product
    finding or a CVE lookup. The rows are blackbox `Finding` objects (design §12.1).
    """
    if not isinstance(result, dict):
      return
    if record["product"] in ("custom", "unknown"):
      if not result.get("server"):
        return
      result = dict(result, product=None)
    try:
      info = detection_result(self, result, self.state["target"], self._port, probe_id=app_detection.DETECTION_ROW)
      if self.roe_strict:  # RM-164: the data-minimisation rule, with the blackbox probe's descriptor
        info["findings"] = [minimise_finding(flat, "web_test_app_detection") for flat in info["findings"]]
      self.state["web_tests_info"].setdefault(self._port_key, {})[app_detection.DETECTION_ROW] = info
    except Exception as exc:  # the record is stored: the job goes on
      self.P("[GRAYBOX] product checks failed: %s" % self._sanitize_error(str(exc)), color='y')

  def _store_missing_detection_record(self):
    """A job that ended before the pass still gets its record, with the reason."""
    try:
      if not self.state.get("detected_apps"):
        self._store_detection_record(app_detection.build_record(
          None, None, "stopped" if self._check_stopped() else
          "aborted" if self.state.get("aborted") else "error"))
    except Exception as exc:  # runs in the job's finally: never mask the job's own outcome
      self.P("[GRAYBOX] detection record failed: %s" % self._sanitize_error(str(exc)), color='y')

  def _store_detection_record(self, record):
    self.state["detected_apps"] = [dict(record, worker=self.local_worker_id)]

  def _store_not_run(self):
    """One row, with its reason, for each enabled id that was not called (design §5.3 piece 3).

    Under `none` every not-called id; under `required` with the effective `auth_only` (RM-164) the suppressed ids,
    with the client's login-path refusal record read into them.
    """
    if self.auth_mode != "none" and self.credential_attempts != "auth_only":
      return
    try:
      assigned = getattr(self.job_config, "assigned_scenario_ids", None)
      excluded = set(self.job_config.excluded_features or [])
      rows = (anonymous_runner.not_run_rows(assigned, excluded, self.anonymous_results) if self.auth_mode == "none"
              else anonymous_runner.suppressed_rows(assigned, excluded, self.http_client.record()))
      if rows:
        self._store_findings("_graybox_not_run", rows)
    except Exception as exc:  # runs in the job's finally: never mask the job's own outcome
      self.P("[GRAYBOX] not-run rows failed: %s" % self._sanitize_error(str(exc)), color='y')

  def _apply_profile(self, probe):
    """RM-164: the job's suppressed ids, profile and credential rule, on a probe instance before it runs."""
    probe.suppressed_ids = self.suppressed_ids
    probe.roe_strict = self.roe_strict
    probe.credential_attempts = self.credential_attempts

  def _keep_partial(self, key, probe):
    """A stop (or abort) interrupted a probe: keep the findings it had collected."""
    if probe is not None:
      self._store_findings(key, probe.findings)
      self.metrics.record_probe(key, "stopped")

  def _run_registered_probe(self, entry, probe_context: GrayboxProbeContext):
    """Run one registered probe through a shared capability and error boundary."""
    probe_def = GrayboxProbeDefinition.from_entry(entry)
    store_key = probe_def.key
    # The breaker window is one registry entry (one probe class, which may run several
    # scenarios) and one phase: a throttled entry must not starve the next.
    self.safety.reset_breaker()
    probe_cls = self._import_probe(probe_def.cls_path)

    if probe_cls.is_stateful and not probe_context.allow_stateful:
      self.metrics.record_probe(store_key, "skipped:stateful_disabled")
      self._store_findings(store_key, [GrayboxFinding(
        scenario_id=f"SKIP-{store_key}",
        title="Probe skipped: stateful probes disabled",
        status="inconclusive", severity="INFO",
        owasp=PROBE_LEVEL_SKIP_OWASP.get(store_key, ""),
        evidence=["stateful_probes_disabled=True"],
      )])
      return
    if probe_cls.requires_regular_session and not self.auth.regular_session:
      self.metrics.record_probe(store_key, "skipped:missing_regular_session")
      return
    if probe_cls.requires_auth and not self.auth.primary_session:
      self.metrics.record_probe(store_key, "skipped:missing_auth")
      return

    require_regular = bool(probe_cls.requires_regular_session)
    # Per-probe session refresh: a transient auth-refresh failure must
    # not kill the entire scan. Mark the probe as failed:auth_refresh
    # and continue with subsequent probes. Phase-level session checks
    # (discovery/weak_auth) use _ensure_active_sessions which raises
    # on failure; this call explicitly does not.
    try:
      refreshed = self.auth.ensure_sessions(
        self._credentials.official,
        self._credentials.regular if require_regular or self._credentials.regular else None,
      )
    except RequestRefused as exc:
      # The refresh itself was refused: record this family and go on to the next.
      self._record_probe_error(store_key, exc)
      self.metrics.record_probe(store_key, f"failed:{exc.reason}")
      return
    if not refreshed:
      self.metrics.record_probe(store_key, "failed:auth_refresh")
      return

    probe = None
    try:
      from_context = getattr(probe_cls, "from_context", None)
      has_explicit_from_context = "from_context" in getattr(probe_cls, "__dict__", {})
      if has_explicit_from_context and callable(from_context):
        probe = from_context(probe_context)
      else:
        probe = probe_cls(**probe_context.to_kwargs())
      self._apply_profile(probe)
      run_result = self._normalize_probe_run_result(probe.run())
      self._store_findings(store_key, run_result)
      self.metrics.record_probe(store_key, run_result.outcome)
    except GrayboxAbort:
      self._keep_partial(store_key, probe)
      raise
    except Exception as exc:
      self._record_probe_error(store_key, exc)
      self.metrics.record_probe(store_key, "failed")

  def _ensure_active_sessions(self, scope, require_regular=False):
    """Fail closed if session refresh cannot restore required auth state.

    Raises GrayboxAbort on failure — the scan cannot continue without
    an authenticated session. Callers should NOT swallow the exception;
    it propagates to execute_job's single handler.
    """
    if self.auth_mode == "none":  # the anonymous session is the only one; nothing re-authenticates
      return True
    try:
      auth_ok = self.auth.ensure_sessions(
        self._credentials.official,
        self._credentials.regular if require_regular or self._credentials.regular else None,
      )
    except RequestRefused as exc:
      self._abort_refused(exc, scope.replace("_", " "))
    if auth_ok:
      return True

    sanitized_scope = scope.replace("_", " ")
    self._abort(
      f"Authentication session refresh failed during {sanitized_scope}. "
      "Graybox scan cannot continue safely.",
      reason_class="session_refresh_failed",
    )

  @staticmethod
  def _normalize_probe_run_result(value) -> GrayboxProbeRunResult:
    return GrayboxProbeRunResult.from_value(value)

  def _store_findings(self, key, findings):
    """Store GrayboxFinding dicts in graybox_results under the port key."""
    run_result = self._normalize_probe_run_result(findings)
    port_results = self.state["graybox_results"].setdefault(self._port_key, {})
    with FindingRedactionContext(
      secret_field_names=self._configured_secret_field_names(),
    ):
      flats = self._attach_evidence_cids([f.to_dict() for f in run_result.findings], key)
      if getattr(self, "roe_strict", False):  # RM-164: the data-minimisation rule at the finding boundary
        flats = [minimise_finding(flat) for flat in flats]
      port_results[key] = {
        "findings": flats,
        "artifacts": [
          GrayboxEvidenceArtifact.from_value(artifact).to_dict()
          for artifact in run_result.artifacts
        ],
        "outcome": run_result.outcome,
      }
    for finding in run_result.findings:
      self.metrics.record_finding(getattr(finding, "severity", "INFO"))

  def _attach_evidence_cids(self, flats, key):
    """Hash and store the redacted snapshots of vulnerable/inconclusive findings.

    The snapshots go through the same `_redact_report` pass the worker report
    gets (honouring `redact_credentials`) before they are hashed or stored, and
    the redacted text replaces the one held in the result, so the hash matches
    what the report shows. A storage failure leaves the cid empty and keeps the
    hash; it never fails the job. The R1FS add is synchronous on the scan
    thread, so past `MAX_EVIDENCE_BLOBS_PER_WORKER` a finding keeps only its hash.
    """
    targets = [
      artifact
      for flat in flats
      if flat.get("status") in ("vulnerable", "inconclusive")
      for artifact in (flat.get("evidence_artifacts") or [])
      if isinstance(artifact, dict)
      and (artifact.get("request_snapshot") or artifact.get("response_snapshot"))
    ]
    if not targets:
      return flats
    if getattr(self.job_config, "redact_credentials", True):
      try:
        redacted = self.owner._redact_report(
          {"graybox_results": {self._port_key: {key: {"findings": flats}}}}
        )
        redacted_flats = redacted["graybox_results"][self._port_key][key]["findings"]
        if len(redacted_flats) != len(flats) or any(
          len(f.get("evidence_artifacts") or []) != len(r.get("evidence_artifacts") or [])
          for f, r in zip(flats, redacted_flats)
        ):
          raise ValueError("redactor changed the finding or artifact count")
        for flat, red in zip(flats, redacted_flats):
          for artifact, red_artifact in zip(
            flat.get("evidence_artifacts") or [], red.get("evidence_artifacts") or [],
          ):
            if isinstance(artifact, dict) and isinstance(red_artifact, dict):
              for field_name in ("summary", "request_snapshot", "response_snapshot"):
                artifact[field_name] = red_artifact.get(field_name, "")
      except Exception as exc:
        # Fail closed: no snapshot is kept, hashed or stored (RM-273 3e).
        self.P(f"Evidence redaction failed: {self._sanitize_error(exc)}", color='y')
        for artifact in targets:
          artifact.update(
            summary="", request_snapshot="", response_snapshot=MASKING_FAILED,
            content_sha256="", raw_evidence_cid="",
          )
        return flats
    for artifact in targets:
      request = artifact.get("request_snapshot") or ""
      response = artifact.get("response_snapshot") or ""
      artifact["content_sha256"] = evidence_content_sha256(request, response)
      if not artifact.get("raw_evidence_cid") and not getattr(self, "roe_strict", False):  # RM-164: hash, no blob
        artifact["raw_evidence_cid"] = self._store_evidence_blob(
          request, response, artifact["content_sha256"],
        )
    return flats

  def _store_evidence_blob(self, request, response, digest):
    if self._evidence_blobs_stored >= MAX_EVIDENCE_BLOBS_PER_WORKER:
      return ""
    # Imported here: `services` imports this module, so a top-level import cycles.
    from ..model_testing.raw_evidence import _retention_until
    from ..services.config import get_model_testing_config
    from ..services.secrets import R1fsSecretStore
    try:
      secret_key, _ = R1fsSecretStore(self.owner).resolve_secret_store_key()
      if not secret_key:
        return ""
      payload = {
        "kind": "redmesh_graybox_evidence",
        "job_id": self.job_id,
        "retention_until": _retention_until(
          self.owner, get_model_testing_config(self.owner),
        ),
        "content_sha256": digest,
        **evidence_blob(request, response),
      }
      from ..worker.transport_guard import exempt
      with exempt():  # the node's own store, not scan traffic
        cid = self.owner._get_artifact_repository().put_json(
          payload, show_logs=False, secret=secret_key,
        )
    except Exception as exc:
      self.P(f"Evidence storage failed: {self._sanitize_error(exc)}", color='y')
      return ""
    if not isinstance(cid, str) or not cid:
      return ""
    self._evidence_blobs_stored += 1
    return cid

  def _configured_secret_field_names(self):
    api_security = getattr(self.target_config, "api_security", None)
    auth = getattr(api_security, "auth", None) if api_security is not None else None
    gateway_auth = (
      getattr(api_security, "gateway_auth", None)
      if api_security is not None else None
    )
    names = []
    for descriptor in (auth, gateway_auth):
      if descriptor is None:
        continue
      for attr in ("api_key_header_name", "api_key_query_param",
                    "bearer_token_header_name"):
        value = getattr(descriptor, attr, None)
        if isinstance(value, str) and value and value not in names:
          names.append(value)
    # The login form's own field names: a captured login request carries the
    # operator's target password and the CSRF token under them.
    for value in (
      getattr(self.target_config, "password_field", None),
      getattr(self.target_config, "csrf_field", None),
      getattr(getattr(self, "auth", None), "detected_csrf_field", None),
    ):
      if isinstance(value, str) and value and value not in names:
        names.append(value)
    return tuple(names)

  def _sanitize_error(self, value):
    try:
      return self.safety.sanitize_error(
        str(value), secret_field_names=self._configured_secret_field_names(),
      )
    except TypeError:
      return self.safety.sanitize_error(str(value))

  def _store_auth_results(self):
    port_info = self.state["service_info"].setdefault(self._port_key, {})
    port_info["_graybox_auth"] = {
      "official_success": self.auth.official_session is not None,
      "regular_success": self.auth.regular_session is not None,
      "admin_context": self.auth.admin_context,
      "primary_principal": self.auth.primary_principal,
      "failure_reason": self.auth.failure_reason(),
      "auth_errors": list(self.auth._auth_errors),
      "auth_diagnostics": list(getattr(self.auth, "_auth_diagnostics", [])),
      "findings": [],
    }
    if self.auth_mode == "none":
      # login_path / username_field: the operator's values, printed by the coverage note (PT-OAPI5-02).
      port_info["_graybox_auth"].update(
        auth_mode="none", auth_outcome="anonymous_by_policy",
        login_path=self.target_config.login_path, username_field=self.target_config.username_field)

  def _store_discovery_results(self, routes, forms, fetch_failures=0):
    port_info = self.state["service_info"].setdefault(self._port_key, {})
    port_info["_graybox_discovery"] = {
      "routes": routes,
      "forms": forms,
      "fetch_failures": fetch_failures,
      "crawled_as": "anonymous" if self.auth_mode == "none" else self.auth.primary_principal,
      "coverage_note": (
        "Crawled anonymously; pages behind a login not reached." if self.auth_mode == "none"
        else "Crawled as the regular user; admin-only pages not reached."
        if self.auth.admin_context == "absent" else ""
      ),
      "findings": [],
    }

  def _publish_crawl_refused(self):
    """Under `none`: this worker's refused crawl URLs and the paths of the discovery reads it cut, under its own key
    (the deep merge keeps one per worker). I-287: the cut paths feed the coverage note (design §5.3)."""
    if self.auth_mode == "none":
      block = self.state["service_info"].setdefault(self._port_key, {}).setdefault("_graybox_discovery", {})
      record = self.http_client.record()
      block.setdefault("crawl_refused_by_worker", {})[self.local_worker_id] = record["crawl_refused"]
      # Counted whole; a listed path comes from the target (a redirect), so each is masked and cut (`masked_path`).
      cut = sorted({entry.get("path") or "/" for entry in record["cuts"]})
      # `ids`: a short digest of each full path, so the note counts the union over workers exactly.
      block.setdefault("crawl_cut_by_worker", {})[self.local_worker_id] = {
        "count": len(cut), "paths": [anonymous_runner.masked_path(path) for path in cut[:GRAYBOX_ANON_CUT_PATHS_KEPT]],
        "ids": sorted(hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:12] for path in cut)}

  def _record_fatal(self, message):
    """Record unrecoverable error as a GrayboxFinding."""
    self._store_findings("_graybox_fatal", [GrayboxFinding(
      scenario_id="FATAL",
      title="Scan aborted",
      status="inconclusive",
      severity="INFO",
      owasp="",
      evidence=[f"error={message}"],
      error=message,
    )])

  def _record_probe_error(self, store_key, exc):
    """Record per-probe error without killing the scan."""
    sanitized = self._sanitize_error(str(exc))
    self._store_findings(store_key, [GrayboxFinding(
      scenario_id=f"ERR-{store_key}",
      title=f"Probe error: {store_key}",
      status="inconclusive",
      severity="INFO",
      owasp="",
      evidence=[f"error={sanitized}"],
      error=sanitized,
    )])

  @staticmethod
  def _import_probe(cls_path):
    """Dynamically import a probe class from the registry."""
    module_name, class_name = cls_path.rsplit(".", 1)
    full_module = f"..probes.{module_name}"
    mod = importlib.import_module(full_module, package=__name__)
    return getattr(mod, class_name)

  def _set_phase(self, phase):
    self._phase = phase
    self.safety.reset_breaker()  # breaker window: one phase, or one registry entry (see _run_registered_probe)

  def _compute_scenario_stats(self):
    """Compute scenario stats from graybox_results."""
    stats = {
      "total": 0, "vulnerable": 0, "not_vulnerable": 0,
      "inconclusive": 0, "error": 0,
    }
    for port_key, probes in self.state["graybox_results"].items():
      for probe_key, probe_data in probes.items():
        if probe_key == "_graybox_not_run":  # rows that were not run are not tested scenarios
          continue
        for finding in probe_data.get("findings", []):
          status = finding.get("status", "")
          if not status:
            continue
          stats["total"] += 1
          if status in stats:
            stats[status] += 1
          else:
            stats["error"] += 1
    return stats

  @staticmethod
  def get_worker_specific_result_fields():
    """Register graybox_results for aggregation."""
    return {
      "graybox_results": dict,
      "service_info": dict,
      "web_tests_info": dict,
      "open_ports": list,
      "completed_tests": list,
      "port_protocols": dict,
      "correlation_findings": list,
      "scan_metrics": dict,
      "ports_scanned": list,
      "detected_apps": list,
      **ABORT_RESULT_FIELDS,
      **TRANSPORT_RESULT_FIELDS,
      # Vary by thread and lose information first-wins (RM-215). The two
      # functions merge containers too: sum per key, concatenate (journal
      # entries of different threads can be equal, so no dedup).
      "scenario_stats": _sum_per_key,
      "rollback_journal": _concatenate,
      "canceled": any,
      "done": all,
    }

  # Fields kept first-wins on purpose: per-job constants and the live display value.
  FIRST_WINS_RESULT_FIELDS = frozenset({
    "job_id", "initiator", "target", "scan_type", "target_url", "auth_mode",  # per-job constants
    "graybox_assignment",  # this node's assignment, a per-job constant on the node
    "local_worker_id",     # replaced by `local_worker_ids` after the merge
    "progress",            # live display value, not a report field
    "engagement_halt",     # only on a cut-short thread; one stop gives every thread the same reason
  })
