"""
RedMesh constants and feature catalog definitions.
"""

from enum import Enum


class ScanType(str, Enum):
  """Scan type enum — extensible for future scan types (api, mobile, etc.)."""
  NETWORK = "network"
  WEBAPP = "webapp"


# Graybox probe registry — decouples probe addition from worker code.
# Adding a new probe = new probe file + new registry entry. No worker changes.
# Capabilities (requires_auth, requires_regular_session, is_stateful) live on
# the ProbeBase subclass, not in the registry — single source of truth.
GRAYBOX_PROBE_REGISTRY = [
  {"key": "_graybox_access_control",  "cls": "access_control.AccessControlProbes"},
  {"key": "_graybox_misconfig",       "cls": "misconfig.MisconfigProbes"},
  {"key": "_graybox_injection",       "cls": "injection.InjectionProbes"},
  {"key": "_graybox_business_logic",  "cls": "business_logic.BusinessLogicProbes"},
  # OWASP API Top 10 2023 — five themed families (Subphase 1.3).
  {"key": "_graybox_api_access",      "cls": "api_access.ApiAccessProbes"},
  {"key": "_graybox_api_auth",        "cls": "api_auth.ApiAuthProbes"},
  {"key": "_graybox_api_data",        "cls": "api_data.ApiDataProbes"},
  {"key": "_graybox_api_config",      "cls": "api_config.ApiConfigProbes"},
  {"key": "_graybox_api_abuse",       "cls": "api_abuse.ApiAbuseProbes"},
]

# Graybox timing and limits
GRAYBOX_DEFAULT_DELAY = 0.2
# RM-273 Phase F: bounded 429/503 backoff, circuit breaker, per-call deadline. The breaker
# resets per phase and per registry entry (one probe class), not per scenario.
GRAYBOX_RETRY_MAX = 2
GRAYBOX_RETRY_AFTER_MAX = 30
GRAYBOX_BACKOFF_DEADLINE = 60
GRAYBOX_BREAKER_THRESHOLD = 5
GRAYBOX_WEAK_AUTH_DELAY = 1.0
GRAYBOX_MAX_WEAK_ATTEMPTS = 20
GRAYBOX_SESSION_MAX_AGE = 1800
# RM-273 Phase 2b: (connect, read) seconds for a graybox request whose caller passes no timeout;
# requests would otherwise wait forever on a target that accepts and never answers.
GRAYBOX_HTTP_TIMEOUT = (10, 30)
# RM-273 G: seconds for one scan connect (lookup plus every address) when the caller set no connect timeout;
# the graybox connect default, so an unbounded request costs no more than a graybox one. No scan call omits it today.
SCAN_CONNECT_TIMEOUT = GRAYBOX_HTTP_TIMEOUT[0]
# RM-164: `roe_strict` connects per second to one target address, across every node of the job (each node takes
# cap / nodes). The engagement record has no rate field yet; this default is the whole rule. 20/s is 40% of the
# 50 SYN/s roe-lab peak (lab 12): even every second of that 595 s run at the peak is under 25 min at the cap.
ROE_STRICT_TARGET_RATE = 20
GRAYBOX_REAUTH_MAX = 3  # mid-family re-logins per principal; every login counts toward lockout
# RM-273 Phase 3c, client rules under auth_mode `none` (design graybox-unauthenticated-mode.md 5.3).
# Read caps per row; the 1 MiB cap is for robots, sitemap, OpenAPI fetches and PT-OAPI9-01 rows.
GRAYBOX_ANON_DEFAULT_CAP = 64 * 1024
GRAYBOX_ANON_LIST_CAP = 1024 * 1024
GRAYBOX_ANON_JOB_BYTES = 16 * 1024 * 1024
GRAYBOX_ANON_METHODS = ("GET", "HEAD", "OPTIONS")
GRAYBOX_ANON_CUT_PATHS_KEPT = 20  # I-287: cut discovery paths a worker publishes for the coverage note
GRAYBOX_ANON_CUT_PATH_CHARS = 200  # each of those paths, cut to this length
# Substring match on a path segment lowercased with `- _ .` removed; over-refusal is accepted.
GRAYBOX_ANON_ACTION_PATTERNS = (
  "logout", "signout", "delete", "remove", "destroy", "unsubscribe", "cancel",
  "confirm", "activate", "approve", "reset",
)
GRAYBOX_ANON_ACTION_KEYS = ("action", "do")  # exact, lowercase query keys


FEATURE_CATALOG = [
  {
    "id": "service_info_common",
    "label": "Service fingerprinting",
    "description": "Collect banner and version data for common network services.",
    "category": "service",
    "methods": [
      "_service_info_http",
      "_service_info_https",
      "_service_info_http_alt",
      "_service_info_ftp",
      "_service_info_ssh",
      "_service_info_telnet",
      "_service_info_smtp",
      "_service_info_mail",
      "_service_info_dns",
      "_service_info_snmp",
      "_service_info_smb",
      "_service_info_wins",
      "_service_info_rsync",
      "_service_info_generic"
    ]
  },
  {
    "id": "service_info_advanced",
    "label": "TLS/SSL & database diagnostics",
    "description": "Evaluate TLS configuration, database services, and industrial protocols.",
    "category": "service",
    "methods": [
      "_service_info_tls",
      "_service_info_mssql",
      "_service_info_mysql",
      "_service_info_rdp",
      "_service_info_winrm",
      "_service_info_msrpc",
      "_service_info_h2c",
      "_service_info_postgresql",
      "_service_info_vnc",
      "_service_info_redis",
      "_service_info_elasticsearch",
      "_service_info_memcached",
      "_service_info_mongodb",
      "_service_info_modbus",
      "_service_info_couchdb",
      "_service_info_influxdb",
      "_service_info_ajp",
      "_service_info_erlang_dist"
    ]
  },
  {
    "id": "web_discovery",
    "label": "Discovery",
    "description": "Enumerate exposed files, admin panels, homepage secrets, tech fingerprinting, and VPN endpoints (OWASP WSTG-INFO).",
    "category": "web",
    "methods": ["_web_test_common", "_web_test_homepage", "_web_test_tech_fingerprint", "_web_test_vpn_endpoints", "_web_test_cms_fingerprint", "_web_test_verbose_errors", "_web_test_java_servers", "_web_test_app_detection"]
  },
  {
    "id": "web_hardening",
    "label": "Hardening audit",
    "description": "Audit cookie flags, security headers, CORS policy, CSRF tokens, and HTTP methods (OWASP WSTG-CONF).",
    "category": "web",
    "methods": ["_web_test_flags", "_web_test_security_headers", "_web_test_cors_misconfiguration", "_web_test_http_methods", "_web_test_csrf"]
  },
  {
    "id": "web_api_exposure",
    "label": "API exposure",
    "description": "Detect GraphQL introspection leaks, cloud metadata endpoints, and API auth bypass (OWASP WSTG-APIT).",
    "category": "web",
    "methods": ["_web_test_graphql_introspection", "_web_test_metadata_endpoints", "_web_test_api_auth_bypass"]
  },
  {
    "id": "web_injection",
    "label": "Injection probes",
    "description": "Non-destructive probes for path traversal, reflected XSS, SQL injection, SSRF, and open redirect (OWASP WSTG-INPV).",
    "category": "web",
    "methods": ["_web_test_path_traversal", "_web_test_xss", "_web_test_sql_injection", "_web_test_ssti", "_web_test_shellshock", "_web_test_php_cgi", "_web_test_ognl_injection", "_web_test_java_deserialization", "_web_test_spring_actuator", "_web_test_open_redirect", "_web_test_ssrf_basic"]
  },
  {
    "id": "web_auth_design",
    "label": "Authentication & design flaws",
    "description": "Detect account enumeration, missing rate limiting, and IDOR indicators (OWASP A04). The account-enumeration and rate-limit tests send login attempts and run only when Credential testing is on.",
    "category": "web",
    "methods": ["_web_test_account_enumeration", "_web_test_rate_limiting", "_web_test_idor_indicators"]
  },
  {
    "id": "web_integrity",
    "label": "Software integrity",
    "description": "Check subresource integrity, mixed content, and client-side library versions (OWASP A08).",
    "category": "web",
    "methods": ["_web_test_subresource_integrity", "_web_test_mixed_content", "_web_test_js_library_versions"]
  },
  {
    "id": "active_auth",
    "label": "Credential testing",
    "description": "Send login attempts: default/weak credential guesses on SSH, FTP, Telnet, databases and HTTP Basic, the SNMP `public` community, random-credential controls, authentication-bypass payloads, and web login-form POSTs. Turn off to send no credential guess; the FTP anonymous login, SSH `auth_none` check and PostgreSQL startup message still run. May trigger account lockout.",
    "category": "service",
    "methods": ["_service_info_mysql_creds", "_service_info_postgresql_creds", "_service_info_http_basic_auth"]
  },
  {
    "id": "post_scan_correlation",
    "label": "Cross-service correlation",
    "description": "Post-scan analysis: honeypot detection, OS consistency, infrastructure leak aggregation.",
    "category": "correlation",
    "methods": ["_post_scan_correlate"]
  },
  {
    "id": "graybox",
    "label": "Authenticated webapp testing",
    "description": "OWASP-mapped application probes requiring login credentials: IDOR, privilege escalation, business logic, misconfiguration, injection, SSRF, and weak authentication.",
    "category": "graybox",
    "methods": [entry["key"] for entry in GRAYBOX_PROBE_REGISTRY] + ["_graybox_weak_auth"],
  },
]


NETWORK_FEATURE_CATEGORIES = ("service", "web", "correlation")
NETWORK_FEATURE_REGISTRY = {
  category: tuple(
    method
    for item in FEATURE_CATALOG
    if item.get("category") == category
    for method in item.get("methods", [])
  )
  for category in NETWORK_FEATURE_CATEGORIES
}
# Methods of the `active_auth` group. Its presence in a job's enabled methods is the
# one switch for every credential guess (see PentestLocalWorker._login_attempts_allowed).
ACTIVE_AUTH_METHODS = tuple(
  method
  for item in FEATURE_CATALOG
  if item.get("id") == "active_auth"
  for method in item.get("methods", [])
)
# Raw-result record left by a login-attempt path that the closed gate skipped.
AUTH_SKIPPED = {"skipped": "active_auth disabled"}
NETWORK_FEATURE_METHODS = tuple(
  method
  for category in NETWORK_FEATURE_CATEGORIES
  for method in NETWORK_FEATURE_REGISTRY[category]
)

# Job status constants
JOB_STATUS_RUNNING = "RUNNING"
JOB_STATUS_COLLECTING = "COLLECTING"        # Launcher merging worker reports
JOB_STATUS_ANALYZING = "ANALYZING"          # Running LLM analysis
JOB_STATUS_FINALIZING = "FINALIZING"        # Computing risk, writing archive
JOB_STATUS_SCHEDULED_FOR_STOP = "SCHEDULED_FOR_STOP"
JOB_STATUS_STOPPED = "STOPPED"
JOB_STATUS_FINALIZED = "FINALIZED"
JOB_STATUS_FAILED = "FAILED"

# Run mode constants
RUN_MODE_SINGLEPASS = "SINGLEPASS"
RUN_MODE_CONTINUOUS_MONITORING = "CONTINUOUS_MONITORING"

# Distribution strategy constants
DISTRIBUTION_SLICE = "SLICE"
DISTRIBUTION_MIRROR = "MIRROR"

# Port order constants
PORT_ORDER_SHUFFLE = "SHUFFLE"
PORT_ORDER_SEQUENTIAL = "SEQUENTIAL"

# Network target-response timeout profiles. Standard preserves every existing
# call-site timeout; Thorough expands ordinary waits without changing probe
# breadth, pacing, or timing-sensitive detection thresholds.
TIMEOUT_PROFILE_STANDARD = "STANDARD"
TIMEOUT_PROFILE_THOROUGH = "THOROUGH"
TIMEOUT_PROFILES = frozenset({TIMEOUT_PROFILE_STANDARD, TIMEOUT_PROFILE_THOROUGH})


def normalize_timeout_profile(value):
  normalized = str(value or TIMEOUT_PROFILE_STANDARD).strip().upper()
  return normalized if normalized in TIMEOUT_PROFILES else TIMEOUT_PROFILE_STANDARD


def resolve_target_response_timeout(timeout_profile, standard_timeout):
  """Resolve an ordinary network target-response maximum wait in seconds."""
  if normalize_timeout_profile(timeout_profile) != TIMEOUT_PROFILE_THOROUGH:
    return standard_timeout
  return round(min(float(standard_timeout) * 3, 15.0), 3)

# LLM Agent API status constants
LLM_API_STATUS_OK = "ok"
LLM_API_STATUS_ERROR = "error"
LLM_API_STATUS_TIMEOUT = "timeout"

# LLM Analysis types
LLM_ANALYSIS_SECURITY_ASSESSMENT = "security_assessment"
LLM_ANALYSIS_VULNERABILITY_SUMMARY = "vulnerability_summary"
LLM_ANALYSIS_REMEDIATION_PLAN = "remediation_plan"
LLM_ANALYSIS_QUICK_SUMMARY = "quick_summary"
# Phase 4 PR-4.3 — full structured output conforming to
# LlmReportSections (background_draft, overall_posture,
# recommendation_summary[], strategic_roadmap{}, attack_chain_narratives[],
# coverage_gaps[], conclusion). Used by the Phase 6/7 PDF rewrite to
# render the labelled Executive Summary + AI-disclosure sections.
LLM_ANALYSIS_EXEC_SUMMARY_PACKAGE = "exec_summary_package"

# Prompt-template version. Stored on every emitted LlmReportSections
# so the report's AI-disclosure appendix can show which template
# version produced the narrative. Bump on any prompt change.
LLM_PROMPT_VERSION_EXEC_SUMMARY = "exec-summary-v3"

# =====================================================================
# Protocol fingerprinting and probe routing
# =====================================================================

# Fingerprint configuration
SCAN_PORT_TIMEOUT = 0.3        # seconds — connect timeout during port scanning
FINGERPRINT_TIMEOUT = 2        # seconds — passive banner grab timeout
FINGERPRINT_MAX_BANNER = 512   # bytes — max banner stored per port
FINGERPRINT_HTTP_TIMEOUT = 4   # seconds — active HTTP probe timeout (honeypots may be slow)
FINGERPRINT_NUDGE_TIMEOUT = 3  # seconds — generic \r\n nudge probe timeout

# Blackbox web injection caps (RM-275). Workers may override any key through a
# `web_injection_caps` dict attribute; the candidate, request, page and time caps are named in the probe's coverage note.
WEB_INJECTION_CAPS = {
  "crawl_max_pages": 30,           # routes fetched by the shared crawl, per base URL
  "crawl_max_depth": 2,            # link depth from the root
  "candidates_per_probe": 20,      # (path, parameter) pairs tested by one injection probe
  "sqli_requests_per_port": 240,   # SQLi requests per port (20 candidates x ~12), controls not counted
}

# Well-known TCP port → protocol (fallback when banner is unrecognized)
WELL_KNOWN_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 42: "wins",
    53: "dns", 80: "http", 81: "http", 110: "pop3", 135: "msrpc", 137: "nbns", 139: "smb", 143: "imap",
    873: "rsync",
    161: "snmp", 443: "https", 445: "smb", 465: "smtps",  # implicit TLS: the TLS probe, not the plain SMTP probe
    502: "modbus", 587: "smtp", 993: "imaps", 995: "pop3s",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http", 8008: "http",
    8080: "http", 8081: "http", 8443: "https", 8888: "http",
    9200: "http", 11211: "memcached", 27017: "mongodb",
}

# Protocols where web vulnerability tests are applicable
WEB_PROTOCOLS = frozenset({"http", "https"})

# Which protocols each service probe is designed to test.
# Probes not listed here run unconditionally (forward-compatible with new probes).
PROBE_PROTOCOL_MAP = {
    "_service_info_ftp":      frozenset({"ftp"}),
    "_service_info_ssh":      frozenset({"ssh"}),
    "_service_info_telnet":      frozenset({"telnet"}),
    "_service_info_smtp":      frozenset({"smtp"}),
    "_service_info_mail":      frozenset({"imap", "pop3"}),
    "_service_info_dns":      frozenset({"dns"}),
    "_service_info_http":      frozenset({"http"}),
    "_service_info_https":     frozenset({"https"}),
    "_service_info_http_alt":    frozenset({"http"}),
    "_service_info_tls":     frozenset({"https", "unknown", "smtps", "imaps", "pop3s"}),
    "_service_info_mssql":    frozenset({"mssql"}),
    "_service_info_mysql":    frozenset({"mysql"}),
    "_service_info_rdp":    frozenset({"rdp", "unknown"}),
    "_service_info_winrm":  frozenset({"http", "https"}),
    "_service_info_msrpc":  frozenset({"msrpc"}),
    "_service_info_h2c":    frozenset({"unknown"}),
    "_service_info_postgresql":    frozenset({"postgresql"}),
    "_service_info_vnc":    frozenset({"vnc"}),
    "_service_info_redis":    frozenset({"redis"}),
    "_service_info_elasticsearch":    frozenset({"http", "https"}),
    "_service_info_memcached":   frozenset({"memcached"}),
    "_service_info_mongodb":   frozenset({"mongodb"}),
    "_service_info_snmp":     frozenset({"snmp"}),
    "_service_info_smb":     frozenset({"smb"}),
    "_service_info_modbus":     frozenset({"modbus"}),
    "_service_info_wins":    frozenset({"wins", "nbns"}),
    "_service_info_rsync":   frozenset({"rsync"}),
    "_service_info_couchdb":    frozenset({"http", "https"}),
    "_service_info_influxdb":   frozenset({"http", "https"}),
    "_service_info_ajp":        frozenset({"ajp13"}),
    "_service_info_erlang_dist": frozenset({"epmd"}),
    "_service_info_generic": frozenset({"unknown"}),
    "_service_info_mysql_creds": frozenset({"mysql"}),
    "_service_info_postgresql_creds": frozenset({"postgresql"}),
    "_service_info_http_basic_auth": frozenset({"http", "https"}),
    # OWASP full coverage probes
    "_web_test_ssrf_basic":            frozenset({"http", "https"}),
    "_web_test_account_enumeration":   frozenset({"http", "https"}),
    "_web_test_rate_limiting":         frozenset({"http", "https"}),
    "_web_test_idor_indicators":       frozenset({"http", "https"}),
    "_web_test_subresource_integrity": frozenset({"http", "https"}),
    "_web_test_mixed_content":         frozenset({"http", "https"}),
    "_web_test_js_library_versions":   frozenset({"http", "https"}),
    "_web_test_verbose_errors":        frozenset({"http", "https"}),
    "_web_test_java_servers":          frozenset({"http", "https"}),
    "_web_test_ognl_injection":        frozenset({"http", "https"}),
    "_web_test_java_deserialization":  frozenset({"http", "https"}),
    "_web_test_spring_actuator":       frozenset({"http", "https"}),
}

# =====================================================================
# Local worker threads per node
# =====================================================================

LOCAL_WORKERS_MIN = 1
LOCAL_WORKERS_MAX = 16
LOCAL_WORKERS_DEFAULT = 2

# =====================================================================
# Port lists
# =====================================================================

COMMON_PORTS = [
  21, 22, 23, 25, 53, 80, 110, 143, 161, 443, 445,
  502, 1433, 1521, 27017, 3306, 3389, 5432, 5900,
  8080, 8443, 9200, 11211
]

ALL_PORTS = list(range(1, 65536))

# =====================================================================
# Geographic vantage-point comparison mode
# =====================================================================
# When comparison mode is enabled every selected node runs the SAME "comparison
# tier" of ports (so results can be compared across countries). The distribution
# choice controls what the tier is:
#   - SLICE (default): the tier is the standard COMMON_PORTS bundle; the
#     operator's chosen range is split across nodes for coverage (not compared).
#   - MIRROR: the tier is the whole chosen range (plus COMMON_PORTS), so every
#     port is compared across countries, at N x the work.

# Standard webapp/graybox feature bundle always run (mirrored to every node) in
# comparison mode so cross-country response divergence is meaningful even if the
# operator narrowed the selection. These are safe, unauthenticated checks; their
# methods are force-enabled (removed from excluded_features) when comparison
# mode is on. Referenced by feature id in FEATURE_CATALOG.
COMPARISON_GRAYBOX_BUNDLE_FEATURE_IDS = [
  "web_discovery",
  "web_hardening",
  "web_api_exposure",
]

# The backend release, recorded in every JobConfig at launch so a report names
# the scanner that produced it. `pentester_api_01.__VER__` must equal it (a test
# guards the pair; the plugin loader reads the literal there).
REDMESH_BACKEND_VERSION = "0.14.3"

# =====================================================================
# Risk score computation
# =====================================================================

RISK_SEVERITY_WEIGHTS = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 2, "INFO": 0}
RISK_CONFIDENCE_MULTIPLIERS = {"certain": 1.0, "firm": 0.8, "tentative": 0.5}
RISK_SIGMOID_K = 0.02  # retained: legacy logistic constant, no longer used for scoring
# Raw total that maps to 100. The score is log-compressed rather than logistic,
# because raw_total grows linearly with finding count and the logistic curve
# pinned at 100 once it passed ~300 — about eight CRITICAL findings. Three real
# archived runs spanning 46 to 600 findings all scored exactly 100, so the
# number could not move across a remediation cycle. See normalize_risk_score.
RISK_RAW_TOTAL_CEILING = 20000.0
RISK_CRED_PENALTY_PER = 15
RISK_CRED_PENALTY_CAP = 30
# An accepted default credential is direct access. The additive penalty alone,
# log-compressed, moved a real report one point (59 -> 60); any accepted
# credential now lifts the score to at least the CRITICAL tier (owner decision,
# RM-090).
RISK_CRED_SCORE_FLOOR = 80

# =====================================================================
# Job archive
# =====================================================================

JOB_ARCHIVE_VERSION = 1
MAX_CONTINUOUS_PASSES = 100

# Scan phases in execution order (5 phases total)
PHASE_ORDER = ["port_scan", "fingerprint", "service_probes", "web_tests", "correlation"]
PHASE_MARKERS = {
  "fingerprint": "fingerprint_completed",
  "service_probes": "service_info_completed",
  "web_tests": "web_tests_completed",
  "correlation": "correlation_completed",
}

# Graybox scan phases in execution order
GRAYBOX_PHASE_ORDER = [
  "preflight", "authentication", "discovery", "graybox_probes",
  "weak_auth",
]


# RM-279 §12.2: the framework hints a `custom` application record can carry. A hint, never a product key: it is
# never used for CVE matching.
FRAMEWORK_HINTS = ("flask", "express", "django", "laravel")


def port_key_order(key):
  """RM-165: sort key of a report port key (`443`, `443/<vhost>`, `443/<host>`, `53/udp`): the port, then the suffix."""
  head, _, tail = str(key).partition("/")
  return (int(head), tail) if head.isdigit() else (1 << 20, str(key))
