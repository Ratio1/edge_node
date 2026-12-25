# RedMesh Backend Agent Memory

Last updated: 2026-03-16T17:05:00Z

## Purpose

This file is the durable, append-only long-term memory for future agents working in the RedMesh backend implementation directory:

- [`extensions/business/cybersec/red_mesh/`](./)

Use it to preserve:
- code-level architecture facts
- backend-specific invariants
- important debugging references
- critical pitfalls
- timestamped memory entries for meaningful backend changes and major development stages

Do not rewrite history. Corrections belong in new log entries that reference earlier ones.

## Scope

This `AGENTS.md` is RedMesh-backend-specific.

Use the workspace-level memory for cross-repo planning and project-wide context:
- project-level RedMesh workspace `AGENTS.md`

Use this file for:
- backend implementation memory
- module boundaries
- orchestration and persistence invariants
- testing and debugging conventions
- significant backend change history

## Stable References

### Core Entry Points

- [`pentester_api_01.py`](./pentester_api_01.py)
- [`redmesh_llm_agent_api.py`](./redmesh_llm_agent_api.py)

### Core Subsystems

- [`services/`](./services)
- [`repositories/`](./repositories)
- [`models/`](./models)
- [`mixins/`](./mixins)
- [`worker/`](./worker)
- [`graybox/`](./graybox)

### Key Supporting Modules

- [`constants.py`](./constants.py)
- [`findings.py`](./findings.py)
- [`cve_db.py`](./cve_db.py)

### Tests

- [`tests/`](./tests)
- [`test_redmesh.py`](./test_redmesh.py)

### Historical Context

- [`.old_docs/HISTORY.md`](./.old_docs/HISTORY.md)

## Architecture Snapshot

RedMesh is a distributed pentest backend running on Ratio1 edge nodes. It coordinates scans across nodes, stores job state in CStore, persists large artifacts in R1FS, and exposes FastAPI endpoints consumed by Navigator and local operators.

High-level responsibilities:
- launch and coordinate network and graybox jobs
- distribute work across edge nodes
- track runtime progress
- aggregate worker reports
- finalize archives and derived metadata
- optionally run LLM analysis on aggregated reports
- expose audit, archive, report, progress, triage, and analysis APIs

### Current Major Boundaries

- `pentester_api_01.py`
  - main orchestration plugin
  - launch endpoints
  - process-loop coordination
  - API read paths

- `services/`
  - extracted lifecycle, query, launch, state-machine, control, finalization, resilience, and secret-handling logic

- `repositories/`
  - storage boundaries for CStore and R1FS-style artifacts

- `models/`
  - typed job/config/archive/report/triage structures

- `worker/`
  - network worker implementation and feature-specific probe modules

- `graybox/`
  - authenticated webapp scan models, runtime flow, auth lifecycle, safety gates, and probe families

- `mixins/`
  - live progress, reporting, risk scoring, attestation, and LLM behavior extracted from the main plugin

## Critical Invariants

### Storage and Ownership

- CStore job records are the shared orchestration state for distributed work.
- R1FS stores large immutable artifacts such as reports, configs, and archives.
- Finalized jobs are represented in CStore as stubs plus `job_cid`; archive payloads are authoritative for finalized history.
- Read paths for finalized data should prefer archive-backed retrieval over assuming live CStore detail still exists.

### Job Lifecycle

- Launcher node is responsible for distributed orchestration and finalization.
- Workers are selected per job and assigned explicit ranges/config.
- Aggregated analysis should run on the combined multi-worker report, not a single-worker report.
- A job should converge to an explicit terminal state; indefinite `RUNNING` due to a missing worker is a bug.

### Findings and Reports

- Structured findings are the backend contract; string-only vulnerability outputs are legacy history, not the target model.
- Severity, evidence, remediation, and typed finding metadata should remain normalized across network and graybox paths.
- Mutable analyst triage state must remain separate from immutable scan/archive records.

### Security and Secret Handling

- Archive/report redaction is not equivalent to secure secret persistence.
- Graybox secret storage boundaries are security-sensitive and should be treated as architecture, not cosmetic cleanup.
- Safe defaults matter for redaction, ICS-safe behavior, rate limiting, and authorization confirmation.

### Distributed Runtime State

- Shared job blobs are vulnerable to lost-update races if multiple nodes write unrelated fields concurrently.
- Worker-owned runtime state should prefer isolated records over concurrent writes into the same job document.
- Launcher-side reconciliation is safer than trusting many workers to merge shared orchestration state correctly.
- Nested config blocks should resolve through one shared shallow merge helper, with validation kept in subsystem-specific wrappers.

## Testing and Verification

Primary backend test commands:

```bash
cd edge_node
python -m pytest extensions/business/cybersec/red_mesh/test_redmesh.py -v
```

```bash
cd edge_node
python -m pytest extensions/business/cybersec/red_mesh/tests -v
```

Useful targeted runs:

```bash
cd edge_node
python -m pytest extensions/business/cybersec/red_mesh/tests/test_api.py -v
```

```bash
cd edge_node
python -m pytest extensions/business/cybersec/red_mesh/tests/test_regressions.py -v
```

```bash
cd edge_node
python -m pytest extensions/business/cybersec/red_mesh/tests/test_state_machine.py -v
```

## Debugging Conventions

- Prefer reading both live API state and persisted logs when investigating distributed-job issues.
- For finalized-job read bugs, verify whether the true source of truth is CStore stub data or archive data in R1FS.
- For stuck distributed jobs, inspect:
  - launcher job record
  - per-worker status/progress visibility
  - whether every assigned worker actually observed the job
  - whether missing workers were unhealthy at assignment time
- Distinguish clearly between:
  - scan execution failures
  - orchestration failures
  - archive/read-path failures
  - LLM post-processing failures

## Pitfalls

- `get_job_status` can look locally “complete” while the distributed job is still incomplete.
- Finalized jobs are pruned to CStore stubs; assuming live pass reports remain in CStore is incorrect.
- Shared CStore writes without guarded semantics can lose unrelated updates.
- LLM failure and analysis retrieval are separate problems; missing analysis text is not always a UI issue.
- Graybox and network paths now share more contracts than before; avoid fixing one while silently breaking the other.

## Mandatory BUILDER-CRITIC Loop

For every meaningful RedMesh backend modification, future agents must record and follow this loop in their work output and, for critical/fundamental changes, summarize the result in the Memory Log.

### 1. BUILDER

State:
- intent
- files or systems to change
- expected behavioral change

### 2. CRITIC

Adversarially try to break the change:
- wrong assumptions
- orchestration/storage mismatches
- regressions
- security impact
- distributed-state edge cases
- missing tests
- missing docs
- operational risks

### 3. BUILDER Response

Refine or defend the change:
- what changed after critique
- what remains risky
- exact verification commands
- actual verification results

Minimum bar:
- no meaningful RedMesh backend change is complete without a documented CRITIC pass
- no critical orchestration/storage change is complete without verification commands and results
- if verification cannot run, record that explicitly

## Memory Log (append-only)

Only append entries for critical or fundamental RedMesh backend changes, discoveries, or horizontal insights. Do not add routine edits.

### 2025-08-27 to 2025-10-04

- Stage: initial RedMesh backend creation and early productionization.
- Change: established the original distributed pentest backend with `pentester_api_01.py`, `PentestLocalWorker`, basic service probes, and early web checks.
- Change: added the first test suite and expanded protocol/web coverage beyond basic banner grabbing.
- Horizontal insight: RedMesh started as a network-first scanning backend and only later grew into a richer orchestration and analysis platform.

### 2025-12-08 to 2025-12-22

- Stage: distributed orchestration hardening and feature-catalog expansion.
- Change: added startup coordination fixes, chainstore handling fixes, and a major overhaul of multi-node job coordination.
- Change: introduced the feature catalog and explicit capability-driven execution model in [`constants.py`](./constants.py).
- Horizontal insight: the December 2025 update was the major transition from a simple scanner plugin to a configurable distributed scanning platform.

### 2026-01-28 to 2026-02-19

- Stage: worker-state fixes, LLM integration, deep probes, structured findings, and web architecture refactor.
- Change: fixed worker-entry handling from CStore, then added DeepSeek-backed LLM analysis through a dedicated agent path.
- Change: expanded deep service probes across SSH, FTP, Telnet, HTTP, TLS, databases, and infrastructure protocols.
- Change: split monolithic web logic into OWASP-aligned mixins and completed the migration to structured findings plus CVE matching.
- Horizontal insight: by 2026-02-19, structured findings became the core backend contract and should be treated as foundational rather than optional formatting.

### 2026-02-20

- Stage: security-control baseline added across backend and Navigator integration.
- Change: added credential redaction, ICS safe mode, rate limiting, scanner identity controls, audit logging, and authorization gating.
- Horizontal insight: RedMesh security controls affect the full path from UI input to backend runtime and archive persistence; future changes should be reviewed end-to-end, not only in the plugin code.

### 2026-03-07 to 2026-03-10

- Stage: observability and backend decomposition.
- Change: added live worker progress endpoints, per-thread metrics/ports visibility, node IP stamping, hard stop support, purge/delete flows, and improved progress loading.
- Change: refactored a growing monolith into more granular mixins, worker modules, and split tests.
- Horizontal insight: progress and observability became first-class runtime concerns, not just UI convenience features.

### 2026-03-10 to 2026-03-11

- Stage: graybox architecture introduction and typed execution boundaries.
- Change: introduced graybox core modules, auth/discovery/safety flows, worker/API integration, launch API split by scan type, feature capability modeling by scan type, and extracted launch strategies/state machine.
- Change: expanded graybox probes and tests, including access control, business logic, misconfiguration, and injection families.
- Horizontal insight: RedMesh is no longer only a distributed port scanner; it is a dual-mode backend with both network and authenticated webapp execution paths.
- Critical continuity rule: future agents must treat network and graybox paths as coupled contracts wherever findings, progress, launch state, and archive/read behavior overlap.

### 2026-03-12

- Stage: service extraction, repository/model boundaries, pass-cap hardening, and stronger storage design.
- Change: extracted query, launch, lifecycle, repository, and service boundaries from `pentester_api_01.py`.
- Change: enforced continuous-pass caps, normalized running-job state, introduced repository boundaries, and split graybox secrets from plain job config.
- Horizontal insight: after this stage, RedMesh backend work should prefer service/repository/model boundaries over adding more behavior directly to the monolithic plugin file.
- Critical continuity rule: storage-affecting work should flow through the typed repository/model/service boundaries unless there is a clear reason not to.

### 2026-03-13

- Stage: secret-boundary hardening, typed graybox artifacts, finding triage, resilience, and regression coverage.
- Change: hardened secret-storage boundaries, typed graybox runtime/probe/evidence flows, normalized graybox finding contracts, added finding triage state and CVSS metadata, and strengthened resilience/launch policy.
- Change: added regression and contract suites, hardened live progress metadata, hardened LLM failure handling, and preserved pass reports during finalization.
- Horizontal insight: RedMesh now has explicit architecture around evidence artifacts, triage state, and regression protection; future work should extend those contracts rather than bypass them.

### 2026-03-16

- Change: added this backend-local [`AGENTS.md`](./AGENTS.md) to keep RedMesh-specific implementation memory separate from workspace-level planning memory.
- Change: identified a distributed-job orchestration gap where an assigned worker can miss the initial CStore job announcement and the launcher can wait indefinitely.
- Change: added a companion implementation tracker for distributed job reconciliation in the shared RedMesh project docs.
- Horizontal insight: current launcher/worker orchestration is strong enough to distribute work, but not yet strong enough to guarantee convergence when a peer misses assignment visibility; future agents should treat worker-owned runtime state and launcher-side reconciliation as the preferred fix direction.

### 2026-03-16T17:05:00Z

- Change: extracted a generic nested-config resolver in [`services/config.py`](./services/config.py) and moved distributed job reconciliation config onto that shared path.
- Horizontal insight: RedMesh should centralize nested config block merge semantics, but keep validation local to each subsystem wrapper rather than introducing a broad deep-merge config framework prematurely.

### 2026-03-16T20:40:00Z

- Change: introduced a dedicated LLM payload-shaping boundary in [`mixins/llm_agent.py`](./mixins/llm_agent.py) so RedMesh no longer sends the full aggregated report directly to the LLM path.
- Change: added network and webapp-specific compact payload shaping, finding deduplication/ranking/capping, analysis-type budgets, and runtime payload-size observability.
- Verification: the known failing job `a3a357bc` dropped from `303,760` raw bytes to `21,559` shaped bytes for `security_assessment` and completed manually in `38.97s` on rm1 instead of timing out.
- Horizontal insight: RedMesh archive/report data and LLM reasoning data must remain separate contracts; future LLM work should extend the bounded payload model rather than re-coupling the agent to raw archived aggregates.

### 2026-05-05T22:10:00Z

- Change: remediated PTES reporting backend contracts: typed engagement/RoE/authorization now persist through launch/finalization, PTES narrative uses structured LLM sections without legacy raw scan-output LLM paths, production finding enrichment is load-bearing, dynamic reference cache data is threaded into scan records, engagement deletion uses real `JobStateRepository.get_job`/`put_job` semantics, and the e2e harness reads current `JobArchive.passes`.
- Change: engagement deletion now writes sanitized JobConfig state before deleting authorization documents, reports document-delete failures as unsuccessful, avoids deleting documents if CStore state persistence fails, and explicitly rejects immutable finalized archives with `unsupported_finalized_job`.
- Verification: `PYTHONPATH=/home/vitalii/remote-dev/repos/edge_node pytest -q extensions/business/cybersec/red_mesh/tests/test_api.py extensions/business/cybersec/red_mesh/tests/test_engagement_deletion.py extensions/business/cybersec/red_mesh/tests/test_e2e_harness.py extensions/business/cybersec/red_mesh/tests/test_authorization_upload.py extensions/business/cybersec/red_mesh/tests/test_finding_schema.py extensions/business/cybersec/red_mesh/tests/test_check_cves_enrichment.py extensions/business/cybersec/red_mesh/tests/test_dynamic_references.py extensions/business/cybersec/red_mesh/tests/test_probe_registry.py extensions/business/cybersec/red_mesh/tests/test_base_worker.py extensions/business/cybersec/red_mesh/tests/test_llm_input_isolation.py extensions/business/cybersec/red_mesh/tests/test_llm_output_validator.py extensions/business/cybersec/red_mesh/tests/test_llm_structured_service.py extensions/business/cybersec/red_mesh/tests/test_llm_fixture_cache.py extensions/business/cybersec/red_mesh/tests/test_llm_agent_structured_report.py` passed with 313 tests, 1 skipped, and 4 subtests; `python extensions/business/cybersec/red_mesh/tests/e2e/run_e2e.py --help` passed.
- Horizontal insight: PTES report data, LLM narrative input, finding identity/enrichment, and deletion semantics are coupled production contracts; future backend changes should preserve typed JobConfig as the source of truth and avoid side effects, such as document deletion, before durable state pointers are updated.

### 2026-05-07T08:43:00Z

- Change: moved finalized-job live-progress cleanup into the archive commit point, after the archive CID is verified and before CStore is pruned to the finalized stub.
- Change: updated the native semaphore contract test to read the current LLM mixin path after the mixin refactor.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_api.py -q` passed with 100 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests/test_integration.py -q` passed with 51 tests; `python -m pytest extensions/business/cybersec/red_mesh/test_native_api_semaphore_contract.py -q` passed with 4 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests extensions/business/cybersec/red_mesh/test_native_api_semaphore_contract.py -q` passed with 1112 tests, 1 skipped, 3 warnings, and 4 subtests.
- Horizontal insight: finalized-job archive pruning should clear worker-owned runtime state only after archive durability is verified, while the full worker map is still available.

### 2026-05-07T10:13:09Z

- Change: removed the dev fixture-cache wrapper from the production structured LLM `/chat` adapter in [`mixins/llm_agent.py`](./mixins/llm_agent.py), while keeping `llm_fixture_cache` available for explicit test-only use.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_llm_agent_injection.py extensions/business/cybersec/red_mesh/tests/test_llm_fixture_cache.py extensions/business/cybersec/red_mesh/tests/test_llm_structured_service.py extensions/business/cybersec/red_mesh/tests/test_llm_agent_validator.py extensions/business/cybersec/red_mesh/tests/test_llm_agent_structured_report.py extensions/business/cybersec/red_mesh/tests/test_llm_agent_shape.py extensions/business/cybersec/red_mesh/tests/test_llm_input_isolation.py extensions/business/cybersec/red_mesh/tests/test_llm_output_validator.py -q` passed with 107 tests and 6 subtests.
- Horizontal insight: production LLM availability must not depend on `LIVE_LLM` or checked-in prompt fixtures; fixture replay belongs at explicit test boundaries, not inside runtime adapters.

### 2026-05-07T13:08:47Z

- Change: added deterministic packed participant-node IP metadata for RedMesh test/pass attestations. Each worker contributes one obfuscated bytes2 value and the packed form concatenates them, e.g. `0x0a030a040000`.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_hardening.py -q` passed with 15 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests/test_api.py -q` passed with 101 tests.
- Horizontal insight: until the on-chain attestation contract accepts participant IP bytes directly, RedMesh should preserve full participant-IP evidence in attestation metadata/timeline/archive without changing deployed contract function signatures.

### 2026-05-07T19:12:33Z

- Change: reverted the packed participant-node IP metadata implementation from RedMesh test/pass attestation records after confirming the current on-chain `ipObfuscated` field already represents the scanned target.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_hardening.py -q` passed with 14 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests/test_api.py -q` passed with 100 tests.
- Horizontal insight: keep the current distinction clear: `ip_obfuscated` is target IP obfuscation, while participant node IPs should only be reintroduced if the attestation contract/event schema explicitly requires them.

### 2026-05-09T14:09:57Z

- Change: introduced the first SOC/SIEM delivery boundary for canonical `redmesh.event.v1` events: Wazuh/generic SIEM HTTP JSON and syslog JSON delivery, bounded retries, idempotency headers/fields, HMAC signing, redacted failed-payload artifacts, and per-integration status updates.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_log_export.py extensions/business/cybersec/red_mesh/tests/test_wazuh_export.py extensions/business/cybersec/red_mesh/tests/test_integration_status.py extensions/business/cybersec/red_mesh/tests/test_integration_config.py -q` passed with 23 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed with 1205 tests, 1 skipped, 3 warnings, and 6 subtests.
- Horizontal insight: SOC adapters should remain isolated delivery boundaries fed by the canonical event contract; missing signing/configuration dependencies must be visible in integration status and must not block scan execution.

### 2026-05-09T14:22:55Z

- Change: added non-blocking SOC event hooks for launcher job-start events, pass completion, finding creation/triage, MISP export status, attestation status, and hard/terminal stop paths. Job/archive/stub models now preserve summary-only `soc_event_status`.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_event_lifecycle_hooks.py extensions/business/cybersec/red_mesh/tests/test_misp_export.py extensions/business/cybersec/red_mesh/tests/test_state_machine.py extensions/business/cybersec/red_mesh/tests/test_finalization_aggregation.py extensions/business/cybersec/red_mesh/tests/test_api.py extensions/business/cybersec/red_mesh/tests/test_integration.py extensions/business/cybersec/red_mesh/tests/test_regressions.py extensions/business/cybersec/red_mesh/tests/test_repositories.py -q` passed with 224 tests; `python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed with 1211 tests, 1 skipped, 3 warnings, and 6 subtests.
- Horizontal insight: lifecycle hooks should mutate only summary status and call isolated adapters through `services/event_hooks.py`; hook failures must degrade to SOC status/timeline metadata, never scan lifecycle exceptions.

### 2026-05-13T20:45:39Z

- Change: hardened OWASP API Top 10 graybox launch/runtime contracts: regular bearer/API-key credentials now flow through the existing encrypted `secret_ref` lane, secret refs fail closed when kind/storage/job ownership is invalid, API-native sessions validate with configured authenticated requests, and flat finding identity includes `scenario_id` plus endpoint evidence.
- Change: API probe families now emit explicit `INFO/inconclusive` findings for missing target inventory, require low-privilege sessions for BOLA/API6 checks, gate higher-risk API4/API8 probes behind operator opt-ins, and treat mutated-but-unverified stateful checks as inconclusive rather than clean.
- Verification: `python -m pytest extensions/business/cybersec/red_mesh/tests/test_secret_isolation.py extensions/business/cybersec/red_mesh/tests/test_api.py extensions/business/cybersec/red_mesh/tests/test_auth.py extensions/business/cybersec/red_mesh/tests/test_target_config.py extensions/business/cybersec/red_mesh/tests/test_graybox_finding.py extensions/business/cybersec/red_mesh/tests/test_stateful_contract.py extensions/business/cybersec/red_mesh/tests/test_probes_api_access.py extensions/business/cybersec/red_mesh/tests/test_probes_api_data.py extensions/business/cybersec/red_mesh/tests/test_probes_api_abuse.py extensions/business/cybersec/red_mesh/tests/test_probes_api_config.py extensions/business/cybersec/red_mesh/tests/test_probes_api_auth.py extensions/business/cybersec/red_mesh/tests/test_finalization_aggregation.py extensions/business/cybersec/red_mesh/tests/test_findings_redaction.py -q` passed with 302 tests and 10 subtests.
- Horizontal insight: API Top 10 graybox coverage is only meaningful when skipped scenarios are reported, low-privilege principals are real, and secret/runtime config boundaries line up from Navigator launch through worker resume and archive/report flattening.

### 2026-06-04T18:45:00Z

- Change: moved local CyberSecQwen structured report generation to local-only, schema-free chunks in [`services/llm_structured.py`](./services/llm_structured.py) and kept remote-provider structured output behavior unchanged.
- Change: [`mixins/redmesh_llm_agent.py`](./mixins/redmesh_llm_agent.py) now omits `response_format` for local structured chunks, caps local chunk wrapper calls at 120s, and persists chunk failure diagnostics without hiding completed scan findings.
- Verification: live rm3 precheck before implementation completed schema-free chunks in `61.892s`, `79.903s`, and `62.033s`; post-implementation live rm3 generation completed chunks in `77.623s`, `89.560s`, and `78.467s` with `response_format_seen=false`, final validation ok, `5090/metrics.requests_active=0`, and no grammar/schema parse errors in logs.
- Verification: `docker exec rm3 bash -lc 'cd /edge_node && python3 -m unittest extensions.business.cybersec.red_mesh.tests.test_llm_structured_service extensions.business.cybersec.red_mesh.tests.test_llm_agent_structured_report extensions.business.cybersec.red_mesh.tests.test_redmesh_llm_agent_api_provider'` passed with 43 tests; API Top10 vulnerable e2e job `2e7fb6a6` passed with 44 findings and persisted separate `llm_report_sections`.
- Horizontal insight: local CPU LLM report generation should be treated as a constrained orchestration path, not as a smaller copy of remote structured-output prompting; keep schema enforcement in Python and preserve scan findings independently from AI report success.

### 2026-05-14T05:14:40Z

- Change: closed a secret-ref ownership gap in OWASP API Top 10 graybox worker startup by passing the expected job id explicitly into secret resolution before `JobConfig` coercion can drop non-archived fields.
- Change: moved `PT-OAPI5-03` method-override control traffic fully under the `run_stateful()` gate, so `allow_stateful_probes=false` prevents all mutating requests, and added specific inconclusive-reason callbacks for stateful probes that need attribution-preserving outcomes.
- Change: bounded API4 high-limit probing at an effective request limit of `1000` and changed API3 mass-assignment rollback to fail when the probe introduced a previously absent field instead of writing `false` and claiming rollback success.
- Verification: targeted API/graybox suite passed with `306 passed, 10 subtests`; broad `extensions/business/cybersec/red_mesh/tests -q` run passed `1461` tests and `36` subtests with one unrelated pre-existing failure for missing `docs/suricata-security-onion-examples.md`.
- Horizontal insight: RedMesh stateful probe safety must be enforced at the first target-mutating byte, not only around the vulnerability-attribution request; request-count budgets also need per-request work bounds for resource-consumption probes.

### 2026-06-29T10:54:33Z

- Change: made launcher-owned scan finalization recover stale intermediate `COLLECTING`, `ANALYZING`, and `FINALIZING` jobs when no pass report has been committed, no archive CID exists, all expected workers are finished, and every worker report CID is present.
- Change: added explicit state-machine retry transitions from `ANALYZING` and `FINALIZING` back to `COLLECTING`; non-launcher nodes continue to skip finalization recovery.
- Verification: `docker exec rm3 bash -lc 'cd /edge_node && python3 -m unittest extensions.business.cybersec.red_mesh.tests.test_state_machine extensions.business.cybersec.red_mesh.tests.test_api.TestPhase2PassFinalization extensions.business.cybersec.red_mesh.tests.test_api.TestPhase3Archive'` passed with 51 tests.
- Horizontal insight: launcher-side finalization recovery should re-enter the existing pass aggregation/report/archive path only after worker-owned report artifacts are durable; worker and observer nodes must not mutate launcher-owned finalization state.

### 2026-09-10T09:32:03Z

- Change: RM-026 extends the RM-075 account reader with immutable role/tenant membership pairs;
  explicit empty memberships never enable legacy admin fallback, and malformed explicit scope or
  metadata denies the account. No endpoint policy, new token or tenant creation is introduced.
- Critic: preserve absent versus empty versus malformed scope; do not flatten tenant roles into
  global roles. Paired review caught Navigator SDK null-metadata normalization; Navigator now checks
  raw stored metadata and has a real-SDK regression. Both independent reviews pass after correction.
- Verification: `.venv/bin/python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed
  2,498 tests and 446 subtests, with 3 existing skips and 4 warnings. Identity/surface/config focused
  checks passed 38 tests and 139 subtests. Task and paired evidence remain in the hub RM-026 plan.

### 2026-09-10T10:07:36Z

- Change: added the pure existing-active-tenant named-role evaluator in `tenancy/policy.py`.
  Membership pairs are the only role authority; task decisions require resolved same-tenant assets,
  and tenant-only pentester authority additionally requires Allow Pentester. No endpoint uses it yet.
- Critic: scope membership roles before composing permissions; reject malformed context as a whole,
  and validate asset ownership before revealing the pentesting flag. Context/asset facts must be
  resolved server-side at future integration points, not constructed from caller claims. Capability
  exceptions, bootstrap/creation, inactive lifecycle, object/CID binding and audit persistence remain
  unfinished. Both independent implementation reviews passed without findings.
- Verification: `.venv/bin/python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed
  2,510 tests and 615 subtests, with 3 existing skips and 4 warnings. Focused policy/identity/surface/
  config checks passed 50 tests and 308 subtests. No new token or wallet-signing work.

### 2026-09-10T10:51:53Z

- Change: added read-only `tenancy/ports.py`, `adapters/cstore_tenant.py` and `resolution.py`.
  Stored identity/scope precedes tenant reads, real active tenant/eligible role precedes asset reads,
  and final policy alone releases immutable context. No endpoint imports or activates this boundary.
- Critic: core truncates hkey hashes and can swallow read failures as None. Full namespace/IDs are
  encoded in field keys and validated in records; surfaced errors yield generic unavailable, while
  None remains not found. Tests pin hash collisions, corrupt bindings, revoked authority, denial
  ordering and asset-list mutation. Non-task context never carries unvalidated caller asset IDs.
  Both independent implementation reviews passed without findings; 57,600 main-thread comparisons
  to the prior policy matched. No atomic snapshot, writer/publication or deployment binding claimed.
- Verification: `.venv/bin/python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed
  2,529 tests and 709 subtests, with 3 existing skips and 4 warnings. Focused resolution/policy/identity/
  surface/config checks passed 69 tests and 402 subtests. Original policy tests remain unchanged.

### 2026-09-10 — RM-026 persistent administration

- BUILDER: seven POST administration endpoints reuse stored identity and tenant policy; source
  enablement defaults false and deployment namespace is explicit. Backend owns tenant/domain/receipt
  records; Navigator alone writes account memberships through its SDK. No job isolation is implied.
- CRITIC: publication is the final active-tenant write and the completion marker. An uncertain
  successful activation must not make a retry re-grant a removed initial administrator. Pending
  receipts bind creator, normalized intent and admin incarnation; changed intent conflicts before
  writes. Shared process locking and strict read-back mitigate local races, not the owner-accepted
  CStore stale/uncertain distributed state risk documented in the hub RedMesh summary.
- BUILDER response: tests cover every staged write failing before/after mutation, no-op success,
  recreated/revoked accounts, concurrent service instances, scoped lists/counts and last observed
  Tenant Admin protection. Read-back compares serialized JSON types, avoiding Python `True == 1`.
  Account enumeration returns validated projections only; its 10,000-row cap bounds projection work,
  not core `hgetall` allocation. Preserve the original policy tests and two model-token gates.
- Paired critique correction: ordinary tenant reads and membership approvals validate the tenant's
  creation receipt and domain binding too, not only prepare/activate. Corrupt or missing publication
  bindings yield unavailable without mutation; six negative binding cases pin this boundary.
- Verification: `.venv/bin/python -m pytest extensions/business/cybersec/red_mesh/tests -q` passed
  2,561 tests and 769 subtests, with 3 existing skips and 4 warnings. Independent paired review,
  Navigator verification and remaining phase evidence are recorded in the hub RM-026 execution plan.

### 2026-09-10 — Persistent Allow Pentester policy control

- BUILDER: `update_tenant_allow_pentester` reuses stored scoped STA/SP authorization and verified
  administration writes. Desired-state retries reauthorize but preserve attribution when unchanged.
  Detail capability hints use the same resolved account as authorization; they are not write authority.
- CRITIC/response: generated FastAPI request models coerce bool fields, so this endpoint accepts
  `object` and enforces literal booleans in the service. Signature-derived JSON/Pydantic tests pin
  this boundary. Preserve tenant/publication fields and latest-change actor/time; uncertain writes
  or response failures are not rollback. Navigator ignores stale user/tenant mutation completions.
- Verification: full backend regression passed 2,570 tests and 798 subtests (3 existing skips,
  4 warnings). Paired reviews and Navigator checks are tracked in the hub RM-026 isolation-first plan.
  This administration control does not enable tenant-isolated jobs; preset assets, subfleet bindings,
  launch admission and worker checks remain required. The two existing model-token gates are unchanged.

### 2026-09-10 — Basic persistent tenant-node assignments

- BUILDER: `get_tenant_nodes` and `set_tenant_node_assignment` reuse the gated administration
  dispatcher and fresh stored tenant publication/identity checks. Reads require `reports:view`;
  the explicit `node_assignments:manage` operation grants writes only to scoped Super-Tenant Admins.
  The same resolved account supplies the display hint. Assignments are versioned `tenant_node`
  records bound to namespace, tenant and exact case-preserving node address, not node aliases.
- CRITIC/response: activation evaluates deployment peers lazily, after authorization, including
  unchanged retries; reads, denials and deactivation never evaluate that configuration. Strict
  object-transport/literal-boolean and Unicode address tests pin cross-language input semantics.
  Point reads, verified writes and enumeration share assignment validation, including inactive
  attribution. Filter foreign tenants before physical-key validation; malformed local rows fail
  closed. Canonical mutations do not scan or repair separate malformed physical rows. Fault fixtures
  independently encode the documented hash/tuple layout rather than using adapter internals.
- Same-state retries preserve attribution; changes preserve unknown fields. Uncertain writes can
  have succeeded and require reconciliation, not assumed rollback. The existing shared hash-wide
  enumeration cap and owner-accepted CStore consistency limitations still apply. These resource
  controls do not enable tenant execution or change launch/worker behavior or model-token gates.
- Verification: focused administration/store/policy/plugin/surface checks passed 81 tests and
  460 subtests. Full backend regression passed 2,585 tests and 901 subtests, with 3 existing skips
  and 4 warnings. Paired review and Navigator evidence are tracked in the hub RM-026 execution plan.

### 2026-09-11 — Preset asset administration prerequisite

- BUILDER: four gated POST methods list/get/create/update tenant-bound network, web/API and
  OpenAI-compatible model presets. Reads reuse fresh stored identity, published tenant and
  `reports:view`; only scoped STA/SP mutate. Capability hints use the same resolved account.
  A shared domain validator covers point reads, verified writes, enumeration and active counts,
  including inactive records. Legacy ownership-only projections fail closed without adoption.
- CRITIC/response: validate raw ASCII authority before URL normalization and strict UTF-8 at every
  bounded path-decoding round. Regression vectors reject Unicode hostname repair, bare hexadecimal
  hosts, ambiguous paths, secrets and nonliteral transport values. No DNS or target requests occur
  during CRUD. Preserve target kind, unknown stored fields and immutable creation attribution/digest.
  Create UUID replays reauthorize and return current edited/deactivated state. Complete-record
  versions reject stale changes; desired-state no-ops preserve attribution, even after uncertain writes.
- Verification: focused service/store/policy/plugin/surface checks passed 102 tests and 695 subtests.
  Two unchanged runs of `.venv/bin/python -m pytest extensions/business/cybersec/red_mesh/tests
  extensions/business/cybersec/red_mesh/test_native_api_semaphore_contract.py -q` each passed
  2,613 tests and 1,164 subtests, with 3 skips and 4 warnings, but failed the existing fingerprint
  wall-deadline assertion (approximately 158/160ms versus less than 100ms). The unchanged fingerprint
  test file alone passed 74 tests and 60 subtests. This is an unresolved full-suite timing gap, not
  a clean full regression or a proven root cause; no timing assertion was weakened. Final paired
  review, follow-up checks and Navigator evidence belong in the hub RM-026 execution plan.
- This slice does not enable tenant launches, preflights or workers. Full-record versions and
  process-local locking are not distributed CAS; accepted CStore uncertainty and enumeration limits
  remain. Network ports stay per job; model secondary destinations still require later admission.

### 2026-09-11 — Preset verification follow-up: isolate the deadline fixture

- The preceding unresolved full-suite timing gap was diagnosed rather than accepted as baseline.
  A comparable archived pre-change checkout passed with the same interpreter/native-runtime fixture;
  collection-only reductions and the first observer changed reproduction. A lower-perturbation
  observer reproduced the failure and measured a main-thread generation-2 GC pause of 144.9ms
  inside `_stop`, beginning about 10.2ms into the reader call. Connection cleanup afterward took
  only 0.74ms; dynamic mock shutdown was not the measured source of excess latency.
- CRITIC/response: the deadline test now explicitly collects prior-test cyclic garbage after fixture
  setup and before starting its stopwatch. GC remains enabled with unchanged thresholds during the
  timed call; the 200ms blocked iterator, 10ms budget, empty/incomplete result and under-100ms return
  assertion are unchanged. A post-timing assertion also verifies shutdown was called once. No
  production code or hard-real-time guarantee changed; the separate real-socket guards remain intact.
- Verification: the exact deadline test passed; the complete fingerprint file passed 74 tests and
  60 subtests. The original full backend command including the native semaphore contract then passed
  2,614 tests and 1,164 subtests, with 3 skips and 4 warnings, in 128.89s. This final run had no
  instrumentation or exclusions: `/tmp/rm026-assets-backend-full-final.log`. Independent source
  reviews of the timing correction passed; the reviewed asset product source remained unchanged.
  Paired Navigator reviews/checks and detailed diagnostic history are recorded in the hub RM-026
  execution plan. Preset administration still does not enable tenant launch/worker enforcement or
  global inventory cutover, and the accepted CStore limitations above still apply.

### 2026-09-11 — B2 tenant execution and archive commit boundaries

- BUILDER: paired launch/worker enforcement preserves the original tenant execution binding through
  actual worker entry, target/provider effects, config, archives and finalized stubs. The generated
  HTTP interpreter validates its real route models at import. Source rollout remains disabled.
- CRITIC/response: archive checks include cached returns and the stub writer's own current read,
  before terminal shortcuts or revision coercion. Require matching job IDs and exact integer values
  for present counters; finalized stubs legitimately omit counters. A caller's earlier successful
  read cannot authorize a later-observed stale commit. Preserve the captured snapshot through that
  boundary; denied commits never trigger bound cleanup or report success. This is not CStore CAS.
- Verification: permanent production-finalizer regressions were red before each correction; focused
  archive/model/legacy checks pass 128 tests/267 subtests. Three cross-assigned reviewers independently
  pass their non-authored B2 scopes after correction. Full RedMesh regression passes 2,819 tests and
  1,730 subtests, three existing skips/four warnings; native semaphore contract passes four tests.
  See the hub's `docs/_plans/2026-09-11-rm-026-complete-execution.md` for phase history and commit tracking.
- When changing these boundaries, read [tenant-execution-boundary.md](docs/tenant-execution-boundary.md)
  for compatibility and effect ordering. Tenant reads/caches, launcher lifecycle/takeover and
  operational activation remain later gates; B2 does not establish tenant-serving readiness.

### 2026-09-20 — RM-084 P7 account state authorization

- `authorize_account_state_change(actor, account_id, state, tenant_id=None)` approves archiving
  (`deactivated`) or restoring (`active`) an account per `redmesh-auth.md` §9, in that order, and
  writes nothing: the Navigator writes the state with the returned `accountGeneration`, so a record
  that moved meanwhile is refused at the write. The optional `tenant_id` is the workspace a
  tenant-side caller acts in; a target with rows outside it is `not_found`.
- `_members` now lists deactivated members with a `state` field (`deleting` stays hidden), so
  `memberCount`, `adminCount` and every last-admin check count **active** accounts only
  (`_active_tenant_admins`). Owner, 2026-09-20: `last_tenant_admin` refuses a platform caller too —
  no tenant is left without an active administrator.
- Deactivation needed no execution code: `resolve_actor` already 404s an inactive actor and
  `reauthorize_execution` already compares the generation, so a restored account's old binding is
  `account_changed`. Pinned by a new case in `test_tenant_execution.py`.
- Verification: `test_account_state_administration.py` (new, every §9 row incl. founder-unknown and
  the stale-enumeration last-admin counts), updated `test_tenant_administration.py`,
  `test_authz_surface.py` and `test_tenant_execution.py`; full RedMesh suite 5,499 tests and 2,478
  subtests pass, three pre-existing skips.

### 2026-09-21 — `TENANT_ADMINISTRATION_ENABLED` removed

- The flag (added 2026-09-10 with persistent administration) gated only `_call_tenant_administration`.
  After RM-084 P6 every launch needs a tenant and an asset, and both are created only through the
  endpoints it gated, so a deployment left at the default `False` could sign in and do nothing. No
  deploy path ever set it (2026-09-21 cross-repo PR review). Removed rather than defaulted to true:
  a flag nobody can safely turn off is not a flag.
- `_call_tenant_administration` now builds its service through `_execution_service()`, so the
  namespace check and the service construction exist once. `TENANCY_NAMESPACE` stays the only
  tenancy precondition; unset still answers `unavailable` (503) before any store access.
- Tests: `test_plugin_config.py` pins that the key is absent from `_CONFIG`; the two "disabled →
  503, no storage" tests were narrowed to the namespace cases (`None`, blank, non-string) and
  renamed `test_missing_namespace_*`; stray `cfg_tenant_administration_enabled` fixture attributes
  dropped. Dev-node stream configs may still carry the key; the plugin ignores unknown config keys.

### 2026-10-06 — RM-109 phase 2: tenant drafts

- BUILDER: `tenant_draft` record kind (`tenancy/drafts.py`: vocabulary, validator, completeness, DTO)
  and seven `authorize_platform`-gated POST endpoints (create/update/get/list/delete, document
  upload/download). Contract: hub `docs/resources/redmesh/contracts/onboarding-drafts.md`. The
  service writes under the administration lock; every document read/write/delete is the plugin's,
  outside it. Draft uploads reuse the contract checks with a `schema_version` 1.1 envelope naming
  `draft_id` and `document_kind`; the stored ref keeps the `_valid_contract` key set.
- CRITIC/response: a draft id is not a tenant id, so data maintenance classifies `tenant_draft`
  before its related-tenant check (current when the validator passes, else old/unrecognized; never
  orphan). A replaced or dropped file is deleted after the row stops naming it; a failed delete is
  logged with draft, slot and ref, the write stands (the file is then unreferenced). No draft
  answer reads the store: R1FS answers a timeout as no file, so a read failure must never be
  persisted as `missing`. An unreadable file is a 404 on download and is skipped on delete.
  Draft delete removes files first and refuses (`409 conflict`) a file attached meanwhile. No
  activation yet: `activation`/`last_release` stay null and a set marker locks the draft (phase 3).
- Verification: `tests/test_tenant_drafts.py` (new), `test_data_maintenance.py` (draft current, files
  in the inventory, malformed draft old/unrecognized) and `test_authz_surface.py` (96 endpoints).

### 2026-10-06 — RM-109 phase 3: draft activation, release, close

- BUILDER: `prepare_tenant(draft_id)` takes every creation field from the draft (caller fields are
  ignored); the plugin re-resolves the draft's files bound to draft and slot. Locked order:
  `draft_changed`, marker (`activation_in_progress` with `holder`), `draft_incomplete` with
  `missing`, existing checks, then on first preparation the uploader rule (platform role through
  the identity port, both paths) and `contract_in_use` (raw tenant/receipt scan, 503 past the cap).
  The marker is written before the receipt. Receipt and tenant gain the draft terms, bound like
  `contract`; tenant delete and `download_tenant_document` cover all three documents.
- CRITIC/response: release writes `last_release` while the marker is still set, then deletes tenant
  row, domain reservation and receipt, then clears the marker, so every crash point resumes. A
  marker without a receipt is told apart by `last_release` (resumed release), the domain
  reservation still bound to the marker (tenant activated then deleted: items set `missing`), or
  neither (preparation stopped before the receipt: files intact). No release deletes a file.
- Verification: `tests/test_tenant_drafts.py`, `test_tenant_contract.py` (uploader relaxed,
  draft envelope refused, `contract_in_use`), `test_data_maintenance.py`, `test_authz_surface.py`.

### 2026-10-07 — RM-109 phase 4: engagement drafts inside the tenant draft

- BUILDER: `engagement_draft` record kind (`tenancy/engagement_drafts.py`, `ted_<uuid>`, `parent` =
  `{draft_id}` or `{tenant_id}`), eight `authorize_platform`-gated endpoints (create/update/get/list/
  delete, pack upload/download, `activate_engagement_draft`). Fields are checked with the
  `tenancy/engagements.py` normalizers on every write (emptiness allowed) and in full at activation.
  The pack envelope is `redmesh_tenant_contract` 1.1 with `document_kind: engagement_pack` and
  `engagement_draft_id`; `read_engagement_document` accepts it. Collapsed tenant checklist: the
  `contract` item covers both tenant records, applicability is `required` and no longer decides
  completeness; `items.*.generated` and `document.generated` are validated (written by RM-110).
- CRITIC/response: activation is one locked call with no marker. An engagement `en_<uuid>` already
  under the parent tenant means a crash after the engagement was written, so the row is deleted and the
  call answers `replayed`, whoever calls; the refs are re-resolved outside the lock
  (`resolve_engagement_pack`) and compared under it (`draft_changed`); pack uploaders need the
  platform role instead of "equals creator"; `contract_in_use` covers engagement `documents[]`.
  `close_tenant_draft` re-homes the children before deleting the row; `delete_tenant_draft`
  cascades (children's files, rows, then its own); `delete_tenant` does not cascade, so data
  maintenance classifies a child with no parent `orphan/parent_gone`. `ted_` ids answer 404 as
  tenant and as engagement ids. `_engagement_draft_children` validates every `engagement_draft`
  row of the namespace, so one malformed child row fails `close_tenant_draft`, `delete_tenant_draft`
  and `list_engagement_drafts` closed (503) until data maintenance removes it.
- Verification: `tests/test_engagement_drafts.py` (new), `test_tenant_drafts.py` (collapsed
  checklist), `test_data_maintenance.py`, `test_authz_surface.py` (107 endpoints).

### 2026-10-07 — RM-110 phase 1: super-tenant profile, party block, generated-pack baseline

- BUILDER: `super_tenant_profile` record kind (`tenancy/super_tenant_profile.py`, one row per
  deployment, `ids = ["deployment"]`, eight 0-200 text fields) with `get_/update_super_tenant_profile`
  (`authorize_platform`-gated; the empty profile is answered without a write; `update` is partial
  and audited as `super_tenant_profile_updated` with the changed keys only). Tenant draft and tenant
  `legal` gain the optional party fields `address`, `vat_id`, `contact_name`, `contact_email`,
  `contact_phone` (`drafts.LEGAL_OPTIONAL_FIELDS`): `_legal` accepts a four-key block unchanged and
  writes no default, the draft validator completes an old block on a copy, DTOs answer absent
  optional fields as `""`. `store_generated_document` (one endpoint for `draft_id`/`contract` and
  `engagement_draft_id`/`engagement_pack`): the plugin stores bytes + `snapshot` in one
  `redmesh_tenant_contract` 1.1 envelope (`role: generated`) outside the lock, hashing both itself;
  the service writes the `generated` block and item state `generated` (new in `ITEM_STATES`; from
  `missing`, `generated`, `awaiting_signature`; `409 already_signed` otherwise). The draft's
  `contract` baseline is copied at activation as `contract_generated` on receipt and tenant.
- CRITIC/response: `contract_generated` sits outside the receipt's all-or-none draft set and is
  compared only when present, with the extra-on-tenant guard, so pre-RM-110 rows stay valid;
  `_tenant_document_refs` includes its ref so tenant delete removes the baseline file. The snapshot
  is checked as one JSON object of at most 64 KB and hashed exactly as sent (a strict canonical
  re-serialization check would refuse valid JS output over number formatting). `already_signed` and
  the formats are refused in the authorize step, before any store write; a stored row with state
  `generated` and no block is unreadable. `items_done` and completeness still count `signed` only.
- Verification: `tests/test_super_tenant_profile.py` (new), `test_tenant_drafts.py`,
  `test_engagement_drafts.py` (the generated pack now comes from the real endpoint),
  `test_tenant_administration.py`, `test_tenant_delete.py`, `test_tenancy_administration_store.py`,
  `test_data_maintenance.py`, `test_authz_surface.py` (110 endpoints).

### 2026-11-19 — RM-222: the tenancy namespace is derived, never configured

- The `TENANCY_NAMESPACE` config key is removed. The CStore partition for tenant data
  (`["redmesh","tenancy",1,<ns>]`, `["redmesh","tenancy-compliance",1,<ns>]`) is the pipeline stream id
  (deeploy `app_id`), read through `tenancy.tenancy_namespace(owner)`. No config, env var or request can
  choose it; a pipeline that still carries the key has no effect. This supersedes the 2026-09-21 note that
  `TENANCY_NAMESPACE` is the tenancy precondition: an empty stream id now answers `unavailable` (503).
- A fresh deeploy job has a new `app_id`, so it starts with an empty tenant partition. Existing data is
  migrated by hand (hub task RM-222 §Migration); there is no compatibility path.
- Tests set `_stream_id` on the plugin or owner stub instead of `cfg_tenancy_namespace`;
  `tests/test_tenancy_namespace.py` pins the accessor and `test_plugin_config.py` pins that the key is gone.

### 2026-11-20 — RM-222: the account hkey is derived, never configured

- `R1EN_CSTORE_AUTH_HKEY` is no longer read, from instance `ENV` or `os.environ`. The account store
  hash is `<pipeline name>:auth`, built by `tenancy.account_hkey(owner)` from the same stream id as the
  tenancy namespace; `CstoreAuthAccountReader._hkey` raises `IdentityStoreError` when it is empty
  (503 `identity_store_unavailable`). `AUTH_HKEY_ENV` is removed. A value still present has no effect.
- Deeploy still injects the variable into runner `ENV`; RedMesh ignores it. A fresh deeploy job starts
  with an empty account store.
- Tests set `_stream_id` on the owner or store stub (`FakeAdministrationStore._stream_id = "deployment"`)
  and expect the hash `deployment:auth`; `tests/test_tenancy_namespace.py` pins the derivation and that
  the env var is ignored.
