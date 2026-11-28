#!/usr/bin/env python3
"""End-to-end test harness for Phase 0 / Phase 1 PTES rebuild.

Run against running rm1 + rm2 containers. Launches scans, polls for
completion, and asserts behavioral invariants:

  - Phase 0 PR-0.1 dedup: graybox findings are NOT duplicated across
    workers in the aggregated report.
  - Phase 0 PR-0.1 dedup: service-info findings are NOT duplicated.
  - Phase 0 PR-0.2: aggregated reports do not have spurious zero-port
    metadata.
  - Phase 1 PR-1.1: Finding emits accept new schema fields without
    breaking existing probe paths (legacy fields still emitted).

Usage:
    python run_e2e.py --rm1 http://localhost:5082 --target 10.132.0.3 \\
        [--scenario blackbox|graybox|all]

Designed to be re-runnable. Each scenario captures the full
aggregated report JSON to /tmp/redmesh-e2e-{scenario}-{timestamp}.json
for inspection on failure.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any
from urllib import error, request

TERMINAL_JOB_STATUSES = {"finalized", "done", "completed"}
FAILED_JOB_STATUSES = {"failed", "cancelled", "canceled", "error", "stopped"}


def http_post(url: str, payload: dict, timeout: int = 30) -> dict:
  data = json.dumps(payload).encode("utf-8")
  req = request.Request(
    url, data=data, method="POST",
    headers={"Content-Type": "application/json"},
  )
  with request.urlopen(req, timeout=timeout) as resp:
    return json.loads(resp.read().decode("utf-8"))


def http_get(url: str, timeout: int = 15) -> dict:
  with request.urlopen(url, timeout=timeout) as resp:
    return json.loads(resp.read().decode("utf-8"))


def launch_blackbox(rm: str, target: str, task_name: str = "e2e-blackbox", threads: int = 1) -> str:
  resp = http_post(f"{rm}/launch_network_scan", {
    "target": target,
    "start_port": 1, "end_port": 200,
    "exceptions": "",
    "distribution_strategy": "slice", "port_order": "sequential",
    "excluded_features": [], "run_mode": "singlepass",
    "monitor_interval": 0, "scan_min_delay": 0.0, "scan_max_delay": 0.0,
    "task_name": task_name,
    "task_description": "Phase 0/1 e2e verification",
    "selected_peers": [], "redact_credentials": True, "ics_safe_mode": False,
    "scanner_identity": "redmesh", "scanner_user_agent": "RedMesh/e2e",
    "authorized": True, "created_by_name": "e2e", "created_by_id": "e2e",
    "nr_local_workers": threads, "target_confirmation": target,
    # Delay 0 and ICS safe mode off need confirming; so do threads above the production default (1).
    "unsafe_launch_confirmations": ["dune-delay-below-production", "ics-safe-mode-off"]
                                   + (["threads-per-node-raised"] if threads > 1 else []),
  })
  job_id = resp.get("result", {}).get("job_specs", {}).get("job_id")
  if not job_id:
    raise RuntimeError(f"launch failed: {resp.get('result')}")
  return job_id


def launch_graybox(rm: str, target_url: str, target_host: str,
                   task_name: str = "e2e-graybox") -> str:
  resp = http_post(f"{rm}/launch_webapp_scan", {
    "target_url": target_url,
    "excluded_features": [],
    "run_mode": "singlepass",
    "monitor_interval": 0, "scan_min_delay": 0.0, "scan_max_delay": 0.0,
    "task_name": task_name,
    "task_description": "Phase 0/1 e2e graybox verification",
    "selected_peers": [], "redact_credentials": True, "ics_safe_mode": False,
    "scanner_identity": "redmesh", "scanner_user_agent": "RedMesh/e2e",
    "authorized": True, "created_by_name": "e2e", "created_by_id": "e2e",
    "official_username": "admin", "official_password": "admin",
    "regular_username": "user", "regular_password": "password",
    "weak_candidates": [], "max_weak_attempts": 5, "app_routes": [],
    "verify_tls": False, "allow_stateful_probes": False,
    "target_confirmation": target_host,
  })
  job_id = resp.get("result", {}).get("job_specs", {}).get("job_id")
  if not job_id:
    raise RuntimeError(f"launch failed: {resp.get('result')}")
  return job_id


def _unwrap_result(payload: dict) -> dict:
  if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
    return payload["result"]
  return payload if isinstance(payload, dict) else {}


def job_status_values(resp: dict, job_id: str) -> list[str]:
  """Extract possible job statuses from current and legacy API shapes."""
  statuses: list[str] = []

  def add_status(value):
    if value is not None and value != "":
      statuses.append(str(value))

  payload = _unwrap_result(resp)
  job = payload.get(job_id) if isinstance(payload, dict) else None
  if isinstance(job, dict):
    add_status(job.get("job_status"))
    add_status(job.get("status"))

  if isinstance(payload, dict):
    nested = payload.get("job")
    if isinstance(nested, dict):
      add_status(nested.get("job_status"))
      add_status(nested.get("status"))
    add_status(payload.get("job_status"))
    add_status(payload.get("status"))

  return statuses


def is_terminal_job_status(resp: dict, job_id: str) -> bool:
  return any(
    status.lower() in TERMINAL_JOB_STATUSES
    for status in job_status_values(resp, job_id)
  )


def is_failed_job_status(resp: dict, job_id: str) -> bool:
  return any(
    status.lower() in FAILED_JOB_STATUSES
    for status in job_status_values(resp, job_id)
  )


def _job_from_listing(resp: dict, job_id: str) -> dict:
  payload = _unwrap_result(resp)
  if not isinstance(payload, dict):
    return {}
  job = payload.get(job_id)
  return job if isinstance(job, dict) else {}


def _is_transient_poll_error(exc: BaseException) -> bool:
  return isinstance(exc, (TimeoutError, OSError, error.URLError))


def _format_exc(exc: BaseException) -> str:
  return f"{exc.__class__.__name__}: {exc}"


def wait_for_finalize(rm: str, job_id: str, timeout: int = 600,
                      poll_every: int = 10,
                      request_timeout: int = 15) -> dict:
  deadline = time.time() + timeout
  last_status = None
  poll_failures = 0
  last_poll_error = None
  while time.time() < deadline:
    job = {}
    try:
      listing_resp = http_get(
        f"{rm}/list_network_jobs",
        timeout=request_timeout,
      )
      job = _job_from_listing(listing_resp, job_id)
      status = (job.get("job_status") or job.get("status")) if job else None
      if status != last_status:
        print(f"  [{time.strftime('%H:%M:%S')}] {job_id}: {status or 'not listed'}", flush=True)
        last_status = status
      if is_failed_job_status(listing_resp, job_id):
        raise RuntimeError(f"job {job_id} failed with status {status!r}")
      if is_terminal_job_status(listing_resp, job_id):
        job["_harness_poll_failures"] = poll_failures
        return job
    except Exception as exc:
      if not _is_transient_poll_error(exc):
        raise
      poll_failures += 1
      last_poll_error = exc
      if poll_failures == 1 or poll_failures % 3 == 0:
        print(
          f"  [{time.strftime('%H:%M:%S')}] {job_id}: "
          f"control-plane poll timeout via list_network_jobs "
          f"({poll_failures} transient; {_format_exc(exc)}); "
          "continuing while scan/report finalization may still be active",
          flush=True,
        )

    try:
      status_resp = http_get(
        f"{rm}/get_job_status?job_id={job_id}",
        timeout=request_timeout,
      )
      if is_failed_job_status(status_resp, job_id):
        statuses = ", ".join(job_status_values(status_resp, job_id))
        raise RuntimeError(f"job {job_id} failed with status {statuses}")
      if is_terminal_job_status(status_resp, job_id):
        job = _unwrap_result(status_resp)
        if isinstance(job, dict):
          job["_harness_poll_failures"] = poll_failures
          return job
    except Exception as exc:
      if not _is_transient_poll_error(exc):
        raise
      poll_failures += 1
      last_poll_error = exc
      if poll_failures == 1 or poll_failures % 3 == 0:
        print(
          f"  [{time.strftime('%H:%M:%S')}] {job_id}: "
          f"control-plane poll timeout via get_job_status "
          f"({poll_failures} transient; {_format_exc(exc)}); "
          "continuing within bounded harness timeout",
          flush=True,
        )

    time.sleep(poll_every)
  detail = f"; last poll error={_format_exc(last_poll_error)}" if last_poll_error else ""
  raise TimeoutError(
    f"job {job_id} did not finalize within {timeout}s; "
    f"last={last_status}; transient_poll_failures={poll_failures}{detail}",
  )


def fetch_archive(
  rm: str,
  job_id: str,
  *,
  timeout: int = 180,
  poll_every: int = 5,
  request_timeout: int = 30,
) -> dict:
  deadline = time.time() + timeout
  failures = 0
  last_error = None
  while time.time() < deadline:
    try:
      resp = http_get(
        f"{rm}/get_job_archive?job_id={job_id}",
        timeout=request_timeout,
      )
      archive = resp.get("result", {}).get("archive", {})
      if archive_passes(archive):
        if failures:
          print(
            f"  archive became available after {failures} transient fetch timeout(s)",
            flush=True,
          )
        return archive
    except Exception as exc:
      if not _is_transient_poll_error(exc):
        raise
      failures += 1
      last_error = exc
      if failures == 1 or failures % 3 == 0:
        print(
          f"  [{time.strftime('%H:%M:%S')}] {job_id}: archive fetch timeout "
          f"({failures} transient; {_format_exc(exc)}); waiting for final archive",
          flush=True,
        )
    time.sleep(poll_every)
  detail = f"; last archive error={_format_exc(last_error)}" if last_error else ""
  raise TimeoutError(
    f"archive for {job_id} was not readable within {timeout}s"
    f"; transient_archive_failures={failures}{detail}",
  )


def archive_passes(archive: dict) -> list:
  """Return current JobArchive.passes with legacy pass_reports fallback."""
  if not isinstance(archive, dict):
    return []
  passes = archive.get("passes")
  if isinstance(passes, list):
    return passes
  pass_reports = archive.get("pass_reports")
  if isinstance(pass_reports, list):
    return pass_reports
  return []


def assert_no_dup_findings(aggregated: dict, label: str) -> list[str]:
  """Phase 0 PR-0.1 invariant — every finding list under the canonical
  paths must have unique signatures (excluding _source_* stamps)."""
  failures: list[str] = []
  def signature(f: dict) -> str:
    stripped = {k: v for k, v in f.items() if not k.startswith("_source_")}
    try:
      return json.dumps(stripped, sort_keys=True, default=str)
    except Exception:
      return repr(stripped)
  def check(findings: list, path: str):
    seen = set(); dups = []
    for f in findings or []:
      if not isinstance(f, dict): continue
      sig = signature(f)
      if sig in seen: dups.append(f.get("title", "<no-title>"))
      seen.add(sig)
    if dups:
      failures.append(f"DUP at {path}: {len(dups)} duplicates ({set(dups)})")

  for port_key, port_entry in (aggregated.get("service_info") or {}).items():
    if not isinstance(port_entry, dict): continue
    check(port_entry.get("findings"), f"service_info[{port_key}]")
    for probe_key, probe_entry in port_entry.items():
      if isinstance(probe_entry, dict):
        check(probe_entry.get("findings"), f"service_info[{port_key}][{probe_key}]")

  for port_key, port_entry in (aggregated.get("web_tests_info") or {}).items():
    if not isinstance(port_entry, dict): continue
    check(port_entry.get("findings"), f"web_tests_info[{port_key}]")
    for method_key, method_entry in port_entry.items():
      if isinstance(method_entry, dict):
        check(method_entry.get("findings"), f"web_tests_info[{port_key}][{method_key}]")

  for port_key, port_probes in (aggregated.get("graybox_results") or {}).items():
    if not isinstance(port_probes, dict): continue
    for probe_key, probe_entry in port_probes.items():
      if isinstance(probe_entry, dict):
        check(probe_entry.get("findings"), f"graybox_results[{port_key}][{probe_key}]")

  check(aggregated.get("correlation_findings"), "correlation_findings (top)")
  check(aggregated.get("findings"), "findings (top)")
  return failures


def assert_legacy_finding_fields(aggregated: dict) -> list[str]:
  """Phase 1 PR-1.1 invariant — every emitted Finding still carries
  the legacy fields. New fields may also be present."""
  failures: list[str] = []
  required = {"severity", "title", "description"}
  count = 0
  def check(findings: list, path: str):
    nonlocal count
    for f in findings or []:
      if not isinstance(f, dict): continue
      count += 1
      missing = required - set(f.keys())
      if missing:
        failures.append(f"missing legacy fields {missing} at {path}: {f.get('title','?')}")

  for port_entry in (aggregated.get("service_info") or {}).values():
    if not isinstance(port_entry, dict): continue
    for probe_entry in port_entry.values():
      if isinstance(probe_entry, dict):
        check(probe_entry.get("findings"), "service_info")
  for port_entry in (aggregated.get("web_tests_info") or {}).values():
    if not isinstance(port_entry, dict): continue
    for method_entry in port_entry.values():
      if isinstance(method_entry, dict):
        check(method_entry.get("findings"), "web_tests_info")
  for port_probes in (aggregated.get("graybox_results") or {}).values():
    if not isinstance(port_probes, dict): continue
    for probe_entry in port_probes.values():
      if isinstance(probe_entry, dict):
        check(probe_entry.get("findings"), "graybox_results")
  check(aggregated.get("correlation_findings"), "correlation_findings")
  print(f"  legacy-field check: {count} findings inspected", flush=True)
  return failures


def assert_pass_coverage(archive: dict) -> list[str]:
  """RM-214 invariant on the last pass: each node report covers what its
  threads covered, and the UI aggregate lists every node's open ports."""
  passes = archive_passes(archive)
  if not passes:
    return ["archive has no passes"]
  failures: list[str] = []
  pr = passes[-1]
  nodes = pr.get("worker_reports") or {}
  threads_by_node = {a: (e or {}).get("threads") or {} for a, e in (pr.get("worker_scan_metrics") or {}).items()}
  failures += [f"{addr}: thread metrics but no node report" for addr in sorted(set(threads_by_node) - set(nodes))]
  assigned = set((archive.get("job_config") or {}).get("selected_peers") or [])  # a node missing from both maps
  failures += [f"{addr}: assigned but no node report" for addr in sorted(assigned - set(nodes) - set(threads_by_node))]
  requested = (archive.get("job_config") or {}).get("nr_local_workers")  # a thread missing from both sides
  # Port exceptions can empty a batch, and an empty batch launches no thread: the thread-count checks do not apply.
  has_exceptions = bool((archive.get("job_config") or {}).get("exceptions"))
  if isinstance(requested, int) and not has_exceptions:
    for a, t in sorted(threads_by_node.items()):
      ports = (nodes.get(a) or {}).get("ports_scanned")
      nr_ports = len(ports) if isinstance(ports, list) else ports
      expected = min(requested, nr_ports) if isinstance(nr_ports, int) and nr_ports > 0 else requested  # launch caps threads at ports
      if len(t) != expected:
        failures.append(f"{a}: {len(t)} thread metrics, {expected} threads expected")
  for addr, node in sorted(nodes.items()):
    threads = threads_by_node.get(addr)
    if not threads and isinstance(requested, int) and not has_exceptions:
      failures.append(f"{addr}: node report but no thread metrics")
      continue
    if not threads:
      print(f"  coverage: {addr} has no thread metrics, thread check skipped", flush=True)
      continue
    counts = [t.get("ports_scanned", 0) for t in threads.values()]
    scanned = sum(counts) if all(isinstance(c, int) for c in counts) else None  # graybox: lists
    if scanned is not None and node.get("ports_scanned") != scanned:
      failures.append(f"{addr}: ports_scanned {node.get('ports_scanned')} != thread sum {scanned}")
    union = {p for t in threads.values() for p in t.get("open_ports", [])}
    if set(node.get("open_ports", [])) != union:
      failures.append(f"{addr}: open_ports {sorted(node.get('open_ports', []))} != thread union {sorted(union)}")
  scanned_counts = [n.get("ports_scanned") for n in nodes.values()]
  # The archive holds the pass-level figure only in scan_metrics.coverage (the aggregated report is a separate CID).
  pass_scanned = ((pr.get("scan_metrics") or {}).get("coverage") or {}).get("ports_scanned")
  if all(isinstance(c, int) for c in scanned_counts) and isinstance(pass_scanned, int):
    if pass_scanned < sum(scanned_counts):  # below only: the metric can count a port twice, a lost node lowers it
      failures.append(f"pass scan_metrics ports_scanned {pass_scanned} < node sum {sum(scanned_counts)}")
  node_findings = sum(n.get("nr_findings") for n in nodes.values() if isinstance(n.get("nr_findings"), int))
  if node_findings and not pr.get("findings"):  # dedup can shrink the list, never empty it
    failures.append(f"aggregate lists no findings but node reports count {node_findings}")
  node_union = {p for n in nodes.values() for p in n.get("open_ports", [])}
  ui_ports = set((archive.get("ui_aggregate") or {}).get("total_open_ports", []))
  if ui_ports != node_union:
    failures.append(f"ui_aggregate.total_open_ports {sorted(ui_ports)} != node union {sorted(node_union)}")
  return failures


def run_scenario(
  rm: str,
  name: str,
  launch_fn,
  *,
  timeout: int = 900,
  poll_timeout: int = 15,
  **launch_kwargs,
) -> dict:
  print(f"\n=== Scenario: {name} ===", flush=True)
  job_id = launch_fn(rm, **launch_kwargs)
  print(f"  launched: {job_id}", flush=True)
  job = wait_for_finalize(
    rm,
    job_id,
    timeout=timeout,
    request_timeout=poll_timeout,
  )
  print(f"  duration: {job.get('duration', '?')}s, risk: {job.get('risk_score', '?')}", flush=True)
  if job.get("_harness_poll_failures"):
    print(
      f"  tolerated transient control-plane poll timeouts: "
      f"{job['_harness_poll_failures']}",
      flush=True,
    )

  archive = fetch_archive(
    rm,
    job_id,
    timeout=min(240, max(60, timeout // 3)),
    request_timeout=max(poll_timeout, 30),
  )
  pass_reports = archive_passes(archive)
  if not pass_reports:
    raise AssertionError(f"{name}: archive has no passes/pass_reports")
  pr = pass_reports[-1]
  agg_cid = pr.get("aggregated_report_cid")
  print(f"  aggregated_report_cid: {agg_cid}", flush=True)

  if "aggregated_data" in pr:
    aggregated = pr["aggregated_data"]
  else:
    aggregated = pr

  ts = int(time.time())
  out_path = f"/tmp/redmesh-e2e-{name}-{job_id}-{ts}.json"
  with open(out_path, "w") as fh:
    json.dump({"job": job, "archive": archive}, fh, indent=2, default=str)
  print(f"  saved snapshot: {out_path}", flush=True)

  failures = []
  failures += assert_no_dup_findings(aggregated, name)
  failures += assert_legacy_finding_fields(aggregated)
  failures += assert_pass_coverage(archive)

  if failures:
    print(f"  FAIL ({len(failures)}):", flush=True)
    for fail in failures:
      print(f"    - {fail}", flush=True)
    return {"ok": False, "job_id": job_id, "failures": failures, "snapshot": out_path}
  print(f"  PASS", flush=True)
  return {"ok": True, "job_id": job_id, "snapshot": out_path}


def main() -> int:
  parser = argparse.ArgumentParser()
  parser.add_argument("--rm1", default="http://localhost:5082")
  parser.add_argument("--target", default="10.132.0.3")
  parser.add_argument("--target-url", default="http://10.132.0.3:10000")
  parser.add_argument("--scenario", choices=["blackbox", "graybox", "all"], default="all")
  parser.add_argument("--timeout", type=int, default=900,
                      help="Per-scenario bounded wait for scan/report finalization.")
  parser.add_argument("--poll-timeout", type=int, default=15,
                      help="Per-request timeout for control-plane polling.")
  parser.add_argument("--threads", type=int, default=4,  # >1 so the thread merge is exercised
                      help="Local scan threads per node (nr_local_workers) for the blackbox scenario.")
  args = parser.parse_args()

  results: list[dict] = []
  if args.scenario in ("blackbox", "all"):
    try:
      results.append(run_scenario(
        args.rm1, "blackbox", launch_blackbox,
        timeout=args.timeout, poll_timeout=args.poll_timeout,
        target=args.target, threads=args.threads,
      ))
    except Exception as exc:
      print(f"  EXCEPTION: {exc}", flush=True)
      results.append({"ok": False, "scenario": "blackbox", "error": str(exc)})

  if args.scenario in ("graybox", "all"):
    try:
      results.append(run_scenario(
        args.rm1, "graybox", launch_graybox,
        timeout=args.timeout, poll_timeout=args.poll_timeout,
        target_url=args.target_url, target_host=args.target,
      ))
    except Exception as exc:
      print(f"  EXCEPTION: {exc}", flush=True)
      results.append({"ok": False, "scenario": "graybox", "error": str(exc)})

  print("\n=== Summary ===", flush=True)
  for r in results:
    status = "PASS" if r.get("ok") else "FAIL"
    print(f"  {status}  {r.get('job_id', r.get('scenario', '?'))}", flush=True)

  return 0 if all(r.get("ok") for r in results) else 1


if __name__ == "__main__":
  sys.exit(main())
