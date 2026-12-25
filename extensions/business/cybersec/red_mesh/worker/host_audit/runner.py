"""RM-167 Phase 3: the network job hook of the credentialed host audit (design/scanning/credentialed-host-audit.md).

`run_host_audit(worker)` is the last phase of a network worker. It audits the worker's target over one open SSH port
of the worker's own batch (`_choose_port`), when the job's engagement asset holds an SSH host credential. The credential is
read at run time from the engagement row and the secret store (job facts hold no reference) and dropped after the
login. Any `credential_attempts` value allows it: the supplied principal's own login is not a credential guess.

Report: `state["host_audit"][host]` holds the facts, the executed-command log and the session status; the three
concrete checks' findings go to `service_info[port]["_host_audit_ssh"]`, where every report path reads findings.
Never stored: the secret, the username, raw command output or a config body.
"""

import threading
import weakref
from collections import OrderedDict
from datetime import datetime, timezone

from ...constants import DISTRIBUTION_MIRROR
from ...findings import probe_port_scope, probe_result
from ...tenancy.engagements import HOST_CREDENTIALS, stop_all_generation
from .checks import audit_findings
from .commands import ALLOWED_COMMANDS, NOT_PRESENT_EXIT
from .ssh import OUTCOME_OK, OUTCOME_STOPPED, AuditSession, AuditSessionError

PROBE_ID = "_host_audit_ssh"
SSH_PROBE = "_service_info_ssh"

# One section per host and pass on this node, whichever worker holds the host's SSH port(s), in any worker order.
# A worker that chose a port claims the audit (one session); a worker that cannot choose writes a skip record only
# while nobody audits and nobody recorded a skip, and the audit claim removes that record from the skipper's state.
# simplicity: in-process and bounded; a host with two SSH ports split across two SLICE nodes gets two sessions;
# revisit when an audited asset exposes SSH on more than one port.
_MAX_CLAIMS = 4096
_claims = OrderedDict()  # (job, pass, host) -> {"audited": bool, "skipper": weakref to the skipping worker, or None}
# A weak reference: the claim store never keeps a finished worker's state alive (a long CIDR job leaves many slots).
_claims_lock = threading.Lock()


def _slot(key):
  slot = _claims.setdefault(key, {"audited": False, "skipper": None})
  while len(_claims) > _MAX_CLAIMS:
    _claims.popitem(last=False)
  return slot


def _claim_audit(key):
  """Whether this worker audits the host: the first worker that chose a port. Drops a skip record already written."""
  with _claims_lock:
    slot = _slot(key)
    if slot["audited"]:
      return False
    slot["audited"] = True
    skipper = slot["skipper"]() if slot["skipper"] is not None else None
    if skipper is not None:
      skipper.state.pop("host_audit", None)
    slot["skipper"] = None
    return True


def _skip(worker, key, host, section, reason):
  """A skip record, unless the host is audited or already holds one on this node."""
  with _claims_lock:
    slot = _slot(key)
    if slot["audited"] or slot["skipper"] is not None:
      return
    slot["skipper"] = weakref.ref(worker)
    _record(worker, host, section, "skipped", reason)


def merge_host_audit(values):
  """The report merge of `host_audit` (node and thread reports): one whole section per host, never a deep mix.
  A section that is not a skip record wins (a SLICE job can split one host's SSH ports over two nodes, one of
  which skips); otherwise the first section stays."""
  merged = {}
  for value in values:
    for host, section in (value or {}).items():
      kept = merged.get(host)
      if kept is None or (_is_skip(kept) and not _is_skip(section)):
        merged[host] = section
  return merged


def _is_skip(section):
  return not isinstance(section, dict) or section.get("status") == "skipped"


merge_host_audit.merges_containers = True  # `_get_aggregated_report` calls it instead of the deep merge


def audit_scope(config):
  """What the hook needs from the job snapshot, or None for a job with no execution binding (no engagement)."""
  binding = config.get("execution_binding") if isinstance(config, dict) else None
  if not isinstance(binding, dict):
    return None
  participants = binding.get("participant_order") or []
  return {
    "tenant_id": binding.get("tenant_id"),
    "engagement_id": binding.get("engagement_id"),
    "engagement_asset_id": binding.get("engagement_asset_id"),
    "engagement_hash": binding.get("engagement_hash"),
    # Under MIRROR, and for the comparison tier, every node scans the same ports: only the first node audits.
    "lead_node": participants[0] if participants else None,
    "mirrored": str(config.get("distribution_strategy") or "").upper() == DISTRIBUTION_MIRROR,
    "comparison_ports": sorted(int(port) for port in config.get("comparison_ports") or []),
    "stop_generation": config.get("engagement_stop_generation") or 0,
  }


def _ssh_ports(worker):
  """This worker's open SSH ports of its target, each with the host key its SSH probe saw (None: none recorded)."""
  service_info = worker.state.get("service_info") or {}
  protocols = worker.state.get("port_protocols") or {}
  return {port: ((service_info.get(port) or {}).get(SSH_PROBE) or {}).get("host_key_sha256")
          for port in sorted(worker.state.get("open_ports") or [])
          if protocols.get(port) == "ssh" or SSH_PROBE in (service_info.get(port) or {})}


def _choose_port(ports, asset_key):
  """`(port, trusted key, reason)`. With the asset's fingerprint: the lowest port whose probe saw that key. Without
  one: only a single SSH port, with the key its probe saw. Any other case names no port, so no credential is sent."""
  if asset_key:
    matching = [port for port, key in ports.items() if key == asset_key]
    return (matching[0], asset_key, None) if matching else (None, None, "host_key_mismatch")
  if len(ports) > 1:
    return None, None, "ambiguous_ssh_port"
  port, key = next(iter(ports.items()))
  return (port, key, None) if key else (port, None, "no_trusted_host_key")


def _engagement_row(owner, scope):
  row = owner._execution_service().store.get("engagement", scope["tenant_id"], scope["engagement_id"])
  return row if isinstance(row, dict) and row.get("engagement_hash") == scope["engagement_hash"] else None


def _window_closed(row):
  try:
    return datetime.now(timezone.utc) >= datetime.fromisoformat(row["valid_until"])
  except Exception:
    return True


def _engagement_closed(row, scope):
  """Why the engagement allows no login now, or None. The worker's stop event covers a stop during the session."""
  if row.get("active") is not True:
    return "engagement_revoked"
  if _window_closed(row):
    return "engagement_window_closed"
  if row.get("suspended"):
    return "engagement_suspended"
  if stop_all_generation(row) > scope["stop_generation"]:
    return "engagement_stop_all"
  return None


def _fact(command, result):
  if result.outcome != OUTCOME_OK:
    return {"status": result.outcome}
  if result.exit_code == NOT_PRESENT_EXIT:
    return {"status": "not_present"}
  if result.exit_code != 0:
    return {"status": "error"}
  try:
    return {"status": "ok", **command.parser(result.stdout.decode("utf-8", "replace"))}
  except Exception:
    return {"status": "parse_error"}


def _stopped(worker):
  return worker.stop_event is not None and worker.stop_event.is_set()


def run_host_audit(worker, session_cls=AuditSession):
  """Never fails the scan: an unexpected error records `failed` / `internal_error` (its class name in the log only)."""
  try:
    _run(worker, session_cls)
  except Exception as exc:
    worker.P(f"Host audit failed: {type(exc).__name__}", color='r')
    section = (worker.state.get("host_audit") or {}).get(worker.target) or {"transport": "ssh", "port": None}
    _record(worker, worker.target, section, "failed", "internal_error")


def _run(worker, session_cls):
  scope = getattr(worker, "_host_audit_scope", None)
  if scope is None or worker.state.get("host_audit") or _stopped(worker):
    return
  ports = _ssh_ports(worker)
  if not ports:
    return
  owner = worker.owner
  shared = scope["mirrored"] or any(port in scope["comparison_ports"] for port in ports)
  if shared and getattr(owner, "ee_addr", None) != scope["lead_node"]:
    return
  host = worker.target
  identity = getattr(worker, "_execution_identity", None)
  key = (worker.job_id, identity[1] if isinstance(identity, tuple) and len(identity) > 1 else None, host)
  with _claims_lock:
    if _slot(key)["audited"]:
      return  # another worker of this node audits the host in this pass
  from ..transport_guard import exempt  # imported here, as the worker does: it loads `requests`
  section = {"transport": "ssh", "port": None, "engagement_asset_id": scope["engagement_asset_id"]}
  try:
    with exempt():  # the node's own record read, not scan traffic
      row = _engagement_row(owner, scope)
  except Exception:
    row = None
  if row is None:
    return _skip(worker, key, host, section, "engagement_unavailable")
  credential = (row.get(HOST_CREDENTIALS) or {}).get(scope["engagement_asset_id"])
  if credential is None:
    return  # an asset without a host credential skips the audit
  if credential.get("kind") != "ssh":
    return _skip(worker, key, host, section, "credential_kind_unsupported")
  reason = _engagement_closed(row, scope)
  if reason:
    return _skip(worker, key, host, section, reason)
  asset_key = credential.get("host_key_sha256")
  section["host_key_source"] = "asset" if asset_key else "probe"
  port, expected, reason = _choose_port(ports, asset_key)
  section["port"] = port
  if reason:
    section["ssh_ports"] = list(ports)
    return _skip(worker, key, host, section, reason)
  if not _claim_audit(key):
    return  # another worker of this node chose a port first
  _session(worker, host, port, section, scope, row, credential, expected, session_cls)


def _session(worker, host, port, section, scope, row, credential, expected, session_cls):
  from ...services.secrets import R1fsSecretStore  # imported here: the services package imports the worker
  from ..transport_guard import exempt
  try:
    with exempt():
      secret = R1fsSecretStore(worker.owner).load_host_credentials(
        credential.get("secret_ref"), tenant_id=scope["tenant_id"], engagement_id=scope["engagement_id"],
        asset_id=scope["engagement_asset_id"])
  except Exception:
    secret = None
  if not isinstance(secret, dict):
    return _record(worker, host, section, "failed", "credential_unavailable")
  session = session_cls(host, port, expected, stop_event=worker.stop_event)
  try:
    session.open(credential.get("username"), secret)
  except AuditSessionError as exc:
    if session.seen_key:
      section["host_key_sha256"] = session.seen_key
    reason = exc.args[0] if exc.args else "session_failed"
    return _record(worker, host, section, "skipped" if reason == "host_key_mismatch" else "failed", reason)
  finally:
    # Drops this hook's references to the secret after the login. Python cannot zero a string: the value stays in
    # memory until it is collected, and paramiko keeps a loaded private key for the transport's life.
    secret.clear()
    secret = None
  section["host_key_sha256"] = session.seen_key
  facts, commands, status, reason = {}, [], "completed", None
  try:
    for command in ALLOWED_COMMANDS:
      if _stopped(worker):
        status = "stopped"
        break
      if _window_closed(row):
        status, reason = "stopped", "engagement_window_closed"
        break
      result = session.run(command.command)
      commands.append({"id": command.id, "command": command.command, "exit_code": result.exit_code,
                       "bytes": result.nbytes, "elapsed_s": round(result.elapsed, 3)})
      facts[command.id] = _fact(command, result)
      if result.outcome == OUTCOME_STOPPED:
        status = "stopped"
        break
      if not session.alive:  # a watchdog ended an unanswered command
        status, reason = "failed", "session_ended"
        break
  finally:
    session.close()
  section.update(facts=facts, commands=commands)
  _record(worker, host, section, status, reason)
  findings = audit_findings(facts)
  if findings:
    with probe_port_scope(port):
      info = probe_result(findings=findings, probe_id=PROBE_ID)
    worker._minimise(info, PROBE_ID)
    worker.state["service_info"].setdefault(port, {})[PROBE_ID] = info
    for finding in info["findings"]:
      worker.metrics.record_finding(finding.get("severity", "INFO"))


def _record(worker, host, section, status, reason):
  section["status"] = status
  if reason:
    section["reason"] = reason
  worker.state["host_audit"] = {host: section}
  worker.P(f"Host audit on port {section['port']}: {status}" + (f" ({reason})" if reason else ""))
