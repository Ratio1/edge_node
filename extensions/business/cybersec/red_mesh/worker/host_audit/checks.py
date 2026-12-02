"""RM-167 Phase 3: the three concrete checks on the audit facts (design D-02). Package names and versions stay
facts: package-to-CVE matching is a follow-up."""

from ... import cve_db
from ...findings import Finding, Severity

_PROBE = "credentialed host audit"

# (setting, values that are weak, severity, title, remediation)
WEAK_SSHD = (
  ("permitemptypasswords", {"yes"}, Severity.HIGH, "SSH server accepts empty passwords (PermitEmptyPasswords yes)",
   "Set PermitEmptyPasswords no in sshd_config."),
  ("permitrootlogin", {"yes"}, Severity.MEDIUM, "SSH server permits root login with any method (PermitRootLogin yes)",
   "Set PermitRootLogin no, or prohibit-password where root keys are required."),
  ("hostbasedauthentication", {"yes"}, Severity.MEDIUM, "SSH server allows host-based authentication",
   "Set HostbasedAuthentication no in sshd_config."),
  ("ignorerhosts", {"no"}, Severity.MEDIUM, "SSH server honours .rhosts files (IgnoreRhosts no)",
   "Set IgnoreRhosts yes in sshd_config."),
)

_UPDATE_SEVERITY = (("Critical", Severity.HIGH), ("Important", Severity.MEDIUM))


def _facts(facts, command_id):
  entry = facts.get(command_id) or {}
  return entry if entry.get("status") == "ok" else None


def cpanel_findings(facts):
  """The KEV-listed CVE rows the vulnerability database matches for the installed cPanel build: a build below the
  KEV fixed build. Other rows (no KEV, end of life) are left to the banner path."""
  cpanel = _facts(facts, "cpanel_version")
  if not cpanel or not cpanel.get("version"):
    return []
  return [finding for finding in cve_db.check_cves("cpanel", cpanel["version"]) if finding.cve and finding.kev]


def security_update_findings(facts):
  updates = _facts(facts, "security_updates")
  if not updates or not updates.get("count"):
    return []
  severities = updates.get("severities") or {}
  severity = next((level for name, level in _UPDATE_SEVERITY if severities.get(name)), Severity.LOW)
  advisories = [entry["id"] for entry in updates.get("advisories") or []]
  shown = ", ".join(advisories[:10]) + (f" and {len(advisories) - 10} more" if len(advisories) > 10 else "")
  return [Finding(
    severity=severity,
    title="Security updates pending on the host",
    description=f"The {_PROBE} found {updates['count']} pending security updates in the package manager.",
    evidence=f"dnf updateinfo: {updates['count']} updates; by severity: "
             + ", ".join(f"{name} {count}" for name, count in sorted(severities.items()))
             + (f"; advisories: {shown}" if shown else ""),
    remediation="Apply the pending security updates (dnf upgrade --security) and restart the affected services.",
    owasp_id="A06:2021",
    cwe_id="CWE-1104",
    confidence="certain",
  )]


def sshd_findings(facts):
  sshd = _facts(facts, "sshd_effective")
  settings = (sshd or {}).get("settings") or {}
  return [Finding(
    severity=severity,
    title=title,
    description=f"The effective sshd configuration (sshd -T, read by the {_PROBE}) sets {key} {settings[key]}.",
    evidence=f"sshd -T: {key} {settings[key]}",
    remediation=remediation,
    owasp_id="A05:2021",
    cwe_id="CWE-16",
    confidence="certain",
  ) for key, weak, severity, title, remediation in WEAK_SSHD if settings.get(key, "").lower() in weak]


def audit_findings(facts):
  return cpanel_findings(facts) + security_update_findings(facts) + sshd_findings(facts)
