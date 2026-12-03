"""RM-167 Phase 3: the three concrete checks on the audit facts (design D-02). Package names and versions stay
facts: package-to-CVE matching is a follow-up."""

from ... import cve_db
from ... import cvss_vectors as V
from ...findings import Finding, Severity

_PROBE = "credentialed host audit"

# (setting, values that are weak, severity, CVSS vector, title, remediation). Empty passwords defeat the login
# (AUTH_DEFEATABLE, HIGH); the others leave a login path an attacker still has to satisfy (AC:H, C:L/I:L, MEDIUM).
WEAK_SSHD = (
  ("permitemptypasswords", {"yes"}, Severity.HIGH, V.AUTH_DEFEATABLE,
   "SSH server accepts empty passwords (PermitEmptyPasswords yes)", "Set PermitEmptyPasswords no in sshd_config."),
  ("permitrootlogin", {"yes"}, Severity.MEDIUM, V.BRUTE_FORCE_UNTHROTTLED,
   "SSH server permits root login with any method (PermitRootLogin yes)",
   "Set PermitRootLogin no, or prohibit-password where root keys are required."),
  ("hostbasedauthentication", {"yes"}, Severity.MEDIUM, V.BRUTE_FORCE_UNTHROTTLED,
   "SSH server allows host-based authentication", "Set HostbasedAuthentication no in sshd_config."),
  ("ignorerhosts", {"no"}, Severity.MEDIUM, V.BRUTE_FORCE_UNTHROTTLED,
   "SSH server honours .rhosts files (IgnoreRhosts no)", "Set IgnoreRhosts yes in sshd_config."),
)

# A Critical advisory pending: an unconfirmed exploitable flaw (HIGH); any other: outdated software (MEDIUM).
_UPDATE_CRITICAL = (Severity.HIGH, V.RCE_UNCONFIRMED)
_UPDATE_OTHER = (Severity.MEDIUM, V.UNSUPPORTED_SOFTWARE)
_EVIDENCE_ADVISORIES = 10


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
  severity, vector = _UPDATE_CRITICAL if severities.get("Critical") else _UPDATE_OTHER
  ids = [entry["id"] for entry in updates.get("advisories") or []]
  # At most 10 advisory ids; the rest are named only as "and more" (counts stay out of the evidence).
  advisories = ", ".join(ids[:_EVIDENCE_ADVISORIES]) + (", and more" if ids[_EVIDENCE_ADVISORIES:] else "")
  by_severity = ", ".join(f"{name} {number}" for name, number in sorted(severities.items()))
  # Counts stay in the description (target-stable: one worker audits the host); the evidence names the advisories.
  return [Finding(
    severity=severity,
    cvss_vector=vector,
    title="Security updates pending on the host",
    description=f"The {_PROBE} found {updates['count']} pending security updates ({by_severity}).",
    evidence=(f"dnf updateinfo list --security: {advisories}" if advisories
              else "dnf updateinfo list --security lists pending security updates"),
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
    cvss_vector=vector,
    title=title,
    description=f"The effective sshd configuration (sshd -T, read by the {_PROBE}) sets {key} {settings[key]}.",
    evidence=f"sshd -T: {key} {settings[key]}",
    remediation=remediation,
    owasp_id="A05:2021",
    cwe_id="CWE-16",
    confidence="certain",
  ) for key, weak, severity, vector, title, remediation in WEAK_SSHD if settings.get(key, "").lower() in weak]


def audit_findings(facts):
  return cpanel_findings(facts) + security_update_findings(facts) + sshd_findings(facts)
