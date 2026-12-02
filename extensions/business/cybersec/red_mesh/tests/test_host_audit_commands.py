"""RM-167 Phase 3: the host audit allow-list, its parsers on recorded (synthetic) outputs and the three checks."""

import unittest
from unittest.mock import patch

from extensions.business.cybersec.red_mesh.findings import Finding, Severity
from extensions.business.cybersec.red_mesh.worker.host_audit import checks
from extensions.business.cybersec.red_mesh.worker.host_audit.commands import ALLOWED_COMMANDS

PARSER = {command.id: command.parser for command in ALLOWED_COMMANDS}

RPM = "openssl\t3.0.7-27.el9\tx86_64\nbash\t5.1.8-9.el9\tx86_64\n"
DPKG = "openssh-server\t1:8.9p1-3ubuntu0.10\tamd64\n\nlibc6\t2.35-0ubuntu3.8\tamd64\n"
DNF = ("RHSA-2030:0101 Important/Sec. openssl-1:3.0.7-28.el9.x86_64\n"
       "RHSA-2030:0101 Important/Sec. openssl-libs-1:3.0.7-28.el9.x86_64\n"
       "RHSA-2030:0102 Moderate/Sec.  curl-7.76.1-29.el9.x86_64\n")
SSHD = ("port 22\npermitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\n"
        "authorizedkeyscommand /usr/local/bin/keys --token=abc\nciphers aes256-gcm@openssh.com,aes128-ctr\n")
OS_RELEASE = 'NAME="AlmaLinux"\nID="almalinux"\nVERSION_ID="9.4"\nHOME_URL="https://example.invalid/"\n'
LOGIN_DEFS = "# comment PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t99999\nMAIL_DIR /var/spool/mail\nENCRYPT_METHOD SHA512\n"
DOCKER_PS = "3f2a1b|nginx:1.25|web|Up 3 hours|0.0.0.0:80->80/tcp\nbad line\n"


class TestAllowList(unittest.TestCase):

  def test_fixed_literal_commands(self):
    self.assertIsInstance(ALLOWED_COMMANDS, tuple)
    self.assertEqual([command.id for command in ALLOWED_COMMANDS], [
      "packages_rpm", "packages_dpkg", "cpanel_version", "security_updates", "sshd_effective", "os_release",
      "login_defs", "docker_version", "docker_containers"])
    for command in ALLOWED_COMMANDS:
      self.assertIsInstance(command.command, str)
      self.assertEqual(command.sudo, command.command.startswith("sudo -n "), command.id)
    self.assertEqual([command.id for command in ALLOWED_COMMANDS if command.sudo], ["sshd_effective"])


class TestParsers(unittest.TestCase):

  def test_packages(self):
    self.assertEqual(PARSER["packages_rpm"](RPM), {"manager": "rpm", "count": 2, "items": [
      {"name": "openssl", "version": "3.0.7-27.el9", "arch": "x86_64"},
      {"name": "bash", "version": "5.1.8-9.el9", "arch": "x86_64"}]})
    self.assertEqual(PARSER["packages_dpkg"](DPKG)["count"], 2)

  def test_cpanel_build(self):
    self.assertEqual(PARSER["cpanel_version"]("110.0 (build 23)\n"), {"version": "110.0.23"})
    self.assertEqual(PARSER["cpanel_version"]("garbage"), {})

  def test_security_updates(self):
    self.assertEqual(PARSER["security_updates"](DNF), {
      "count": 3, "severities": {"Important": 2, "Moderate": 1},
      "advisories": [{"id": "RHSA-2030:0101", "severity": "Important"},
                     {"id": "RHSA-2030:0102", "severity": "Moderate"}]})

  def test_key_value_parsers_keep_approved_keys_only(self):
    sshd = PARSER["sshd_effective"](SSHD)["settings"]
    self.assertEqual(sshd["permitrootlogin"], "yes")
    self.assertNotIn("authorizedkeyscommand", sshd)
    self.assertNotIn("abc", repr(sshd))
    self.assertEqual(PARSER["os_release"](OS_RELEASE), {"settings": {"ID": "almalinux", "VERSION_ID": "9.4"}})
    self.assertEqual(PARSER["login_defs"](LOGIN_DEFS),
                     {"settings": {"PASS_MAX_DAYS": "99999", "ENCRYPT_METHOD": "SHA512"}})

  def test_docker(self):
    self.assertEqual(PARSER["docker_version"]("24.0.7 24.0.7\n"),
                     {"client_version": "24.0.7", "server_version": "24.0.7"})
    self.assertEqual(PARSER["docker_containers"](DOCKER_PS), {"count": 1, "items": [
      {"id": "3f2a1b", "image": "nginx:1.25", "names": "web", "status": "Up 3 hours",
       "ports": "0.0.0.0:80->80/tcp"}]})


def _ok(**facts):
  return {key: {"status": "ok", **value} for key, value in facts.items()}


class TestChecks(unittest.TestCase):

  def test_cpanel_below_the_kev_fixed_build(self):
    rows = [Finding(severity=Severity.CRITICAL, title="kev", description="d", cve=("CVE-2030-0104",), kev=True),
            Finding(severity=Severity.HIGH, title="no kev", description="d", cve=("CVE-2030-0105",), kev=False),
            Finding(severity=Severity.LOW, title="eol", description="d")]
    with patch.object(checks.cve_db, "check_cves", return_value=rows) as check:
      found = checks.audit_findings(_ok(cpanel_version={"version": "110.0.23"}))
    check.assert_called_once_with("cpanel", "110.0.23")
    self.assertEqual([finding.title for finding in found], ["kev"])

  def test_pending_security_updates(self):
    facts = _ok(security_updates=PARSER["security_updates"](DNF))
    [finding] = checks.audit_findings(facts)
    self.assertEqual((finding.title, finding.severity), ("Security updates pending on the host", Severity.MEDIUM))
    self.assertIn("RHSA-2030:0101", finding.evidence)
    critical = checks.audit_findings(_ok(security_updates={"count": 1, "severities": {"Critical": 1}}))[0]
    self.assertEqual(critical.severity, Severity.HIGH)
    self.assertEqual(critical.evidence, "dnf updateinfo list --security lists pending security updates")
    many = [{"id": f"RHSA-2030:{n:04d}", "severity": "Moderate"} for n in range(12)]
    [capped] = checks.audit_findings(_ok(security_updates={"count": 12, "advisories": many}))
    self.assertTrue(capped.evidence.endswith("RHSA-2030:0009, and more"))
    self.assertNotIn("RHSA-2030:0010", capped.evidence)
    self.assertEqual(checks.audit_findings(_ok(security_updates={"count": 0})), [])

  def test_weak_sshd_settings(self):
    facts = _ok(sshd_effective=PARSER["sshd_effective"](SSHD))
    self.assertEqual([finding.title for finding in checks.audit_findings(facts)],
                     ["SSH server permits root login with any method (PermitRootLogin yes)"])


if __name__ == "__main__":
  unittest.main()
