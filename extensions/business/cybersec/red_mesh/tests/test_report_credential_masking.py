"""`mask_report_credentials`: the last masking layer over model-written report text. All values are invented."""

import time
import unittest

from extensions.business.cybersec.red_mesh.credential_redaction import (
  mask_report_credentials as mask,
  mask_report_object,
)

# (text, expected). `{}` marks where the invented password stands.
SECRETS = (
  ("Orchid-18", "The account admin with password {} is active."),
  ("Velvet99x", "The host was compromised with the password {}."),
  ("Velvet99x", "{} is the password of admin."),
  ("Velvet99x", "The password is {}."),
  ("Velvet99x", "The password: {}"),
  ("Velvet99x", "pwd={}"),
  ("Velvet99x", "Set PWD={} in the file."),
  ("Velvet99x", "DB_PASSWORD={}"),
  ("Velvet99x", "password={}&user=bob"),
  ("Velvet99x", "The scanner logs in as admin / {}."),
  ("Velvet99x", "Login works with admin/{}."),
  ("Velvet99x", 'The password is "{}".'),
  ("Velvet99x", "The password is `{}`."),
  ("Velvet99x", "The password is **{}**."),
  ("Velvet99x", "**Password:** {}"),
  ("Velvet99x", "**Password**: `{}`"),
  ("Velvet99x", "| password: {} |"),
  ("Velvet99x", "The password for admin is {}."),
  ("Velvet99x", "The password of the root account is {}."),
  ("Velvet99x", "The password for admin {} was accepted."),
  ("Velvet99x", "The password was set to {}."),
  ("Velvet99x", "The password is currently {}."),
  ("Velvet99x", "The service accepts {} as the password."),
  ("Velvet99x", "The default password ({}) was accepted."),
  ("Velvet99x", "Username admin, password {}."),
  ("Velvet99x", "Sign in using password {} today."),
  ("Velvet99x", "The credentials are admin and {}."),
  ("Velvet99x", "Default credentials (admin, {}) work."),
  ("Velvet99x", "Attackers log in as root with {}."),
  ("Velvet99x", "The report lists root:{} as valid."),
  ("Velvet99x", "The account john:{} is enabled."),
  ("Velvet99x", "Authentication succeeds: `admin:{}`."),
  ("Velvet99x", "Login with SSH as **bob:{}**."),
  ("Velvet99x", "The pair (svc:{}) passes authentication."),
  ("Velvet99x", "ftp://anna:{}@files.example.com/pub"),
  ("Velvet99x", "mysql -u root -p {}"),
  ("Velvet99x", "Authorization: Basic {}"),
  ("Velvet99x", '{{"password": "{}", "user": "bob"}}'),
  ("Velvet99x", "Parola este {}."),
  ("Velvet99x", "Parola: {}"),
  ("Velvet99x", "Contul admin cu parola {} este activ."),
  ("Velvet99x", "Parola contului admin este {}."),
  ("Velvet99x", "{} este parola contului admin."),
  ("Velvet99x", "Datele de acces sunt admin / {}."),
  ("Velvet99x", "Datele de acces: admin:{}."),
  ("Velvet99x", "Parolă implicită: {}"),
  ("admin", "The login root:{} was accepted."),
  ("Velvet99x", "The password used: {}"),
  ("Summer", "The attacker used the password {}! to log in."),
  ("Kiwi55", "Passwords such as {} are trivial."),
  ("Kiwi55", "A password like '{}' is trivial."),
  ("Kiwi55", "The password, which is {}, was guessed."),
  ("Kiwi55", "Parola de administrator este {}."),
  ("Kiwi55", "S-a folosit parola implicită {}."),
  ("sunshine", "The password is {}."),
  ("sunshine", "Root access was gained with the password {}."),
  ("sunshine", "Password: {}"),
  ("changeme", "The default password is {}."),
  ("admin", "The password is {}."),
  ("letmein", 'The password "{}" was accepted.'),
  ("toor", "Accounts: root:{}, guest:guest."),
  ("hunter2", "admin:{} works."),
  ("1234", "The account john.doe:{} is enabled."),
  ("4711", "Log in as mysql:{} to the account."),
  ("P@ss.w0rd.1", "Accepted credential: admin:{}."),
  ("p@$$:w0rd", "The password is {}."),
  ("in)v]", "Login works with root:{}"),
  ("(empty)", "Accepted credential: admin:{}."),
  ("!?!", "The password is {}"),
  ("correct horse battery", "The password is '{}'."),
  ("Tulip#7", "Passwords: {}, Maple_22 and Cedar33."),
  ("Maple_22", "Passwords: Tulip#7, {} and Cedar33."),
  ("Juniper-2024", "An attacker who knows the password {} can sign in."),
  ("Juniper-2024", "The admin panel password remains {}."),
  ("qX7!kd", "The passphrase is {}, which is short."),
  ("Zebra42", "First admin:Lion77 works, then guest:{} and test:test."),
  ("Lion77", "First admin:{} works, then guest:Zebra42."),
  ("Winter2025", "The login admin / {} opens the console."),
  ("Winter2025", "Use pwd: {} to log in."),
  ("Winter2025", "password:{}"),
  ("Winter2025", "The password was found to be {}."),
)

HARMLESS = (
  "A strong password policy is missing.", "The password is weak.", "Password reuse across hosts is likely.",
  "Passwords are stored in plain text.", "The default password accepted by the service must change.",
  "No password is required.", "The password is not required for anonymous access.", "Enforce password rotation.",
  "Password spraying was not tested.", "The password field lacks autocomplete protection.",
  "Change the default password immediately.", "The password was accepted over cleartext HTTP.",
  "SSH password authentication is enabled.", "Disable password-based authentication.",
  "The password is the same on both accounts.", "The password is a common dictionary word.",
  "Passwords are hashed with MD5.", "The password hash uses SHA-256.", "The password is sent in cleartext.",
  "Use a password manager.", "The password length is below 8 characters.", "A password of 12+ characters is advised.",
  "The login page has no password lockout.", "The password for the admin account is weak.",
  "The password of the root account should be rotated.", "Password: not required.", "Password: none",
  "Weak password: the account can be guessed.", "This is the password policy we recommend.",
  "The service is password protected.", "Credential stuffing remains possible.",
  "Default credentials were accepted on the admin panel.", "Review the accounts and remove unused users.",
  "Parola este slabă.", "Politica de parole lipsește.", "Parolele sunt stocate în text clar.",
  "Nu este necesară o parolă.", "Schimbați parola implicită.", "Contul admin are o parolă slabă.",
  "Datele de acces trebuie protejate.",
  "MAC address 4F:1A:09:22:BC:01 was seen.", "The fingerprint part 4F:1A:09 matches the account key.",
  "The hash SHA256:abc123def was logged during authentication.", "IPv6 fe80::1ff:fe23:4567 answered.",
  "Testing began at 09:30 UTC with one account.", "The run ended 2026-12-23T09:30:00+00:00 after login.",
  "The ratio of failed to successful logins was 3:1.", "Services: ssh:22, http:80, https:443.",
  "The database answers on db01:3306 without authentication.", "Login is at 10.0.0.5:22 and needs an account.",
  "The host answers on [::1]:8080.", "Login at https://host:8443/login over TLS.", "See https://example.com:443/a?b=1.",
  "The server runs nginx:1.25 behind the login page.", "The image redis:7.2 has no password set.",
  "OpenSSH 8.9p1 accepts password logins.", "Apache/2.4.57 exposes the login form.", "TLSv1.2 protects the password.",
  "CVE-2024-6387 affects authentication.", "CWE-798 describes hard-coded credentials.", "Category A07:2021 applies.",
  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N affects login.", "The X-Frame-Options:DENY header is set on the login page.",
  "Content-Type:application/json is accepted by the login API.", "Strict-Transport-Security: max-age=31536000 is absent.",
  "Severity: High. Status: open.", "Impact: an attacker could log in.", "Note: rotate the account secrets.",
  "Evidence: the login returned HTTP 200.", "The path /admin/login is exposed.", "The admin/login page is public.",
  "Gain root/administrator access to the account.", "Separate admin/user roles for accounts.",
  "The client/server login uses TCP/IP.", "Grant read/write access per account.",
  "The admin and SSH-2.0 banners are visible.", "Log in as admin and review the settings.",
  "The user admin is a default account.", "Port 3306/tcp is open for the database account.",
  "The config is in app.py:42 near the login handler.", "Finding id:F-12 concerns authentication.",
  "Scan took 3m:20s.", "Version:2.10 of the login module.", "cpe:/a:openbsd:openssh:8.9 is listed.",
  "Windows path C:\\Users holds account data.", "Attackers may try default logins (see finding 2).",
  "The account lockout threshold is 5 attempts.", "OAuth2 login is configured.", "The host is compromised.",
  "Password attempts against CVE-2024-6387 were not made.", "The password prompt appears on OpenSSH 8.9p1.",
  "The password login is on db01:3306.", "Credentials were tested at 2026-12-23T09:30:00Z.",
  "The password file hash is 9f86d081884c7d659a2feaa0c55ad015.", "The password was checked at 09:30:00.",
  "Password authentication on 10.0.0.5:22 uses version 2.4.57.", "The password is hashed as sha256:9f86d081884c.",
  "Credential check: CVE-2023-48795 affects version 9.3p1.", "The account hash is $1$ salted.",
  "Passwords should expire every 90 days.", "The password reset link lacks expiry.",
  "Password authentication succeeds for the account.", "No password was needed to log in.",
  "The password is missing.", "The password is too short.", "Passwords are easily guessed.",
  "The password is stored unencrypted in the database.", "Password complexity requirements are not enforced.",
)

PUNCTUATION = (
  ("The login works (admin:Velvet99x).", "The login works (admin:***)."),
  ('He typed "admin:Velvet99x".', 'He typed "admin:***".'),
  ("The password is [Velvet99x], then stop.", "The password is [***], then stop."),
  ("(The password is Velvet99x.)", "(The password is ***.)"),
  ("Valid pairs: admin:Velvet99x; guest:Zebra42.", "Valid pairs: admin:***; guest:***."),
  ("The password is Velvet99x! Rotate it.", "The password is ***. Rotate it."),
  ("The password is Velvet99x? Unclear.", "The password is ***. Unclear."),
  ("The password Velvet99x! was used here.", "The password *** was used here."),
  ("Root login uses root:Velvet)99", "Root login uses root:***"),
  ("Password 'Velvet99x', username bob.", "Password '***', username bob."),
)


class TestMaskReportCredentials(unittest.TestCase):

  def test_passwords_are_replaced(self):
    for secret, template in SECRETS:
      with self.subTest(template=template, secret=secret):
        out = mask(template.format(secret))
        self.assertNotIn(secret, out)
        self.assertIn("***", out)
        self.assertEqual(mask(out), out)

  def test_harmless_text_is_unchanged(self):
    for text in HARMLESS:
      with self.subTest(text=text):
        self.assertEqual(mask(text), text)

  def test_only_the_password_is_replaced(self):
    for text, expected in PUNCTUATION:
      with self.subTest(text=text):
        self.assertEqual(mask(text), expected)
        self.assertEqual(mask(expected), expected)

  def test_the_case_table_is_wide(self):
    self.assertGreaterEqual(len(SECRETS) + len(HARMLESS) + len(PUNCTUATION), 150)
    self.assertGreaterEqual(len(HARMLESS), 75)

  def test_long_hostile_text_takes_linear_time(self):
    units = ("password ", "password is ", "a:", "admin / ", "(", ")", "!", "'", "password '", "://a:", "pwd=",
             "x.1", "1.1.", "admin:x1 ", "for admin ", "A1, ", "*", " ", "\t\n", '"', "user:", "user: ", "-")
    for unit in units:
      for text in (unit * (40000 // len(unit)), "password " + unit * (40000 // len(unit)) + "§"):
        with self.subTest(unit=unit):
          start = time.monotonic()
          once = mask(text)
          self.assertLess(time.monotonic() - start, 2.0)
          self.assertEqual(mask(once), once)

  def test_a_report_object_is_masked_without_changing_its_names(self):
    report = {"conclusion": "The password is Velvet99x.", "coverage_gaps": ("root:Velvet99x works",),
              "validation": {"warnings": [{"field": "conclusion", "code": "c", "message": "pwd=Velvet99x"}]},
              "attempts": 2}
    out = mask_report_object(report)
    self.assertNotIn("Velvet99x", str(out))
    self.assertEqual((out["attempts"], out["validation"]["warnings"][0]["field"]), (2, "conclusion"))
    self.assertIn("Velvet99x", report["conclusion"])
    split = mask_report_object({"a": "Valid credentials were found.", "b": "bob:Velvet99x"})
    self.assertEqual(split["b"], "bob:***")


if __name__ == "__main__":
  unittest.main()
