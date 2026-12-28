"""`mask_report_credentials`: the last masking layer over model-written report text. All values are invented."""

import json
import unittest

from extensions.business.cybersec.red_mesh.credential_redaction import (
  mask_log_excerpt,
  mask_report_credentials as mask,
  mask_report_object,
  mask_stored_report,
  redact_credential_text,
)

from .cost_growth import assert_cost_grows_slowly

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
  # account / secret with a login word in the sentence
  ("velvetmoon", "We authenticated to the panel using jsmith / {}."),
  ("Velvet99x", "Autentificarea reușește cu deploy / {}."),
  # a password in a URL, with characters that also end an authority
  ("Vel/vet99x", "ftp://anna:{}@files.example.com/pub"),
  ("p%40ss/w?rd#1", "https://svc:{}@host.local/x"),
  # keys that hold a secret
  ("ak_9fQ2mZ77", "api_key={}"),
  ("ak_9fQ2mZ77", "API key: {}"),
  ("tk9QmZ2xLp", "The token is {}."),
  ("velvetmoon9", "secret: {}"),
  # a password column of a table
  ("Velvet99x", "| Service | User | Secret |\n| --- | --- | --- |\n| ftp | anna | {} |"),
  ("velvetmoon", "| User | Password |\n|---|---|\n| bob | {} |"),
  # verb phrases
  ("velvetmoon", "The password {} was accepted."),
  ("velvetmoon", "Parola {} a fost acceptată."),
  ("velvetmoon", "Parola a fost setată la {}."),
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
  "Parola implicită este activă.", "Parole comune și previzibile permit accesul.", "Parola a fost compromisă.",
  "The default password is predictable.", "Parola a fost schimbată recent.",
  # permission pairs, settings and codes
  "Login files belong to root:wheel.", "The account has root:root ownership.", "Set secret: true in the login config.",
  "A07:2021 Identification and Authentication Failures.", "Authentication on node1:ssh is allowed.",
  "The login page is on app01:8443.", "Login requires username / password.", "Login over HTTP / HTTPS is allowed.",
  "The token is not rotated.", "Login files belong to root / wheel.",
  "| User | Password |\n|---|---|\n| bob | weak |",
  "| Account | Status |\n|---|---|\n| anna | velvetmoon |",
  "| Password | Result |\n|---|---|\n| Not set | Accepted |",
  "Accounts for DevOps / QA teams.",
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


# (text, expected): the whole result, so that nothing of a password may remain.
EXACT = (
  # a mask inside or around a value does not turn masking off
  ("admin:Velvet99x***", "admin:***"),
  ("The password is Velvet99x***.", "The password is ***."),
  ("password: Vel***99x", "password: ***"),
  # account wording before the password word
  ("The user root has password toor.", "The user root has password ***."),
  ("username admin, password letmein", "username admin, password ***"),
  ("The account john and password zebra were accepted.", "The account john and password *** were accepted."),
  ("Root has the password toor on SSH.", "Root has the password *** on SSH."),
  ("The user root has password root.", "The user root has password ***."),
  ("The default password is password.", "The default password is ***."),
  ("Using the credentials zebrafish against the service works.", "Using the credentials *** against the service works."),
  ("Utilizatorul root are parola toor.", "Utilizatorul root are parola ***."),
  # slash pairs near a login word
  ("Username/password: cisco / cisco", "Username/password: cisco / ***"),
  ("Username/password: cisco/cisco", "Username/password: cisco/***"),
  ("The login john / Velvet99x works.", "The login john / *** works."),
  ("Log in with the account john/wonderland.", "Log in with the account john/***."),
  ("The login succeeded for service accounts: mallory / s3cretpw.", "The login succeeded for service accounts: mallory / ***."),
  # emphasis around or before a value
  ("Login as **root**:**toor** works.", "Login as **root**:******* works."),
  ("The account **admin** / **Velvet99x** logs in.", "The account **admin** / ******* logs in."),
  ("The password is ** Velvet99x **.", "The password is ** *** **."),
  # pairs without a credential word
  ("root:toor gives full access.", "root:*** gives full access."),
  ("The shell opened for mallory:Vel!vet99 at once.", "The shell opened for mallory:*** at once."),
  # command-line options
  ("curl -u mallory:wonder https://host/x", "curl -u mallory:*** https://host/x"),
  ("Run it with --user mallory:wonder now.", "Run it with --user mallory:*** now."),
  ("mysql -u root -pwonderland", "mysql -u root -p***"),
  # login methods, not a pair; a real default pair stays masked
  ("SSH accepted password / publickey as login methods.", "SSH accepted password / publickey as login methods."),
  ("The server accepted user / password authentication only.", "The server accepted user / password authentication only."),
  ("SSH accepted admin / password.", "SSH accepted admin / ***."),
  ("sshpass -p wonderland ssh root@10.0.0.5", "sshpass -p *** ssh root@10.0.0.5"),
  ("tool --password wonderland --verbose", "tool --password *** --verbose"),
  ("tool --pass=wonderland", "tool --pass=***"),
  ("curl -uroot:toor http://h", "curl -uroot:*** http://h"),
  ("The credential 'admin:password' works.", "The credential 'admin:***' works."),
  # URLs
  ("redis://mallory:Ve@lvet99x@db01:6379/0", "redis://mallory:***@db01:6379/0"),
  ("GET /api?user=bob&token=abc123def&x=1", "GET /api?user=bob&token=***&x=1"),
  ("See http://h/x?password=wonderland.", "See http://h/x?password=***."),
  # ended by a semicolon
  ("Valid: admin:toor; guest:guest;", "Valid: admin:***; guest:***;"),
  ("The login admin / Velvet99x; then stop.", "The login admin / ***; then stop."),
  # colons inside the password
  ("admin:Vel:vet:99", "admin:***"),
  ("admin:Velvet:***", "admin:***"),
  ("The password is Velvet:***.", "The password is ***."),
  ("Accepted random creds mallory:ab:cd for the login.", "Accepted random creds mallory:*** for the login."),
  # a lone `&` belongs to the password
  ("password=ab&cd", "password=***"),
  ("password=ab&cd&user=bob", "password=***&user=bob"),
  # a warning that quotes a sentence
  ('Removed: "The user root has password toor."', 'Removed: "The user root has password ***."'),
  # a password of signs only, and a masked pair that is read again
  ("Login with password root:;;; worked.", "Login with password root:*** worked."),
  ("Login with password root:*** worked.", "Login with password root:*** worked."),
)

FACTS = (
  "tomcat:8080", "jenkins:8080 answers the login page.", "elastic:9200 needs no password.",
  "tomcat:CVE-2024-50379 affects the login.", "The password: CVE-2024-50379",
  "The password 'bypass in CVE-2024-6387 on db01:22' was noted.",
  "The accounts use TCP/UDP and HTTP/1.1 for login.", "Login and/or account review is needed.",
  "The login network 10.0.0.0/24 was tested on 2026/12/23.", "Accounts negotiate IPv4/IPv6 and TLSv1.2/TLSv1.3.",
  "The login endpoint /api/v2/users needs an account.", "The login uses the api/v2 route.",
  "The account has read/write and request/response logging.", "The login software is OpenSSL/3.0.2.",
  "Check the user interface/experience of the login.", "The admin account and password management are weak.",
  "The user account has password authentication enabled.", "The root account has password expiry disabled.",
  "The admin account and password policies need review.", "The credentials endpoint against brute force is weak.",
  "nmap -p 80,443 --open 10.0.0.5", "docker run -p 8080:80 nginx", "ssh -u root -p 22 host",
  "Use the --password-file option.", "The path /reset/password is exposed to anonymous accounts.",
  "step: 1. Open port ssh:22 and redis:7.2 with SHA256:abc123def.", "The meeting about access is at 10:30.",
  "The user guide is at https://host/x?page=2&sort=name.", "MAC 00:1a:2b:3c:4d:5e logged in as admin.", "Default credentials (SSH/Telnet) were tried.",
  '{"password":{"algorithm":"argon2id"}}', "docker run -v $PWD:/edge_node -w /edge_node img for the login",
  '<a href="/forgot">Password:</a>', 'tag mitre-attack:pattern="T1595" and npm:left-pad@^1.0.0 here',
  "hover:bg-[#fff] in the theme", "The login x86/x64 build.",
  "The server uses redis:7.2 and SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWG3hFuFU for login.",
  "Accounts are stored with password hashing.", "The user root has no password protection.", "docker run -u 1000:1000 img",
)


class TestLogAndStoredReport(unittest.TestCase):

  def test_a_password_glued_in_a_raw_reply_is_masked(self):
    for raw in ('{"overall_posture":"Password: Velvet99x', '{"a":"x\\nPassword: Velvet99x"}',
                '{"a":["admin:Velvet99x","b"]}', '{\\"password\\":\\"Velvet99x\\"}',
                '{"a":"The password is\\nVelvet99x"}'):
      with self.subTest(raw=raw):
        self.assertNotIn("Velvet99x", mask_log_excerpt(raw))

  def test_only_model_text_is_masked_and_the_stored_object_is_left_alone(self):
    stored = {"passes": [{"llm_analysis": "The password is Velvet99x.", "quick_summary": "pwd=Velvet99x",
                          "llm_report_sections": {"conclusion": "root:Velvet99x works"},
                          "findings": [{"title": "Default credentials accepted: admin:Velvet99x"}],
                          "report_cid": "Qm:Velvet99x"}],
              "ui_aggregate": {"latest_quick_summary": "The password is Velvet99x."}}
    before = json.dumps(stored, sort_keys=True)
    out = mask_stored_report(stored)
    self.assertEqual(json.dumps(stored, sort_keys=True), before)
    kept = out["passes"][0]
    self.assertEqual((kept["findings"], kept["report_cid"]),
                     (stored["passes"][0]["findings"], "Qm:Velvet99x"))
    for field in ("llm_analysis", "quick_summary", "llm_report_sections"):
      self.assertNotIn("Velvet99x", str(kept[field]))
    self.assertNotIn("Velvet99x", out["ui_aggregate"]["latest_quick_summary"])


class TestMaskReportCredentials(unittest.TestCase):

  def test_passwords_are_replaced(self):
    for secret, template in SECRETS:
      with self.subTest(template=template, secret=secret):
        out = mask(template.format(secret))
        self.assertNotIn(secret, out)
        self.assertIn("***", out)
        self.assertEqual(mask(out), out)

  def test_the_result_is_exact(self):
    for text, expected in EXACT:
      with self.subTest(text=text):
        self.assertEqual(mask(text), expected)
        self.assertEqual(mask(expected), expected)

  def test_harmless_text_is_unchanged(self):
    for text in HARMLESS + FACTS:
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
             "x.1", "1.1.", "admin:x1 ", "for admin ", "A1, ", "*", " ", "\t\n", '"', "user:", "user: ", "-",
             "***", "-p ", "-u x ", "?pwd=", "login a/b1 ", "| password ", "token: ", "login x / y ", "root:;; ")
    for unit in units:
      count = 625 // len(unit)
      for before, after in (("", ""), ("password ", "§")):
        with self.subTest(unit=unit, before=before):
          text = before + unit * (16 * count) + after
          assert_cost_grows_slowly(self, mask, before + unit * count + after, text, small_runs=16)
          once = mask(text)
          self.assertEqual(mask(once), once)

  def test_many_different_passwords_are_masked_in_linear_time(self):
    small, large = ({"a": " ".join(f"pwd=Zq{i}x!v" for i in range(count))} for count in (250, 4000))
    assert_cost_grows_slowly(self, mask_report_object, small, large, small_runs=16)
    self.assertNotIn("Zq", mask_report_object(large)["a"])

  def test_growth_is_linear_on_unbroken_runs(self):
    for build in (lambda n: "(" * n + ")" * n, lambda n: "admin:1." + "1" * (2 * n) + "!"):
      assert_cost_grows_slowly(self, mask, build(2000), build(32000), small_runs=16)
    small, large = ("default credential" + " " * count + "x" for count in (1000, 16000))
    assert_cost_grows_slowly(self, redact_credential_text, small, large, small_runs=16)

  def test_a_distinctive_password_is_hidden_wherever_the_report_repeats_it(self):
    out = mask_report_object({"a": "The password is Velvet99x.", "b": ["Rotate Velvet99x now, also (Velvet99x)."],
                              "c": "The password is sunshine.", "d": "The sunshine stays, as does Velvet99xy."})
    self.assertNotIn("Velvet99x ", str(out["b"]) + " ")
    self.assertEqual(out["b"], ["Rotate *** now, also (***)."])
    self.assertEqual(out["d"], "The sunshine stays, as does Velvet99xy.")
    self.assertEqual(mask("pwd=Velvet99x was seen; Velvet99x works."), "pwd=*** was seen; *** works.")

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


class TestWordings(unittest.TestCase):

  def test_clock_times_and_ipv6_addresses_are_no_passwords(self):
    for text in ("Login ended at 03:14.) Data was not lost.", "Login ended at 03:14:07.\u201d Then it closed.",
                 "The password was changed at 14:05.", "The login filter [2001:db8::15]:22 is open.",
                 "The account server fe80::1%eth0 answers on 2001:db8:0:1::/64."):
      with self.subTest(text=text):
        self.assertEqual(mask(text), text)

  def test_a_password_that_only_opens_like_a_clock_time_is_masked(self):
    self.assertEqual(mask("The password is 12:30:Vex9q for the account."), "The password is *** for the account.")

  def test_an_odd_number_after_a_password_option_does_not_raise(self):
    self.assertEqual(mask("The client displayed -p \u00b2."), "The client displayed -p \u00b2.")
    self.assertNotIn("7777", mask("mysql -u root -p " + "7" * 5000))

  def test_a_quoted_passphrase_in_a_password_column_is_masked(self):
    table = "| User | Password |\n| --- | --- |\n| admin | `Silver fern 2026!` |"
    self.assertEqual(mask(table), "| User | Password |\n| --- | --- |\n| admin | `***` |")

  def test_a_url_password_holding_a_quote_is_masked(self):
    out = mask('The URL ftp://guest:Ab"cd12x@10.0.0.5/ is scripted.')
    self.assertEqual(out, "The URL ftp://guest:***@10.0.0.5/ is scripted.")

  def test_further_realistic_wordings_hide_the_password(self):
    for text in ("svc_backup / {} gives a shell.", "The service accepts john.doe:{}.",
                 "Credentials: admin : {}.", "The password turned out to be {}.",
                 "The password was changed from {} to Cedar_5521.", "The password was changed from Cedar_5521 to {}.",
                 "The default password of {} was never rotated.",
                 "Parola contului de administrator este {}.", "Parola administratorului este {}.",
                 "Parola administratorului de baze de date este {}.", "{} este parola.",
                 "Parola a fost schimbat\u0103 din Cedar_5521 \u00een {}.", "Parola a fost schimbata din {} in Cedar_5521.",
                 "Parole g\u0103site: Cedar_5521, {} \u0219i Maple_3307.", "Parole precum {} sunt slabe."):
      with self.subTest(text=text):
        out = mask(text.format("Walnut_9833"))
        self.assertNotIn("Walnut_9833", out)
        self.assertNotIn("Cedar_5521", out)

  def test_ordinary_text_beside_login_words_stays(self):
    for text in ("Parola: obligatorie", "The login token grants user:read scope.",
                 "The account check reads root/shadow.", "The login service on sso:9000 answers.",
                 "The login flow between frontend / backend is logged.",
                 "Each login request / response pair is logged."):
      with self.subTest(text=text):
        self.assertEqual(mask(text), text)

  def test_an_id_or_version_hidden_once_stays_where_the_report_repeats_it(self):
    for value in ("MS17-010", "OpenSSH_8.2p1"):
      with self.subTest(value=value):
        out = mask_report_object({"a": f"The password: {value}", "b": f"Patch {value} now."})
        self.assertEqual(out["b"], f"Patch {value} now.")

  def test_invisible_characters_do_not_hide_a_password_word(self):
    self.assertNotIn("Velvet99x", mask("The pass\u00adword is Velvet99x."))



class TestPairAfterAccepted(unittest.TestCase):

  def test_accepted_before_a_pair_announces_a_login(self):
    for text in ("The mail host accepted demo / Sable42! during the test.",
                 "The mail host accepts demo:sable-harbor during the test.",
                 "The server accepted the demo / Sable42! today."):
      with self.subTest(text=text):
        self.assertNotRegex(mask(text), "Sable42|sable-harbor")

  def test_what_a_service_accepts_otherwise_stays(self):
    for text in ("The server accepted TLS 1.2 / TLS 1.3.", "The server accepts GET / POST requests.",
                 "It accepts TLSv1 / TLSv1.1 connections.", "The proxy accepted localhost:8080 as a target.",
                 "The API accepts HTTP / HTTPS.", "The form accepts name / value input.",
                 "The host accepted redis:7.2 clients.", "The service accepts read / write operations."):
      with self.subTest(text=text):
        self.assertEqual(mask(text), text)

if __name__ == "__main__":
  unittest.main()
