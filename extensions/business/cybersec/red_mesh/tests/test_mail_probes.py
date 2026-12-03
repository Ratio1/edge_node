"""RM-166 Phase 4: Dovecot IMAP/POP3 probe, AUTH offered before STARTTLS, Mailpit SMTP, implicit-TLS routing."""
import json
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh import constants
from extensions.business.cybersec.red_mesh.constants import NETWORK_FEATURE_METHODS
from extensions.business.cybersec.red_mesh.cve_db import check_cves
from extensions.business.cybersec.red_mesh.worker import transport_guard
from extensions.business.cybersec.red_mesh.worker.correlation import apply_host_honeypot_verdict
from .conftest import DummyOwner, PentestLocalWorker
from .windows_fixture import Greet, Loop, Scripted

COMMON = "extensions.business.cybersec.red_mesh.worker.service.common"
IMAP_GREETING = b"* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN] Dovecot ready.\r\n"
IMAP_CAPS = (b"* CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN\r\n"
             b"a1 OK Pre-login capabilities listed, post-login capabilities have more.\r\n")
POP3_CAPS = (b"+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSTLS\r\nUSER\r\nSASL PLAIN\r\n.\r\n")
AUTH_TITLES = ("IMAP offers authentication before STARTTLS", "POP3 offers authentication before STLS")


def _worker(**attrs):
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-mail", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[143])
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  for name, value in attrs.items():
    setattr(worker, name, value)
  return worker


def _mail(*script, **attrs):
  server = Scripted(list(script))
  try:
    result = _worker(**attrs)._service_info_mail(("127.0.0.1"), server.port)
  finally:
    server.close()
  return result, server


def _titles(result):
  return [f["title"] for f in result["findings"]]


def _imap(greeting=IMAP_GREETING, caps=IMAP_CAPS):
  return _mail(Greet(greeting), caps, b"a2 OK Logout completed.\r\n")


def _pop3(greeting=b"+OK Dovecot ready.\r\n", caps=POP3_CAPS):
  return _mail(Greet(greeting), caps, b"+OK Logging out.\r\n")


class TestDovecot(unittest.TestCase):
  def test_dovecot_imap_is_named_from_the_greeting_and_a_well_formed_capability_reply(self):
    result, server = _imap()
    finding = next(f for f in result["findings"] if f["title"] == "Dovecot IMAP detected")
    self.assertEqual((finding["product"], finding.get("version", ""), finding["cve_data"]), ("dovecot", "", "no_feed_data"))
    sent = b"".join(server.received[0])
    self.assertIn(b"a1 CAPABILITY\r\n", sent)
    for forbidden in (b"LOGIN", b"AUTHENTICATE", b"STARTTLS", b"USER", b"PASS"):  # nothing sent can submit a credential
      self.assertNotIn(forbidden, sent)

  def test_dovecot_pop3_is_named_and_a_greeting_version_feeds_the_cve_lookup(self):
    with patch(f"{COMMON}.product_cves", return_value=("rows", [])) as lookup:
      result, server = _pop3(b"+OK Dovecot 2.3.19 ready.\r\n")
    self.assertIn("Dovecot POP3 2.3.19 detected", _titles(result))
    lookup.assert_called_once_with("dovecot", "2.3.19")
    self.assertEqual(b"".join(server.received[0]).split(b"\r\n")[0], b"CAPA")

  def test_another_products_greeting_names_no_dovecot(self):
    result, _ = _imap(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Cyrus IMAP v3.6.1 server ready\r\n")
    self.assertFalse([t for t in _titles(result) if "Dovecot" in t])

  def test_a_dovecot_greeting_without_the_protocol_behind_it_names_nothing(self):
    # An emulator that echoes a Dovecot banner and answers the capability command with junk.
    for result, _ in (_imap(caps=b"500 what\r\n"), _pop3(caps=b"-ERR unknown\r\n"), _imap(caps=b"a1 BAD no\r\n")):
      self.assertFalse([t for t in _titles(result) if "Dovecot" in t])

  def test_a_dovecot_cve_row_folds_under_the_honeypot_verdict(self):
    row = check_cves("openssh", "8.9")[0]
    with patch(f"{COMMON}.product_cves", return_value=("rows", [row])):
      result, _ = _imap()
    report = {"open_ports": list(range(1, 601)), "ports_scanned": 1000, "scan_metadata": {"os_claims": {}},
              "service_info": {143: {"_service_info_mail": result}}, "web_tests_info": {}}
    self.assertEqual(apply_host_honeypot_verdict(report), "port_ratio")
    cve_rows = [f for f in result["findings"] if f.get("cve")]
    self.assertTrue(cve_rows)
    self.assertEqual({f["confidence"] for f in cve_rows}, {"tentative"})

  def test_a_non_mail_answer_gives_no_finding_and_a_flood_is_bounded(self):
    result, server = _mail(Greet(b"HTTP/1.1 400 Bad Request\r\n\r\n"))
    self.assertEqual(result["findings"], [])
    self.assertEqual(b"".join(server.received[0]), b"")  # no command is sent to a service that is not IMAP or POP3
    result, _ = _mail(Greet(b"* OK " + b"A" * 300000))
    self.assertLessEqual(len(result["banner"]), 256)

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([Greet(IMAP_GREETING)])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    try:
      _worker()._service_info_mail("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)


class TestAuthBeforeStarttls(unittest.TestCase):
  def test_imap_and_pop3_that_offer_cleartext_auth_and_starttls_are_reported(self):
    self.assertIn(AUTH_TITLES[0], _titles(_imap()[0]))
    self.assertIn(AUTH_TITLES[1], _titles(_pop3()[0]))
    finding = next(f for f in _imap()[0]["findings"] if f["title"] == AUTH_TITLES[0])
    self.assertEqual(finding["severity"], "MEDIUM")

  def test_no_finding_when_the_server_hides_auth_until_tls_or_has_no_starttls(self):
    disabled = IMAP_CAPS.replace(b"AUTH=PLAIN", b"LOGINDISABLED")
    no_tls = IMAP_CAPS.replace(b" STARTTLS", b"")
    for caps in (disabled, no_tls):
      self.assertNotIn(AUTH_TITLES[0], _titles(_imap(caps=caps)[0]))
    hidden = POP3_CAPS.replace(b"USER\r\n", b"").replace(b"SASL PLAIN\r\n", b"")
    self.assertNotIn(AUTH_TITLES[1], _titles(_pop3(caps=hidden)[0]))

  def test_smtp_that_lists_auth_and_starttls_in_the_plain_ehlo_is_reported_from_ehlo_alone(self):
    sent = []

    def smtp(chunk):
      sent.append(chunk)
      cmd = chunk.split(b" ")[0].strip().upper()
      if cmd == b"EHLO":
        return b"250-mail.example\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
      return b"221 bye\r\n" if cmd == b"QUIT" else b"250 ok\r\n"
    server = Scripted([Greet(b"220 mail.example ESMTP Postfix\r\n"), Loop(smtp)])
    try:
      result = _worker(credential_attempts="auth_only")._service_info_smtp("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertIn("SMTP offers authentication before STARTTLS", _titles(result))
    # The existing AUTH exchange is off under auth_only; the finding needs none: it reads the EHLO reply.
    self.assertFalse([c for c in sent if c.upper().startswith(b"AUTH")])


class TestMailpitSmtp(unittest.TestCase):
  def _smtp(self, banner):
    def reply(chunk):
      cmd = chunk.split(b" ")[0].strip().upper()
      if cmd == b"EHLO":
        return b"250-mail\r\n250 SIZE 0\r\n"
      return b"221 bye\r\n" if cmd == b"QUIT" else b"250 ok\r\n"  # every MAIL FROM and RCPT TO is accepted
    server = Scripted([Greet(banner), Loop(reply)])
    try:
      result = _worker()._service_info_smtp("127.0.0.1", server.port)
    finally:
      server.close()
    return result, server

  def test_mailpit_accepting_every_recipient_is_not_an_open_relay_and_no_data_is_sent(self):
    result, server = self._smtp(b"220 box Mailpit ESMTP Service ready\r\n")
    self.assertFalse([t for t in _titles(result) if "open relay" in t])
    self.assertEqual(result["smtp_sink"], "mailpit")
    self.assertFalse([c for c in server.received[0] if c.upper().startswith(b"RCPT") or c.upper().startswith(b"DATA")])

  def test_another_server_accepting_an_outside_recipient_is_still_an_open_relay(self):
    result, server = self._smtp(b"220 box ESMTP Postfix\r\n")
    self.assertTrue([t for t in _titles(result) if "open relay" in t])
    self.assertFalse([c for c in server.received[0] if c.upper().startswith(b"DATA")])  # never DATA, anywhere


class TestImplicitTlsRouting(unittest.TestCase):
  def test_the_implicit_tls_ports_are_tls_ports_and_the_tls_probe_runs_on_them(self):
    for port, protocol in ((465, "smtps"), (993, "imaps"), (995, "pop3s")):
      self.assertEqual(constants.WELL_KNOWN_PORTS[port], protocol)
      self.assertIn(protocol, constants.PROBE_PROTOCOL_MAP["_service_info_tls"])
      for method, protocols in constants.PROBE_PROTOCOL_MAP.items():
        if method != "_service_info_tls":
          self.assertNotIn(protocol, protocols, method)  # a plain SMTP/IMAP probe would only fail the handshake

  def test_the_mail_probe_is_enabled_and_routed_to_imap_and_pop3(self):
    self.assertIn("_service_info_mail", NETWORK_FEATURE_METHODS)
    self.assertEqual(constants.PROBE_PROTOCOL_MAP["_service_info_mail"], frozenset({"imap", "pop3"}))


class TestMailFixRound(unittest.TestCase):
  def test_raw_data_and_findings_keep_no_greeting_hostname_or_custom_capability(self):
    greeting = (b"* OK [CAPABILITY IMAP4rev1 STARTTLS X-SECRETCAP AUTH=PLAIN] Dovecot ready on mail01.secret.example\r\n")
    caps = b"* CAPABILITY IMAP4rev1 STARTTLS X-SECRETCAP AUTH=PLAIN\r\na1 OK listed on mail01.secret.example\r\n"
    result, _ = _imap(greeting, caps)
    text = json.dumps(result)
    for leaked in ("secret", "SECRETCAP", "mail01"):
      self.assertNotIn(leaked, text)
    self.assertEqual(result["capabilities"], ["AUTH=PLAIN", "IMAP4rev1", "STARTTLS"])
    pop, _ = _pop3(b"+OK Dovecot ready <1234.5@host.secret.example>\r\n", POP3_CAPS + b"")
    self.assertNotIn("secret", json.dumps(pop))

  def test_only_cleartext_mechanisms_count_as_auth_before_starttls(self):
    scram = (b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED AUTH=SCRAM-SHA-1 AUTH=GSSAPI\r\na1 OK x\r\n")
    self.assertNotIn(AUTH_TITLES[0], _titles(_imap(caps=scram)[0]))
    login_only = b"* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK x\r\n"  # LOGIN is allowed: no LOGINDISABLED
    self.assertIn(AUTH_TITLES[0], _titles(_imap(caps=login_only)[0]))
    scram_pop = POP3_CAPS.replace(b"USER\r\n", b"").replace(b"SASL PLAIN", b"SASL SCRAM-SHA-1 CRAM-MD5")
    self.assertNotIn(AUTH_TITLES[1], _titles(_pop3(caps=scram_pop)[0]))

  def _smtp(self, banner, ehlo):
    def reply(chunk):
      cmd = chunk.split(b" ")[0].strip().upper()
      if cmd == b"EHLO":
        return ehlo
      return b"221 bye\r\n" if cmd == b"QUIT" else b"250 ok\r\n"
    server = Scripted([Greet(banner), Loop(reply)])
    try:
      return _worker(credential_attempts="auth_only")._service_info_smtp("127.0.0.1", server.port), server
    finally:
      server.close()

  def test_smtp_auth_before_starttls_needs_plain_or_login(self):
    safe = b"250-mail\r\n250-STARTTLS\r\n250 AUTH CRAM-MD5 SCRAM-SHA-256 GSSAPI\r\n"
    result, _ = self._smtp(b"220 mail ESMTP Postfix\r\n", safe)
    self.assertNotIn("SMTP offers authentication before STARTTLS", _titles(result))
    result, _ = self._smtp(b"220 mail ESMTP Postfix\r\n", safe.replace(b"CRAM-MD5", b"LOGIN"))
    self.assertIn("SMTP offers authentication before STARTTLS", _titles(result))

  def test_a_labelled_mailpit_greeting_skips_the_relay_check(self):
    result, _ = self._smtp(b"220 box Mailpit (test) ESMTP Service ready\r\n", b"250-mail\r\n250 SIZE 0\r\n")
    self.assertEqual(result["smtp_sink"], "mailpit")
    self.assertFalse([t for t in _titles(result) if "open relay" in t])

  def test_a_host_named_mailpit_running_postfix_still_gets_the_relay_check(self):
    result, _ = self._smtp(b"220 mailpit.corp.example ESMTP Postfix\r\n", b"250-mail\r\n250 SIZE 0\r\n")
    self.assertTrue([t for t in _titles(result) if "open relay" in t])
    self.assertNotIn("smtp_sink", result)

  def test_a_roe_strict_job_never_sends_the_smtp_auth_login_step(self):
    from .test_roe_strict_network import _worker as strict_worker
    sent = []

    def reply(chunk):
      sent.append(chunk)
      cmd = chunk.split(b" ")[0].strip().upper()
      return b"250-mail\r\n250 AUTH PLAIN LOGIN\r\n" if cmd == b"EHLO" else (b"221 bye\r\n" if cmd == b"QUIT" else b"250 ok\r\n")
    server = Scripted([Greet(b"220 mail ESMTP Postfix\r\n"), Loop(reply)])
    try:
      strict_worker((25,))._service_info_smtp("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertTrue(sent)
    self.assertFalse([c for c in sent if c.upper().startswith(b"AUTH")])
