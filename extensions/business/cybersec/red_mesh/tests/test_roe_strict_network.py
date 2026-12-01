"""RM-164 Phase 2: `roe_strict` and the `auth_only` credential rule in the network worker.

Written first, at the socket and HTTP mock layer: under `roe_strict` no auth exchange, community string or null
session goes out (a network job has no supplied principal, so nothing is allowed).
"""
import socket
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.constants import ACTIVE_AUTH_METHODS, NETWORK_FEATURE_METHODS
from extensions.business.cybersec.red_mesh.data_minimisation import minimise_finding
from extensions.business.cybersec.red_mesh.tenancy.engagements import effective_credential_attempts
from extensions.business.cybersec.red_mesh.tests.test_execution_binding_models import binding_payload
from extensions.business.cybersec.red_mesh.tests.test_probes import DummyOwner
from extensions.business.cybersec.red_mesh.worker import transport_guard
from extensions.business.cybersec.red_mesh.worker.pentest_worker import PentestLocalWorker

_COMMON = "extensions.business.cybersec.red_mesh.worker.service.common"
_INFRA = "extensions.business.cybersec.red_mesh.worker.service.infrastructure"
_DB = "extensions.business.cybersec.red_mesh.worker.service.database"
_DISC = "extensions.business.cybersec.red_mesh.worker.web.discovery"
TARGET = "192.0.2.10"


def _worker(ports, safety_profile="roe_strict", asset_value=None):
  """A worker of a bound job, every feature enabled (active_auth included), as a lax launch would have it."""
  config = {"execution_binding": binding_payload(), "safety_profile": safety_profile,
            "engagement_credential_attempts": asset_value}
  w = PentestLocalWorker(owner=DummyOwner(), target=TARGET, job_id="job-roe", initiator="init@example",
                         local_id_prefix="1", worker_target_ports=list(ports), enabled_features=list(NETWORK_FEATURE_METHODS),
                         execution_config=config)
  w.stop_event = MagicMock()
  w.stop_event.is_set.return_value = False
  return w


class TestEffectiveRule(unittest.TestCase):
  def test_the_stricter_source_wins_and_an_unknown_value_reads_auth_only(self):
    for profile, mode, asset, expected in ((None, "required", None, "allowed"), (None, "required", "allowed", "allowed"),
                                           (None, "required", "auth_only", "auth_only"),
                                           ("roe_strict", "required", "allowed", "auth_only"),
                                           (None, "none", "allowed", "auth_only"), (None, "required", "bogus", "auth_only")):
      self.assertEqual(effective_credential_attempts(profile, mode, asset), expected, (profile, mode, asset))


class TestNoCredentialOnTheWire(unittest.TestCase):
  """roe_strict, and the asset key alone: every credential path of the network worker sends nothing."""

  def _each_source(self):
    return (("roe_strict", None), (None, "auth_only"))

  def test_ssh_sends_no_password(self):
    for profile, asset in self._each_source():
      client = MagicMock()
      banner = MagicMock()
      banner.recv.return_value = b"SSH-2.0-libssh_0.8.1"
      with patch(f"{_COMMON}.paramiko.SSHClient", return_value=client), \
           patch(f"{_COMMON}.socket.socket", return_value=banner), \
           patch(f"{_COMMON}._ssh_read_kexinit", return_value=None), \
           patch.object(PentestLocalWorker, "_ssh_check_libssh_bypass") as bypass:
        _worker((22,), profile, asset)._service_info_ssh(TARGET, 22)
      client.connect.assert_not_called()
      bypass.assert_not_called()

  def test_ftp_sends_no_login_not_even_anonymous(self):
    for profile, asset in self._each_source():
      ftp = MagicMock()
      ftp.login.return_value = "230 ok"
      ftp.sendcmd.return_value = "234 ok"
      ftp.getwelcome.return_value = "220 test"
      with patch(f"{_COMMON}.ftplib.FTP", return_value=ftp):
        _worker((21,), profile, asset)._service_info_ftp(TARGET, 21)
      ftp.login.assert_not_called()

  def test_telnet_sends_no_credential(self):
    for profile, asset in self._each_source():
      sock = MagicMock()
      sock.recv.return_value = b"login: "
      with patch(f"{_COMMON}.socket.socket", return_value=sock):
        _worker((23,), profile, asset)._service_info_telnet(TARGET, 23)
      sent = b"".join(call.args[0] for call in sock.sendall.call_args_list + sock.send.call_args_list)
      self.assertNotIn(b"admin", sent)
      self.assertNotIn(b"root", sent)

  def test_snmp_sends_no_community_string(self):
    for profile, asset in self._each_source():
      sock = MagicMock()
      with patch(f"{_INFRA}.socket.socket", return_value=sock):
        _worker((161,), profile, asset)._service_info_snmp(TARGET, 161)
      sock.sendto.assert_not_called()

  def test_smb_opens_no_null_session(self):
    for profile, asset in self._each_source():
      w = _worker((445,), profile, asset)
      negotiate = MagicMock()
      reply = bytearray(128)
      reply[0:4], reply[4], reply[32] = b"\xffSMB", 0x72, 17  # an SMBv1 negotiate response (test_probes shape)
      negotiate.recv.side_effect = [b"\x00\x00\x00\x80", bytes(reply)] + [b""] * 20
      with patch("socket.socket", return_value=negotiate), \
           patch.object(PentestLocalWorker, "_smb_try_null_session") as null_session, \
           patch.object(PentestLocalWorker, "_smb_enum_shares") as shares:
        w._service_info_smb(TARGET, 445)
      null_session.assert_not_called()
      shares.assert_not_called()

  def test_database_and_http_basic_credential_methods_send_nothing_and_are_not_dispatched(self):
    for profile, asset in self._each_source():
      w = _worker((80, 3306, 5432), profile, asset)
      enabled = w._get_enabled_feature_methods(category="service")
      self.assertFalse(set(ACTIVE_AUTH_METHODS) & set(enabled))
      self.assertFalse(w._login_attempts_allowed())
      sock = MagicMock()
      unauthorized = MagicMock(status_code=401, headers={"WWW-Authenticate": 'Basic realm="x"'})
      with patch(f"{_DB}.socket.socket", return_value=sock), \
           patch(f"{_COMMON}.requests.get", return_value=unauthorized) as get:
        w._service_info_mysql_creds(TARGET, 3306)
        w._service_info_postgresql_creds(TARGET, 5432)
        w._service_info_http_basic_auth(TARGET, 80)
      sock.sendall.assert_not_called()
      sock.send.assert_not_called()
      self.assertFalse([c for c in get.call_args_list if c.kwargs.get("auth") or (c.kwargs.get("headers") or {}).get(
        "Authorization")])

  def test_smtp_sends_no_auth_and_roe_strict_sends_no_relay_or_user_enumeration(self):
    def commands(profile, asset):
      sent = []

      class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def connect(self, target, port): return (220, b"ready")
        def ehlo(self, identity): return (250, b"mx Hello client\nAUTH LOGIN PLAIN")
        def docmd(self, cmd, args=""):
          sent.append(cmd.split(":")[0].split()[0])
          return (250, b"ok")
        def rset(self): pass
        def quit(self): pass
      with patch("smtplib.SMTP", FakeSMTP):
        _worker((25,), profile, asset)._service_info_smtp(TARGET, 25)
      return sent
    self.assertEqual(commands("roe_strict", None), ["STARTTLS"])
    self.assertEqual(commands(None, "auth_only"), ["STARTTLS", "MAIL", "RCPT", "RSET", "VRFY", "EXPN"])
    self.assertEqual(commands(None, None), ["STARTTLS", "AUTH", "MAIL", "RCPT", "RSET", "VRFY", "EXPN"])  # as today

  def test_a_lax_job_keeps_today_behaviour(self):
    w = _worker((21,), None, None)
    self.assertTrue(w._login_attempts_allowed())
    self.assertTrue(set(ACTIVE_AUTH_METHODS) <= set(w._get_enabled_feature_methods(category="service")))
    self.assertIsNone(w.transport_policy)


class TestIntrusiveProbesOff(unittest.TestCase):
  def test_metadata_ssrf_methods_are_not_dispatched(self):
    web = _worker((80,))._get_enabled_feature_methods(category="web")
    self.assertNotIn("_web_test_metadata_endpoints", web)
    self.assertNotIn("_web_test_ssrf_basic", web)
    self.assertIn("_web_test_ssrf_basic", _worker((80,), None)._get_enabled_feature_methods(category="web"))

  def test_http_sends_no_put_or_delete(self):
    w = _worker((80,))
    w._host_is_catch_all = MagicMock(return_value=False)
    with patch(f"{_COMMON}.requests.request", return_value=MagicMock(status_code=405, headers={}, text="")) as request, \
         patch(f"{_COMMON}.requests.get", return_value=MagicMock(status_code=200, headers={}, text="", url="http://x/")):
      w._service_info_http(TARGET, 80)
    methods = {(c.args[0] if c.args else c.kwargs.get("method")) for c in request.call_args_list}
    self.assertFalse({"PUT", "DELETE"} & methods, methods)

  def test_ignition_post_is_not_sent(self):
    def fake_get(url, **kwargs):
      return MagicMock(status_code=200, ok=True, text='{"can_execute_commands": true}', headers={})
    for profile, sent in (("roe_strict", False), (None, True)):
      with patch(f"{_DISC}.requests.get", side_effect=fake_get), \
           patch(f"{_DISC}.requests.post", return_value=MagicMock(status_code=404)) as post:
        _worker((80,), profile)._web_test_cms_fingerprint(TARGET, 80)
      urls = [c.args[0] for c in post.call_args_list]
      self.assertEqual(any(u.endswith("/_ignition/execute-solution") for u in urls), sent, profile)

  def test_heartbleed_axfr_and_open_recursion_are_not_tried(self):
    w = _worker((443, 53))
    with patch.object(PentestLocalWorker, "_tls_unverified_connect", return_value=("TLSv1.2", "AES", None)), \
         patch.object(PentestLocalWorker, "_tls_check_certificate", return_value=[]), \
         patch.object(PentestLocalWorker, "_tls_check_downgrade", return_value=[]), \
         patch.object(PentestLocalWorker, "_tls_check_heartbleed") as heartbleed, \
         patch.object(PentestLocalWorker, "_dns_test_axfr") as axfr, \
         patch.object(PentestLocalWorker, "_dns_test_open_resolver") as recursion, \
         patch(f"{_INFRA}.socket.socket", return_value=MagicMock(recvfrom=MagicMock(side_effect=socket.timeout))):
      w._service_info_tls(TARGET, 443)
      w._service_info_dns(TARGET, 53)
    heartbleed.assert_not_called()
    axfr.assert_not_called()
    recursion.assert_not_called()


class TestTransportGuard(unittest.TestCase):
  def setUp(self):
    self.addCleanup(transport_guard.activate, None)

  def test_deny_list_and_off_target_connects_are_refused_on_the_guarded_thread_only(self):
    policy = transport_guard.TransportPolicy(TARGET, user_agent="RedMesh (job j)")
    transport_guard.activate(policy)
    for address in ("169.254.169.254", "168.63.129.16", "198.51.100.7"):
      sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      try:
        with self.assertRaises(transport_guard.TransportDenied):
          sock.connect((address, 80))
        self.assertEqual(sock.connect_ex((address, 80)), 13)
      finally:
        sock.close()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
      with self.assertRaises(transport_guard.TransportDenied):
        udp.sendto(b"x", ("169.254.169.254", 53))
    finally:
      udp.close()
    # connect and connect_ex each record their refusal; the datagram last.
    self.assertEqual([entry["reason"] for entry in policy.refused],
                     ["deny_list"] * 4 + ["out_of_scope"] * 2 + ["deny_list"])
    import requests
    self.assertEqual(requests.Session().headers["User-Agent"], "RedMesh (job j)")
    # A thread without a policy (the node, another job) is untouched.
    transport_guard.activate(None)
    self.assertNotEqual(requests.Session().headers["User-Agent"], "RedMesh (job j)")

  def _listener(self):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    self.addCleanup(server.close)
    return server, server.getsockname()[1]

  def _connect(self, address):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    try:
      sock.connect(address)
    finally:
      sock.close()

  def test_an_unresolvable_host_is_refused(self):
    policy = transport_guard.TransportPolicy(TARGET)
    transport_guard.activate(policy)
    with patch.object(transport_guard.socket, "getaddrinfo", side_effect=socket.gaierror("no name")):
      with self.assertRaises(transport_guard.TransportDenied):
        self._connect(("nowhere.test", 80))
    self.assertEqual([entry["reason"] for entry in policy.refused], ["unresolved"])

  def test_a_hostname_is_resolved_once_and_the_checked_address_is_the_one_connected(self):
    _server, port = self._listener()
    transport_guard.activate(transport_guard.TransportPolicy("127.0.0.1"))
    answers = [[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
               [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]]
    with patch.object(transport_guard.socket, "getaddrinfo", side_effect=list(answers)) as resolver:
      self._connect(("rebind.test", port))  # reaches the listener: the second answer is never used
    self.assertEqual(resolver.call_count, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    with patch.object(transport_guard.socket, "getaddrinfo", side_effect=list(answers)) as resolver:
      self.assertEqual(sock.connect_ex(("rebind.test", port)), 0)
    sock.close()
    self.assertEqual(resolver.call_count, 1)
    udp_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_server.bind(("127.0.0.1", 0))
    udp_server.settimeout(2)
    self.addCleanup(udp_server.close)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    self.addCleanup(udp.close)
    with patch.object(transport_guard.socket, "getaddrinfo", side_effect=list(answers)) as resolver:
      udp.sendto(b"x", ("rebind.test", udp_server.getsockname()[1]))
    self.assertEqual((udp_server.recv(8), resolver.call_count), (b"x", 1))

  def test_a_bytes_host_is_checked_and_another_non_str_host_refused(self):
    transport_guard.activate(transport_guard.TransportPolicy("127.0.0.1"))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)  # unguarded, the connect would reach the network
    self.addCleanup(sock.close)
    self.assertEqual(sock.connect_ex((b"10.255.255.1", 9)), 13)
    self.assertEqual(sock.connect_ex((bytearray(b"10.255.255.1"), 9)), 13)
    with self.assertRaises(transport_guard.TransportDenied):
      transport_guard.current().check((167772161, 9), socket.AF_INET)

  def test_an_af_unix_connect_is_not_scoped(self):
    import os
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "s")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)
    self.addCleanup(server.close)
    policy = transport_guard.TransportPolicy(TARGET)
    transport_guard.activate(policy)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    self.addCleanup(client.close)
    client.connect(path)  # a str path, not a host
    self.assertEqual(policy.refused, [])

  def test_ipv4_mapped_and_plain_ipv6_addresses_are_checked_like_ipv4(self):
    policy = transport_guard.TransportPolicy(TARGET)
    for address, reason in (("::ffff:169.254.169.254", "deny_list"), ("::ffff:168.63.129.16", "deny_list"),
                            ("fe80::1", "out_of_scope"), ("2001:db8::1", "out_of_scope")):
      with self.assertRaises(transport_guard.TransportDenied):
        policy.check((address, 80))
      self.assertEqual(policy.refused[-1]["reason"], reason, address)
    policy.check(("::ffff:" + TARGET, 80))  # the target itself, written mapped, is in scope
    self.assertEqual(transport_guard.TransportPolicy("::ffff:169.254.169.254").allowed, frozenset())

  def test_another_thread_without_a_policy_connects_freely_meanwhile(self):
    import threading
    _server, port = self._listener()
    transport_guard.activate(transport_guard.TransportPolicy(TARGET))
    with self.assertRaises(transport_guard.TransportDenied):
      self._connect(("127.0.0.1", port))
    errors = []

    def other():
      try:
        self._connect(("127.0.0.1", port))
      except OSError as exc:
        errors.append(exc)
    thread = threading.Thread(target=other)
    thread.start()
    thread.join(5)
    self.assertEqual(errors, [])

  def test_an_off_target_redirect_fails_at_its_connect(self):
    import requests
    transport_guard.activate(transport_guard.TransportPolicy("127.0.0.1"))
    with self.assertRaises(requests.exceptions.ConnectionError):
      requests.get("http://198.51.100.7/", timeout=1)

  def test_a_roe_strict_worker_runs_its_job_thread_under_its_policy(self):
    w = _worker((80,))
    self.assertEqual(w.transport_policy.allowed, frozenset({TARGET}))
    seen = []
    w.execute_job = lambda: seen.append(transport_guard.current())
    w._execute_guarded()
    self.assertEqual(seen, [w.transport_policy])
    self.assertIsNone(transport_guard.current())


class TestTransportRefusalsReported(unittest.TestCase):
  def test_the_worker_status_carries_the_refusal_count_and_reasons_and_no_host_text(self):
    from .test_worker import _make_worker
    for w in (_worker((80,)), _make_worker(safety_profile="roe_strict", engagement_credential_attempts="auth_only")):
      for address in (("169.254.169.254", 80), ("198.51.100.7", 443), ("secret-host.test", 80)):
        with patch.object(transport_guard.socket, "getaddrinfo", side_effect=socket.gaierror("no name")), \
             self.assertRaises(transport_guard.TransportDenied):
          w.transport_policy.check(address)
      status = w.get_status()
      self.assertEqual((status["transport_refused"], status["transport_refused_reasons"]),
                       (3, ["deny_list", "out_of_scope", "unresolved"]))
      self.assertNotIn("secret-host", str(status))
      self.assertIn("transport_refused", type(w).get_worker_specific_result_fields())
    lax = _worker((80,), None)
    self.assertNotIn("transport_refused", lax.get_status())

  def test_the_archived_aggregate_keeps_the_refusals(self):
    from extensions.business.cybersec.red_mesh.models.reports import AggregatedScanData
    fields = {"transport_refused": 3, "transport_refused_reasons": ["deny_list", "out_of_scope"]}
    archived = AggregatedScanData.from_dict(AggregatedScanData.from_dict(fields).to_dict()).to_dict()
    self.assertEqual({key: archived.get(key) for key in fields}, fields)
    self.assertNotIn("transport_refused", AggregatedScanData.from_dict({}).to_dict())  # a lax pass: absent


class TestTargetTextInTitles(unittest.TestCase):
  """roe_strict: a seeded hostname, Server header or response never reaches a stored title, description, evidence."""

  def _smtp(self, profile):
    class FakeSMTP:
      def __init__(self, *args, **kwargs): pass
      def connect(self, target, port): return (220, b"ready")
      def ehlo(self, identity): return (250, b"a1b2c3d4e5f6.svc.cluster.local Hello client")
      def docmd(self, cmd, args=""): return (500, b"no")
      def rset(self): pass
      def quit(self): pass
    w = _worker((25,), profile)
    with patch("smtplib.SMTP", FakeSMTP):
      info = w._service_info_smtp(TARGET, 25)
    w._minimise(info, "_service_info_smtp")
    return info

  def _fingerprint(self, profile):
    reply = MagicMock(headers={"Server": "SeedServer/9 (seed-host-77)", "X-Powered-By": "SeedPower/1"},
                      text='<meta name="generator" content="WordPress SeedGen">')
    w = _worker((80,), profile)
    with patch(f"{_DISC}.requests.get", return_value=reply):
      info = w._web_test_tech_fingerprint(TARGET, 80)
    w._minimise(info, "_web_test_tech_fingerprint")
    return info

  def _cookie(self, profile):
    reply = MagicMock(headers={"Set-Cookie": "seed_target_ABC123=v; Path=/"}, text="")
    w = _worker((80,), profile)
    with patch("extensions.business.cybersec.red_mesh.worker.web.hardening.requests.get", return_value=reply):
      info = w._web_test_flags(TARGET, 80)
    w._minimise(info, "_web_test_flags")
    return info

  def _dns(self, profile):
    import struct

    class FakeUdp:
      def settimeout(self, _): pass
      def sendto(self, packet, _address): self.tid = packet[:2]
      def recvfrom(self, _):
        txt = b"9.18.1 seed-dns-host"
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 3, 0, len(txt) + 1) + bytes([len(txt)]) + txt
        return self.tid + struct.pack(">HHHHH", 0x8400, 1, 1, 0, 0) + b"\x07version\x04bind\x00" + \
          struct.pack(">HH", 16, 3) + answer, None
      def close(self): pass
    w = _worker((53,), profile)
    with patch(f"{_INFRA}.socket.socket", return_value=FakeUdp()):
      info = w._service_info_dns(TARGET, 53)
    w._minimise(info, "_service_info_dns")
    return info

  def _redis(self, profile):
    w = _worker((6379,), profile)
    with patch.object(PentestLocalWorker, "_redis_cmd", return_value="redis_version:7.2.4 seed-redis-host\r\nos:Linux"):
      findings = w._redis_check_info(MagicMock(), {"version": None, "os": None})
    from extensions.business.cybersec.red_mesh.findings import probe_result
    info = probe_result(findings=findings)
    w._minimise(info, "_service_info_redis")
    return info

  def test_seeded_target_text_is_withheld_under_roe_strict_and_kept_lax(self):
    for run, seeds in ((self._smtp, ("a1b2c3d4e5f6",)), (self._fingerprint, ("seed-host-77", "SeedPower", "SeedGen")),
                       (self._cookie, ("seed_target_ABC123",)), (self._dns, ("seed-dns-host",)),
                       (self._redis, ("seed-redis-host",))):
      strict, lax = run("roe_strict"), run(None)
      self.assertTrue(strict["findings"])
      stored = str([{k: f.get(k) for k in ("title", "description", "evidence")} for f in strict["findings"]])
      for seed in seeds:
        self.assertNotIn(seed, stored)
        self.assertNotIn(seed, str(strict.get("vulnerabilities")))
        self.assertIn(seed, str([f["title"] for f in lax["findings"]]))  # lax: titles as today


class TestCveTitles(unittest.TestCase):
  """CVE and end-of-life titles are built in cve_db.py from the banner: under roe_strict a banner that is not a bare
  version token is not stored (re-review 3); lax keeps it."""

  BANNER = "4.0.9 seed-redis-host"

  def _titles(self, policy):
    from extensions.business.cybersec.red_mesh import cve_db
    transport_guard.activate(policy)
    try:
      with patch.object(cve_db, "_VULNDB_READER", None):
        return [f.title for f in cve_db.check_cves("redis", self.BANNER)]
    finally:
      transport_guard.activate(None)

  def test_banner_text_withheld_under_roe_strict_and_kept_lax(self):
    strict = self._titles(transport_guard.policy_for({}, "127.0.0.1", roe_strict=True))
    self.assertTrue(strict, "the seeded version must still match a CVE")
    self.assertFalse([t for t in strict if "seed-redis-host" in t], strict)
    self.assertTrue(all("[withheld]" in t for t in strict), strict)
    self.assertTrue(all("seed-redis-host" in t for t in self._titles(None)))

  def test_banner_text_kept_for_lax_job_with_transport_policy(self):
    policy = transport_guard.policy_for({"target_pin_ip": "127.0.0.1"}, "redis.example", roe_strict=False)
    self.assertIsNone(policy.rate)
    titles = self._titles(policy)
    self.assertTrue(titles, "the seeded version must still match a CVE")
    self.assertTrue(all("seed-redis-host" in title for title in titles), titles)


class TestCorrelationFindings(unittest.TestCase):
  def test_cert_san_internal_ips_leave_no_subnet_text_under_roe_strict(self):
    for profile, kept in (("roe_strict", False), (None, True)):
      w = _worker((443,), profile)
      w.state["scan_metadata"] = {"internal_ips": [{"ip": "10.1.2.3", "source": "tls_san:443"},
                                                  {"ip": "172.17.0.2", "source": "tls_san:443"}]}
      w._post_scan_correlate()
      stored = str(w.state["correlation_findings"])
      self.assertEqual("10.1.0.0" in stored, kept, profile)
      self.assertEqual("172.17" in stored, kept, profile)


class TestReferenceLookup(unittest.TestCase):
  def test_a_reference_lookup_follows_no_redirect_off_the_reference_hosts_under_a_policy(self):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from extensions.business.cybersec.red_mesh.references.dynamic import DynamicReferenceCache
    hits = []

    class Handler(BaseHTTPRequestHandler):
      def do_GET(self):
        hits.append(self.path)
        self.send_response(302 if self.path == "/" else 200)
        self.send_header("Location", f"http://localhost:{server.server_port}/second")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

      def log_message(self, *args):
        pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    self.addCleanup(server.server_close)
    self.addCleanup(server.shutdown)
    self.addCleanup(transport_guard.activate, None)
    transport_guard.activate(transport_guard.TransportPolicy(TARGET))
    with self.assertRaises(OSError):
      DynamicReferenceCache()._http_get_json(f"http://127.0.0.1:{server.server_port}/")
    self.assertEqual(hits, ["/"])


class TestDataMinimisation(unittest.TestCase):
  def test_findings_keep_a_descriptor_a_size_and_a_hash_never_target_text(self):
    seeded = "Zq7-unique-seed"  # an 8-character-or-longer value the target returned
    env_line = "PW=ab1"           # a short `.env` line, under any excerpt length
    for body in (seeded, env_line, "DB_PASSWORD=" + seeded + "\n" + "payroll " * 40):
      flat = {"title": "Exposed .env: " + seeded, "category": "web", "description": "Body: " + body, "evidence": body, "replay_steps": [f"GET /.env -> {body}"], "error": body,
              "evidence_artifacts": [{"request_snapshot": "GET /.env", "response_snapshot": body,
                                      "summary": body, "content_sha256": "abc"}],
              "evidence_items": [{"caption": body, "snippet": body, "cid": "c1"}]}
      out = minimise_finding(flat)
      out.pop("title")  # probe-authored; a target value in a title is withheld at the probe (test below)
      for fragment in (seeded, env_line, "payroll"):
        self.assertNotIn(fragment, str(out))
      self.assertRegex(out["evidence"], r"^web \[bytes=\d+ sha256=[0-9a-f]{16}\]$")  # the static category
      self.assertRegex(out["replay_steps"][0], r"^web \[bytes=")
      self.assertRegex(out["description"], r"^web \[bytes=")
      self.assertRegex(minimise_finding(dict(flat, scenario_id="PT-A02-01"))["evidence"], r"^PT-A02-01 \[")
      self.assertEqual((out["evidence_artifacts"][0]["content_sha256"], out["evidence_items"][0]["cid"]), ("abc", "c1"))
    out = minimise_finding({"title": "t", "evidence": "", "replay_steps": ["", "x"], "evidence_items": []})
    self.assertEqual((out["evidence"], len(out["replay_steps"])), ("", 1))  # empty evidence stores nothing

  def test_the_worker_applies_it_to_stored_probe_findings_under_roe_strict_only(self):
    long_banner = "x" * 300
    for profile, cut in (("roe_strict", True), (None, False)):
      w = _worker((80,), profile)
      info = {"findings": [{"evidence": long_banner}], "banner": "kept"}
      w._minimise(info, "_service_info_http")
      self.assertEqual(len(info["findings"][0]["evidence"]) < 300, cut)
      self.assertEqual(info["findings"][0]["evidence"].startswith("service_info_http ["), cut)
      self.assertEqual(info["banner"], "kept")


if __name__ == "__main__":
  unittest.main()
