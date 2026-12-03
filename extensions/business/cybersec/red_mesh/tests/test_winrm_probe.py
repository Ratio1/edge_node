"""RM-166 Phase 4: WinRM /wsman authentication schemes (a GET) and the NTLM build from one Negotiate NEGOTIATE."""
import base64
import json
import time
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.worker import transport_guard
from .conftest import DummyOwner, PentestLocalWorker
from .windows_fixture import DOMAIN_NAME, HOST_NAME, Drip, Loop, Scripted, challenge

BASIC_TITLE = "WinRM offers Basic authentication over HTTP"


def _http(status, headers):
  lines = "".join(f"{name}: {value}\r\n" for name, value in headers)
  return f"HTTP/1.1 {status}\r\n{lines}Content-Length: 0\r\n\r\n".encode()


def _winrm(schemes=("Negotiate", "Basic realm=\"WSMAN\""), server="Microsoft-HTTPAPI/2.0", status="401 Unauthorized",
           ntlm=None):
  """A /wsman answer: the schemes on the plain GET, and the CHALLENGE (when `ntlm`) to a Negotiate NEGOTIATE."""
  def answer(request):
    if b"Authorization: Negotiate " in request:
      token = base64.b64encode(ntlm).decode() if ntlm else ""
      return _http(status, [("Server", server), ("WWW-Authenticate", f"Negotiate {token}")])
    return _http(status, [("Server", server)] + [("WWW-Authenticate", s) for s in schemes])
  return answer


def _probe(answer, port_name=5985, **attrs):  # one connection per request, as the probe makes
  server = Scripted(*[[Loop(answer)]] * 3)  # a connection per request
  worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="job-winrm", initiator="init@example",
                              local_id_prefix="1", worker_target_ports=[port_name])
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.state["scan_metadata"] = {}
  for name, value in attrs.items():
    setattr(worker, name, value)
  try:
    with patch.object(PentestLocalWorker, "_WINRM_PORTS", (server.port,)):
      result = worker._service_info_winrm("127.0.0.1", server.port)
  finally:
    server.close()
  return result, server


def _all(server):
  return [chunk for conn in server.received for chunk in conn if chunk]


def _titles(result):
  return [f["title"] for f in result["findings"]]


class TestWinrm(unittest.TestCase):
  def test_schemes_come_from_a_get_and_basic_over_http_is_high(self):
    result, server = _probe(_winrm())
    self.assertEqual(result["auth_schemes"], ["Negotiate", "Basic"])
    finding = next(f for f in result["findings"] if f["title"] == BASIC_TITLE)
    self.assertEqual(finding["severity"], "HIGH")
    first = _all(server)[0]
    self.assertTrue(first.startswith(b"GET /wsman HTTP/1.1"))
    self.assertNotIn(b"Authorization", first)  # the first request carries no credential and no body

  def test_negotiate_only_gives_the_build_and_no_basic_finding(self):
    result, server = _probe(_winrm(schemes=("Negotiate", "Kerberos"), ntlm=challenge((10, 0, 17763))))
    self.assertNotIn(BASIC_TITLE, _titles(result))
    self.assertEqual(result["ntlm"], {"version": "10.0.17763", "domain_joined": True})
    sent = b"".join(_all(server))
    token = base64.b64decode(sent.split(b"Authorization: Negotiate ")[1].split(b"\r\n")[0])
    self.assertTrue(token.startswith(b"NTLMSSP\x00\x01\x00\x00\x00"))  # a NEGOTIATE and nothing after it
    self.assertNotIn(b"NTLMSSP\x00\x03", sent)
    self.assertNotIn(b"POST", sent)
    text = json.dumps(result)
    for name in (HOST_NAME, DOMAIN_NAME, HOST_NAME.lower(), DOMAIN_NAME.lower()):
      self.assertNotIn(name, text)

  def test_a_garbage_negotiate_token_keeps_the_schemes(self):
    def answer(request):
      auth = b"Authorization: Negotiate" in request
      return _http("401 Unauthorized", [("Server", "Microsoft-HTTPAPI/2.0"),
                                        ("WWW-Authenticate", "Negotiate !!notbase64!!" if auth else "Negotiate")])
    result, _ = _probe(answer)
    self.assertEqual(result["auth_schemes"], ["Negotiate"])
    self.assertNotIn("ntlm", result)

  def test_no_negotiate_scheme_means_no_second_request(self):
    _, server = _probe(_winrm(schemes=("Basic realm=\"WSMAN\"",)))
    self.assertEqual(sum(chunk.count(b"GET /wsman") for chunk in _all(server)), 1)

  def test_another_product_answering_on_wsman_is_not_winrm(self):
    for server_header in ("nginx/1.24.0", "Apache/2.4.58", ""):
      headers = (("Server", server_header),) if server_header else ()
      result, _ = _probe(lambda request, h=headers: _http("401 Unauthorized", [*h, ("WWW-Authenticate", "Basic realm=\"x\"")]))
      self.assertEqual(result["findings"], [], server_header)
    result, _ = _probe(_winrm(status="404 Not Found"))
    self.assertEqual(result["findings"], [])

  def test_a_port_that_is_not_a_winrm_port_is_skipped_without_a_packet(self):
    server = Scripted([Loop(_winrm())])
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[80])
    try:
      self.assertIsNone(worker._service_info_winrm("127.0.0.1", server.port))
    finally:
      server.close()
    self.assertEqual(server.connections, 0)

  def test_an_out_of_scope_target_gets_no_packet(self):
    server = Scripted([Loop(_winrm())])
    transport_guard.activate(transport_guard.TransportPolicy("192.0.2.10"))
    self.addCleanup(transport_guard.activate, None)
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[5985])
    try:
      with patch.object(PentestLocalWorker, "_WINRM_PORTS", (server.port,)):
        worker._service_info_winrm("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertEqual(server.connections, 0)


IDENTIFY = (b"<s:Envelope><s:Body><wsmid:IdentifyResponse><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>"
            b"<wsmid:ProductVersion>OS: 10.0.17763 SP: 0.0 Stack: 3.0</wsmid:ProductVersion></wsmid:IdentifyResponse></s:Body></s:Envelope>")


def _body(status, body, headers=()):
  head = "".join(f"{n}: {v}\r\n" for n, v in headers)
  return f"HTTP/1.1 {status}\r\n{head}Content-Length: {len(body)}\r\n\r\n".encode() + body


def _identify_server(get_status="405 Method Not Allowed", identify=None):
  def answer(request):
    if request.startswith(b"POST "):
      return identify if identify is not None else _body("200 OK", IDENTIFY)
    return _body(get_status, b"", [("Server", "Microsoft-HTTPAPI/2.0")])
  return answer


class TestWinrmFixRound(unittest.TestCase):
  def test_auth_only_sends_no_negotiate_request_and_says_so(self):
    result, server = _probe(_winrm(ntlm=challenge()), credential_attempts="auth_only")
    self.assertEqual(result["ntlm"], "skipped: credential_attempts auth_only")
    self.assertNotIn(b"Authorization", b"".join(_all(server)))
    self.assertEqual(result["auth_schemes"], ["Negotiate", "Basic"])  # the plain GET still ran

  def test_only_allow_listed_scheme_names_reach_a_finding_or_raw_data(self):
    schemes = ("basic realm=\"x\"", "NEGOTIATE", "Basic", "EvilScheme<script>", "X" * 3000, "Digest", "Kerberos", "NTLM", "CredSSP",
               "Zzz")
    result, _ = _probe(_winrm(schemes=schemes))
    self.assertEqual(result["auth_schemes"], ["Basic", "Negotiate", "Digest", "Kerberos", "NTLM", "CredSSP"])
    text = json.dumps(result)
    self.assertNotIn("Evil", text)
    self.assertNotIn("XXXX", text)

  def test_a_405_on_get_sends_the_fixed_identify_post_and_keeps_vendor_and_version_only(self):
    result, server = _probe(_identify_server())
    posts = [c for c in _all(server) if c.startswith(b"POST ")]
    self.assertEqual(len(posts), 1)
    self.assertTrue(posts[0].startswith(b"POST /wsman-anon/identify HTTP/1.1"))
    self.assertNotIn(b"Authorization", posts[0])
    self.assertIn(b"<wsmid:Identify/>", posts[0])
    self.assertEqual(result["identify"], {"vendor": "Microsoft", "version": "10.0.17763"})
    self.assertIn("WinRM service detected", _titles(result))
    self.assertNotIn("Basic", json.dumps(result))

  def test_identify_that_is_not_an_identify_response_is_not_winrm_and_free_text_is_dropped(self):
    for identify in (_body("404 Not Found", b""), _body("200 OK", b"<html>hello</html>"),
                     _body("200 OK", IDENTIFY.replace(b"Microsoft Corporation", b"Acme"))):
      result, _ = _probe(_identify_server(identify=identify))
      self.assertEqual(result["findings"], [])
    odd = IDENTIFY.replace(b"OS: 10.0.17763 SP: 0.0 Stack: 3.0", b"OS: host.secret.example Stack: 3.0")
    result, _ = _probe(_identify_server(identify=_body("200 OK", odd)))
    self.assertNotIn("secret", json.dumps(result))

  def test_no_identify_when_the_get_gave_a_401_with_an_allowed_scheme(self):
    _, server = _probe(_winrm())
    self.assertFalse([c for c in _all(server) if c.startswith(b"POST ")])

  def test_header_drip_and_a_header_flood_are_bounded(self):
    server = Scripted([b"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-HTTPAPI/2.0\r\nX-Pad: ", Drip(b"x", 0.2)])
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[5985])
    worker._target_timeout = lambda standard: 1.0
    started = time.monotonic()
    try:
      with patch.object(PentestLocalWorker, "_WINRM_PORTS", (server.port,)):
        worker._service_info_winrm("127.0.0.1", server.port)
    finally:
      server.close()
    self.assertLess(time.monotonic() - started, 1.0 + 0.5)  # one deadline holds every request, plus 0.5 s
    flood = b"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-HTTPAPI/2.0\r\n" + b"X-Pad: " + b"y" * 300000 + b"\r\n\r\n"
    result, _ = _probe(lambda request: flood)
    self.assertEqual(result["findings"], [])  # the header block is cut at the cap, so no scheme line is read


def _chunked(*parts):
  return b"".join(b"%x\r\n" % len(p) + p + b"\r\n" for p in parts) + b"0\r\n\r\n"


class TestWinrmFixRound2(unittest.TestCase):
  def test_a_chunked_identify_split_inside_a_word_is_found(self):
    body = _chunked(IDENTIFY[:60], IDENTIFY[60:])
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + body
    result, _ = _probe(_identify_server(identify=raw))
    self.assertEqual(result["identify"]["vendor"], "Microsoft")

  def test_bytes_after_the_content_length_are_not_evidence_and_a_bad_chunk_size_ends_the_read(self):
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" + IDENTIFY
    self.assertEqual(_probe(_identify_server(identify=raw))[0]["findings"], [])
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + IDENTIFY
    self.assertEqual(_probe(_identify_server(identify=raw))[0]["findings"], [])

  def test_a_401_on_the_identify_post_gives_the_schemes_and_basic_over_http_stays_high(self):
    raw = _http("401 Unauthorized", [("Server", "Microsoft-HTTPAPI/2.0"), ("WWW-Authenticate", "Basic realm=x"),
                                      ("WWW-Authenticate", "Negotiate")])
    result, _ = _probe(_identify_server(identify=raw))
    self.assertEqual(result["auth_schemes"], ["Basic", "Negotiate"])
    self.assertIn(BASIC_TITLE, _titles(result))

  def test_a_404_on_wsman_anon_sends_the_same_body_once_to_wsman_and_never_a_third_post(self):
    seen = []

    def answer(request):
      if request.startswith(b"POST "):
        seen.append(request)
        if b"/wsman-anon/identify" in request.split(b"\r\n")[0]:
          return _body("404 Not Found", b"")
        return _http("401 Unauthorized", [("Server", "Microsoft-HTTPAPI/2.0"), ("WWW-Authenticate", "Negotiate")])
      return _body("405 Method Not Allowed", b"", [("Server", "Microsoft-HTTPAPI/2.0")])
    result, _ = _probe(answer)
    self.assertEqual(result["auth_schemes"], ["Negotiate"])
    self.assertEqual(len(seen), 2)
    self.assertTrue(seen[1].startswith(b"POST /wsman HTTP/1.1"))
    self.assertEqual(seen[0].split(b"\r\n\r\n")[1], seen[1].split(b"\r\n\r\n")[1])
    self.assertFalse([r for r in seen if b"Authorization" in r])

  def test_user_agent_is_the_operator_one_else_the_job_one_and_never_carries_a_newline(self):
    def first_request(agent=None, policy=None):
      sent = []
      server = Scripted([Loop(lambda r: sent.append(r) or _body("404 Not Found", b""))])
      worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                  local_id_prefix="1", worker_target_ports=[5985])
      if agent is not None:
        worker.scanner_user_agent = agent
      if policy:
        transport_guard.activate(policy)
      try:
        with patch.object(PentestLocalWorker, "_WINRM_PORTS", (server.port,)):
          worker._service_info_winrm("127.0.0.1", server.port)
      finally:
        transport_guard.activate(None)
        server.close()
      return sent[0]
    self.assertIn(b"User-Agent: Op/1\r\n", first_request("Op/1"))
    job = transport_guard.TransportPolicy("127.0.0.1", user_agent="RedMesh (job j)")
    self.assertIn(b"User-Agent: RedMesh (job j)\r\n", first_request(policy=job))
    self.assertNotIn(b"User-Agent", first_request())
    evil = first_request("Op/1\r\nX-Injected: 1")
    self.assertNotIn(b"X-Injected: 1\r\n", evil.split(b"\r\n\r\n")[0].replace(b"User-Agent: Op/1X-Injected: 1\r\n", b""))
    self.assertNotIn(b"\nX-Injected", evil)


class TestWinrmStrictFraming(unittest.TestCase):
  def _detects(self, raw):
    return bool(_probe(_identify_server(identify=raw))[0]["findings"])

  def test_incomplete_chunk_bad_delimiter_and_no_final_chunk_give_no_evidence(self):
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    self.assertTrue(self._detects(head + _chunked(IDENTIFY)))
    self.assertFalse(self._detects(head + b"%x\r\n" % (len(IDENTIFY) + 50) + IDENTIFY))  # closes inside the chunk
    self.assertFalse(self._detects(head + b"%x\r\n" % len(IDENTIFY) + IDENTIFY + b"XX0\r\n\r\n"))  # wrong delimiter
    self.assertFalse(self._detects(head + b"%x\r\n" % len(IDENTIFY) + IDENTIFY + b"\r\n"))  # no 0-size chunk

  def test_a_negative_or_non_numeric_content_length_gives_no_body(self):
    for length in (b"-1", b"abc", b"1e3"):
      self.assertFalse(self._detects(b"HTTP/1.1 200 OK\r\nContent-Length: " + length + b"\r\n\r\n" + IDENTIFY), length)
    self.assertTrue(self._detects(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(IDENTIFY) + IDENTIFY))


class TestConnectWaitHeldToTheDeadline(unittest.TestCase):

  def test_a_profile_scaled_connect_wait_never_passes_the_deadline(self):
    worker = PentestLocalWorker(owner=DummyOwner(), target="127.0.0.1", job_id="j", initiator="i@e",
                                local_id_prefix="1", worker_target_ports=[5985])
    worker._target_timeout = lambda seconds: seconds * 3   # the thorough profile
    waits = []
    sock = MagicMock()
    sock.settimeout.side_effect = waits.append
    sock.connect.side_effect = OSError("dropped")
    with patch("socket.socket", return_value=sock):
      with self.assertRaises(OSError):
        with worker._tcp("127.0.0.1", 5985, 3, deadline=time.monotonic() + 1):
          pass
    self.assertLessEqual(waits[0], 1.0)
