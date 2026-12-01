"""RM-166 Phase 1: the shared detection rules, the blackbox fetch helper and the `_web_test_app_detection` probe.

Rules are tested on recorded responses through a fake `fetch`; the helper at the `requests.request` mock layer.
"""
import gzip
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh import cve_db, cvss_vectors
from extensions.business.cybersec.red_mesh.exposure_catalog import CODE_EXPOSURE_BY_ID
from extensions.business.cybersec.red_mesh.vulndb.reader import load_vulndb
from extensions.business.cybersec.red_mesh.worker.web import app_detection_rules as rules
from extensions.business.cybersec.red_mesh.worker.web.app_detection import BoundedFetch
from extensions.business.cybersec.red_mesh.worker.web import app_detection

from .conftest import DummyOwner, PentestLocalWorker
from .test_exposure_catalog import build

APP = "extensions.business.cybersec.red_mesh.worker.web.app_detection"
BASE = "http://192.0.2.10:8888"
# The deny patterns of design §11: a path that matches one is never requested.
DENY = ("/api/v1/messages", "/api/v1/message/", "/api/contents/", "/_ignition/execute-solution", "/dir/assign", "/vol/",
        "/api/terminals")


class Resp:
  def __init__(self, status=200, body="", headers=None):
    self.status_code, self.text, self.headers = status, body, headers or {}


class Host:
  """A fake `fetch`: path -> Resp (404 for the rest), recording what was asked."""

  def __init__(self, routes=None, default=404):
    self.routes, self.default, self.calls = routes or {}, default, []

  def __call__(self, path, method="GET", data=None):
    self.calls.append((method, path))
    return self.routes.get(path, Resp(self.default))


def js(data):
  return Resp(200, json.dumps(data), {"Content-Type": "application/json"})


JUPYTER = {"/api": js({"version": "2.16.0"}), "/api/status": js({"started": "x", "kernels": 1}),
           "/api/kernels": js([{"id": "a"}, {"id": "b"}])}
STREAMLIT = {"/_stcore/health": Resp(200, "ok"), "/_stcore/host-config": js({"allowedOrigins": [], "metricsUrl": ""})}
MAILPIT = {"/api/v1/info": js({"Version": "v1.27.11", "DatabaseSize": 1, "Messages": 7, "Unread": 7})}
DOCKER = {"/_ping": Resp(200, "OK", {"Api-Version": "1.45", "Server": "Docker/26.1.0 (linux)"}),
          "/version": js({"Version": "26.1.0", "ApiVersion": "1.45", "Components": []})}
S3_ONLY = {"/": Resp(200, "<ListAllMyBucketsResult><Buckets><Bucket><Name>x</Name></Bucket><Bucket><Name>y</Name>"
                              "</Bucket></Buckets></ListAllMyBucketsResult>", {"X-Amz-Request-Id": "1"})}
SEAWEED_FILER_S3 = {"/": Resp(200, S3_ONLY["/"].text, {"Server": "SeaweedFS 30GB 3.97", "X-Amz-Request-Id": "1"})}
SEAWEED_FILER = {"/": Resp(200, "<html>filer</html>", {"Server": "SeaweedFS 30GB 3.97"})}
SEAWEED_MASTER = {"/cluster/status": js({"IsLeader": True, "Leader": "m:9333"}),
                  "/dir/status": js({"Version": "30GB 3.97 0b8ea2f", "Topology": {}})}


class TestPathList(unittest.TestCase):
  def test_all_products_use_listed_paths_once_within_budget_and_known_keys(self):
    from . import test_app_detection_cms as cms, test_app_detection_servers as servers
    cases = (
      [(name, routes, Host) for name, routes in (
        ("jupyter_server", JUPYTER), ("streamlit", STREAMLIT), ("mailpit", MAILPIT),
        ("docker", DOCKER), ("seaweedfs", SEAWEED_MASTER), ("seaweedfs", SEAWEED_FILER_S3))] +
      [(name, routes, cms.PostHost) for name, routes in (
        ("wordpress", cms.WORDPRESS), ("laravel", cms.LARAVEL), ("october", cms.OCTOBER),
        ("cms_overlap", {**cms.LARAVEL, **cms.OCTOBER}))] +
      [(name, routes, servers.MHost) for name, routes in (
        ("odoo", servers.ODOO), ("cpanel", servers.CPANEL),
        ("roundcube", servers.ROUNDCUBE), ("cockpit", servers.COCKPIT))]
    )
    products = set()
    for name, routes, host_type in cases:
      with self.subTest(product=name):
        host = host_type(routes)
        got = rules.detect_application(host)
        if name != "cms_overlap":
          self.assertEqual(got["product"], name)
          products.add(name)
        self.assertTrue({p for _, p in host.calls} <= set(rules.DETECTION_PATHS), host.calls)
        self.assertEqual(len(host.calls), len(set(host.calls)), "a request was repeated")
        self.assertLessEqual(len(host.calls), rules.STAGE1_MAX + rules.STAGE2_MAX)
        posts = [path for method, path in host.calls if method == "POST"]
        if name == "wordpress":
          self.assertEqual(posts, [rules.XMLRPC_PATH])
        elif name != "odoo":
          self.assertEqual(posts, [])
        self.assertTrue(all(method in ("GET", "POST") for method, _ in host.calls))
        for exposure in got["exposures"]:
          self.assertIn(exposure, CODE_EXPOSURE_BY_ID)
    self.assertEqual(products, set(rules.PRODUCT_KEYS))
    servers_seen = set()
    for routes in (servers.NGINX, servers.IIS):
      host = servers.MHost(routes)
      got = rules.detect_application(host)
      servers_seen.add(got["server"]["product"])
      self.assertTrue({path for _, path in host.calls} <= set(rules.DETECTION_PATHS))
      self.assertEqual(len(host.calls), len(set(host.calls)))
      self.assertLessEqual(len(host.calls), rules.STAGE1_MAX + rules.STAGE2_MAX)
    self.assertEqual(servers_seen, set(rules.SERVER_KEYS))
    self.assertFalse(servers_seen & products)
    self.assertEqual(len(rules.DETECTION_PATHS), len(set(rules.DETECTION_PATHS)))
    empty = Host()
    rules.detect_application(empty)
    self.assertLessEqual(len(empty.calls), rules.STAGE1_MAX)
    self.assertTrue({path for _, path in empty.calls} <= set(rules.DETECTION_PATHS))
    self.assertEqual(len(empty.calls), len(set(empty.calls)))


class TestRules(unittest.TestCase):
  def test_jupyter_stage_1_and_2(self):
    got = rules.detect_application(Host(JUPYTER))
    self.assertEqual((got["product"], got["version"]), ("jupyter_server", "2.16.0"))
    self.assertEqual(got["exposures"], ["EXP-jupyter_server-status-noauth", "EXP-jupyter_server-kernels-noauth"])
    self.assertEqual(got["counts"], {"kernels": 2})

  def test_jupyter_with_a_token_names_the_product_and_no_exposure(self):
    host = Host({"/api": JUPYTER["/api"], "/api/status": Resp(403), "/api/kernels": Resp(403)})
    got = rules.detect_application(host)
    self.assertEqual((got["product"], got["exposures"], got["blocked"]), ("jupyter_server", [], False))

  def test_a_version_object_with_other_keys_is_not_jupyter(self):
    self.assertIsNone(rules.detect_application(Host({"/api": js({"version": "1", "name": "x"})}))["product"])

  def test_streamlit_needs_health_and_host_config(self):
    got = rules.detect_application(Host(STREAMLIT))
    self.assertEqual((got["product"], got["version"], got["exposures"]), ("streamlit", None, ["EXP-streamlit-host-config"]))
    self.assertIsNone(rules.detect_application(Host({"/_stcore/health": Resp(200, "ok")}))["product"])
    self.assertIsNone(rules.detect_application(Host({"/_stcore/host-config": STREAMLIT["/_stcore/host-config"]}))["product"])

  def test_mailpit_reads_info_only_and_counts_the_messages(self):
    host = Host(MAILPIT)
    got = rules.detect_application(host)
    self.assertEqual((got["product"], got["version"], got["counts"]), ("mailpit", "v1.27.11", {"messages": 7}))
    self.assertEqual(got["exposures"], ["EXP-mailpit-info-noauth"])
    self.assertFalse([p for _, p in host.calls if "messages" in p or "message/" in p])
    self.assertIsNone(rules.detect_application(Host({"/api/v1/info": js({"Version": "1"})}))["product"])

  def test_docker_needs_ping_headers_and_a_version_object(self):
    got = rules.detect_application(Host(DOCKER))
    self.assertEqual((got["product"], got["version"]), ("docker", "26.1.0"))
    self.assertIsNone(rules.detect_application(Host({"/_ping": Resp(200, "OK")}))["product"])
    ping_only = {"/_ping": DOCKER["/_ping"]}  # `/_ping` alone names nothing
    self.assertIsNone(rules.detect_application(Host(ping_only))["product"])
    no_api = {**DOCKER, "/version": js({"Version": "26.1.0"})}
    self.assertIsNone(rules.detect_application(Host(no_api))["product"])

  def test_seaweedfs_needs_a_seaweedfs_marker(self):
    filer = rules.detect_application(Host(SEAWEED_FILER))
    self.assertEqual((filer["product"], filer["version"], filer["exposures"]), ("seaweedfs", "3.97", []))
    named_s3 = rules.detect_application(Host(SEAWEED_FILER_S3))
    self.assertEqual((named_s3["product"], named_s3["counts"], named_s3["exposures"]),
                     ("seaweedfs", {"buckets": 2}, ["EXP-seaweedfs-list-buckets-anon"]))
    master = rules.detect_application(Host(SEAWEED_MASTER))
    self.assertEqual((master["product"], master["version"], master["exposures"]),
                     ("seaweedfs", "3.97", ["EXP-seaweedfs-master-status"]))

  def test_a_seaweedfs_server_header_without_a_version_is_still_the_product(self):
    for header, version in (("SeaweedFS", None), ("SeaweedFS 30GB", None), ("SeaweedFS 30GB 3.97", "3.97")):
      got = rules.detect_application(Host({"/": Resp(200, "", {"Server": header})}))
      self.assertEqual((got["product"], got["version"]), ("seaweedfs", version), header)

  def test_generic_s3_responses_are_not_seaweedfs(self):
    for headers in ({"X-Amz-Request-Id": "1"}, {"Server": "MinIO", "X-Amz-Request-Id": "1"}, {"Server": "Ceph"}):
      got = rules.detect_application(Host({"/": Resp(200, S3_ONLY["/"].text, headers)}))
      self.assertEqual((got["product"], got["exposures"]), (None, []), headers)

  def test_deeply_nested_json_is_not_a_crash(self):
    got = rules.detect_application(Host({"/api": Resp(200, "[" * rules.MAX_BODY)}))
    self.assertIsNone(got["product"])

  def test_a_catch_all_host_names_no_product(self):
    everything = Host({p: Resp(200, "ok") for p in rules.DETECTION_PATHS})
    got = rules.detect_application(everything)
    self.assertEqual((got["product"], got["markers"]), (None, ["catch-all host"]))
    # Only the canary and the fixed-shape JSON paths an HTML catch-all page cannot answer.
    self.assertEqual(everything.calls[0], ("GET", rules.CANARY_PATH))
    self.assertLessEqual({path for _, path in everything.calls[1:]}, set(rules.CATCH_ALL_API_PATHS))

  def test_streamlit_serving_its_page_on_every_path_is_still_streamlit(self):
    got = rules.detect_application(Host(STREAMLIT, default=200))  # its SPA answers 200 on the canary
    self.assertEqual((got["product"], got["markers"][0]), ("streamlit", "catch-all host"))

  def test_a_catch_all_echoing_one_json_object_names_no_product(self):
    for body in ({"version": "1.0.0"}, {"Version": "1.2", "DatabaseSize": 1, "Messages": 3}, {"allowedOrigins": []}):
      with self.subTest(body):
        everything = Host({p: js(body) for p in rules.DETECTION_PATHS})
        self.assertIsNone(rules.detect_application(everything)["product"])

  def test_a_host_no_rule_names_gets_the_framework_hint_of_its_answers(self):
    # RM-279 §12.2: one marker names a hint, read from the root and catch-all answers the detection already holds.
    canary = rules.CANARY_PATH
    cases = {
      "flask": [{"/": Resp(200, "<h1>Portal</h1>", {"Server": "Werkzeug/3.0.6 Python/3.12.7"})},
                {canary: Resp(404, "<p>The requested URL was not found on the server. If you entered the URL manually")}],
      "express": [{"/": Resp(200, "", {"X-Powered-By": "Express"})}, {canary: Resp(404, f"<pre>Cannot GET {canary}</pre>")}],
      "django": [{canary: Resp(404, "Using the URLconf defined in poc.urls, Django tried these URL patterns")}],
      "laravel": [{"/": Resp(200, "", {"Set-Cookie": "laravel_session=abc; path=/; httponly"})}],
    }
    for hint, route_sets in cases.items():
      for routes in route_sets:
        with self.subTest(hint=hint, routes=list(routes)):
          got = rules.detect_application(Host(routes))
          self.assertEqual((got["product"], got.get("framework")), (None, hint))

  def test_a_shared_marker_or_a_named_product_gives_no_framework_hint(self):
    from .test_app_detection_servers import ODOO  # Odoo answers as Werkzeug: a product, not a hint
    for headers in ({"Set-Cookie": "session=x"}, {"Set-Cookie": "XSRF-TOKEN=x"}, {"Server": "gunicorn"},
                    {"Server": "WSGIServer/0.2 CPython/3.12.7"}):
      with self.subTest(headers):
        self.assertIsNone(rules.detect_application(Host({"/": Resp(200, "", headers)})).get("framework"))
    openapi = Host({"/": Resp(200, ""), "/openapi.json": js({"openapi": "3.1.0", "paths": {}})})
    self.assertIsNone(rules.detect_application(openapi).get("framework"))
    got = rules.detect_application(Host(ODOO))
    self.assertEqual((got["product"], got.get("framework")), ("odoo", None))

  def test_a_block_on_stage_1_is_reported_and_one_on_stage_2_is_not(self):
    self.assertTrue(rules.detect_application(Host(default=429))["blocked"])
    self.assertFalse(rules.detect_application(Host({"/api": JUPYTER["/api"], "/api/status": Resp(403)}))["blocked"])

class _Raw:
  """The raw stream of a canned response: `read1` returns what is left, up to the size asked."""
  chunked = False

  def __init__(self, data):
    self.data = data

  def read1(self, amt=None, decode_content=None):
    taken, self.data = self.data[:amt], self.data[amt:]
    return taken


def _stream(chunks, status=200, headers=None):
  response = MagicMock()
  response.status_code, response.headers = status, headers or {}
  response.raw = _Raw(b"".join(chunks))
  return response


class TestBoundedFetch(unittest.TestCase):
  def fetch(self, **kwargs):
    return BoundedFetch("http://192.0.2.10:8888", 3, **kwargs)

  def test_refuses_what_is_outside_the_fixed_lists(self):
    with patch(f"{APP}.requests.request") as request:
      f = self.fetch()
      self.assertIsNone(f("/api", method="POST", data="{}"))                  # POST outside READONLY_POSTS
      self.assertIsNone(f("/api", method="POST"))
      self.assertIsNone(f("/api/terminals", method="POST", data="{}"))
      self.assertIsNone(f("/api/contents/"))                                   # path outside the constant list
      self.assertIsNone(f("/api/v1/messages"))
      self.assertIsNone(f("/api", method="PUT"))
      self.assertIsNone(f("/api", data="x"))                                   # a body on a GET
      self.assertIsNone(self.fetch(stopped=lambda: True)("/api"))
    request.assert_not_called()

  def test_a_listed_post_is_sent(self):
    with patch(f"{APP}.requests.request", return_value=_stream([b"{}"])) as request, \
         patch.object(rules, "READONLY_POSTS", {("/api", "{}"): "application/json"}):
      self.assertEqual(self.fetch()("/api", method="POST", data="{}").status_code, 200)
    self.assertEqual(request.call_args.args[0], "POST")

  def test_follows_no_redirect_and_streams(self):
    redirect = _stream([b""], status=302, headers={"Location": "http://elsewhere.example/"})
    with patch(f"{APP}.requests.request", return_value=redirect) as request:
      got = self.fetch()("/api")
    self.assertEqual(got.status_code, 302)
    self.assertIs(request.call_args.kwargs["allow_redirects"], False)
    self.assertIs(request.call_args.kwargs["stream"], True)
    self.assertEqual(request.call_args.args[1], "http://192.0.2.10:8888/api")
    request.assert_called_once()
    redirect.close.assert_called()

  def test_stops_at_the_cap_on_a_larger_response(self):
    big = _stream([b"a" * 40_000] * 20)  # 800 KB offered
    with patch(f"{APP}.requests.request", return_value=big):
      got = self.fetch()("/api")
    self.assertLessEqual(len(got.text), rules.MAX_BODY)
    self.assertGreater(len(got.text), 0)

  def test_a_failed_request_gives_none(self):
    import requests
    with patch(f"{APP}.requests.request", side_effect=requests.ConnectionError("x")):
      self.assertIsNone(self.fetch()("/api"))

  def test_a_cold_mailpit_is_named_on_the_retry(self):
    info = Resp(200, json.dumps({"Version": "v1.27.11", "DatabaseSize": 1, "Messages": 0}))
    asked = []

    def request(method, url, **kwargs):
      asked.append((url.split("8888", 1)[1], kwargs["timeout"]))
      if url.endswith("/api/v1/info") and len([a for a in asked if a[0] == "/api/v1/info"]) == 1:
        raise requests.ReadTimeout("cold")
      return _serve({"/api/v1/info": info})(method, url, **kwargs)
    with patch(f"{APP}.requests.request", side_effect=request):
      result = _worker()._web_test_app_detection("192.0.2.10", 8888)
    self.assertEqual((result["product"], result["version"]), ("mailpit", "v1.27.11"))
    first, second = [t for p, t in asked if p == "/api/v1/info"]
    self.assertGreater(second, first)

  def test_the_retry_is_spent_once_per_host(self):
    with patch(f"{APP}.requests.request", side_effect=requests.ReadTimeout("slow")) as request:
      result = _worker()._web_test_app_detection("192.0.2.10", 8888)
    self.assertIsNone(result["product"])
    paths = [c.args[1] for c in request.call_args_list]
    self.assertEqual(len(paths) - len(set(paths)), 1)  # one path asked twice, every other once

  def test_the_retry_slot_counts_against_the_budget_and_a_post_is_never_resent(self):
    fetch = app_detection.BoundedFetch(BASE, 3, retry_timeout=10)
    self.assertEqual(rules._Reader(fetch).sent, 1)  # reserved before any request, so the wire never passes TOTAL_MAX
    self.assertEqual(rules._Reader(app_detection.BoundedFetch(BASE, 3)).sent, 0)
    path, data = next(iter(rules.READONLY_POSTS))
    with patch(f"{APP}.requests.request", side_effect=requests.ReadTimeout("slow")) as request:
      self.assertIsNone(fetch(path, "POST", data))
    self.assertEqual(request.call_count, 1)


class Peer:
  """A one-connection TCP server on loopback; `script(conn)` answers the request."""

  def __init__(self, script):
    self.server = socket.socket()
    self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self.server.bind(("127.0.0.1", 0))
    self.server.listen(1)
    self.port = self.server.getsockname()[1]

    def run():
      try:
        conn, _ = self.server.accept()
        conn.recv(4096)
        script(conn)
        conn.close()
      except OSError:
        pass
    threading.Thread(target=run, daemon=True).start()

  def fetch(self, timeout=1):
    return BoundedFetch(f"http://127.0.0.1:{self.port}", timeout)

  def close(self):
    self.server.close()


class _CountingFile:
  """The socket file of an http.client response: counts the bytes handed to the HTTP layer."""

  def __init__(self, fp):
    self._fp, self.count = fp, 0

  def __getattr__(self, name):
    return getattr(self._fp, name)

  def _counted(self, name):
    def call(*args, **kwargs):
      data = getattr(self._fp, name)(*args, **kwargs)
      self.count += len(data) if isinstance(data, (bytes, bytearray)) else (data or 0)
      return data
    return call

  read = property(lambda self: self._counted("read"))
  read1 = property(lambda self: self._counted("read1"))
  readinto = property(lambda self: self._counted("readinto"))
  readline = property(lambda self: self._counted("readline"))


class TestWireCap(unittest.TestCase):
  """BoundedFetch's own reader, against a real socket (round 2: the shared reader is the legacy callers')."""

  def peer(self, script):
    peer = Peer(script)
    self.addCleanup(peer.close)
    return peer

  def counted_fetch(self, peer):
    real, files = requests.request, []

    def request(*args, **kwargs):
      response = real(*args, **kwargs)
      files.append(_CountingFile(response.raw._fp.fp))
      response.raw._fp.fp = files[-1]
      return response
    patcher = patch(f"{APP}.requests.request", side_effect=request)
    patcher.start()
    self.addCleanup(patcher.stop)
    return peer.fetch(), files

  def test_incompressible_gzip_pulls_at_most_the_cap_plus_one_wire_bytes(self):
    payload = gzip.compress(os.urandom(200_000))
    peer = self.peer(lambda c: c.sendall(
      b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload))
    fetch, files = self.counted_fetch(peer)
    got = fetch("/api")
    self.assertLessEqual(files[0].count, rules.MAX_BODY + 1)
    self.assertLessEqual(len(got.text.encode()), rules.MAX_BODY * 3)  # decoded bytes are decoded as text
    self.assertGreater(len(got.text), 0)

  def test_a_gzip_body_is_decoded_up_to_the_cap(self):
    data = b"A" * 500_000  # compresses to well under the cap: the decoded size is what is bounded
    payload = gzip.compress(data)
    peer = self.peer(lambda c: c.sendall(
      b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(payload) + payload))
    self.assertEqual(peer.fetch()("/api").text, "A" * rules.MAX_BODY)

  def test_the_request_asks_for_an_identity_encoding(self):
    peer = self.peer(lambda c: c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
    with patch(f"{APP}.requests.request", wraps=requests.request) as request:
      self.assertEqual(peer.fetch()("/api").text, "ok")
    self.assertEqual(request.call_args.kwargs["headers"], {"Accept-Encoding": "identity"})

  def test_a_chunked_body_that_stalls_returns_the_partial_bytes_by_the_deadline(self):
    def script(conn):
      conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
      time.sleep(5)
    started = time.monotonic()
    got = self.peer(script).fetch(timeout=1)("/api")
    self.assertEqual(got.text, "hello")
    self.assertLess(time.monotonic() - started, 4)

  def test_a_sized_body_that_stalls_returns_the_partial_bytes_by_the_deadline(self):
    def script(conn):
      conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhello")
      time.sleep(5)
    started = time.monotonic()
    got = self.peer(script).fetch(timeout=1)("/api")
    self.assertEqual(got.text, "hello")
    self.assertLess(time.monotonic() - started, 4)

  def test_every_read_is_bounded_by_the_remaining_deadline_not_the_request_timeout(self):
    stalls = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
              b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhello")
    for head in stalls:
      def script(conn, head=head):
        conn.sendall(head)
        time.sleep(8)
      started = time.monotonic()
      got = self.peer(script).fetch(timeout=9)("/api")
      self.assertEqual(got.text, "hello")
      self.assertLess(time.monotonic() - started, 5 + 0.5, head)

  def test_a_plain_body_over_the_cap_stops_at_the_cap(self):
    body = b"a" * 200_000
    peer = self.peer(lambda c: c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body))
    fetch, files = self.counted_fetch(peer)
    self.assertEqual(len(fetch("/api").text), rules.MAX_BODY)
    self.assertLessEqual(files[0].count, rules.MAX_BODY + 1)

  def test_a_chunked_body_over_the_cap_stops_at_the_cap(self):
    def script(conn):
      conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
      for _ in range(20):
        conn.sendall(b"%x\r\n" % 10_000 + b"b" * 10_000 + b"\r\n")
    self.assertEqual(len(self.peer(script).fetch()("/api").text), rules.MAX_BODY)


def _worker(strict=False):
  worker = PentestLocalWorker(owner=DummyOwner(), target="192.0.2.10", job_id="job-1", initiator="i@example",
                              local_id_prefix="1", worker_target_ports=[8888], exceptions=None)
  worker.stop_event = MagicMock()
  worker.stop_event.is_set.return_value = False
  worker.roe_strict = strict
  worker._host_is_catch_all = MagicMock(side_effect=AssertionError("the probe must use its own bounded canary"))
  return worker


def _serve(routes):
  def request(method, url, **kwargs):
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    resp = routes.get(path, Resp(404))
    return _stream([resp.text.encode()], status=resp.status_code, headers=resp.headers)
  return request


class TestProbe(unittest.TestCase):
  def run_probe(self, routes, worker=None):
    worker = worker or _worker()
    with patch(f"{APP}.requests.request", side_effect=_serve(routes)) as request:
      result = worker._web_test_app_detection("192.0.2.10", 8888)
    return result, request

  def test_jupyter_findings_carry_the_product_and_catalog_titles(self):
    result, _ = self.run_probe(JUPYTER)
    by_title = {f["title"]: f for f in result["findings"]}
    self.assertIn("Jupyter Server 2.16.0 detected", by_title)
    detected = by_title["Jupyter Server 2.16.0 detected"]
    self.assertEqual((detected["product"], detected["version"]), ("jupyter_server", "2.16.0"))
    for eid in ("EXP-jupyter_server-status-noauth", "EXP-jupyter_server-kernels-noauth"):
      self.assertEqual(by_title[CODE_EXPOSURE_BY_ID[eid].title]["product"], "jupyter_server")
    self.assertEqual(result["counts"], {"kernels": 2})

  def test_docker_finding_is_high_firm_and_says_what_was_not_called(self):
    result, _ = self.run_probe(DOCKER)
    by_title = {f["title"]: f for f in result["findings"]}
    self.assertEqual(set(by_title), {"Docker Engine 26.1.0 detected", "Docker Engine API answers without login"})
    exposure = by_title["Docker Engine API answers without login"]
    self.assertEqual((exposure["severity"], exposure["confidence"]), ("HIGH", "firm"))
    self.assertIn("not called", exposure["description"])
    self.assertNotEqual(exposure["cvss_vector"], cvss_vectors.UNAUTHENTICATED_FULL_CONTROL)
    result, _ = self.run_probe({"/_ping": DOCKER["/_ping"]})
    self.assertEqual(result["findings"], [])

  def test_a_version_unknown_product_has_no_feed_data_state(self):
    result, _ = self.run_probe(STREAMLIT)
    detected = [f for f in result["findings"] if f["title"] == "Streamlit detected"]
    self.assertEqual(detected[0]["cve_data"], cve_db.CVE_DATA_NO_FEED_DATA)  # no row for the key on this node

  def test_the_canary_goes_through_the_bounded_fetch(self):
    redirect = {rules.CANARY_PATH: Resp(302, "", {"Location": "http://elsewhere.example/"}), **MAILPIT}
    result, request = self.run_probe(redirect)
    self.assertEqual(result["product"], "mailpit")  # a 302 is not a catch-all, and was not followed
    self.assertTrue(all(c.kwargs["allow_redirects"] is False and c.kwargs["stream"] is True
                        for c in request.call_args_list))
    self.assertTrue(request.call_args_list[0].args[1].endswith(rules.CANARY_PATH))
    self.assertFalse([c for c in request.call_args_list if "elsewhere" in c.args[1]])

  def test_a_catch_all_host_names_no_product_and_asks_only_the_json_paths(self):
    result, request = self.run_probe({p: Resp(200, "ok") for p in rules.DETECTION_PATHS})
    self.assertEqual((result["findings"], result["product"]), ([], None))
    asked = [c.args[1] for c in request.call_args_list]
    self.assertTrue(asked[0].endswith(rules.CANARY_PATH))
    self.assertTrue(all(any(u.endswith(p) for p in rules.CATCH_ALL_API_PATHS) for u in asked[1:]), asked)

  def test_an_unknown_host_has_no_finding(self):
    result, request = self.run_probe({})
    self.assertEqual(result["findings"], [])
    self.assertLessEqual(request.call_count, rules.STAGE1_MAX)

  def test_the_exposure_title_comes_from_the_generated_row_or_the_code(self):
    code = CODE_EXPOSURE_BY_ID["EXP-mailpit-info-noauth"]
    cases = {"generated": ({"rows": [(code.id, "mailpit", "Fixture title", "LOW", None, "Fix.")]}, "Fixture title"),
             "code": ({"ddl": None}, code.title)}  # a build with no exposure table
    for source, (kw, title) in cases.items():
      with self.subTest(source), tempfile.TemporaryDirectory() as tmp:
        self.addCleanup(cve_db.set_vulndb_reader, None)
        cve_db.set_vulndb_reader(load_vulndb("generated", *build(tmp, **kw))[0])
        result, _ = self.run_probe(MAILPIT)
        exposure = [f for f in result["findings"] if f["title"] == title]
        self.assertEqual([f["catalog_source"] for f in exposure], [source])

  def test_roe_strict_titles_are_fixed_text_and_a_bare_version(self):
    from . import test_app_detection_cms as cms, test_app_detection_servers as servers
    worker = _worker(strict=True)
    result, _ = self.run_probe({**SEAWEED_MASTER, **MAILPIT}, worker)
    worker._minimise(result, "_web_test_app_detection")
    allowed = {"Mailpit v1.27.11 detected", CODE_EXPOSURE_BY_ID["EXP-mailpit-info-noauth"].title}
    self.assertEqual({f["title"] for f in result["findings"]}, allowed)
    for f in result["findings"]:
      self.assertRegex(f["evidence"], r"^web_test_app_detection \[bytes=\d+ sha256=[0-9a-f]{16}\]$")
      self.assertNotIn("192.0.2.10", f["description"])
    for routes, title in ((cms.WORDPRESS, "WordPress 6.8.3 profile"),
                          (servers.ROUNDCUBE, "Roundcube 1.6.12 detected")):
      with self.subTest(title=title):
        worker = _worker(strict=True)
        result, _ = self.run_probe(routes, worker)
        worker._minimise(result, "_web_test_app_detection")
        self.assertIn(title, {f["title"] for f in result["findings"]})
        for finding in result["findings"]:
          self.assertRegex(finding["evidence"], r"^web_test_app_detection \[bytes=\d+ sha256=[0-9a-f]{16}\]$")


if __name__ == "__main__":
  unittest.main()
