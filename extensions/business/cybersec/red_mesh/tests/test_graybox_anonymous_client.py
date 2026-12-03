"""RM-273 Phase 3c: GrayboxHttpClient rules, capped reads and record under auth_mode none."""

import gzip
import io
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.constants import GRAYBOX_ANON_DEFAULT_CAP
from extensions.business.cybersec.red_mesh.graybox.budget import (
  RequestBudget, RequestBudgetExhausted,
)
from extensions.business.cybersec.red_mesh.graybox.discovery import DiscoveryModule
from extensions.business.cybersec.red_mesh.graybox.http_client import AnonymousRefused
from .conftest import private_ok_client

BASE = "http://target.local"


class _CountingRaw(io.BytesIO):
  """A body that counts the bytes the client actually takes."""
  taken = 0

  def read(self, size=-1, *args, **kwargs):
    data = super().read(size)
    type(self).taken += len(data)
    return data


class FakeAdapter(requests.adapters.BaseAdapter):
  """routes: path -> (status, headers, body bytes). Records the `stream` flag per request."""

  def __init__(self, routes):
    self.routes, self.sent, self.streams = routes, [], []

  def send(self, request, **kwargs):
    self.sent.append(request)
    self.streams.append(kwargs.get("stream"))
    path = request.url.split(BASE, 1)[1].split("?", 1)[0]
    status, headers, body = self.routes.get(path, (404, {}, b"nope"))
    resp = requests.Response()
    resp.status_code, resp.headers = status, dict(headers)
    resp.url, resp.request, resp.connection = request.url, request, self
    resp.raw = _CountingRaw(body)
    if not kwargs.get("stream"):
      resp._content = body
    return resp

  def close(self):
    pass


def _setup(routes, auth_mode="none", budget=None):
  adapter = FakeAdapter(routes)
  session = requests.Session()
  session.trust_env = False
  session.mount("http://", adapter)
  client = private_ok_client(BASE, auth_mode=auth_mode, request_budget=budget)
  return client, client.wrap_session(session), adapter


class TestAnonymousRules(unittest.TestCase):

  def test_rule_table(self):
    cases = [
      # (method, url, kwargs, allow_query, expected refusal reason or None)
      ("GET", "/ok", {}, False, None),
      ("HEAD", "/ok", {}, False, None),
      ("OPTIONS", "/ok", {}, False, None),
      ("POST", "/ok", {}, False, "method_not_allowed"),
      ("DELETE", "/ok", {}, False, "method_not_allowed"),
      ("GET", "/ok", {"data": {"a": 1}}, False, "body_not_allowed"),
      ("GET", "/ok", {"json": {"a": 1}}, False, "body_not_allowed"),
      ("GET", "/ok", {"files": {"f": b"x"}}, False, "body_not_allowed"),
      ("GET", "/ok?a=1", {}, False, "query_not_allowed"),
      ("GET", "/ok", {"params": {"a": 1}}, False, "query_not_allowed"),
      ("GET", "/ok?a=1", {}, True, None),
      ("GET", "/ok", {"params": {"a": 1}}, True, None),
      ("GET", "/ok?action=x", {}, True, "action_pattern"),
      ("GET", "/ok?Do=x", {}, True, "action_pattern"),
      ("GET", "/ok", {"params": {"action": "x"}}, True, "action_pattern"),
      ("GET", "/ok", {"params": {"action[]": "x"}}, True, "action_pattern"),
      ("GET", "/ok?action[]=x", {}, True, "action_pattern"),
      ("GET", "/ok", {"params": "action=delete"}, True, "action_pattern"),
      ("GET", "/ok", {"params": b"x=1"}, False, "query_not_allowed"),
      ("GET", "/ok", {"params": b"x=1"}, True, None),
      ("GET", "/ok", {"params": [("a", "1")]}, False, "query_not_allowed"),
      ("GET", "/ok", {"params": [("do", "1")]}, True, "action_pattern"),
      ("GET", "/ok", {"params": object()}, True, "query_not_allowed"),
      ("GET", "/ok", {"params": [1, 2, 3]}, True, "query_not_allowed"),
      ("GET", "/ok", {"params": {b"action": "x"}}, True, "action_pattern"),  # a bytes key is sent as text
      ("GET", "/ok", {"params": [(b"do", "1")]}, True, "action_pattern"),
      ("GET", "/log-out", {}, False, "action_pattern"),
      ("GET", "/sign_out", {}, False, "action_pattern"),
      ("GET", "/deleteAccount", {}, False, "action_pattern"),
      ("GET", "/users/removeAll", {}, False, "action_pattern"),
      ("GET", "/logout.json", {}, False, "action_pattern"),
      ("GET", "/assets/app.css", {}, False, None),
    ]
    for method, url, kwargs, allow_query, expected in cases:
      with self.subTest(method=method, url=url, kwargs=kwargs):
        client, session, adapter = _setup({"/ok": (200, {}, b"ok")})
        client.set_row("PT-X", 1024, allow_query)
        if expected is None:
          session.request(method, url, **kwargs)
          self.assertEqual(len(adapter.sent), 1)
        else:
          with self.assertRaises(AnonymousRefused) as ctx:
            session.request(method, url, **kwargs)
          self.assertEqual(ctx.exception.reason, expected)
          self.assertEqual(adapter.sent, [])
          entry = client.record()["refusals"][0]
          self.assertEqual((entry["scenario_id"], entry["reason"], entry["method"]),
                           ("PT-X", expected, method))
          self.assertNotIn("?", entry["path"])

  def test_every_redirect_hop_is_evaluated(self):
    for target in ("/logout", "/ok?x=1"):
      with self.subTest(target=target):
        client, session, adapter = _setup(
          {"/start": (302, {"Location": target}, b""), "/ok": (200, {}, b"ok")})
        with self.assertRaises(AnonymousRefused):
          session.get("/start", allow_redirects=True)
        self.assertEqual(len(adapter.sent), 1)  # the refused hop was never sent

  def test_gateway_query_param_is_not_refused(self):
    cfg = SimpleNamespace(api_security=SimpleNamespace(gateway_auth=SimpleNamespace(
      auth_type="api_key", api_key_location="query", api_key_query_param="k")))
    adapter = FakeAdapter({"/ok": (200, {}, b"ok")})
    session = requests.Session()
    session.trust_env = False
    session.mount("http://", adapter)
    client = private_ok_client(BASE, auth_mode="none", target_config=cfg, gateway_api_key="s")
    client.wrap_session(session).get("/ok")
    self.assertIn("k=s", adapter.sent[0].url)

  def test_required_mode_unchanged(self):
    client, session, adapter = _setup({"/ok": (200, {}, b"x" * 200000)}, auth_mode="required")
    session.post("/ok", data={"a": 1})
    resp = session.get("/ok?a=1", stream=False)
    self.assertEqual(adapter.streams, [False, False])
    self.assertEqual(len(resp.content), 200000)
    self.assertEqual(client.record()["refusals"], [])

  def test_unknown_auth_mode_fails(self):
    with self.assertRaises(ValueError):
      private_ok_client(BASE, auth_mode="optional")


  def test_redirect_tail_location_is_not_checked_when_never_sent(self):
    routes = {f"/r{i}": (302, {"Location": f"/r{i + 1}"}, b"") for i in range(4)}
    routes["/r4"] = (302, {"Location": "/logout"}, b"")
    client, session, adapter = _setup(routes)
    resp = session.get("/r0", allow_redirects=True)
    self.assertEqual((len(adapter.sent), resp.status_code), (5, 302))
    self.assertEqual(client.record()["refusals"], [])

  def test_action_refusal_keeps_only_the_matched_segment(self):
    client, session, _ = _setup({})
    for url, expected in (("/password/reset/SECRET-TOKEN", "/password/reset/…"),
                          ("/a/logout", "/a/logout")):
      with self.assertRaises(AnonymousRefused):
        session.get(url)
      self.assertEqual(client.record()["refusals"][-1]["path"], expected)
    with self.assertRaises(AnonymousRefused):
      session.get("/x/SECRET?a=1")  # other reasons keep the path, without the query
    self.assertEqual(client.record()["refusals"][-1]["path"], "/x/SECRET")


class TestAnonymousReads(unittest.TestCase):

  def setUp(self):
    _CountingRaw.taken = 0

  def test_stream_forced_on_every_hop_and_body_capped(self):
    cap = 1000
    client, session, adapter = _setup({
      "/start": (302, {"Location": "/page"}, b"r" * 50),
      "/page": (200, {}, b"a" * (cap * 10)),  # far over the cap, so the bound below proves the read stopped
    })
    client.set_row("PT-X", cap)
    resp = session.get("/start", allow_redirects=True)  # no `stream` passed
    self.assertEqual(adapter.streams, [True, True])
    self.assertEqual(_CountingRaw.taken, cap)  # each redirect hop is closed unread; the final body gives the cap
    self.assertEqual(len(resp.text), cap)
    self.assertEqual(len(resp.content), cap)
    self.assertEqual(client.record()["cuts"],
                     [{"scenario_id": "PT-X", "cap_bytes": cap, "bytes_read": cap, "path": "/page"}])

  def test_a_body_of_cap_plus_one_takes_at_most_the_cap_and_is_cut(self):
    cap = 1000
    client, session, _ = _setup({"/p": (200, {}, b"a" * (cap + 1))})
    client.set_row("PT-X", cap)
    resp = session.get("/p")
    self.assertEqual((_CountingRaw.taken, len(resp.content)), (cap, cap))
    self.assertEqual(client.record()["cuts"],
                     [{"scenario_id": "PT-X", "cap_bytes": cap, "bytes_read": cap, "path": "/p"}])

  def test_a_body_of_exactly_the_cap_with_its_length_is_not_cut(self):
    cap = 1000
    client, session, _ = _setup({"/p": (200, {"Content-Length": str(cap)}, b"a" * cap)})
    client.set_row("PT-X", cap)
    self.assertEqual((len(session.get("/p").content), _CountingRaw.taken), (cap, cap))
    self.assertEqual(client.record()["cuts"], [])

  def test_cut_is_found_whatever_the_headers_say(self):
    cap = 1000
    cases = {
      "understated": (b"a" * 5000, {"Content-Length": "10"}, True),
    }
    for name, (body, headers, is_cut) in cases.items():
      with self.subTest(name):
        client, session, adapter = _setup({"/p": (200, headers, body)})
        client.set_row("PT-X", cap)
        self.assertEqual(len(session.get("/p").content), cap)
        self.assertEqual(len(client.record()["cuts"]), 1 if is_cut else 0)

  def test_a_preloaded_answer_is_charged_in_full_and_an_encoded_one_is_kept_empty(self):
    import requests
    cap = 1000
    for name, (headers, body, kept) in {"plain": ({}, b"a" * 3000, cap), "gzip": ({"Content-Encoding": "gzip"}, b"z" * 300, 0)}.items():
      with self.subTest(name):
        budget = RequestBudget(remaining=50, total=50, bytes_remaining=10000)
        client, session, adapter = _setup({}, budget=budget)
        client.set_row("PT-X", cap)
        resp = requests.Response()
        resp.status_code, resp._content, resp.headers = 200, body, requests.structures.CaseInsensitiveDict(headers)
        resp._content_consumed = True
        client._cap_body(resp)
        self.assertEqual((len(resp.content), budget.bytes_remaining), (kept, 10000 - len(body)))
        self.assertEqual(len(client.record()["cuts"]), 1)

  def test_an_encoded_answer_takes_at_most_the_cap_in_wire_bytes_and_is_kept_empty(self):
    from urllib3.response import HTTPResponse
    cap = 1000
    comp = gzip.compress(b"A" * 200000)
    headers = {"Content-Encoding": "gzip", "Content-Length": str(len(comp))}
    budget = RequestBudget(remaining=50, total=50, bytes_remaining=10000)
    client, session, adapter = _setup({"/p": (200, headers, comp)}, budget=budget)
    client.set_row("PT-X", cap)
    orig = adapter.send

    def send(request, **kw):  # a transport that decodes, as urllib3 does, and counts the wire bytes
      r = orig(request, **kw)
      r.raw = HTTPResponse(body=_CountingRaw(comp), headers=headers, preload_content=False, decode_content=True)
      return r
    adapter.send = send
    resp = session.get("/p")
    self.assertEqual(adapter.sent[0].headers["Accept-Encoding"], "identity")
    self.assertLessEqual(_CountingRaw.taken, cap)
    self.assertEqual((resp.content, 10000 - budget.bytes_remaining), (b"", _CountingRaw.taken))
    self.assertEqual(client.record()["cuts"],
                     [{"scenario_id": "PT-X", "cap_bytes": cap, "bytes_read": 0, "path": "/p"}])

  def test_read_error_charges_bytes_and_records_cut(self):
    class Boom(io.BytesIO):
      def read(self, size=-1, *a, **k):
        if self.tell() >= 300:
          raise requests.exceptions.ChunkedEncodingError("drip")
        return super().read(min(size, 300))
    budget = RequestBudget(remaining=50, total=50, bytes_remaining=10000)
    client, session, adapter = _setup({"/p": (200, {}, b"a" * 5000)}, budget=budget)
    orig = adapter.send

    def send(request, **kw):
      r = orig(request, **kw)
      r.raw = Boom(b"a" * 5000)
      return r
    adapter.send = send
    with self.assertRaises(requests.exceptions.ChunkedEncodingError):
      session.get("/p")
    self.assertEqual(budget.bytes_remaining, 10000 - 300)
    self.assertEqual(client.record()["cuts"][0]["bytes_read"], 300)

  def test_stream_false_from_caller_is_overridden(self):
    client, session, adapter = _setup({"/p": (200, {}, b"ok")})
    session.get("/p", stream=False)
    self.assertEqual(adapter.streams, [True])

  def test_header_only_row_reads_nothing_and_records_no_cut(self):
    client, session, _ = _setup({"/p": (200, {"Server": "x"}, b"a" * 500)})
    client.set_row("PT-A02-03", 0)
    resp = session.get("/p")
    self.assertEqual((_CountingRaw.taken, resp.content, resp.headers["Server"]), (0, b"", "x"))
    self.assertEqual(client.record()["cuts"], [])

  def test_body_under_cap_is_whole_and_not_a_cut(self):
    client, session, _ = _setup({"/p": (200, {"Content-Length": "5"}, b"hello")})
    self.assertEqual(session.get("/p").text, "hello")
    self.assertEqual(client.record()["cuts"], [])

  def test_cut_on_non_2xx_is_not_recorded(self):
    client, session, _ = _setup({"/p": (500, {}, b"a" * (GRAYBOX_ANON_DEFAULT_CAP + 5))})
    self.assertEqual(len(session.get("/p").content), GRAYBOX_ANON_DEFAULT_CAP)
    self.assertEqual(client.record()["cuts"], [])

  def test_a_one_shot_params_iterator_is_checked_and_still_sent(self):
    client, session, adapter = _setup({"/ok": (200, {}, b"ok")})
    client.set_row("PT-X", 1024, True)
    session.get("/ok", params=iter([("q", "1")]))
    self.assertTrue(adapter.sent[0].url.endswith("/ok?q=1"))

  def test_only_the_bytes_taken_are_charged_to_the_job_budget(self):
    budget = RequestBudget(remaining=50, total=50, bytes_remaining=10000)
    client, session, adapter = _setup({"/p": (200, {}, b"a" * 5000)}, budget=budget)
    client.set_row("PT-X", 1000)
    session.get("/p")
    self.assertEqual(budget.bytes_remaining, 10000 - 1000)

  def test_job_byte_budget_stops_reads_then_refuses(self):
    budget = RequestBudget(remaining=50, total=50, bytes_remaining=100)
    client, session, adapter = _setup({"/p": (200, {}, b"a" * 500)}, budget=budget)
    client.set_row("PT-X", 400)
    self.assertEqual(len(session.get("/p").content), 100)  # smaller of cap 400 and 100 left
    self.assertEqual(budget.bytes_remaining, 0)
    self.assertEqual(client.record()["cuts"][0]["bytes_read"], 100)
    with self.assertRaises(RequestBudgetExhausted):
      session.get("/p")
    self.assertEqual(len(adapter.sent), 1)

  def test_reset_record(self):
    client, session, _ = _setup({})
    with self.assertRaises(AnonymousRefused):
      session.post("/p")
    client.note_crawl_refused()
    client.reset_record()
    self.assertEqual(client.record(), {"refusals": [], "cuts": [], "crawl_refused": 0})


class TestDiscoveryUnderNone(unittest.TestCase):

  def _discover(self, routes):
    client, session, adapter = _setup(routes)
    auth = SimpleNamespace(primary_session=None, anon_session=session)
    cfg = SimpleNamespace(
      discovery=SimpleNamespace(scope_prefix="", max_pages=20, max_depth=2),
      logout_path="", api_security=None)
    return client, adapter, DiscoveryModule(BASE, auth, MagicMock(), cfg).discover_result()

  def test_refused_seed_counts_as_crawl_refused_not_fetch_failure(self):
    client, adapter, result = self._discover({
      "/": (200, {"Content-Type": "text/html"}, b"<html></html>"),
      "/robots.txt": (200, {"Content-Type": "text/plain"},
                      b"Sitemap: http://target.local/logout-sitemap.xml\n"),
    })
    self.assertEqual(client.record()["crawl_refused"], 1)
    self.assertFalse([u for u in adapter.sent if "logout" in u.url])

  def test_cut_page_is_kept_and_action_links_are_counted_not_crawled(self):
    links = (b'<a href="/a">a</a><a href="/logout">x</a><a href="/deleteAccount">y</a>'
             b'<a href="/delete/item?id=1">z</a><a href="/shop?q=1">s</a>')
    page = links + b" " * (GRAYBOX_ANON_DEFAULT_CAP + 100)  # cut after the links
    client, adapter, result = self._discover({
      "/": (200, {"Content-Type": "text/html"}, page),
      "/a": (200, {"Content-Type": "text/html"}, b"<html></html>"),
      "/shop": (200, {"Content-Type": "text/html"}, b"<html></html>"),
    })
    self.assertIn("/", result.routes)
    self.assertIn("/a", result.routes)
    self.assertFalse([u for u in adapter.sent if "logout" in u.url or "deleteAccount" in u.url])
    record = client.record()
    self.assertEqual(record["crawl_refused"], 3)  # /logout, /deleteAccount, /delete/item
    self.assertEqual(record["cuts"][0]["scenario_id"], "discovery")
    self.assertEqual([(c.path, c.param) for c in result.candidates], [("/shop", "q")])
