"""RM-166 Phase 5 fix round 2 (lab 12 misses): I-275, I-276, I-294, I-295, I-310, I-311, each through its probe."""
import json
import unittest
from unittest.mock import MagicMock, patch

import requests

from extensions.business.cybersec.red_mesh.worker.web import app_detection, app_detection_rules as rules

from .test_app_detection import APP, Resp, _serve, _worker
from .test_app_detection_cms import OCTOBER, WORDPRESS

DISCOVERY = "extensions.business.cybersec.red_mesh.worker.web.discovery"
INJECTION = "extensions.business.cybersec.red_mesh.worker.web.injection"
BASE = "http://192.0.2.10:8888"
# Lab 12 pages, trimmed: WordPress answers 301 to every path (a catch-all once followed), Odoo's page has `.do` and
# `action=` text but no Struts.
WP_PAGE = '<html><link href="/wp-includes/css/a.css"><script>window.document.addEventListener("x")</script></html>'
ODOO_PAGE = '<html><form action="/web/login" method="post"><script>window.document.title="Odoo"</script></form></html>'
BOOT_404 = json.dumps({"timestamp": "2026-11-30T19:00:00.000+00:00", "status": 404, "error": "Not Found",
                       "path": "/actuator"})


def _get(routes, default=Resp(404)):
  """`requests.get` mock: the URL path -> Resp; `default` answers every other path."""
  def get(url, **kwargs):
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    resp = routes.get(path, default)
    return MagicMock(ok=resp.status_code < 400, status_code=resp.status_code, text=resp.text, headers=resp.headers)
  return get


def _titles(result):
  return [f["title"] for f in result["findings"]]


class TestStrutsClaims(unittest.TestCase):
  """I-275: a path that answers on a catch-all host, or `.action`/`.do` text, is not Struts."""

  def run_java(self, routes, default=Resp(404)):
    worker = _worker()
    del worker._host_is_catch_all  # the discovery canary, not the app detection's
    with patch(f"{DISCOVERY}.requests.get", side_effect=_get(routes, default)), \
         patch(f"{DISCOVERY}.requests.post", return_value=MagicMock(status_code=404, text="")):
      return worker, worker._web_test_java_servers("192.0.2.10", 8888)

  def test_a_catch_all_host_and_action_text_are_not_struts(self):
    worker, result = self.run_java({}, default=Resp(200, WP_PAGE * 3))  # /struts/utils.js "answers" like every path
    self.assertFalse([t for t in _titles(result) if "Struts" in t])
    withheld = worker.state["catch_all_withheld"][BASE]
    self.assertIn({"probe": "_web_test_java_servers", "path": "/struts/utils.js"}, withheld)
    _, result = self.run_java({"/": Resp(200, ODOO_PAGE), "/struts/utils.js": Resp(200, ODOO_PAGE * 3)})
    self.assertFalse([t for t in _titles(result) if "Struts" in t])

  def test_a_struts_marker_is_struts(self):
    for routes in ({"/struts/utils.js": Resp(200, "var StrutsUtils = {};\n" * 5)},
                   {"/": Resp(200, '<html><script src="/app/struts/utils.js"></script><a href="x.action">x</a>')},
                   {"/": Resp(500, "<html><title>Struts Problem Report</title></html>")}):
      _, result = self.run_java(routes)
      self.assertIn("Apache Struts2 framework detected", _titles(result), routes)


class TestSpringFunction(unittest.TestCase):
  """I-276: no Spring marker, no SpEL POST; under roe_strict the POST never runs."""

  def run_spring(self, get_routes, worker=None):
    worker = worker or _worker()
    del worker._host_is_catch_all
    post = MagicMock(return_value=MagicMock(status_code=500, text="", headers={}))
    # One `requests` module behind both names: this GET mock answers the discovery canary too (404, not a catch-all).
    filer = Resp(404, "", {"Server": "SeaweedFS 30GB 3.97"})
    with patch(f"{INJECTION}.requests.get", side_effect=_get(get_routes, filer)), \
         patch(f"{INJECTION}.requests.post", post):
      result = worker._web_test_spring_actuator("192.0.2.10", 8888)
    router = [c for c in post.call_args_list if c.args[0].endswith("/functionRouter")]
    return result, router

  def test_a_seaweedfs_filer_gets_no_post_and_no_cve(self):
    result, router = self.run_spring({})  # the filer: 404 with no body on /actuator*, 500 on any POST
    self.assertEqual(router, [])
    self.assertFalse([t for t in _titles(result) if "CVE-2022-22963" in t])

  def test_a_spring_boot_error_body_lets_the_check_run(self):
    result, router = self.run_spring({"/actuator": Resp(404, BOOT_404, {"Content-Type": "application/json"})})
    self.assertEqual(len(router), 2)
    self.assertIn("CVE-2022-22963: Spring Cloud Function SpEL injection RCE", _titles(result))

  def test_a_bare_health_status_is_not_spring(self):
    result, router = self.run_spring({"/actuator/health": Resp(200, '{"status": "UP"}')})  # any app can say UP
    self.assertEqual(router, [])
    self.assertFalse([t for t in _titles(result) if "CVE-2022-22963" in t])

  def test_roe_strict_sends_no_post_and_says_so(self):
    result, router = self.run_spring({"/actuator": Resp(404, BOOT_404)}, _worker(strict=True))
    self.assertEqual((router, result.get("posts_skipped")), ([], "roe_strict"))
    self.assertFalse([t for t in _titles(result) if "CVE-2022-22963" in t])


def _probe(routes, worker=None):
  worker = worker or _worker()
  with patch(f"{APP}.requests.request", side_effect=_serve(routes)) as request:
    result = worker._web_test_app_detection("192.0.2.10", 8888)
  return result, request


class TestVersions(unittest.TestCase):
  """I-294: October's build number from its own system asset URLs."""

  def test_october_build_number_is_the_version(self):
    page = ('<html><head><meta name="generator" content="OctoberCMS"><script src="http://192.0.2.10:8888/modules/'
            'system/assets/js/framework.combined-min.js?v=471"></script><link href="/themes/demo/assets/a.css?v=9">')
    result, _ = _probe({**OCTOBER, "/": Resp(200, page)})
    self.assertEqual((result["product"], result["version"]), ("october", "1.0.471"))
    self.assertIn("October CMS 1.0.471 detected", _titles(result))

  def test_october_build_number_from_its_own_sign_in_page(self):
    # Lab 13: the root page shows no build; v1's sign-in page does (`storm.css?v=471`), one fixed GET after `/backend`.
    signin = '<html><link href="http://192.0.2.10:8888/modules/system/assets/ui/storm.css?v=471" rel="stylesheet">'
    site = {**OCTOBER_HERE, "/backend/backend/auth/signin": Resp(200, signin)}
    result, request = _probe(site)
    self.assertEqual((result["product"], result["version"]), ("october", "1.0.471"))
    self.assertIn("/backend/backend/auth/signin", [c.args[1].split("8888", 1)[1] for c in request.call_args_list])
    elsewhere = {**OCTOBER_HERE, "/backend/backend/auth/signin": Resp(200, signin.replace("192.0.2.10:8888", "cdn.example"))}
    self.assertEqual(_probe(elsewhere)[0]["version"], None)  # another host's asset is not this site's build

  def test_a_theme_or_off_host_build_number_is_not_the_version(self):
    for asset in ("/themes/demo/assets/a.js?v=471", "https://cdn.example/modules/system/assets/js/framework.js?v=471"):
      page = f'<html><meta name="generator" content="OctoberCMS"><script src="{asset}"></script></html>'
      result, _ = _probe({**OCTOBER, "/": Resp(200, page)})
      self.assertEqual((result["product"], result["version"]), ("october", None), asset)


class TestColdStart(unittest.TestCase):
  """I-295: one detection request that times out is asked again once, with a longer timeout."""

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


OCTOBER_HERE = {**OCTOBER, "/backend": Resp(302, "", {"Location": "/backend/backend/auth"})}  # relative: this host


class TestDetectionCases(unittest.TestCase):
  """I-310: the resource and listing findings the lab cases match, from facts the probe already has."""

  def test_october_backend_is_a_resource_and_xmlrpc_is_reported_once(self):
    titles = _titles(_probe(WORDPRESS)[0])
    self.assertNotIn("Accessible resource: /xmlrpc.php", titles)  # the method-list finding is the one xmlrpc row
    self.assertEqual(titles.count("WordPress XML-RPC lists multicall or pingback methods"), 1)
    self.assertIn("Accessible resource: /backend", _titles(_probe(OCTOBER_HERE)[0]))
    no_rpc = {**WORDPRESS, rules.XMLRPC_PATH: Resp(405, "XML-RPC server accepts POST requests only.")}
    self.assertNotIn("Accessible resource: /xmlrpc.php", _titles(_probe(no_rpc)[0]))

  def test_an_nginx_autoindex_is_a_directory_listing(self):
    site = {"/": Resp(200, '<html><a href="/files/">Downloads</a></html>', {"Server": "nginx/1.27.5"}),
            "/files/": Resp(200, '<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>'
                                 '<a href="../">../</a><a href="a.pdf">a.pdf</a></body></html>')}
    result, _ = _probe(site)
    self.assertEqual(result["server"]["facts"]["listing"], ["/files/"])
    self.assertIn("Directory listing enabled", _titles(result))
    plain = {**site, "/files/": Resp(200, "<html><h1>Downloads</h1></html>")}
    self.assertNotIn("Directory listing enabled", _titles(_probe(plain)[0]))


class TestRoeStrictXmlrpc(unittest.TestCase):
  """I-311: no blackbox detection POST under roe_strict."""

  def test_roe_strict_sends_no_xmlrpc_post(self):
    result, request = _probe(WORDPRESS, _worker(strict=True))
    self.assertEqual([c for c in request.call_args_list if c.args[0] != "GET"], [])
    self.assertEqual(result["facts"]["posts_skipped"], "roe_strict")
    self.assertEqual(result["product"], "wordpress")
    sent, _ = _probe(WORDPRESS)
    self.assertNotIn("posts_skipped", sent["facts"])


if __name__ == "__main__":
  unittest.main()
