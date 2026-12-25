"""RM-166 Phase 2: WordPress and Laravel/October detection (rules, worker findings, overlap with the legacy probe)."""
import json
import pathlib
import sys
import unittest
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh.exposure_catalog import CODE_EXPOSURE_BY_ID
from extensions.business.cybersec.red_mesh.worker.web import app_detection_rules as rules
from extensions.business.cybersec.red_mesh.worker.web.app_detection import BoundedFetch

from .conftest import mock_plugin_modules
from .test_app_detection import APP, DENY, Host, Resp, _serve, _worker, js

DISCOVERY = "extensions.business.cybersec.red_mesh.worker.web.discovery"
EXPECTED = pathlib.Path(__file__).parent / "fixtures" / "rm166_legacy_cms_expected.json"
# What must never reach a finding or the raw data: user names, `.env` values, log content.
SECRETS = ("alice", "Alice Admin", "bob", "secret-token-123", "hunter2", "SECRETKEYVALUE", "/var/www/x.php")


def _titles(result):
  return [f["title"] for f in result["findings"]]


def _probe(routes, worker=None):
  worker = worker or _worker()
  with patch(f"{APP}.requests.request", side_effect=_serve(routes)) as request:
    result = worker._web_test_app_detection("192.0.2.10", 8888)
  return result, request

WP_ROOT = ('<html><head><meta name="generator" content="WordPress 6.8.3"/>'
           '<link rel="stylesheet" href="http://x/wp-includes/css/style.min.css?ver=6.3.2"></head></html>')
WP_NO_GENERATOR = ('<html><head><link rel="stylesheet" href="/wp-includes/css/style.min.css?ver=6.3.2">'
                   '</head></html>')
XMLRPC = ('<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
          '<value><string>system.multicall</string></value><value><string>pingback.ping</string></value>'
          '<value><string>wp.getUsersBlogs</string></value></data></array></value></param></params></methodResponse>')
WORDPRESS = {
  "/": Resp(200, WP_ROOT),
  "/wp-json/wp/v2/users": js([{"id": 1, "name": "Alice Admin", "slug": "alice"}, {"id": 2, "name": "bob", "slug": "bob"}]),
  "/wp-sitemap-users-1.xml": Resp(200, "<urlset><url><loc>http://x/author/alice/</loc></url>"
                                       "<url><loc>http://x/author/bob/</loc></url></urlset>"),
  "/wp-content/debug.log": Resp(200, "[27-Nov-2026 10:00:00 UTC] PHP Warning: secret-token-123 in /var/www/x.php\n",
                                {"Content-Length": "86"}),
  rules.XMLRPC_PATH: Resp(200, XMLRPC),
  "/wp-content/plugins/contact-form-7/readme.txt": Resp(200, "=== Contact Form 7 ===\nStable tag: 5.3.1\n"),
  "/wp-content/themes/twentytwentyfive/style.css": Resp(200, "/*\nTheme Name: Twenty Twenty-Five\nVersion: 1.2\n*/"),
}
LARAVEL = {
  "/_ignition/health-check": js({"can_execute_commands": True}),
  rules.JSON_404_PATH: Resp(404, json.dumps({"message": "Not Found", "exception": "Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException",
                                             "file": "/var/www/x.php", "line": 44, "trace": [{"file": "a", "line": 1}]})),
  "/telescope/requests": Resp(200, "<html><title>Telescope</title></html>"),
  "/horizon/api/stats": js({"jobsPerMinute": 0, "processes": 0, "status": "inactive"}),
  "/.env": Resp(200, "APP_NAME=Laravel\nAPP_KEY=base64:SECRETKEYVALUE==\nDB_PASSWORD=hunter2\n"),
}
OCTOBER = {
  "/": Resp(200, '<html><head><meta name="generator" content="OctoberCMS"></head></html>'),
  "/backend": Resp(302, "", {"Location": "http://x/backend/backend/auth"}),  # October 1.0.471: redirectGuest
  "/.env": LARAVEL["/.env"],
}
OCTOBER_HERE = {**OCTOBER, "/backend": Resp(302, "", {"Location": "/backend/backend/auth"})}


class PostHost(Host):
  """A fake `fetch` that records the POST body too."""

  host = "x"  # the target host of the recorded pages

  def __call__(self, path, method="GET", data=None):
    self.calls.append((method, path))
    if method == "POST":
      self.posts = getattr(self, "posts", []) + [(path, data)]
    return self.routes.get(path, Resp(self.default))


def detect(routes):
  host = PostHost(routes)
  return rules.detect_application(host), host


class TestPaths(unittest.TestCase):
  def test_the_only_post_is_the_fixed_xmlrpc_list_methods_call(self):
    self.assertIn((rules.XMLRPC_PATH, rules.XMLRPC_BODY), rules.READONLY_POSTS)  # the Odoo calls: test_app_detection_servers
    self.assertEqual(rules.XMLRPC_BODY.count("<methodName>"), 1)
    self.assertIn("<methodName>system.listMethods</methodName>", rules.XMLRPC_BODY)
    for denied in (*DENY, "system.multicall", "pingback.ping", "wp.getUsersBlogs"):
      self.assertFalse(any(denied in p for p in rules.DETECTION_PATHS) or denied in rules.XMLRPC_BODY, denied)

  def test_the_json_accept_header_is_for_the_json_404_path_only(self):
    self.assertEqual(rules.JSON_PATHS, {rules.JSON_404_PATH})
    with patch(f"{APP}.requests.request", side_effect=_serve({})) as request:
      fetch = BoundedFetch("http://192.0.2.10:8888", 3)
      fetch(rules.JSON_404_PATH)
      fetch("/")
      fetch(rules.XMLRPC_PATH, "POST", rules.XMLRPC_BODY)
      fetch(rules.XMLRPC_PATH, "POST", "<other/>")  # not the fixed body: refused
    calls = request.call_args_list
    self.assertEqual(len(calls), 3)
    self.assertEqual(calls[0].kwargs["headers"]["Accept"], "application/json")
    self.assertNotIn("Accept", calls[1].kwargs["headers"])
    self.assertEqual((calls[2].args[0], calls[2].kwargs["data"]), ("POST", rules.XMLRPC_BODY))

  def test_roe_strict_sends_no_xmlrpc_post(self):
    result, request = _probe(WORDPRESS, _worker(strict=True))
    self.assertEqual([c for c in request.call_args_list if c.args[0] != "GET"], [])
    self.assertEqual(result["facts"]["posts_skipped"], "roe_strict")
    self.assertEqual(result["product"], "wordpress")
    sent, _ = _probe(WORDPRESS)
    self.assertNotIn("posts_skipped", sent["facts"])


class TestWordPress(unittest.TestCase):
  def test_core_version_comes_from_the_generator_meta(self):
    got, _ = detect(WORDPRESS)
    self.assertEqual((got["product"], got["version"]), ("wordpress", "6.8.3"))
    self.assertEqual(got["facts"]["version_hint"], "6.3.2")  # the asset ?ver= is a hint, kept apart

  def test_an_asset_ver_never_becomes_the_version_and_the_feed_does(self):
    routes = {"/": Resp(200, WP_NO_GENERATOR)}
    got, _ = detect(routes)
    self.assertEqual((got["product"], got["version"], got["facts"]["version_hint"]), ("wordpress", None, "6.3.2"))
    feed = Resp(200, "<rss><channel><generator>https://wordpress.org/?v=6.8.3</generator></channel></rss>")
    self.assertEqual(detect({**routes, "/feed/": feed})[0]["version"], "6.8.3")

  def test_the_login_page_names_wordpress_when_the_root_redirects(self):
    routes = {"/": Resp(302, "", {"Location": "/home"}),
              "/wp-login.php": Resp(200, '<form id="loginform" action="wp-login.php"><input name="log"></form>')}
    self.assertEqual(detect(routes)[0]["product"], "wordpress")
    self.assertIsNone(detect({"/wp-login.php": Resp(200, "<h1>login</h1>")})[0]["product"])

  def test_counts_flags_and_exposures(self):
    got, host = detect(WORDPRESS)
    self.assertEqual(got["counts"], {"rest_users": 2, "author_archives": 2, "xmlrpc_methods": 3, "plugins": 1, "themes": 1})
    self.assertEqual(got["exposures"], ["EXP-wordpress-author-enum", "EXP-wordpress-debug-log"])
    facts = got["facts"]
    self.assertEqual(facts["xmlrpc"], {"pingback": True, "multicall": True})
    self.assertEqual((facts["plugins"], facts["themes"]), ({"contact-form-7": "5.3.1"}, {"twentytwentyfive": "1.2"}))
    self.assertEqual(facts["debug_log"], "under 1 KB")
    self.assertEqual(host.posts, [(rules.XMLRPC_PATH, rules.XMLRPC_BODY)])
    for exposure in got["exposures"]:
      self.assertIn(exposure, CODE_EXPOSURE_BY_ID)

  def test_no_user_name_log_content_or_value_is_kept(self):
    got, _ = detect(WORDPRESS)
    dump = json.dumps(got)
    for secret in SECRETS:
      self.assertNotIn(secret, dump)

  def test_a_debug_log_must_look_like_a_log(self):
    html = {**WORDPRESS, "/wp-content/debug.log": Resp(200, "<html>soft 404</html>")}
    self.assertNotIn("EXP-wordpress-debug-log", detect(html)[0]["exposures"])
    gone = {**WORDPRESS, "/wp-content/debug.log": Resp(404)}
    self.assertNotIn("debug_log", detect(gone)[0]["facts"])

  def test_a_plugin_readme_needs_the_readme_header(self):
    junk = {**WORDPRESS, "/wp-content/plugins/contact-form-7/readme.txt": Resp(200, "<html>Stable tag: 9</html>")}
    self.assertEqual(detect(junk)[0]["facts"]["plugins"], {})

  def test_wp_text_without_wp_assets_is_not_wordpress(self):
    page = Resp(200, "<html><p>We moved from /wp-content/ to a new stack. wp-includes is gone.</p></html>")
    self.assertIsNone(detect({"/": page})[0]["product"])


  def test_a_hotlinked_wp_asset_on_another_host_is_not_wordpress(self):
    page = Resp(200, '<script src="https://cdn.other.example/wp-includes/js/a.js"></script>'
                     '<link href="//cdn.other.example/wp-content/themes/t/s.css">')
    got, host = detect({"/": page})
    self.assertIsNone(got["product"])
    self.assertNotIn("/wp-json/wp/v2/users", [p for _, p in host.calls])
    own = Resp(200, '<script src="http://x/wp-includes/js/a.js"></script>')
    self.assertEqual(detect({"/": own})[0]["product"], "wordpress")
    unknown_host = PostHost({"/": own})
    unknown_host.host = None  # a fetch with no host: only relative paths count
    self.assertIsNone(rules.detect_application(unknown_host)["product"])
    proxied = Resp(200, '<script src="/proxy?path=/wp-includes/js/a.js"></script>')
    self.assertIsNone(detect({"/": proxied})[0]["product"])
    subdir = Resp(200, '<script src="/blog/wp-includes/js/a.js"></script>')
    self.assertEqual(detect({"/": subdir})[0]["product"], "wordpress")

  def test_an_empty_or_blank_debug_log_is_no_exposure(self):
    for body in ("", "  \n"):
      got, _ = detect({**WORDPRESS, "/wp-content/debug.log": Resp(200, body, {"Content-Length": str(len(body))})})
      self.assertNotIn("EXP-wordpress-debug-log", got["exposures"], repr(body))
      self.assertNotIn("debug_log", got["facts"])


class TestLaravelAndOctober(unittest.TestCase):
  def test_laravel_debug_trace_ignition_flag_telescope_horizon_and_env_key_names(self):
    got, host = detect(LARAVEL)
    self.assertEqual((got["product"], got["version"]), ("laravel", None))
    self.assertEqual(got["exposures"], ["EXP-laravel_ignition-debug-trace"])
    facts = got["facts"]
    self.assertEqual((facts["ignition_can_execute"], facts["telescope"], facts["horizon"]), (True, True, True))
    self.assertEqual(facts["env_keys"], ["APP_NAME", "APP_KEY", "DB_PASSWORD"])
    self.assertEqual(got["counts"]["env_keys"], 3)
    self.assertNotIn("/_ignition/execute-solution", [p for _, p in host.calls])
    dump = json.dumps(got)
    for secret in SECRETS:
      self.assertNotIn(secret, dump)

  def test_laravel_without_debug_is_named_by_its_not_found_message(self):
    routes = {rules.JSON_404_PATH: Resp(404, json.dumps({"message": f"The route {rules.JSON_404_PATH[1:]} could not be found."}))}
    got, _ = detect(routes)
    self.assertEqual((got["product"], got["exposures"]), ("laravel", []))
    self.assertIsNone(detect({rules.JSON_404_PATH: Resp(404, json.dumps({"message": "Not Found"}))})[0]["product"])

  def test_ignition_flag_false_and_a_bare_ok_is_not_ignition(self):
    got, _ = detect({"/_ignition/health-check": js({"can_execute_commands": False})})
    self.assertEqual((got["product"], got["facts"]["ignition_can_execute"]), ("laravel", False))
    self.assertIsNone(detect({"/_ignition/health-check": Resp(200, "OK")})[0]["product"])

  def test_env_needs_key_value_lines(self):
    page = {**LARAVEL, "/.env": Resp(200, "<html><body>Not here</body></html>")}
    self.assertNotIn("env_keys", detect(page)[0]["facts"])

  def test_october_backend_by_generator_and_redirect(self):
    got, _ = detect(OCTOBER)
    self.assertEqual((got["product"], got["version"]), ("october", None))
    self.assertEqual(got["facts"]["backend"], "/backend")
    self.assertEqual(got["facts"]["env_keys"], ["APP_NAME", "APP_KEY", "DB_PASSWORD"])
    off_host = dict(OCTOBER, **{"/backend": Resp(302, "", {"Location": "https://other.example/backend/auth"})})
    self.assertNotIn("backend", detect(off_host)[0]["facts"])  # another host's login route is not October's
    admin = {"/": OCTOBER["/"], "/admin": Resp(200, "<html>October CMS backend/auth/signin</html>")}
    self.assertEqual(detect(admin)[0]["facts"]["backend"], "/admin")

  def test_a_plain_page_with_the_word_october_is_not_october(self):
    self.assertIsNone(detect({"/": Resp(200, "<html><p>October CMS is a fine product</p></html>")})[0]["product"])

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

  def test_a_generic_debug_json_404_is_not_laravel(self):
    for exception, file in (("App\\Custom\\NotFound", "/srv/app/main.py"), ("Symfony\\Foo", "/srv/app/x.php")):
      body = {"message": "Not Found", "exception": exception, "file": file, "line": 1, "trace": []}
      got, _ = detect({rules.JSON_404_PATH: Resp(404, json.dumps(body))})
      self.assertEqual((got["product"], got["exposures"]), (None, []), exception)

  def test_a_laravel_vendor_frame_names_laravel(self):
    body = {"message": "x", "exception": "App\\Boom", "file": "/var/www/vendor/laravel/framework/src/a.php", "line": 1, "trace": []}
    got, _ = detect({rules.JSON_404_PATH: Resp(404, json.dumps(body))})
    self.assertEqual((got["product"], got["exposures"]), ("laravel", ["EXP-laravel_ignition-debug-trace"]))


class TestNegativesAndBudget(unittest.TestCase):
  def test_a_catch_all_host_gives_nothing(self):
    everything = {p: Resp(200, "ok") for p in rules.DETECTION_PATHS}
    got, host = detect(everything)
    self.assertIsNone(got["product"])
    self.assertLessEqual({path for _, path in host.calls[1:]}, set(rules.CATCH_ALL_API_PATHS))  # the canary, then JSON paths
    wp_like = {p: Resp(200, WP_ROOT + XMLRPC) for p in rules.DETECTION_PATHS}  # T-Pot style: one answer for every path
    self.assertIsNone(detect(wp_like)[0]["product"])

  def test_a_host_with_no_product_stays_inside_stage_1(self):
    got, host = detect({})
    self.assertEqual((got["product"], got["facts"]), (None, {}))
    self.assertLessEqual(len(host.calls), rules.STAGE1_MAX)

  def test_stage_1_worst_case_is_12_requests(self):
    routes = {"/_ping": Resp(200, "OK", {"Api-Version": "1.45"}), "/version": Resp(200, "not json")}
    got, host = detect(routes)
    self.assertIsNone(got["product"])
    self.assertEqual(len(host.calls), rules.STAGE1_MAX)

class TestProbe(unittest.TestCase):
  def run_probe(self, routes, worker=None):
    worker = worker or _worker()
    with patch(f"{APP}.requests.request", side_effect=_serve(routes)) as request:
      result = worker._web_test_app_detection("192.0.2.10", 8888)
    return result, request

  def test_wordpress_findings_use_the_catalog_and_carry_the_product(self):
    result, _ = self.run_probe(WORDPRESS)
    by_title = {f["title"]: f for f in result["findings"]}
    self.assertIn("WordPress 6.8.3 profile", by_title)
    for eid in ("EXP-wordpress-author-enum", "EXP-wordpress-debug-log"):
      self.assertEqual(by_title[CODE_EXPOSURE_BY_ID[eid].title]["product"], "wordpress")
    self.assertIn("WordPress XML-RPC lists multicall or pingback methods", by_title)
    self.assertEqual({f.get("product") for f in result["findings"] if not f["title"].startswith("CVE-")}, {"wordpress"})
    self.assertEqual(result["facts"]["xmlrpc"], {"pingback": True, "multicall": True})
    self.assertEqual(result["counts"]["rest_users"], 2)

  def test_laravel_findings_and_no_value_in_the_findings(self):
    result, _ = self.run_probe(LARAVEL)
    titles = {f["title"] for f in result["findings"]}
    self.assertEqual(titles, {
      "Laravel profile", CODE_EXPOSURE_BY_ID["EXP-laravel_ignition-debug-trace"].title,
      "Laravel Telescope dashboard answers with no login", "Laravel Horizon API answers with no login",
      "Environment file readable from the web root"})
    dump = json.dumps(result)
    for secret in SECRETS:
      self.assertNotIn(secret, dump)

  def test_a_catch_all_host_has_no_finding(self):
    result, request = self.run_probe({p: Resp(200, WP_ROOT) for p in rules.DETECTION_PATHS})
    self.assertEqual(result["findings"], [])
    self.assertLessEqual(request.call_count, 1 + len(rules.CATCH_ALL_API_PATHS))

  def test_october_backend_is_a_resource_and_xmlrpc_is_reported_once(self):
    titles = _titles(_probe(WORDPRESS)[0])
    self.assertNotIn("Accessible resource: /xmlrpc.php", titles)  # the method-list finding is the one xmlrpc row
    self.assertEqual(titles.count("WordPress XML-RPC lists multicall or pingback methods"), 1)
    self.assertIn("Accessible resource: /backend", _titles(_probe(OCTOBER_HERE)[0]))
    no_rpc = {**WORDPRESS, rules.XMLRPC_PATH: Resp(405, "XML-RPC server accepts POST requests only.")}
    self.assertNotIn("Accessible resource: /xmlrpc.php", _titles(_probe(no_rpc)[0]))

  def test_the_uncatalogued_findings_have_their_own_evidence_description_and_agreeing_score(self):
    from extensions.business.cybersec.red_mesh import cvss_vectors as V
    from extensions.business.cybersec.red_mesh.findings import _template_band_agrees
    wp, _ = TestProbe.run_probe(self, WORDPRESS)
    lv, _ = TestProbe.run_probe(self, LARAVEL)
    want = {"WordPress XML-RPC lists multicall or pingback methods": "/xmlrpc.php lists system.multicall and pingback.ping",
            "Laravel Telescope dashboard answers with no login": "/telescope/requests answered with the Telescope page",
            "Laravel Horizon API answers with no login": "/horizon/api/stats answered with the queue statistics",
            "Environment file readable from the web root": "/.env answered with KEY=VALUE lines"}
    by_title = {f["title"]: f for f in wp["findings"] + lv["findings"]}
    descriptions = set()
    for title, evidence in want.items():
      f = by_title[title]
      self.assertEqual(f["evidence"], evidence)
      self.assertTrue(f["cvss_vector"])
      self.assertTrue(_template_band_agrees(f["cvss_vector"], f["severity"]), title)
      descriptions.add(f["description"])
    self.assertEqual(len(descriptions), 4)
    xml = by_title["WordPress XML-RPC lists multicall or pingback methods"]  # the legacy xmlrpc finding's CWE and vector
    self.assertEqual((xml["cwe_id"], xml["cvss_vector"]), ("CWE-288", V.BRUTE_FORCE_UNTHROTTLED))


# --- the overlap with the legacy `_web_test_cms_fingerprint` ---

LEGACY_WORDPRESS = {
  "": Resp(200, '<meta name="generator" content="WordPress 4.7.0">'),
  "/wp-content/plugins/contact-form-7/readme.txt": Resp(200, "=== Contact Form 7 ===\nStable tag: 5.3.1\n"),
  "/xmlrpc.php": Resp(200, "XML-RPC server accepts POST requests only."),
  "/wp-json/wp/v2/users": js([{"id": 1, "name": "x"}]),
}
LEGACY_LARAVEL = {"/_ignition/health-check": js({"can_execute_commands": True}),
                  "/_ignition/execute-solution": Resp(500, "boom")}


def _legacy_result(routes):
  def answer(url, **kwargs):
    path = url.split("://", 1)[1].partition("/")[2]
    resp = routes.get("/" + path if path else "", Resp(404))
    return MagicMock(ok=resp.status_code < 400, status_code=resp.status_code, text=resp.text, headers=resp.headers)
  with patch(f"{DISCOVERY}.requests.get", side_effect=answer), patch(f"{DISCOVERY}.requests.post", side_effect=answer):
    return _worker()._web_test_cms_fingerprint("192.0.2.10", 8888)


def _legacy_findings(routes):
  result = _legacy_result(routes)
  return [{k: f[k] for k in ("title", "severity", "cvss_score", "cwe")}
          for f in result["findings"] if not f["title"].startswith("CVE-")]


class TestLegacyOverlap(unittest.TestCase):
  def test_the_legacy_findings_are_what_they_were_before_this_phase(self):
    expected = json.loads(EXPECTED.read_text())  # recorded from the legacy probe at 48df4502, before this phase
    self.assertEqual(_legacy_findings(LEGACY_WORDPRESS), expected["wordpress"])
    self.assertEqual(_legacy_findings(LEGACY_LARAVEL), expected["laravel"])

  def test_a_host_scanned_by_both_probes_has_each_cve_once(self):
    legacy = _legacy_result({"": Resp(200, '<meta name="generator" content="WordPress 4.7.0">')})
    with patch(f"{APP}.requests.request", side_effect=_serve({"/": Resp(200, '<meta name="generator" content="WordPress 4.7.0">')})):
      new = _worker()._web_test_app_detection("192.0.2.10", 8888)
    if "extensions.business.cybersec.red_mesh.pentester_api_01" not in sys.modules:
      mock_plugin_modules()
    from extensions.business.cybersec.red_mesh.pentester_api_01 import PentesterApi01Plugin
    aggregated = {"open_ports": [8888], "port_protocols": {"8888": "http"}, "service_info": {}, "web_tests_info": {
      "8888": {"_web_test_cms_fingerprint": {"findings": legacy["findings"]},
               "_web_test_app_detection": {"findings": new["findings"]}}}}
    cve_ids = lambda fs: sorted(f["title"].split(":")[0] for f in fs if f["title"].startswith("CVE-"))
    legacy_ids = cve_ids(legacy["findings"])
    self.assertGreaterEqual(len(legacy_ids), 3)  # 4.7.0 matches several rows
    self.assertEqual(cve_ids(new["findings"]), legacy_ids)  # the same lookup, so the same findings
    _, flat = PentesterApi01Plugin._compute_risk_and_findings(None, aggregated)
    self.assertEqual(cve_ids(flat), legacy_ids)  # `_compute_risk_and_findings` keeps one per (CVE id, port): not doubled
    self.assertEqual(len(cve_ids(flat)), len(set(cve_ids(flat))))

if __name__ == "__main__":
  unittest.main()
