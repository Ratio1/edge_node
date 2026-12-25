"""RM-166 Phase 3: Odoo, cPanel/WHM/webmail, Roundcube, Cockpit (apps) and nginx, IIS (the `server` section)."""
import hashlib
import json
import pathlib
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from extensions.business.cybersec.red_mesh import cve_db
from extensions.business.cybersec.red_mesh import cvss_vectors as V
from extensions.business.cybersec.red_mesh.exposure_catalog import CODE_EXPOSURE_BY_ID
from extensions.business.cybersec.red_mesh.mixins.report import get_host_aggregated_report
from extensions.business.cybersec.red_mesh.findings import _template_band_agrees
from extensions.business.cybersec.red_mesh.worker.web import app_detection_rules as rules
from extensions.business.cybersec.red_mesh.worker.web.app_detection import BoundedFetch, _UNCATALOGUED

from .test_app_detection import APP, DENY, Resp, _stream, _worker, js
from .test_app_detection_cms import DISCOVERY, PostHost, WORDPRESS, _probe, _titles

HARDENING = "extensions.business.cybersec.red_mesh.worker.web.hardening"
EXPECTED = pathlib.Path(__file__).parent / "fixtures" / "rm166_legacy_server_expected.json"
SECRETS = ("acme_prod_db", "staging_db", "SECRETKEYVALUE", "srv-internal-01", "inetpub", "Red Hat Enterprise Linux")
TILDE_VALID, TILDE_RANDOM = "/*~1*/a.aspx", "/redmesh7c1e9a*~1*/a.aspx"
TILDE_SIX = {(m, p) for m in ("GET", "HEAD", "OPTIONS") for p in (TILDE_VALID, TILDE_RANDOM)}
CONTROL = "/redmesh-5d2b../static/"
INJECTION = "extensions.business.cybersec.red_mesh.worker.web.injection"
BASE = "http://192.0.2.10:8888"
WP_PAGE = '<html><link href="/wp-includes/css/a.css"><script>window.document.addEventListener("x")</script></html>'
ODOO_PAGE = '<html><form action="/web/login" method="post"><script>window.document.title="Odoo"</script></form></html>'
BOOT_404 = json.dumps({"timestamp": "2026-11-30T19:00:00.000+00:00", "status": 404, "error": "Not Found", "path": "/actuator"})


def _get(routes, default=Resp(404)):
  def get(url, **kwargs):
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    resp = routes.get(path, default)
    return MagicMock(ok=resp.status_code < 400, status_code=resp.status_code, text=resp.text, headers=resp.headers)
  return get


class MHost(PostHost):
  """A fake `fetch`: a route is keyed by path, or by (method, path) for one method."""

  def __call__(self, path, method="GET", data=None):
    self.calls.append((method, path))
    if method == "POST":
      self.posts = getattr(self, "posts", []) + [(path, data)]
    for key in ((method, path), path):
      if key in self.routes:
        return self.routes[key]
    return Resp(self.default)


def detect(routes):
  host = MHost(routes)
  return rules.detect_application(host), host


def serve(routes):
  """`requests.request` mock keyed like MHost."""
  def request(method, url, **kwargs):
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    resp = routes.get((method, path), routes.get(path, Resp(404)))
    return _stream([resp.text.encode()], status=resp.status_code, headers=resp.headers)
  return request


RPC = lambda result: js({"jsonrpc": "2.0", "id": None, "result": result})
ODOO = {
  "/": Resp(302, "", {"Location": "/odoo", "Server": "Werkzeug/3.0.1 Python/3.12.3"}),
  "/web/login": Resp(200, '<html><head><meta name="generator" content="Odoo"/></head></html>'),
  rules.ODOO_VERSION_PATH: RPC({"server_version": "17.0+e", "server_version_info": [17, 0, 0, "final", 0, "e"],
                                "server_serie": "17.0", "protocol_version": 1}),
  rules.ODOO_LIST_PATH: RPC(["acme_prod_db", "staging_db"]),
  "/web/database/manager": Resp(200, "<div>Warning, your Odoo Database manager is not protected. Set a master password.</div>"),
}
CPANEL = {"/": Resp(200, "<html><title>cPanel Login</title></html>", {"Server": "cpsrvd/11.130"})}
ROUNDCUBE = {
  "/": Resp(200, '<script>rcmail.set_env({"task":"login","rcversion":10612,"comm_path":"./"});</script>'),
  "/installer/": Resp(200, "<title>Roundcube Webmail Installer</title>"),
}
COCKPIT = {"/": Resp(200, '<link href="cockpit/static/login.css"><script>var environment = {"hostname": "srv-internal-01", '
                          '"os-release": {"ID": "almalinux", "VERSION_ID": "10.0", "PRETTY_NAME": "AlmaLinux 10.0"}};</script>')}
NGINX_403 = "<html><center><h1>403 Forbidden</h1></center><hr><center>nginx/1.24.0</center></html>"
NGINX = {
  "/": Resp(200, "<html>welcome</html>", {"Server": "nginx/1.24.0 (Ubuntu)"}),
  "/static/": Resp(200, "<h1>static index</h1>"), "/static../static/": Resp(200, "<h1>static index</h1>"),
  "/.git/HEAD": Resp(200, "ref: refs/heads/main\n"),
  "/.env": Resp(200, "APP_NAME=x\nAPP_KEY=SECRETKEYVALUE\n"),
  "/backup.zip": Resp(200, "PK\x03\x04SECRETKEYVALUE\ufffd\ufffd"),
}
DETAILED_404 = ("<h2>HTTP Error 404.0 - Not Found</h2><h3>Detailed Error Information:</h3><table><tr><th>Module</th>"
                "<td>IIS Web Core</td></tr><tr><th>Handler</th><td>StaticFile</td></tr>"
                "<tr><th>Physical Path</th><td>C:\\inetpub\\wwwroot\\x</td></tr></table>")
IIS = {
  "/": Resp(200, "<html>iis</html>", {"Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319"}),
  rules.CANARY_PATH: Resp(404, DETAILED_404),
  ("OPTIONS", "/"): Resp(200, "", {"Allow": "OPTIONS, TRACE, GET, HEAD, POST, PROPFIND", "DAV": "1,2"}),
  ("GET", TILDE_VALID): Resp(404), ("GET", TILDE_RANDOM): Resp(400),
}


class TestOdoo(unittest.TestCase):
  def test_series_count_manager_banner_and_the_direct_port_fact(self):
    got, host = detect(ODOO)
    self.assertEqual((got["product"], got["version"]), ("odoo", "17.0"))  # the series, not a build
    self.assertEqual(got["exposures"], ["EXP-odoo-db-list-open", "EXP-odoo-db-manager-open"])
    self.assertEqual(got["counts"], {"databases": 2})
    self.assertEqual((got["facts"]["db_manager"], got["facts"]["direct"], got["facts"]["edition"]), ("unprotected", True, "enterprise"))
    self.assertEqual([c for c in host.calls if c[0] == "POST"], [("POST", rules.ODOO_VERSION_PATH), ("POST", rules.ODOO_LIST_PATH)])
    self.assertEqual({d for _, d in host.posts}, {rules.ODOO_RPC_BODY})
    for secret in SECRETS:
      self.assertNotIn(secret, json.dumps(got))

  def test_a_proxied_port_with_the_manager_blocked_gives_per_port_facts_to_compare(self):
    routes = {**ODOO, "/": Resp(200, "", {"Server": "nginx"}), "/web/database/manager": Resp(404)}
    got, _ = detect(routes)
    self.assertEqual((got["facts"]["direct"], got["facts"]["db_manager"]), (False, "absent"))
    self.assertEqual(got["exposures"], ["EXP-odoo-db-list-open"])

  def test_the_direct_port_is_reported_only_next_to_a_proxied_one(self):
    def entry(direct):
      facts = {} if direct is None else {"direct": direct}
      return {"_web_test_app_detection": {"product": "odoo", "facts": facts, "vulnerabilities": [], "findings": [
        {"title": "Odoo detected", "_source_worker_id": "w-%s" % direct, "_source_node_addr": "node-1"}]}}
    code = CODE_EXPOSURE_BY_ID["EXP-odoo-direct-port-open"]
    cases = {"both": ({8069: entry(True), 443: entry(False)}, [8069]), "direct alone": ({8069: entry(True)}, []),
             "proxied alone": ({443: entry(False)}, []), "two direct": ({8069: entry(True), 8070: entry(True)}, []),
             "proxy not observed": ({8069: entry(True), 8070: entry(None)}, []),
             "two direct and a proxy": ({8069: entry(True), 8070: entry(True), 443: entry(False)}, [8069, 8070])}
    for name, (tests, reported) in cases.items():
      with self.subTest(name):
        report = {"web_tests_info": tests}
        owner = MagicMock()
        owner._get_aggregated_report.return_value = report
        get_host_aggregated_report(owner, {"n": {}})  # the merge that every finalization goes through
        get_host_aggregated_report(owner, {"n": {}})  # idempotent
        new = {p: [f for f in m["_web_test_app_detection"]["findings"] if f["title"] == code.title]
               for p, m in tests.items()}
        self.assertEqual({p: len(f) for p, f in new.items() if f}, {p: 1 for p in reported})
        ids = [f["finding_id"] for fs in new.values() for f in fs]
        self.assertEqual(len(set(ids)), len(ids))  # the port is part of the id
        for fs in new.values():
          for f in fs:  # the source of the port's own worker, and the entry's vulnerabilities list
            self.assertEqual((f["_source_worker_id"], f["_source_node_addr"]), ("w-True", "node-1"))
        for p in reported:
          self.assertEqual(tests[p]["_web_test_app_detection"]["vulnerabilities"], [code.title])

  def test_list_disabled_and_a_protected_manager_give_no_exposure(self):
    routes = {**ODOO, rules.ODOO_LIST_PATH: js({"error": {"data": {"name": "odoo.exceptions.AccessDenied"}}}),
              "/web/database/manager": Resp(200, "<h1>Database Manager</h1><form>Master Password</form>")}
    got, _ = detect(routes)
    self.assertEqual((got["exposures"], got["counts"], got["facts"]["db_manager"]), ([], {}, "reachable"))

  def test_the_login_page_needs_odoo_markers(self):
    for page in ("<html><p>Odoo is an ERP</p></html>", '<meta name="generator" content="Other">'):
      self.assertIsNone(detect({"/web/login": Resp(200, page)})[0]["product"])
    self.assertIsNone(detect({"/web/login": Resp(404, ODOO["/web/login"].text)})[0]["product"])

  def test_a_redirect_to_the_database_selector_is_odoo_and_leads_to_stage_2(self):
    for location in ("/web/database/selector", "http://x/web/database/manager?a=1"):
      routes = {**ODOO, "/web/login": Resp(303, "", {"Location": location})}
      got, host = detect(routes)
      self.assertEqual((got["product"], got["version"]), ("odoo", "17.0"), location)
      self.assertNotIn(("GET", "/web/database/selector"), host.calls)  # the redirect is never followed
    for other in ("/login", "/web/database/drop"):
      self.assertIsNone(detect({"/web/login": Resp(303, "", {"Location": other})})[0]["product"])

  def test_the_odoo_posts_are_fixed_and_no_database_action_is_listed(self):
    self.assertEqual(set(rules.READONLY_POSTS), {(rules.XMLRPC_PATH, rules.XMLRPC_BODY), (rules.ODOO_VERSION_PATH, rules.ODOO_RPC_BODY),
                                                 (rules.ODOO_LIST_PATH, rules.ODOO_RPC_BODY)})
    self.assertEqual(json.loads(rules.ODOO_RPC_BODY), {"jsonrpc": "2.0", "method": "call", "params": {}})
    for action in ("backup", "drop", "create", "restore", "duplicate", "change_password", "selector"):
      self.assertFalse(any(f"/web/database/{action}" in p for p in rules.DETECTION_PATHS), action)

  def test_the_fetch_sends_the_odoo_posts_as_json_and_refuses_the_rest(self):
    with patch(f"{APP}.requests.request", side_effect=serve({})) as request:
      fetch = BoundedFetch("http://192.0.2.10:8069", 3)
      fetch(rules.ODOO_LIST_PATH, "POST", rules.ODOO_RPC_BODY)
      self.assertIsNone(fetch("/web/database/drop", "POST", rules.ODOO_RPC_BODY))
      self.assertIsNone(fetch(rules.ODOO_LIST_PATH, "POST", '{"params":{"x":1}}'))
    self.assertEqual(request.call_count, 1)
    self.assertEqual(request.call_args.kwargs["headers"]["Content-Type"], "application/json")


class TestCpanelRoundcubeCockpit(unittest.TestCase):
  def test_cpanel_whm_and_webmail_login_pages(self):
    got, _ = detect(CPANEL)
    self.assertEqual((got["product"], got["facts"]["surface"]), ("cpanel", "cpanel"))
    whm = {"/": Resp(200, "<title>WHM Login</title>")}
    self.assertEqual(detect(whm)[0]["facts"]["surface"], "whm")
    webmail = Resp(200, "<title>Webmail Login</title>")
    self.assertIsNone(detect({"/": webmail})[0]["product"])  # a generic title needs the cpsrvd header
    self.assertEqual(detect({"/": Resp(200, webmail.text, {"Server": "cpsrvd/11.130"})})[0]["facts"]["surface"], "webmail")
    self.assertIsNone(detect({"/": Resp(200, "<title>Login</title><p>cPanel Login help</p>")})[0]["product"])

  def test_roundcube_version_from_rcversion_and_the_installer(self):
    got, _ = detect(ROUNDCUBE)
    self.assertEqual((got["product"], got["version"], got["exposures"]), ("roundcube", "1.6.12", ["EXP-roundcube-installer-exposed"]))
    junk = {**ROUNDCUBE, "/installer/": Resp(200, "<html>soft 404</html>")}
    self.assertEqual(detect(junk)[0]["exposures"], [])
    other = {"/": Resp(200, 'docs: {"rcversion":10612}')}  # the key alone, outside a Roundcube page
    self.assertIsNone(detect(other)[0]["product"])

  def test_cockpit_os_leak_through_the_version_charset_and_no_hostname(self):
    got, _ = detect(COCKPIT)
    self.assertEqual((got["product"], got["exposures"]), ("cockpit", ["EXP-cockpit-login-os-leak"]))
    self.assertEqual(got["facts"], {"os": "almalinux", "os_version": "10.0"})
    self.assertNotIn("srv-internal-01", json.dumps(got))
    free_text = COCKPIT["/"].text.replace("almalinux", "Red Hat Enterprise Linux")
    got, _ = detect({"/": Resp(200, free_text)})
    self.assertEqual((got["product"], got["exposures"], got["facts"]), ("cockpit", [], {}))
    self.assertNotIn("Red Hat Enterprise Linux", json.dumps(got))

  def test_cockpit_serving_login_on_every_path_is_cockpit_not_a_catch_all(self):
    page = COCKPIT["/"].text
    got, host = detect({"/": Resp(200, page), rules.CANARY_PATH: Resp(200, page)})
    self.assertEqual((got["product"], got["markers"]), ("cockpit", ["cockpit login page"]))
    other = detect({p: Resp(200, "ok") for p in rules.DETECTION_PATHS})[0]
    self.assertEqual((other["product"], other["markers"]), (None, ["catch-all host"]))

  def test_the_agentejo_cms_and_a_hotlinked_cockpit_asset_are_not_cockpit(self):
    self.assertIsNone(detect({"/": Resp(200, "<title>Cockpit</title><link href='/assets/app.css'>")})[0]["product"])
    hot = '<link href="https://cdn.example/cockpit/static/login.css">'
    self.assertIsNone(detect({"/": Resp(200, hot)})[0]["product"])


class TestNginx(unittest.TestCase):
  def server(self, routes=NGINX):
    got, host = detect(routes)
    return got, got.get("server"), host

  def test_the_server_is_not_the_application_record(self):
    got, server, _ = self.server()
    self.assertEqual((got["product"], got["blocked"]), (None, False))  # a custom app behind nginx stays unnamed
    self.assertEqual((server["product"], server["version"]), ("nginx", "1.24.0"))

  def test_the_alias_pair_needs_a_200_alike_a_differing_control_and_a_canary_difference(self):
    _, server, host = self.server()
    self.assertIn("EXP-nginx-alias-traversal", server["exposures"])
    self.assertTrue({("GET", "/static/"), ("GET", "/static../static/"), ("GET", CONTROL)} <= set(host.calls))
    echo = lambda p: Resp(200, f"<h1>Index of {p}</h1><a href='a.txt'>a.txt</a>")  # autoindex echoes the URI
    _, server, _ = self.server({**NGINX, "/static/": echo("/static/"), "/static../static/": echo("/static../static/")})
    self.assertIn("EXP-nginx-alias-traversal", server["exposures"])
    for name, routes in (
        ("not vulnerable", {**NGINX, "/static../static/": Resp(404)}),
        ("no such location", {**NGINX, "/static/": Resp(404), "/static../static/": Resp(404)}),
        ("a `..` deny with a stock 403", {**NGINX, "/static../static/": Resp(403, NGINX_403)}),
        ("a WAF 403 on both", {**NGINX, "/static/": Resp(403, NGINX_403), "/static../static/": Resp(403, NGINX_403)}),
        ("every path 403", {**NGINX, rules.CANARY_PATH: Resp(403, NGINX_403), "/static/": Resp(403, NGINX_403),
                            "/static../static/": Resp(403, NGINX_403)}),
        ("a control answering alike (the dots mean nothing)", {**NGINX, CONTROL: Resp(200, "<h1>static index</h1>")})):
      self.assertNotIn("EXP-nginx-alias-traversal", (self.server(routes)[1] or {"exposures": []})["exposures"], name)

  def test_a_403_on_a_server_stage_path_is_not_a_block_of_the_detection(self):
    got, server, _ = self.server({**NGINX, "/.git/HEAD": Resp(403), "/.env": Resp(429)})
    self.assertEqual((got["blocked"], server["product"]), (False, "nginx"))

  def test_a_catch_all_host_runs_no_server_check(self):
    got, host = detect({p: Resp(200, "ok", {"Server": "nginx"}) for p in rules.DETECTION_PATHS})
    self.assertNotIn("server", got)
    self.assertLessEqual({path for _, path in host.calls[1:]}, set(rules.CATCH_ALL_API_PATHS))

  def test_git_head_env_and_backups_are_content_verified_and_no_content_is_kept(self):
    _, server, _ = self.server()
    facts = server["facts"]
    self.assertEqual((facts["git_head"], facts["env_keys"], facts["backups"]), (True, ["APP_NAME", "APP_KEY"], ["/backup.zip"]))
    self.assertIn("EXP-any-backup-file", server["exposures"])
    self.assertNotIn("SECRETKEYVALUE", json.dumps(server))
    soft = {**NGINX, "/.git/HEAD": Resp(200, "<html>ref: refs/ no</html>"), "/.env": Resp(200, "<html>x</html>"),
            "/backup.zip": Resp(200, "<html>PK\x03\x04</html>"), "/backup.sql": Resp(200, "-- some other text")}
    facts = self.server(soft)[1]["facts"]
    self.assertEqual((facts.get("git_head"), facts.get("env_keys"), facts.get("backups")), (None, None, []))
    magic = {**NGINX, "/backup.tar.gz": Resp(200, "\x1f\ufffd\x08"), "/dump.sql": Resp(200, "-- MySQL dump 10.13\n")}
    self.assertEqual(self.server(magic)[1]["facts"]["backups"], ["/backup.zip", "/backup.tar.gz", "/dump.sql"])

  def test_the_default_vhost_fact_is_the_status_and_a_hash(self):
    _, server, _ = self.server()
    self.assertEqual(server["facts"]["default_vhost"], "200:" + hashlib.sha256(b"<html>welcome</html>").hexdigest()[:12])

  def test_the_server_stage_stays_inside_the_32_request_total_and_the_path_list(self):
    _, _, host = self.server({**NGINX, **{p: Resp(200, "PK\x03\x04") for p in rules.BACKUPS}})
    self.assertLessEqual(len(host.calls), rules.TOTAL_MAX)
    self.assertTrue({p for _, p in host.calls} <= set(rules.DETECTION_PATHS))
    self.assertEqual(len(host.calls), len(set(host.calls)))

  def test_wordpress_behind_nginx_gets_the_server_checks_the_cap_leaves_and_names_what_it_skipped(self):
    # no generator meta: the feed is asked too, which leaves room for the alias triple, .git/HEAD and .env but not the backups
    routes = {**WORDPRESS, "/": Resp(200, "<link href='/wp-includes/a.css'>", {"Server": "nginx/1.24.0"}),
              "/feed/": Resp(200, "<generator>https://wordpress.org/?v=6.8.3</generator>"),
              "/static/": NGINX["/static/"], "/static../static/": NGINX["/static../static/"],
              "/.git/HEAD": NGINX["/.git/HEAD"], "/.env": NGINX["/.env"]}
    got, host = detect(routes)
    self.assertEqual(got["product"], "wordpress")
    server = got["server"]
    self.assertLessEqual(len(host.calls), rules.TOTAL_MAX)
    self.assertIn("EXP-nginx-alias-traversal", server["exposures"])  # the order: alias, .git/HEAD, .env first
    self.assertTrue(server["facts"]["git_head"] and server["facts"]["env_keys"])
    self.assertEqual(server["facts"]["skipped"], ["backups", "listing"])
    self.assertNotIn(("GET", "/backup.zip"), host.calls)

  def test_odoo_behind_iis_gets_the_iis_checks(self):
    routes = {**ODOO, "/": Resp(302, "", {"Location": "/odoo", "Server": "Microsoft-IIS/10.0", "X-AspNet-Version": "4.0.30319"}),
              ("OPTIONS", "/"): IIS[("OPTIONS", "/")], ("GET", TILDE_VALID): Resp(404), ("GET", TILDE_RANDOM): Resp(400)}
    got, host = detect(routes)
    self.assertEqual((got["product"], got["server"]["product"]), ("odoo", "iis"))
    self.assertEqual(got["server"]["facts"], {"aspnet": "4.0.30319", "webdav": True, "tilde": ["GET"]})
    self.assertLessEqual(len(host.calls), rules.TOTAL_MAX)

  def test_a_small_remainder_stops_the_server_stage_in_order(self):
    reader = rules._Reader(MHost(NGINX))
    reader.get(rules.CANARY_PATH)
    root = reader.get("/")
    reader.get("/.env")  # cached, so it would cost nothing: the stage still stops after the first skip
    for i in range(rules.TOTAL_MAX - 3 - 3):  # leaves room for the alias triple only
      reader.get(f"/filler{i}")
    found = rules._found("nginx", None)
    rules._nginx_checks(reader, root, found)
    facts = found["facts"]
    # stop at the cap, in order, no skipping ahead
    self.assertEqual(facts["skipped"], ["git_head", "env_keys", "backups", "listing"])
    self.assertNotIn("git_head", facts)
    self.assertNotIn("env_keys", facts)
    self.assertLessEqual(reader.sent, rules.TOTAL_MAX)

  def test_no_server_stage_after_stage_1_saw_a_block(self):
    got, host = detect({**NGINX, "/api": Resp(429)})
    self.assertEqual((got["blocked"], "server" in got), (True, False))
    self.assertNotIn(("GET", "/static/"), host.calls)
    got, _ = detect({**ODOO, "/": Resp(302, "", {"Server": "nginx"}), "/api": Resp(403)})
    self.assertEqual((got["product"], got["blocked"], "server" in got), ("odoo", True, False))

  def test_every_new_path_avoids_the_deny_patterns(self):
    for path in (*rules.DETECTION_PATHS, *rules.BACKUPS):
      self.assertTrue(path.startswith("/") and "?" not in path, path)
      self.assertFalse(any(d in path + "/" for d in DENY), path)


class TestIis(unittest.TestCase):
  def test_headers_detailed_errors_webdav_and_the_tilde_presence_test(self):
    got, host = detect(IIS)
    server = got["server"]
    self.assertEqual((got["product"], server["product"], server["version"]), (None, "iis", "10.0"))
    self.assertEqual(server["facts"], {"aspnet": "4.0.30319", "detailed_errors": True, "webdav": True, "tilde": ["GET"]})
    self.assertEqual({c for c in host.calls if c[1] in (TILDE_VALID, TILDE_RANDOM)}, TILDE_SIX)  # exactly the 6
    self.assertEqual(len([c for c in host.calls if c[1] in (TILDE_VALID, TILDE_RANDOM)]), 6)
    self.assertLessEqual(len(host.calls), rules.TOTAL_MAX)
    for secret in SECRETS:
      self.assertNotIn(secret, json.dumps(got))

  def test_plain_iis_gives_no_flag(self):
    plain = {"/": IIS["/"], rules.CANARY_PATH: Resp(404, "<h2>404 - File or directory not found.</h2>"),
             ("OPTIONS", "/"): Resp(200, "", {"Allow": "OPTIONS, TRACE, GET, HEAD, POST"})}
    plain["/"] = Resp(200, "", {"Server": "Microsoft-IIS/10.0"})
    facts = detect(plain)[0]["server"]["facts"]
    self.assertEqual(facts, {})

  def test_the_tilde_test_needs_a_404_against_a_400_and_never_enumerates(self):
    for statuses in ((404, 404), (400, 400), (400, 404), (200, 400)):
      routes = {**IIS, ("GET", TILDE_VALID): Resp(statuses[0]), ("GET", TILDE_RANDOM): Resp(statuses[1])}
      self.assertNotIn("tilde", detect(routes)[0]["server"]["facts"], statuses)
    paths = [p for p in rules.DETECTION_PATHS if "~" in p]
    self.assertEqual(sorted(paths), sorted([TILDE_VALID, TILDE_RANDOM]))

  def test_options_without_dav_gives_no_webdav(self):
    routes = {**IIS, ("OPTIONS", "/"): Resp(200, "", {"Allow": "OPTIONS, TRACE, GET, HEAD, POST"})}
    self.assertNotIn("webdav", detect(routes)[0]["server"]["facts"])

  def test_the_fetch_refuses_debug_and_every_method_outside_the_allowed_set(self):
    with patch(f"{APP}.requests.request", side_effect=serve({})) as request:
      fetch = BoundedFetch("http://192.0.2.10:80", 3)
      for method in ("DEBUG", "PROPFIND", "PUT", "DELETE", "TRACE"):
        self.assertIsNone(fetch(TILDE_VALID, method), method)
      fetch(TILDE_VALID, "HEAD")
      fetch("/", "OPTIONS")
    self.assertEqual([c.args[0] for c in request.call_args_list], ["HEAD", "OPTIONS"])


class FakeSession:
  def __init__(self, routes):
    self.routes, self.sent = routes, []

  def request(self, method, url, **kwargs):
    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
    self.sent.append((method, path, kwargs))
    resp = self.routes.get((method, path), self.routes.get(path, Resp(404)))
    return resp


class TestOneModuleBothWorkers(unittest.TestCase):
  def graybox(self, routes, writes_allowed=False):
    from extensions.business.cybersec.red_mesh.graybox.app_detection import DetectionFetch
    session = FakeSession(routes)
    return DetectionFetch(lambda: session, "http://192.0.2.10:8069", None, lambda: False, writes_allowed), session

  def test_no_method_outside_get_head_options_and_the_fixed_posts_is_sent_by_either_fetch(self):
    allowed = {"GET", "HEAD", "OPTIONS", "POST"}
    for routes in (ODOO, NGINX, IIS, WORDPRESS):
      with patch(f"{APP}.requests.request", side_effect=serve(routes)) as request:
        rules.detect_application(BoundedFetch("http://192.0.2.10:80", 3))
      self.assertTrue({c.args[0] for c in request.call_args_list} <= allowed)
      fetch, session = self.graybox(routes)
      rules.detect_application(fetch)
      self.assertTrue({m for m, _, _ in session.sent} <= allowed)
      self.assertTrue({m for m, p, _ in session.sent if m == "POST"} <= {"POST"})

  def test_the_post_table_carries_each_content_type_and_both_fetches_send_it(self):
    self.assertEqual({k: v for k, v in rules.READONLY_POSTS.items()},
                     {(rules.XMLRPC_PATH, rules.XMLRPC_BODY): "text/xml",
                      (rules.ODOO_VERSION_PATH, rules.ODOO_RPC_BODY): "application/json",
                      (rules.ODOO_LIST_PATH, rules.ODOO_RPC_BODY): "application/json"})
    with patch(f"{APP}.requests.request", side_effect=serve({})) as request:
      BoundedFetch("http://192.0.2.10:8069", 3)(rules.XMLRPC_PATH, "POST", rules.XMLRPC_BODY)
    self.assertEqual(request.call_args.kwargs["headers"]["Content-Type"], "text/xml")

  def test_graybox_sends_the_odoo_post_as_json_in_an_ordinary_job_and_refuses_another_body(self):
    fetch, session = self.graybox({})
    self.assertIsNotNone(fetch(rules.ODOO_LIST_PATH, "POST", rules.ODOO_RPC_BODY))
    self.assertIsNone(fetch(rules.ODOO_LIST_PATH, "POST", '{"params":{"x":1}}'))
    self.assertIsNone(fetch("/web/database/drop", "POST", rules.ODOO_RPC_BODY))
    self.assertIsNone(fetch("/login", "POST", "a=b"))
    self.assertEqual([(m, p) for m, p, _ in session.sent], [("POST", rules.ODOO_LIST_PATH)])
    self.assertEqual(session.sent[0][2]["headers"]["Content-Type"], "application/json")
    self.assertEqual(session.sent[0][2]["data"], rules.ODOO_RPC_BODY)

  def record(self, routes, **kwargs):
    from extensions.business.cybersec.red_mesh.graybox.app_detection import DetectionFetch, build_record
    session = FakeSession(routes)
    fetch = DetectionFetch(lambda: session, "http://192.0.2.10:80", None, lambda: False, False, **kwargs)
    result = rules.detect_application(fetch)
    return result, build_record(result, fetch), session

  def test_a_block_after_stage_1_leaves_the_record_custom_or_named(self):
    app = {"/": Resp(200, "<html>my app</html>", {"Server": "nginx/1.24.0"})}
    for name, extra in (("403 on .git/HEAD", {"/.git/HEAD": Resp(403)}), ("429 on a backup", {"/backup.zip": Resp(429)}),
                        ("429 on .env", {"/.env": Resp(429)})):
      _, record, _ = self.record({**app, **extra})
      self.assertEqual(record["product"], "custom", name)
    _, record, _ = self.record({**ODOO, "/": Resp(302, "", {"Server": "nginx"}), "/web/database/manager": Resp(429)})
    self.assertEqual(record["product"], "odoo")
    _, record, _ = self.record({**app, "/api": Resp(403)})  # stage 1: still blocked
    self.assertEqual((record["product"], record["evidence"]["reason"]), ("unknown", "blocked"))

  def test_auth_mode_none_sends_no_post_and_names_odoo_without_a_version(self):
    got, record, session = self.record(ODOO, anonymous=True)
    self.assertEqual([m for m, _, _ in session.sent if m == "POST"], [])
    self.assertEqual((got["product"], got["version"], got["facts"]["posts_skipped"]), ("odoo", None, "anonymous"))
    self.assertEqual((record["product"], record["version"]), ("odoo", None))
    got, _, _ = self.record(WORDPRESS, anonymous=True)
    self.assertEqual(got["facts"]["posts_skipped"], "anonymous")
    got, _, session = self.record(ODOO, roe_strict=True)  # roe_strict: none sent either, and the fact says why
    self.assertEqual([m for m, _, _ in session.sent if m == "POST"], [])
    self.assertEqual((got["product"], got["version"], got["facts"]["posts_skipped"]), ("odoo", None, "roe_strict"))
    got, _, session = self.record(ODOO)  # an ordinary job sends them and says nothing
    self.assertNotIn("posts_skipped", got["facts"])

  def test_graybox_odoo_gets_its_version_and_database_count(self):
    fetch, _ = self.graybox(ODOO)
    got = rules.detect_application(fetch)
    self.assertEqual((got["version"], got["counts"]), ("17.0", {"databases": 2}))

  def test_backup_checks_ask_for_the_first_64_bytes_in_both_fetches(self):
    self.assertEqual(rules.RANGE_HEADER, "bytes=0-63")
    big = Resp(200, "PK\x03\x04" + "x" * 5000)
    with patch(f"{APP}.requests.request", side_effect=serve({"/backup.zip": big, "/": Resp(200, "")})) as request:
      fetch = BoundedFetch("http://192.0.2.10:80", 3)
      reply = fetch("/backup.zip")
      fetch("/")
    self.assertEqual(request.call_args_list[0].kwargs["headers"]["Range"], "bytes=0-63")
    self.assertNotIn("Range", request.call_args_list[1].kwargs["headers"])
    self.assertLessEqual(len(reply.text), 64)
    gb, session = self.graybox({"/backup.zip": big})
    gb("/backup.zip")
    self.assertEqual(session.sent[0][2]["headers"]["Range"], "bytes=0-63")

  def test_a_206_backup_answer_counts(self):
    routes = {**NGINX, "/backup.zip": Resp(206, "PK\x03\x04")}
    self.assertEqual(detect(routes)[0]["server"]["facts"]["backups"], ["/backup.zip"])


def probe(routes, strict=False):
  worker = _worker(strict=strict)
  with patch(f"{APP}.requests.request", side_effect=serve(routes)):
    return worker._web_test_app_detection("192.0.2.10", 8888)


class TestProbe(unittest.TestCase):
  def test_odoo_findings_use_the_catalog_and_carry_the_product(self):
    result = probe(ODOO)
    by_title = {f["title"]: f for f in result["findings"]}
    self.assertEqual(set(by_title), {"Odoo 17.0 detected", CODE_EXPOSURE_BY_ID["EXP-odoo-db-list-open"].title,
                                     CODE_EXPOSURE_BY_ID["EXP-odoo-db-manager-open"].title})
    self.assertEqual({f["product"] for f in result["findings"]}, {"odoo"})
    self.assertEqual(by_title["Odoo 17.0 detected"]["cve_data"], "no_feed_data")
    self.assertEqual(result["counts"], {"databases": 2})
    for secret in SECRETS:
      self.assertNotIn(secret, json.dumps(result))

  def test_the_eol_series_finding_is_the_readers_unsupported_lookup_and_no_cve_query(self):
    def refuse(*a, **k):
      raise AssertionError("no CVE query for a rolling series")
    reader = SimpleNamespace(has_product=lambda p: True, query=refuse, build_id="vulndb-test",
                             unsupported=lambda product, version: "18.0" if product == "odoo" and version < "18.0" else None)
    self.addCleanup(cve_db.set_vulndb_reader, None)
    cve_db.set_vulndb_reader(reader)
    with patch.object(cve_db, "check_cves", side_effect=refuse):
      titles = [f["title"] for f in probe(ODOO)["findings"]]
      self.assertIn("Unsupported version: odoo 17.0 (oldest supported 18.0)", titles)
      current = {**ODOO, rules.ODOO_VERSION_PATH: RPC({"server_version": "18.0-20261124"})}
      self.assertFalse([f for f in probe(current)["findings"] if f["title"].startswith("Unsupported")])
      cve_db.set_vulndb_reader(None)  # static: no eol table
      self.assertFalse([f for f in probe(ODOO)["findings"] if f["title"].startswith("Unsupported")])

  def test_cpanel_roundcube_and_cockpit_findings(self):
    self.assertEqual({f["title"] for f in probe(CPANEL)["findings"]}, {"cPanel detected"})
    rc = probe(ROUNDCUBE)
    self.assertIn("Roundcube 1.6.12 detected", {f["title"] for f in rc["findings"]})
    self.assertIn(CODE_EXPOSURE_BY_ID["EXP-roundcube-installer-exposed"].title, {f["title"] for f in rc["findings"]})
    ck = probe(COCKPIT)
    self.assertEqual(ck["facts"], {"os": "almalinux", "os_version": "10.0"})
    self.assertIn(CODE_EXPOSURE_BY_ID["EXP-cockpit-login-os-leak"].title, {f["title"] for f in ck["findings"]})

  def test_nginx_findings_have_no_cve_and_no_product_finding(self):
    result = probe(NGINX)
    titles = {f["title"] for f in result["findings"]}
    self.assertEqual(titles, {CODE_EXPOSURE_BY_ID["EXP-nginx-alias-traversal"].title, CODE_EXPOSURE_BY_ID["EXP-any-backup-file"].title,
                              "Git repository metadata readable from the web root", "Environment file readable from the web root"})
    self.assertEqual({f["product"] for f in result["findings"]}, {"nginx"})
    self.assertEqual(result["server"]["version"], "1.24.0")  # raw data: the legacy service probe owns nginx CVEs
    self.assertNotIn("SECRETKEYVALUE", json.dumps(result))

  def test_iis_findings(self):
    result = probe(IIS)
    self.assertEqual({f["title"] for f in result["findings"]}, {
      "ASP.NET version disclosed in a response header", "WebDAV answers an OPTIONS request",
      "IIS detailed error pages are enabled", "IIS answers 8.3 short-name requests"})
    self.assertEqual(result["server"]["facts"]["aspnet"], "4.0.30319")

  def test_every_uncatalogued_finding_has_its_own_evidence_description_and_agreeing_score(self):
    self.assertGreaterEqual(len(_UNCATALOGUED), 9)
    evidence = [row[4] for row in _UNCATALOGUED.values()]
    self.assertEqual(len(set(evidence)), len(evidence))
    self.assertEqual(len({row[5] for row in _UNCATALOGUED.values()}), len(_UNCATALOGUED))
    for flag, (title, severity, cwe, vector, *_rest) in _UNCATALOGUED.items():
      self.assertTrue(_template_band_agrees(vector, severity), flag)

  def test_a_catch_all_host_with_a_server_header_has_no_finding(self):
    self.assertEqual(probe({p: Resp(200, "ok", {"Server": "nginx"}) for p in rules.DETECTION_PATHS})["findings"], [])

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

  def test_an_nginx_autoindex_is_a_directory_listing(self):
    site = {"/": Resp(200, '<html><a href="/files/">Downloads</a></html>', {"Server": "nginx/1.27.5"}),
            "/files/": Resp(200, '<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1>'
                                 '<a href="../">../</a><a href="a.pdf">a.pdf</a></body></html>')}
    result, _ = _probe(site)
    self.assertEqual(result["server"]["facts"]["listing"], ["/files/"])
    self.assertIn("Directory listing enabled", _titles(result))
    plain = {**site, "/files/": Resp(200, "<html><h1>Downloads</h1></html>")}
    self.assertNotIn("Directory listing enabled", _titles(_probe(plain)[0]))


class TestBudgetsAndKeys(unittest.TestCase):
  def test_stage_1_worst_case_is_still_12_and_streamlit_asks_health_only_after_host_config(self):
    routes = {"/_ping": Resp(200, "OK", {"Api-Version": "1.45"}), "/version": Resp(200, "not json")}
    got, host = detect(routes)
    self.assertEqual((got["product"], len(host.calls)), (None, rules.STAGE1_MAX))
    self.assertIn(("GET", "/web/login"), host.calls)
    self.assertNotIn(("GET", "/_stcore/health"), host.calls)

# --- the overlap with the legacy `_web_test_common` and `_web_test_http_methods` (same paths: /.git/HEAD, /.env, OPTIONS /) ---

LEGACY_ROUTES = {"/.git/HEAD": Resp(200, "ref: refs/heads/main\n"), "/.git/": Resp(403),
                 "/.env": Resp(200, "APP_NAME=x\nAPP_KEY=SECRETKEYVALUE\n")}


def legacy_findings():
  from unittest.mock import MagicMock

  def get(url, **kwargs):
    path = "/" + url.split("://", 1)[1].partition("/")[2]
    resp = LEGACY_ROUTES.get(path, Resp(404))
    return MagicMock(ok=resp.status_code < 400, status_code=resp.status_code, text=resp.text, headers=resp.headers)

  options = MagicMock(status_code=200, headers={"Allow": "GET, PUT, DELETE, PROPFIND"}, text="")
  with patch(f"{DISCOVERY}.requests.get", side_effect=get), patch(
    f"{HARDENING}.requests.request",
    side_effect=lambda method, *a, **k: MagicMock(status_code=405, headers={}) if method == "XRMCANARY" else options,
  ):
    worker = _worker()
    del worker._host_is_catch_all  # the legacy probe uses its own (mocked `requests.get`) canary
    out = {"common": worker._web_test_common("192.0.2.10", 8888)["findings"],
           "methods": worker._web_test_http_methods("192.0.2.10", 8888)["findings"]}
  return {k: [{a: f[a] for a in ("title", "severity", "cvss_score", "cwe")}
              for f in v if not f["title"].startswith("CVE-")] for k, v in out.items()}


class TestLegacyOverlap(unittest.TestCase):
  def test_the_legacy_findings_are_what_they_were_before_this_phase(self):
    self.assertEqual(legacy_findings(), json.loads(EXPECTED.read_text()))  # recorded from the probes at eef15aab

  def test_the_new_findings_share_no_title_with_the_legacy_ones(self):
    legacy = {f["title"] for v in legacy_findings().values() for f in v}
    routes = {**NGINX, ("OPTIONS", "/"): IIS[("OPTIONS", "/")]}
    new = {f["title"] for f in probe({**routes, "/": Resp(200, "x", {"Server": "nginx"})})["findings"]}
    self.assertTrue(new and not (new & legacy))


if __name__ == "__main__":
  unittest.main()
