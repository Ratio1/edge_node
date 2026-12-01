"""Product detection rules shared by both workers (RM-166, design `graybox-application-profiles.md` §11).

Plain functions over `fetch(path, method="GET", data=None) -> response | None`, a response having `status_code`,
`headers` and `text`. They return data only (product key, version, markers, counts, exposure ids): no finding is
built here. The blackbox worker passes `BoundedFetch`, the graybox worker its wrapper over the client.

Two stages. Stage 1 discriminates the product from constant paths, at most `STAGE1_MAX` requests. Stage 2 runs only
that product's checks, at most `STAGE2_MAX`. Every path is a constant of this module, never read from a response;
nothing is POSTed (`READONLY_POSTS` is the fixed list for the families that need an RPC call), nothing returns a file,
object or message body.
"""

import hashlib
import json
import re
from urllib.parse import urlsplit

from ...constants import FRAMEWORK_HINTS

MAX_BODY = 64 * 1024
STAGE1_MAX = 12
STAGE2_MAX = 20
BLOCK_STATUSES = (403, 429)
CANARY_PATH = "/redmesh-canary-7c1e9a"  # a path no product serves: a 200 here means a catch-all host

XMLRPC_PATH = "/xmlrpc.php"
# WordPress `system.listMethods`: a list of method names, no login attempt. Never `system.multicall` or `pingback.ping`.
XMLRPC_BODY = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
# Odoo JSON-RPC: `version_info` (the series) and `database/list` (counted, never kept). Both take the same empty call.
ODOO_VERSION_PATH, ODOO_LIST_PATH = "/web/webclient/version_info", "/web/database/list"
ODOO_RPC_BODY = '{"jsonrpc":"2.0","method":"call","params":{}}'
# (path, fixed body) -> content type, of the read-only RPC POSTs a family may send; any other POST is refused. Both
# workers send exactly these, with this content type (§11 permits them; the graybox worker needs no `writes_allowed`).
READONLY_POSTS = {(XMLRPC_PATH, XMLRPC_BODY): "text/xml", (ODOO_VERSION_PATH, ODOO_RPC_BODY): "application/json",
                  (ODOO_LIST_PATH, ODOO_RPC_BODY): "application/json"}
# A constant 404 path asked with `Accept: application/json`: Laravel answers a debug trace to it when APP_DEBUG is on.
JSON_404_PATH = "/redmesh-json-404-5d2b"
JSON_PATHS = frozenset({JSON_404_PATH})

PRODUCT_KEYS = ("jupyter_server", "streamlit", "mailpit", "docker", "seaweedfs", "wordpress", "laravel", "october",
                "odoo", "cpanel", "roundcube", "cockpit")
# Web servers: named in the result's `server` section only, never as the application (a custom app behind nginx stays
# `custom`), and with no CVE lookup here (the legacy service probe owns nginx CVEs, with its distro backport rules).
SERVER_KEYS = ("nginx", "iis")
# One total for a host, the graybox DETECTION_CEILING, applied in both workers. The server stage takes what stage 1 and the
# application's stage 2 left, in a fixed order, and names in `facts.skipped` what the cap kept it from running.
TOTAL_MAX = 32

# IIS 8.3 short-name presence test: the 6 requests of research 04 (3 methods x a wildcard path and a constant control).
# A presence test only: never the enumeration of names. Only the methods design §11 permits.
TILDE_PATHS = ("/*~1*/a.aspx", "/redmesh7c1e9a*~1*/a.aspx")
TILDE_METHODS = ("GET", "HEAD", "OPTIONS")
# nginx: `alias` off by a slash. `/static/` is the location; `/static../static/` reaches the same directory when it is.
# The control has the same shape under a prefix no location has: it must answer unlike the dotted path.
ALIAS_PATHS = ("/static/", "/static../static/", "/redmesh-5d2b../static/")
RANGE_HEADER = "bytes=0-63"  # a backup check needs the file's first bytes only
GIT_HEAD = "/.git/HEAD"
# Constant directory names checked for an autoindex page (RM-166 I-310); only the page's title is read.
LISTING_PATHS = ("/files/", "/uploads/")
# Constant backup names, each checked by its file signature; the content is never kept.
BACKUPS = {"/backup.zip": "zip", "/site.zip": "zip", "/www.zip": "zip", "/backup.tar.gz": "gzip",
           "/backup.sql": "sql", "/dump.sql": "sql"}

# Constant lists: a plugin or theme is only looked for by these slugs, never by a name read from a page.
WP_PLUGINS = ("elementor", "contact-form-7", "woocommerce", "wordpress-seo", "wordfence", "wpforms-lite",
              "all-in-one-seo-pack", "updraftplus", "akismet", "classic-editor", "jetpack", "really-simple-ssl")
WP_THEMES = ("twentytwentyfive", "twentytwentyfour", "twentytwentythree")
_PLUGIN_PATH, _THEME_PATH = "/wp-content/plugins/{}/readme.txt", "/wp-content/themes/{}/style.css"

OCTOBER_SIGNIN = ("/backend/auth/signin", "/backend/backend/auth/signin")  # v1 sign-in, default URI and 1.0.471's guest redirect

# Every path a detection of this module may request. Never `/api/contents/`, `/api/terminals`, `/api/v1/messages`,
# `/api/v1/message/`, `/dir/assign`, `/vol/*` or the filer tree.
DETECTION_PATHS = (
  CANARY_PATH, "/",
  "/api",                                    # Jupyter
  "/_stcore/health", "/_stcore/host-config",  # Streamlit
  "/api/v1/info",                            # Mailpit
  "/_ping",                                  # Docker
  "/cluster/status",                         # SeaweedFS master
  "/api/status", "/api/kernels",             # Jupyter stage 2
  "/version",                                # Docker
  "/dir/status",                             # SeaweedFS stage 2
  "/wp-login.php", "/feed/", "/wp-json/wp/v2/users", "/wp-sitemap-users-1.xml", "/wp-content/debug.log", XMLRPC_PATH,
  *(_PLUGIN_PATH.format(slug) for slug in WP_PLUGINS), *(_THEME_PATH.format(slug) for slug in WP_THEMES),  # WordPress
  JSON_404_PATH, "/_ignition/health-check",  # Laravel stage 1
  "/telescope/requests", "/horizon/api/stats", "/.env",  # Laravel stage 2
  "/backend", "/admin", *OCTOBER_SIGNIN,     # October stage 2
  "/web/login", ODOO_VERSION_PATH, ODOO_LIST_PATH, "/web/database/manager",  # Odoo
  "/installer/",                             # Roundcube stage 2
  *TILDE_PATHS, *ALIAS_PATHS, GIT_HEAD, *BACKUPS, *LISTING_PATHS,  # server stage (`/.env` is Laravel's)
)


def request_headers(path, method, data):
  headers = {"Accept": "application/json"} if path in JSON_PATHS else {}
  if method == "POST" and (path, data) in READONLY_POSTS:
    headers["Content-Type"] = READONLY_POSTS[(path, data)]
  if path in BACKUPS:
    headers["Range"] = RANGE_HEADER  # the client reads the whole answer; the header asks the server for 64 bytes
  return headers


_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$")
_SEAWEED_SERVER = re.compile(r"^SeaweedFS(?: \S+GB)?(?: (\d+(?:\.\d+)*))?$")
_SEAWEED_STATUS_VERSION = re.compile(r"(?:^|\s)(\d+(?:\.\d+)+)(?:\s|$)")  # "30GB 3.97 <commit>": Version() + " " + COMMIT
_WP_GENERATOR = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ([0-9.]+)""", re.I)
_WP_VER_HINT = re.compile(r"""/wp-(?:includes|content)/[^"']*\?ver=([0-9.]+)""")
_WP_FEED = re.compile(r"<generator>https?://wordpress\.org/\?v=([0-9.]+)</generator>")
_PHP_LOG = re.compile(r"\[\d{1,2}-[A-Za-z]{3}-\d{4} ")
_STABLE_TAG = re.compile(r"^Stable tag:\s*(\S+)", re.I | re.M)
_THEME_VERSION = re.compile(r"^\s*Version:\s*(\S+)", re.I | re.M)
_OCTOBER = re.compile(r"""name=["']generator["'][^>]+content=["']OctoberCMS|(?:src|href)=["'][^"']*/modules/system/assets/""", re.I)
_AUTOINDEX = re.compile(r"<title>Index of /[^<]*</title>", re.I)
_LARAVEL_EXCEPTIONS = ("Symfony\\Component\\HttpKernel\\Exception\\", "Illuminate\\")
_ENV_KEY = re.compile(r"^([A-Z][A-Z0-9_]{1,63})=", re.M)
_ODOO = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']Odoo["']|odoo\.__session_info__""", re.I)
_ODOO_REDIRECT = re.compile(r"/web/database/(?:selector|manager)(?:[?#]|$)")
_ODOO_SERIES = re.compile(r"^(\d+\.\d+)")
_CPANEL = re.compile(r"<title>\s*(cPanel|WHM|Webmail)\s+Login\s*</title>", re.I)
_RCVERSION = re.compile(r'"rcversion"\s*:\s*(\d{5})\b')
# A relative Cockpit login asset: a hotlink to another host proves nothing.
_COCKPIT = re.compile(r"""(?:href|src)=["'](?!https?:|//)[^"']*cockpit/static/login\.(?:css|js)""", re.I)
_COCKPIT_OS = re.compile(r'"os-release"\s*:\s*(\{[^{}]*\})')
_SERVER = re.compile(r"^(nginx|Microsoft-IIS)(?:/(\d+(?:\.\d+)*))?(?:\s|$)", re.I)
_MAGIC = {"zip": lambda b: b.startswith("PK\x03\x04"),
          "gzip": lambda b: b[:1] == "\x1f" and b[1:2] in ("\x8b", "\ufffd"),  # 0x8b is U+FFFD once decoded
          "sql": lambda b: b.lstrip().startswith(("-- MySQL dump", "-- PostgreSQL database dump", "-- phpMyAdmin SQL Dump"))}


class _Reply:
  """The few fields a rule reads, from one response; the body is cut at the cap."""

  def __init__(self, response):
    self.status = getattr(response, "status_code", None)
    self.headers = {str(k).lower(): str(v) for k, v in dict(getattr(response, "headers", None) or {}).items()}
    text = getattr(response, "text", "")
    self.body = text[:MAX_BODY] if isinstance(text, str) else ""

  @property
  def ok(self):
    return self.status == 200

  def json(self):
    try:
      return json.loads(self.body)
    except (ValueError, RecursionError):  # a body of 64 KB of "[" nests past the parser limit
      return None


class _Reader:
  """`fetch` with one request per path, and a note of whether the host blocked us."""

  def __init__(self, fetch):
    self._fetch, self._replies, self.blocked = fetch, {}, False
    self.posts_skipped = False  # why a fetch sends no POST (graybox `anonymous` or `roe_strict`): those facts are absent, not negative
    self.host = getattr(fetch, "host", None)  # the target host, when the fetch knows it

  def get(self, path, method="GET", data=None):
    key = (method, path)
    if method == "POST" and not self.posts_skipped:
      self.posts_skipped = ("anonymous" if getattr(self._fetch, "anonymous", False)
                            else "roe_strict" if getattr(self._fetch, "roe_strict", False) else False)
    if key not in self._replies:
      response = self._fetch(path) if method == "GET" else self._fetch(path, method, data)
      reply = _Reply(response) if response is not None else None
      self.blocked = self.blocked or (reply is not None and reply.status in BLOCK_STATUSES)
      self._replies[key] = reply
    return self._replies[key]

  def data(self, path):
    """The parsed JSON of a 200 answer, else None."""
    reply = self.get(path)
    return reply.json() if reply is not None and reply.ok else None

  def missing(self, keys):
    """How many of these (method, path) requests are not yet asked: what a check would add to `sent`."""
    return sum(1 for key in keys if key not in self._replies)

  @property
  def sent(self):
    return len(self._replies) + getattr(self._fetch, "retry_reserved", 0)  # the fetch's one retry counts (RM-166 I-295)


def _version(value):
  return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def _found(product, version=None, markers=(), exposures=(), counts=None, facts=None):
  """`facts` are the small non-count results (flags, size class, slugs and versions): raw data, never evidence."""
  return {"product": product, "version": _version(version), "markers": list(markers), "exposures": list(exposures),
          "counts": {k: v for k, v in (counts or {}).items() if v is not None},
          "facts": {k: v for k, v in (facts or {}).items() if v is not None}}


def _count(value):
  return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


# --- stage 1: one function per product, from constant paths; None when the product is not there ---

def _jupyter(reader, root):
  data = reader.data("/api")  # `{"version": "x.y.z"}` and nothing else, unauthenticated by design
  if isinstance(data, dict) and set(data) == {"version"} and _version(data["version"]):
    return _found("jupyter_server", data["version"], ["jupyter /api version object"])
  return None


def _streamlit(reader, root):
  data = reader.data("/_stcore/host-config")
  if not (isinstance(data, dict) and "allowedOrigins" in data):
    return None
  health = reader.get("/_stcore/health")  # asked second: a stage 1 slot saved for Odoo
  if health is not None and health.ok and health.body.strip() == "ok":
    return _found("streamlit", None, ["streamlit health ok", "streamlit host-config"], ["EXP-streamlit-host-config"])
  return None


def _mailpit(reader, root):
  data = reader.data("/api/v1/info")  # the one Mailpit path: never the message list
  if isinstance(data, dict) and isinstance(data.get("Version"), str) and "DatabaseSize" in data and "Messages" in data:
    return _found("mailpit", data["Version"], ["mailpit /api/v1/info"], ["EXP-mailpit-info-noauth"],
                  {"messages": _count(data["Messages"])})
  return None


def _docker(reader, root):
  ping = reader.get("/_ping")
  if ping is None or not (ping.ok and ping.body.strip() == "OK"
                          and ("api-version" in ping.headers or ping.headers.get("server", "").startswith("Docker/"))):
    return None
  data = reader.data("/version")  # `/_ping` alone names nothing: a proxy can answer it
  if isinstance(data, dict) and isinstance(data.get("ApiVersion"), str):
    return _found("docker", data.get("Version"), ["docker /_ping", "docker /version"])
  return None


def _seaweedfs(reader, root):
  if root is not None:
    server = _SEAWEED_SERVER.match(root.headers.get("server", ""))
    if server:  # the filer and volume server name themselves. GET `/` reads up to the cap; only headers (and the
      # bucket count of an S3 body) are used, and no path below `/` of the filer is requested.
      exposures, counts = [], {}
      if root.ok and "<ListAllMyBucketsResult" in root.body:  # ListBuckets XML alone is "S3-compatible": no product
        exposures, counts = ["EXP-seaweedfs-list-buckets-anon"], {"buckets": root.body.count("<Bucket>")}
      return _found("seaweedfs", server.group(1), ["seaweedfs Server header"], exposures, counts)
  data = reader.data("/cluster/status")
  if isinstance(data, dict) and "IsLeader" in data and "Leader" in data:
    return _found("seaweedfs", None, ["seaweedfs master /cluster/status"], ["EXP-seaweedfs-master-status"])
  return None


def _origin(host):
  """The optional scheme, target host and port before an asset path: a link to another host never matches."""
  return rf"(?:(?:https?:)?//{re.escape(host)}(?::\d+)?)?" if host else ""


def _wp_asset(host):
  """An asset link under wp-content or wp-includes on this site: a relative path, or an absolute URL on the target
  host. A hotlinked asset on another host proves nothing, nor does wp-content inside a query string: the leading
  path segments (a WordPress in a subdirectory) are plain names."""
  return re.compile(rf"""(?:src|href)=["']{_origin(host)}/(?:[\w.~-]+/)*wp-(?:content|includes)/""", re.I)


def _wordpress_root(reader, root):
  """From the root page already fetched, no request. The core version is the generator meta only: an asset `?ver=` is
  a hint (a theme or plugin shows its own), kept apart and never used for CVE matching."""
  if root is None or not root.ok:
    return None
  meta = _WP_GENERATOR.search(root.body)
  if not (meta or _wp_asset(reader.host).search(root.body)):
    return None
  hint = _WP_VER_HINT.search(root.body)
  return _found("wordpress", meta and meta.group(1), ["wordpress generator meta" if meta else "wordpress asset paths"],
                facts={"version_hint": _version(hint and hint.group(1))})


def _wordpress_login(reader, root):
  page = reader.get("/wp-login.php")  # for a root that redirects or shows nothing
  if page is not None and page.ok and 'id="loginform"' in page.body and "wp-login.php" in page.body:
    return _found("wordpress", None, ["wordpress login form"])
  return None


def _october_build(host, body):
  """RM-166 I-294: v1 stamps its core build on its own system assets (`framework.js?v=471`), so the version is
  1.0.<build>; a theme's `?v=` or another host's asset is not October's build."""
  build = re.search(rf"""(?:src|href)=["']{_origin(host)}/modules/system/assets/[^"'?]*\?v=(\d{{1,6}})["']""", body)
  return build and f"1.0.{build.group(1)}"


def _october(reader, root):
  if root is not None and (_OCTOBER.search(root.body) or "october_session" in root.headers.get("set-cookie", "")):
    return _found("october", _october_build(reader.host, root.body), ["october generator, assets or session cookie"])
  return None


def _laravel(reader, root):
  health = reader.data("/_ignition/health-check")  # `{"can_execute_commands": bool}`; a bare "ok" is any health endpoint
  miss = reader.get(JSON_404_PATH)
  body = miss.json() if miss is not None and miss.status == 404 else None
  body = body if isinstance(body, dict) else {}
  ignition = isinstance(health, dict) and isinstance(health.get("can_execute_commands"), bool)
  # `Handler::convertExceptionToArray` with APP_DEBUG on, and a Laravel value in it: any API can share the keys
  debug = ({"message", "exception", "file", "line", "trace"} <= set(body)
           and (str(body["exception"]).startswith(_LARAVEL_EXCEPTIONS) or "vendor/laravel/framework/" in str(body["file"])))
  named = body.get("message") == f"The route {JSON_404_PATH[1:]} could not be found."  # APP_DEBUG off
  if not (ignition or debug or named):
    return None
  markers = [m for m, ok in (("laravel ignition health-check", ignition), ("laravel json debug trace", debug),
                             ("laravel route not found message", named)) if ok]
  return _found("laravel", None, markers, ["EXP-laravel_ignition-debug-trace"] if debug else [],
                facts={"ignition_can_execute": health["can_execute_commands"] if ignition else None})


def _odoo(reader, root):
  page = reader.get("/web/login")  # the one Odoo stage 1 request: its login page names itself
  if page is not None and page.ok and _ODOO.search(page.body):
    return _found("odoo", None, ["odoo login page"])
  if page is not None and page.status in (302, 303) and _ODOO_REDIRECT.search(page.headers.get("location", "")):
    return _found("odoo", None, ["odoo login redirect to the database page"])  # never followed: the marker is this answer
  return None


def _cpanel(reader, root):
  """cPanel (2083), WHM (2087) or webmail (2096): the login page title, from the root already fetched."""
  match = _CPANEL.search(root.body) if root is not None and root.ok else None
  surface = match.group(1).lower() if match else None
  if surface and (surface != "webmail" or root.headers.get("server", "").startswith("cpsrvd")):  # a generic title needs cpsrvd
    return _found("cpanel", None, [f"{surface} login page"], facts={"surface": surface})
  return None


def _roundcube(reader, root):
  """The login page's inline env: `"rcversion":10612` is 1.6.12 (major*10000 + minor*100 + patch)."""
  match = _RCVERSION.search(root.body) if root is not None and root.ok else None
  if match and "rcmail" in root.body:  # the key alone, outside a Roundcube page, names nothing
    n = int(match.group(1))
    return _found("roundcube", f"{n // 10000}.{n // 100 % 100}.{n % 100}", ["roundcube rcversion"])
  return None


def _cockpit(reader, root):
  """The Cockpit login page; its `os-release` object names the OS: `ID` and `VERSION_ID` through the version charset
  (a free-text name or the host name never passes)."""
  if root is None or not root.ok or not _COCKPIT.search(root.body):
    return None
  found = _found("cockpit", None, ["cockpit login page"])
  match = _COCKPIT_OS.search(root.body)
  try:
    release = json.loads(match.group(1)) if match else {}
  except ValueError:
    release = {}
  os_id, os_version = (_version(release.get(key)) for key in ("ID", "VERSION_ID"))
  if os_id:
    found["facts"] = {"os": os_id, **({"os_version": os_version} if os_version else {})}
    found["exposures"].append("EXP-cockpit-login-os-leak")
  return found


# --- stage 2: that product's own checks, on a found product ---

def _jupyter_checks(reader, found):
  if isinstance(reader.data("/api/status"), dict):  # 200 means no token: the API is authenticated by default
    found["exposures"].append("EXP-jupyter_server-status-noauth")
  kernels = reader.data("/api/kernels")
  if isinstance(kernels, list):  # the count only, never the kernel records
    found["exposures"].append("EXP-jupyter_server-kernels-noauth")
    found["counts"]["kernels"] = len(kernels)


def _seaweedfs_checks(reader, found):
  if found["version"] is None:
    data = reader.data("/dir/status")  # master topology: only its Version is read
    if isinstance(data, dict):
      match = _SEAWEED_STATUS_VERSION.search(str(data.get("Version", "")))
      found["version"] = _version(match.group(1)) if match else None
      if "EXP-seaweedfs-master-status" not in found["exposures"]:
        found["exposures"].append("EXP-seaweedfs-master-status")


def _size_class(reply):
  length = reply.headers.get("content-length", "")
  size = int(length) if length.isdigit() else len(reply.body)
  return "under 1 KB" if size < 1024 else "under 64 KB" if size < MAX_BODY else "64 KB or more"


def _listed(reader, template, slugs, marker, version_re):
  """`{slug: version}` of the constant-path files that answer 200 with `marker`; the version is None when unreadable."""
  found = {}
  for slug in slugs:
    page = reader.get(template.format(slug))
    if page is not None and page.ok and marker in page.body[:2000]:
      tag = version_re.search(page.body)
      found[slug] = _version(tag and tag.group(1))
  return found


def _wordpress_checks(reader, found):
  counts, facts = found["counts"], found["facts"]
  if found["version"] is None:  # the feed names the core; the asset `?ver=` hint does not
    feed = reader.get("/feed/")
    match = _WP_FEED.search(feed.body) if feed is not None and feed.ok else None
    found["version"] = _version(match and match.group(1))
    if found["version"]:
      found["markers"].append("wordpress feed generator")
  users = reader.data("/wp-json/wp/v2/users")
  if isinstance(users, list):  # the count only: the names are never read out of the records
    counts["rest_users"] = len(users)
  sitemap = reader.get("/wp-sitemap-users-1.xml")  # author archives, one `<loc>` each
  if sitemap is not None and sitemap.ok and "<urlset" in sitemap.body and "<loc>" in sitemap.body:
    counts["author_archives"] = sitemap.body.count("<loc>")
    found["exposures"].append("EXP-wordpress-author-enum")
  log = reader.get("/wp-content/debug.log")  # existence and size class only; the first line must be a PHP log line
  if log is not None and log.ok and _PHP_LOG.match(log.body):
    facts["debug_log"] = _size_class(log)
    found["exposures"].append("EXP-wordpress-debug-log")
  rpc = reader.get(XMLRPC_PATH, "POST", XMLRPC_BODY)
  if rpc is not None and rpc.ok and "<methodResponse" in rpc.body:
    methods = re.findall(r"<string>([^<]{1,64})</string>", rpc.body)
    counts["xmlrpc_methods"] = len(methods)
    facts["xmlrpc"] = {"pingback": "pingback.ping" in methods, "multicall": "system.multicall" in methods}
  facts["plugins"] = _listed(reader, _PLUGIN_PATH, WP_PLUGINS, "===", _STABLE_TAG)  # readme.txt, the Stable tag
  facts["themes"] = _listed(reader, _THEME_PATH, WP_THEMES, "Theme Name:", _THEME_VERSION)
  counts["plugins"], counts["themes"] = len(facts["plugins"]), len(facts["themes"])


def _env_keys(reader, found):
  env = reader.get("/.env")  # KEY names only: the values stay in the 64 KB read and are never kept
  keys = _ENV_KEY.findall(env.body) if env is not None and env.ok else []
  if len(keys) >= 2:
    found["facts"]["env_keys"] = keys[:50]
    found["counts"]["env_keys"] = len(keys)


def _laravel_checks(reader, found):
  facts = found["facts"]
  page = reader.get("/telescope/requests")
  if page is not None and page.ok and "<title>Telescope" in page.body:
    facts["telescope"] = True
  stats = reader.data("/horizon/api/stats")
  if isinstance(stats, dict) and {"jobsPerMinute", "processes"} <= set(stats):
    facts["horizon"] = True
  _env_keys(reader, found)


def _own_backend_auth(page, host):
  """A 3xx to this host's `.../backend/auth` (October's first hop); a redirect to another host proves nothing."""
  location = page.headers.get("location", "")
  if page.status not in (301, 302, 303, 307, 308) or "/backend/auth" not in urlsplit(location).path:
    return False
  netloc = urlsplit(location).hostname
  return netloc is None or (host is not None and netloc == host.lower())  # no host known: only a relative path counts


def _october_checks(reader, found):
  for path in ("/backend", "/admin"):  # v1 and v3 default backend URIs
    page = reader.get(path)
    if page is not None and (_own_backend_auth(page, reader.host)
                             or (page.ok and "october" in page.body.lower() and "auth/signin" in page.body.lower())):
      found["facts"]["backend"] = path
      # I-294: a v1 site whose root page shows no build shows it on its sign-in page, at the fixed path its redirect names
      signin = urlsplit(page.headers.get("location", "")).path + "/signin"
      if not found["version"] and signin in OCTOBER_SIGNIN:
        page = reader.get(signin)
        found["version"] = _version(page is not None and page.ok and _october_build(reader.host, page.body) or None)
      break
  _laravel_checks(reader, found)


def _rpc_result(reader, path):
  """The `result` of a 200 JSON-RPC answer to the fixed call, else None (an `error` object has none)."""
  reply = reader.get(path, "POST", ODOO_RPC_BODY)
  data = reply.json() if reply is not None and reply.ok else None
  return data.get("result") if isinstance(data, dict) else None


def _odoo_checks(reader, found):
  facts = found["facts"]
  info = _rpc_result(reader, ODOO_VERSION_PATH)
  if isinstance(info, dict):  # the series only: the build date after it is rolling and matches no row
    series = _ODOO_SERIES.match(str(info.get("server_version", "")))
    found["version"] = _version(series.group(1)) if series else None
    if "+e" in str(info.get("server_version", "")):
      facts["edition"] = "enterprise"
  names = _rpc_result(reader, ODOO_LIST_PATH)
  if isinstance(names, list):  # the count only: the database names are never read out of the list
    found["counts"]["databases"] = len(names)
    found["exposures"].append("EXP-odoo-db-list-open")
  manager = reader.get("/web/database/manager")  # a GET and a text match: no password is sent, no action is called
  text = manager.body.lower() if manager is not None and manager.ok else None
  facts["db_manager"] = ("absent" if text is None else "unprotected" if "database manager is not protected" in text
                         else "disabled" if "disabled by the administrator" in text else "reachable")
  if facts["db_manager"] == "unprotected":
    found["exposures"].append("EXP-odoo-db-manager-open")
  # One port per call. A port answering as Werkzeug is the application itself (direct); one answering as a proxy is not.
  # `apply_odoo_direct_port` (app_detection.py) compares the ports of a merged job report: a direct port next to a proxied one.
  root = reader.get("/")
  facts["direct"] = None if root is None else root.headers.get("server", "").startswith("Werkzeug/")  # None: not observed


def _roundcube_checks(reader, found):
  page = reader.get("/installer/")
  if page is not None and page.ok and "Roundcube Webmail Installer" in page.body:
    found["exposures"].append("EXP-roundcube-installer-exposed")


# (stage 1, stage 2 or None), in the order tried: the ones that read only the root page first
RULES = (
  (_wordpress_root, _wordpress_checks), (_october, _october_checks), (_cpanel, None), (_roundcube, _roundcube_checks),
  (_cockpit, None),
  (_jupyter, _jupyter_checks), (_streamlit, None), (_mailpit, None), (_docker, None), (_seaweedfs, _seaweedfs_checks),
  (_laravel, _laravel_checks), (_odoo, _odoo_checks), (_wordpress_login, _wordpress_checks),
)


# Streamlit serves its app on every path, so its host is a catch-all; it is still named because its rule needs two
# different answers (host-config JSON with allowedOrigins, health "ok"), which a host giving one body everywhere cannot
# give. Products with a one-response JSON rule (Jupyter, Mailpit) answer 404 on unknown paths and are not tried here:
# a catch-all echoing one fixed object would match them. No stage 2 and no server stage on a catch-all host.
CATCH_ALL_RULES = (_streamlit,)
CATCH_ALL_API_PATHS = ("/_stcore/host-config", "/_stcore/health")


# --- the server stage: nginx and IIS, after the application's own checks, inside the host's total ---

def _same(a, b, a_path, b_path):
  """Both answered alike once each one's own request path is taken out (an autoindex page echoes the URI)."""
  return a is not None and b is not None and a.status == b.status and a.body.replace(a_path, "") == b.body.replace(b_path, "")


def _step(reader, found, name, keys, run):
  """Run one server check if its uncached requests fit in what the total leaves. The first one that does not fit stops
  the stage: it and every later check are named in `facts.skipped`."""
  skipped = found["facts"].setdefault("skipped", [])
  if skipped or reader.sent + reader.missing(keys) > TOTAL_MAX:
    skipped.append(name)
  else:
    run()


def _alias(reader, found):
  canary, plain, dotted, control = (reader.get(p) for p in (CANARY_PATH, *ALIAS_PATHS))
  # A finding needs a 200 on the dotted path alike the plain directory answer, a control that answers unlike it, and the
  # plain answer unlike the host's answer to a path nothing serves. Two 403s are a shared denial: no finding.
  if (plain is not None and plain.status == 200 and not _same(plain, canary, ALIAS_PATHS[0], CANARY_PATH)
      and _same(plain, dotted, ALIAS_PATHS[0], ALIAS_PATHS[1]) and not _same(dotted, control, ALIAS_PATHS[1], ALIAS_PATHS[2])):
    found["exposures"].append("EXP-nginx-alias-traversal")
    found["markers"].append("nginx alias reaches the parent directory")


def _git_head(reader, found):
  head = reader.get(GIT_HEAD)
  if head is not None and head.ok and head.body.lstrip().startswith("ref: refs/"):
    found["facts"]["git_head"] = True


def _backups(reader, found):
  found["facts"]["backups"] = []
  for path, kind in BACKUPS.items():
    reply = reader.get(path)  # asked with a Range header: the first bytes only
    if reply is not None and reply.status in (200, 206) and _MAGIC[kind](reply.body):  # the signature only, never kept
      found["facts"]["backups"].append(path)
  if found["facts"]["backups"]:
    found["exposures"].append("EXP-any-backup-file")


def _listing(reader, found):
  listed = [path for path in LISTING_PATHS if (reply := reader.get(path)) is not None and reply.ok
            and _AUTOINDEX.search(reply.body[:2000])]
  if listed:
    found["facts"]["listing"] = listed


def _nginx_checks(reader, root, found):
  if root is not None:  # for the vhost comparison: the same fact from the IP pass and each name pass is one default vhost
    found["facts"]["default_vhost"] = f"{root.status}:{hashlib.sha256(root.body.encode()).hexdigest()[:12]}"
  _step(reader, found, "alias", [("GET", p) for p in (CANARY_PATH, *ALIAS_PATHS)], lambda: _alias(reader, found))
  _step(reader, found, "git_head", [("GET", GIT_HEAD)], lambda: _git_head(reader, found))
  _step(reader, found, "env_keys", [("GET", "/.env")], lambda: _env_keys(reader, found))
  _step(reader, found, "backups", [("GET", p) for p in BACKUPS], lambda: _backups(reader, found))
  _step(reader, found, "listing", [("GET", p) for p in LISTING_PATHS], lambda: _listing(reader, found))
  if not found["facts"]["skipped"]:
    del found["facts"]["skipped"]


def _webdav(reader, found):
  options = reader.get("/", "OPTIONS")
  if options is not None and ("PROPFIND" in options.headers.get("allow", "").upper() or "dav" in options.headers):
    found["facts"]["webdav"] = True


def _tilde(reader, found):
  # IIS answers 404 for a wildcard that matches an 8.3 short name and 400 for one that matches none.
  hits = []
  for method in TILDE_METHODS:
    match, control = (reader.get(path, method) for path in TILDE_PATHS)
    if match is not None and control is not None and (match.status, control.status) == (404, 400):
      hits.append(method)
  if hits:
    found["facts"]["tilde"] = hits


def _iis_checks(reader, root, found):
  found["facts"]["aspnet"] = _version(root.headers.get("x-aspnet-version"))
  canary = reader.get(CANARY_PATH)  # already asked: IIS's detailed 404 page names the module, handler and physical path
  if canary is not None and all(m in canary.body for m in ("HTTP Error 404", "Handler", "Physical Path")):
    found["facts"]["detailed_errors"] = True
  _step(reader, found, "webdav", [("OPTIONS", "/")], lambda: _webdav(reader, found))
  _step(reader, found, "tilde", [(m, p) for m in TILDE_METHODS for p in TILDE_PATHS], lambda: _tilde(reader, found))
  found["facts"] = {k: v for k, v in found["facts"].items() if v}


def _server(reader, root):
  match = _SERVER.match(root.headers.get("server", "")) if root is not None else None
  if not match:
    return None
  iis = match.group(1).lower() != "nginx"
  found = _found("iis" if iis else "nginx", match.group(2), ["iis Server header" if iis else "nginx Server header"])
  (_iis_checks if iis else _nginx_checks)(reader, root, found)
  return found


FLASK, EXPRESS, DJANGO, LARAVEL = FRAMEWORK_HINTS
_EXPRESS_404 = re.compile(r"<pre>\s*Cannot GET /")
_LARAVEL_COOKIE = re.compile(r"(?:^|[,;]\s*)laravel_session=")


def _framework(root, canary):
  """RM-279 §12.2: the framework hint of a host no product rule names, from the root and catch-all answers the
  detection already holds (no request of its own). A hint, never a product; None when no marker is seen."""
  replies = [reply for reply in (root, canary) if reply is not None]
  header = lambda name: [reply.headers.get(name, "") for reply in replies]
  body = canary.body if canary is not None else ""
  if any(value.startswith("Werkzeug/") for value in header("server")) or (
      "The requested URL was not found on the server" in body):
    return FLASK
  if any(value.strip() == "Express" for value in header("x-powered-by")) or _EXPRESS_404.search(body):
    return EXPRESS
  if "Using the URLconf defined in" in body:
    return DJANGO
  if any(_LARAVEL_COOKIE.search(value) for value in header("set-cookie")):
    return LARAVEL
  return None


def detect_application(fetch):
  """`{product, version, markers, blocked, counts, exposures, facts}` for the host `fetch` reaches, plus
  `framework` (a §12.2 hint or None) when no product is named.

  The first request is the catch-all canary: a host that answers 200 to it names no product, except Streamlit
  (CATCH_ALL_RULES). `blocked` is a 403 or 429 on a stage 1 request. `product` is None when none is found.
  """
  reader = _Reader(fetch)
  result = {"product": None, "version": None, "markers": [], "blocked": False, "counts": {}, "exposures": [], "facts": {}}
  canary = reader.get(CANARY_PATH)
  if canary is not None and canary.ok:
    cockpit = _cockpit(reader, canary)  # cockpit-ws serves its login page on every path: that is not a catch-all host
    if cockpit:
      result.update(cockpit)
      return result
    found = next(filter(None, (detect(reader, None) for detect in CATCH_ALL_RULES)), None)
    if found:
      result.update(found)
    else:
      result["framework"] = _framework(None, canary)
    result["markers"] = ["catch-all host", *result["markers"]]
    result["blocked"] = reader.blocked
    return result
  root = reader.get("/")
  found, check = None, None
  for detect, check in RULES:
    found = detect(reader, root)
    if found:
      break
  result["blocked"] = reader.blocked  # stage 1 only: a 403 on a stage 2 or server path is not a block of the detection
  getattr(fetch, "end_stage_1", lambda: None)()
  if found:
    found["blocked"] = result["blocked"]
    if check:
      check(reader, found)
    if reader.posts_skipped:
      found["facts"]["posts_skipped"] = reader.posts_skipped
    result.update(found)
  else:
    result["framework"] = _framework(root, canary)
  if not result["blocked"]:  # a host that blocked us is not asked more
    server = _server(reader, root)
    if server:
      result["server"] = server
  return result
