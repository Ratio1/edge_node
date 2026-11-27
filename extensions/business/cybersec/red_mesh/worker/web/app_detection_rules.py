"""Product detection rules shared by both workers (RM-166, design `graybox-application-profiles.md` §11).

Plain functions over `fetch(path, method="GET", data=None) -> response | None`, a response having `status_code`,
`headers` and `text`. They return data only (product key, version, markers, counts, exposure ids): no finding is
built here. The blackbox worker passes `BoundedFetch`, the graybox worker its wrapper over the client.

Two stages. Stage 1 discriminates the product from constant paths, at most `STAGE1_MAX` requests. Stage 2 runs only
that product's checks, at most `STAGE2_MAX`. Every path is a constant of this module, never read from a response;
nothing is POSTed (`READONLY_POSTS` is the fixed list for the families that need an RPC call), nothing returns a file,
object or message body.
"""

import json
import re

MAX_BODY = 64 * 1024
STAGE1_MAX = 12
STAGE2_MAX = 20
BLOCK_STATUSES = (403, 429)
CANARY_PATH = "/redmesh-canary-7c1e9a"  # a path no product serves: a 200 here means a catch-all host

XMLRPC_PATH = "/xmlrpc.php"
# WordPress `system.listMethods`: a list of method names, no login attempt. Never `system.multicall` or `pingback.ping`.
XMLRPC_BODY = '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>'
# (path, fixed body) of the read-only RPC POSTs a family may send; any other POST is refused.
READONLY_POSTS = frozenset({(XMLRPC_PATH, XMLRPC_BODY)})
# A constant 404 path asked with `Accept: application/json`: Laravel answers a debug trace to it when APP_DEBUG is on.
JSON_404_PATH = "/redmesh-json-404-5d2b"
JSON_PATHS = frozenset({JSON_404_PATH})

PRODUCT_KEYS = ("jupyter_server", "streamlit", "mailpit", "docker", "seaweedfs", "wordpress", "laravel", "october")

# Constant lists: a plugin or theme is only looked for by these slugs, never by a name read from a page.
WP_PLUGINS = ("elementor", "contact-form-7", "woocommerce", "wordpress-seo", "wordfence", "wpforms-lite",
              "all-in-one-seo-pack", "updraftplus", "akismet", "classic-editor", "jetpack", "really-simple-ssl")
WP_THEMES = ("twentytwentyfive", "twentytwentyfour", "twentytwentythree")
_PLUGIN_PATH, _THEME_PATH = "/wp-content/plugins/{}/readme.txt", "/wp-content/themes/{}/style.css"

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
  "/backend", "/admin",                      # October stage 2
)

_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$")
_SEAWEED_SERVER = re.compile(r"^SeaweedFS(?: \S+GB)?(?: (\d+(?:\.\d+)*))?$")
_SEAWEED_STATUS_VERSION = re.compile(r"(\d+(?:\.\d+)+)$")
_WP_GENERATOR = re.compile(r"""<meta[^>]+name=["']generator["'][^>]+content=["']WordPress ([0-9.]+)""", re.I)
_WP_VER_HINT = re.compile(r"""/wp-(?:includes|content)/[^"']*\?ver=([0-9.]+)""")
_WP_FEED = re.compile(r"<generator>https?://wordpress\.org/\?v=([0-9.]+)</generator>")
_PHP_LOG = re.compile(r"\[\d{1,2}-[A-Za-z]{3}-\d{4} ")
_STABLE_TAG = re.compile(r"^Stable tag:\s*(\S+)", re.I | re.M)
_THEME_VERSION = re.compile(r"^\s*Version:\s*(\S+)", re.I | re.M)
_OCTOBER = re.compile(r"""name=["']generator["'][^>]+content=["']OctoberCMS|(?:src|href)=["'][^"']*/modules/system/assets/""", re.I)
_LARAVEL_EXCEPTIONS = ("Symfony\\Component\\HttpKernel\\Exception\\", "Illuminate\\")
_ENV_KEY = re.compile(r"^([A-Z][A-Z0-9_]{1,63})=", re.M)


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
    self.host = getattr(fetch, "host", None)  # the target host, when the fetch knows it

  def get(self, path, method="GET", data=None):
    if path not in self._replies:
      response = self._fetch(path) if method == "GET" else self._fetch(path, method, data)
      reply = _Reply(response) if response is not None else None
      self.blocked = self.blocked or (reply is not None and reply.status in BLOCK_STATUSES)
      self._replies[path] = reply
    return self._replies[path]

  def data(self, path):
    """The parsed JSON of a 200 answer, else None."""
    reply = self.get(path)
    return reply.json() if reply is not None and reply.ok else None

  @property
  def sent(self):
    return len(self._replies)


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
  health = reader.get("/_stcore/health")
  data = reader.data("/_stcore/host-config")
  if health is not None and health.ok and health.body.strip() == "ok" and isinstance(data, dict) \
     and "allowedOrigins" in data:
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


def _wp_asset(host):
  """An asset link under wp-content or wp-includes on this site: a relative path, or an absolute URL on the target
  host. A hotlinked asset on another host proves nothing, nor does wp-content inside a query string: the leading
  path segments (a WordPress in a subdirectory) are plain names."""
  origin = rf"(?:(?:https?:)?//{re.escape(host)}(?::\d+)?)?" if host else ""
  return re.compile(rf"""(?:src|href)=["']{origin}/(?:[\w.~-]+/)*wp-(?:content|includes)/""", re.I)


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


def _october(reader, root):
  if root is not None and (_OCTOBER.search(root.body) or "october_session" in root.headers.get("set-cookie", "")):
    return _found("october", None, ["october generator, assets or session cookie"])  # a `?v=` build hint is not a version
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


def _laravel_checks(reader, found):
  facts = found["facts"]
  page = reader.get("/telescope/requests")
  if page is not None and page.ok and "<title>Telescope" in page.body:
    facts["telescope"] = True
  stats = reader.data("/horizon/api/stats")
  if isinstance(stats, dict) and {"jobsPerMinute", "processes"} <= set(stats):
    facts["horizon"] = True
  env = reader.get("/.env")  # KEY names only: the values stay in the 64 KB read and are never kept
  keys = _ENV_KEY.findall(env.body) if env is not None and env.ok else []
  if len(keys) >= 2:
    facts["env_keys"] = keys[:50]
    found["counts"]["env_keys"] = len(keys)


def _october_checks(reader, found):
  for path in ("/backend", "/admin"):  # v1 and v3 default backend URIs
    page = reader.get(path)
    if page is not None and ("/auth/signin" in page.headers.get("location", "")
                             or (page.ok and "october" in page.body.lower() and "auth/signin" in page.body.lower())):
      found["facts"]["backend"] = path
      break
  _laravel_checks(reader, found)


# (stage 1, stage 2 or None), in the order tried: the ones that read only the root page first
RULES = (
  (_wordpress_root, _wordpress_checks), (_october, _october_checks),
  (_jupyter, _jupyter_checks), (_streamlit, None), (_mailpit, None), (_docker, None), (_seaweedfs, _seaweedfs_checks),
  (_laravel, _laravel_checks), (_wordpress_login, _wordpress_checks),
)


def detect_application(fetch):
  """`{product, version, markers, blocked, counts, exposures, facts}` for the host `fetch` reaches.

  The first request is the catch-all canary: a host that answers 200 to it names no product. `blocked` is a 403 or 429 on a stage 1 request. `product` is None when none is found.
  """
  reader = _Reader(fetch)
  result = {"product": None, "version": None, "markers": [], "blocked": False, "counts": {}, "exposures": [], "facts": {}}
  canary = reader.get(CANARY_PATH)
  if canary is not None and canary.ok:
    result["markers"].append("catch-all host")
  else:
    root = reader.get("/")
    for detect, check in RULES:
      found = detect(reader, root)
      if found:
        found["blocked"] = reader.blocked  # stage 1 only: a 403 on a stage 2 path is the product's own login
        if check:
          check(reader, found)
        result.update(found)
        return result
    result["blocked"] = reader.blocked
  return result
