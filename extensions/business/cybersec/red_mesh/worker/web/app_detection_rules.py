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

# (path, fixed body) of the read-only RPC POSTs a family may send; any other POST is refused. None in this family.
READONLY_POSTS = frozenset()

PRODUCT_KEYS = ("jupyter_server", "streamlit", "mailpit", "docker", "seaweedfs")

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
)

_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$")
_SEAWEED_SERVER = re.compile(r"^SeaweedFS(?: \S+GB)?(?: (\d+(?:\.\d+)*))?$")
_SEAWEED_STATUS_VERSION = re.compile(r"(\d+(?:\.\d+)+)$")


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

  def get(self, path):
    if path not in self._replies:
      response = self._fetch(path)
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


def _found(product, version=None, markers=(), exposures=(), counts=None):
  return {"product": product, "version": _version(version), "markers": list(markers),
          "exposures": list(exposures), "counts": {k: v for k, v in (counts or {}).items() if v is not None}}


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


# (stage 1, stage 2 or None), in the order tried
RULES = (
  (_jupyter, _jupyter_checks), (_streamlit, None), (_mailpit, None), (_docker, None),
  (_seaweedfs, _seaweedfs_checks),
)


def detect_application(fetch):
  """`{product, version, markers, blocked, counts, exposures}` for the host `fetch` reaches.

  The first request is the catch-all canary: a host that answers 200 to it names no product. `blocked` is a 403 or 429 on a stage 1 request. `product` is None when none is found.
  """
  reader = _Reader(fetch)
  result = {"product": None, "version": None, "markers": [], "blocked": False, "counts": {}, "exposures": []}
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
