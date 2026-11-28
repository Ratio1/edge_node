"""Graybox application detection: the fetch wrapper, the `detected_app` record, the job record (RM-279).

Design: `graybox-application-profiles.md` §12. The detection functions and their path list
are RM-166's module (`worker/web/app_detection_rules.py`), which both workers call; this file keeps the
public names the graybox worker uses. A `custom` record carries the module's framework hint (§12.2).
"""

import re
from urllib.parse import urlsplit

import requests

from ..worker.web import app_detection_rules as rules
from .budget import RequestBudgetExhausted, RequestRefused, TargetThrottled
from .http_client import GrayboxScopeError

# 12 requests for the detection stage plus 20 for a confirmed product's checks (§12.1).
DETECTION_CEILING = 32
DETECTION_ROW = "_graybox_detect_app"  # the client's row under auth_mode none
BLOCK_STATUSES = (403, 429)
MAX_MARKERS = 20
MAX_MARKER_LEN = 200
_PRODUCT_KEY = re.compile(r"^[a-z0-9_]{1,64}$")
_VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$")
_PRINTABLE = re.compile(r"^[\x20-\x7e]+$")
_METHODS = ("GET", "HEAD", "OPTIONS", "POST")

DETECTION_PATHS = rules.DETECTION_PATHS


def detect_application(fetch):
  """The RM-166 detector over this worker's fetch wrapper; the catch-all canary counts in its 12 requests."""
  return rules.detect_application(fetch)


class DetectionFetch:
  """`fetch(path, method="GET", data=None) -> response | None` over a graybox client session.

  The client (`GrayboxHttpClient._admit`) charges and paces every hop and checks scope; this
  wrapper adds the pass's own ceiling and the stop check (§12.1 under the RM-071 client), and
  refuses a POST or a query string unless the job's rules allow one. Redirects are not followed.
  """

  def __init__(self, session_factory, base_url, budget, stopped, writes_allowed,
               ceiling=DETECTION_CEILING, anonymous=False, roe_strict=False):
    self.anonymous = bool(anonymous)  # auth_mode none: the fixed POSTs are answered as absent here, no client call
    self._roe_strict = bool(roe_strict)  # RM-164/RM-279: no POST at all, the fixed read-only ones included
    self._stage1 = None  # (blocked, cut) when the detector's stage 1 ended
    self._session_factory = session_factory
    self._base_url = base_url.rstrip("/")
    self.host = urlsplit(self._base_url).hostname  # for the rules' asset check
    self._budget = budget
    self._stopped = stopped
    self._writes_allowed = bool(writes_allowed)
    self._ceiling = ceiling
    self._session = None
    self.sent = 0
    self.refused = 0  # refused by the client's scope or rules: not sent, not under the ceiling
    self.answered = 0
    self.blocked = False
    self.cut = None  # "stopped" | "budget": a request the detector asked for was not sent

  def __call__(self, path, method="GET", data=None):
    method = str(method).upper()
    if (method not in _METHODS or not isinstance(path, str) or not path.startswith("/")
        or path.startswith("//") or (data is not None and method != "POST")):
      return None
    if method == "POST" and (self.anonymous or self._roe_strict):
      return None
    fixed_post = method == "POST" and (path, data) in rules.READONLY_POSTS  # §11's read-only RPC calls
    if (method == "POST" or "?" in path) and not (self._writes_allowed or fixed_post):
      return None
    if self.cut:
      return None
    if self._stopped():
      self.cut = "stopped"
      return None
    # A read of `remaining`, never a probing consume: that would bump exhausted_count.
    if self.sent >= self._ceiling or (self._budget is not None and self._budget.remaining <= 0):
      self.cut = "budget"
      return None
    if self._session is None:
      self._session = self._session_factory()
    try:
      headers = {"Accept": "application/json"} if path in rules.JSON_PATHS else {}
      if fixed_post:
        headers["Content-Type"] = rules.READONLY_POSTS[(path, data)]
      if path in rules.BACKUPS:
        headers["Range"] = rules.RANGE_HEADER  # the client reads the whole answer; the header asks the server for 64 bytes
      extra = {"headers": headers} if headers else {}
      response = self._session.request(
        method, self._base_url + path, data=data, allow_redirects=False, throttle_retry=False, **extra)
    except RequestBudgetExhausted:
      self.cut = "budget"
      return None
    except TargetThrottled:
      self.blocked, self.cut = True, "budget"
      return None
    except (GrayboxScopeError, RequestRefused):  # scope or the auth_mode none rules: nothing was sent
      self.refused += 1
      return None
    except requests.RequestException:
      self.sent += 1
      return None
    self.sent += 1
    self.answered += 1
    status = getattr(response, "status_code", None)
    if status in BLOCK_STATUSES:
      self.blocked = True
      if status == 429:  # the target asks us to slow down: the pass ends here
        self.cut = "budget"
    return response

  def end_stage_1(self):
    """The detector's stage 1 is over: a block or cut after this point is not the record's to read."""
    self._stage1 = (self.blocked, self.cut)

  def close(self):
    if self._session is not None:
      self._session.close()


def _unknown(reason, markers=(), refused=None):
  evidence = {"markers": list(markers), "reason": reason}
  if refused is not None:
    evidence["refused"] = refused
  return {"product": "unknown", "version": None, "framework": None, "evidence": evidence}


def build_record(result, fetch, reason=None):
  """The worker's record from the detector result, the wrapper's counters and a failure reason.

  A product needs the detector to name one. `custom` needs a finished pass that got answers
  and saw no block; a cut, a block or no answer gives `unknown` with the reason.
  """
  malformed = not isinstance(result, dict)  # a detector that returned no dict: never `custom`
  result = result if isinstance(result, dict) else {}
  raw_markers = result.get("markers")
  raw_markers = raw_markers if isinstance(raw_markers, (list, tuple)) else ()
  markers = [m[:MAX_MARKER_LEN] for m in raw_markers
             if isinstance(m, str) and _PRINTABLE.fullmatch(m)][:MAX_MARKERS]
  refused = fetch.refused if fetch is not None else None
  evidence = {"markers": markers}
  if refused is not None:
    evidence["refused"] = refused
  product = result.get("product")
  if (isinstance(product, str) and _PRODUCT_KEY.fullmatch(product)
      and product not in ("custom", "unknown")):
    version = result.get("version")
    return {"product": product,
            "version": version if isinstance(version, str) and _VERSION.fullmatch(version) else None,
            "framework": None, "evidence": evidence}
  if reason:
    return _unknown(reason, markers, refused)
  if fetch is None:
    return _unknown("error", markers)
  if malformed:
    return _unknown("error", markers, refused)
  # A 403 or 429 on a stage 2 or server stage path is the product's own answer, not a block of the detection.
  blocked, cut = getattr(fetch, "_stage1", None) or (fetch.blocked, fetch.cut)
  if fetch.cut == "stopped":
    return _unknown("stopped", markers, refused)
  if blocked or result.get("blocked") is True:
    return _unknown("blocked", markers, refused)
  if cut:
    return _unknown(cut, markers, refused)
  if not fetch.answered:
    return _unknown("no_response", markers, refused)
  framework = result.get("framework")
  return {"product": "custom", "version": None,
          "framework": framework if framework in rules.FRAMEWORK_HINTS else None, "evidence": evidence}


def job_level_record(records):
  """One job record from the per-worker list (§12.1): agreeing finished records give one;
  `unknown` carries nothing; finished records that differ give `unknown` / `workers_differ`."""
  records = sorted((r for r in records or () if isinstance(r, dict)),
                   key=lambda r: str(r.get("worker", "")))
  if not records:
    return None
  finished = [r for r in records if r.get("product") not in (None, "unknown")]
  if len({(r.get("product"), r.get("version")) for r in finished}) > 1:
    return _unknown("workers_differ")
  chosen = finished[0] if finished else records[0]
  return {key: value for key, value in chosen.items() if key != "worker"}
