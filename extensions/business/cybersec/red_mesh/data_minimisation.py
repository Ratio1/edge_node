"""RM-164 data-minimisation rule at the finding boundary, under `roe_strict`.

A stored finding keeps no target text. Each probe-observed text value (description, evidence, replay steps, error)
becomes a static descriptor (the probe method or scenario id, else the category; never the title) plus the
value's byte size and a SHA-256 prefix; an empty value stores nothing. A title that names a target-derived value
passes it through `title_value` at the probe. Request/response snapshots, captions and snippets are dropped (the graybox worker keeps
their content hash and stores no raw-evidence blob for them).

simplicity: the rule covers the findings, not the raw probe data beside them (banners, record counts);
revisit when a lab run shows target content in a raw-data key.
"""

import hashlib
import re

# Finding fields that may carry probe-observed text (titles withhold theirs at the probe).
_TEXT_FIELDS = ("description", "evidence", "replay_steps", "error")
WITHHELD = "[withheld]"
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}")


def title_value(worker, value, kind="text"):
  """A target-derived value for a finding title. Lax: itself. Under `roe_strict`, by kind: `version` kept when it
  is a bare version token, else `[withheld]`; `key` (a cookie, header or parameter name) as `[key sha256=<8 hex>]`;
  `text` (anything else from the target) `[withheld]`. tests/test_title_minimisation.py enforces the wrap."""
  if not getattr(worker, "roe_strict", False):
    return value
  if kind == "version":
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else WITHHELD
  if kind == "key":
    return f"[key sha256={hashlib.sha256(str(value).encode('utf-8', 'replace')).hexdigest()[:8]}]"
  return WITHHELD
_SNAPSHOT_FIELDS = ("request_snapshot", "response_snapshot", "summary", "caption", "snippet")


def minimise_text(value, descriptor):
  """`descriptor [bytes=N sha256=…]` for a non-empty string, "" for an empty one; a non-string is kept."""
  if not isinstance(value, str):
    return value
  if not value:
    return ""
  raw = value.encode("utf-8", "replace")
  return f"{descriptor} [bytes={len(raw)} sha256={hashlib.sha256(raw).hexdigest()[:16]}]"


def minimise_finding(flat, descriptor=None):
  """Apply the rule, in place, to one serialized finding dict (blackbox or graybox); returns it. `descriptor` is
  the probe method that produced it, when the caller knows it."""
  if not isinstance(flat, dict):
    return flat
  descriptor = descriptor or flat.get("scenario_id") or flat.get("category") or "finding"
  for name in _TEXT_FIELDS:
    value = flat.get(name)
    if isinstance(value, str):
      flat[name] = minimise_text(value, descriptor)
    elif isinstance(value, list):
      flat[name] = [minimise_text(item, descriptor) for item in value if item != ""]
  for key in ("evidence_artifacts", "evidence_items"):
    for artifact in flat.get(key) or []:
      if isinstance(artifact, dict):
        for name in _SNAPSHOT_FIELDS:
          if artifact.get(name):
            artifact[name] = ""
  return flat
