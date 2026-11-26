"""Evidence rule (RM-273 Phase 3e; design graybox-unauthenticated-mode.md section 5.3).

Response text enters a stored finding only through here, on every `auth_mode`: a body from a
secret-bearing path (`debug_paths`) is kept as its key names; any other body is masked by the
findings.py scrubber, the credential_redaction rule and PEM blocks, then the caller cuts it to
the stored window. Text is told by decoding, not by content type. A masking error stores no body
(`evidence_masking_failed`). Limit: a secret under an ordinary key in free text is not recognised.
"""

import json
import re
from urllib.parse import urlsplit

from ..credential_redaction import redact_credential_text
from .findings import _CAMEL_BOUNDARY_RE, _SECRET_KEY_RE, scrub_graybox_secrets

MASKING_FAILED = "evidence_masking_failed"
_MAX_KEYS = 50
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|\Z)")
_LINE_KEY_RE = re.compile(r"(?m)^([ \t]*)(?:export\s+)?([A-Za-z_][\w.\-]{0,63})\s*[:=](.*)$")
# A wrapped value line: one alphanumeric run (no `_`, `.`, `-`) with a digit or 20+ characters.
# `DB_PASSWORD=` after `APP_NAME=` is a name; `PASSWORD1234567890=` after `SECRET_KEY=` is not.
_WRAPPED_RE = re.compile(r"(?=[A-Za-z0-9]*\d)[A-Za-z0-9]+|[A-Za-z0-9]{20,}")
_STYLE_SCRIPT_RE = re.compile(r"(?is)<(style|script)\b.*?(?:</\1>|\Z)")
_DEBUG_TOKENS = frozenset({"debug", "env", "environment", "settings", "config", "stack", "trace", "database", "db"})
_ROW_KEY_RE = re.compile(r"(?i)<tr[^>]*>\s*<t[hd][^>]*>\s*([\w.\-]{1,64})\s*</t[hd]>")
# A base64/hex run is a value, not a name: 20+ chars, no separator, mixed letters and digits.
_VALUE_LIKE_RE = re.compile(r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[a-z])(?=[A-Za-z0-9]*[A-Z])[A-Za-z0-9]{20,}$|[0-9a-fA-F]{32,}$")


# Not in the global scrubber: `redact_credentials=False` keeps stored DSNs by owner choice.
_EXTRA_PATTERNS = (
  (re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{8,}"), "<redacted>"),
  (re.compile(r"(?<=://)([^\s:/@]+):[^\s/]*@(?=[^\s@/])"), r"\1:<redacted>@"),
)


def _is_binary(text: str) -> bool:
  sample = text[:2000]
  odd = sum(1 for c in sample
            if c == "�" or (ord(c) < 32 and c not in "\t\n\r") or 0x80 <= ord(c) <= 0x9f)
  return odd * 10 > len(sample) > 0


def _json_keys(node, out):
  if isinstance(node, dict):
    for key, value in node.items():
      out.append(str(key)[:64])
      _json_keys(value, out)
  elif isinstance(node, list):
    for item in node:
      _json_keys(item, out)


def is_secret_path(url, secret_paths) -> bool:
  """True when the response URL path is one of the secret-bearing paths (non-str URL: False).

  `secret_paths` are URL paths (the caller joins the target prefix and drops any query).
  """
  if not isinstance(url, str):
    return False
  path = urlsplit(url).path.lower().rstrip("/")
  return any(path == p.lower().rstrip("/") or path.startswith(p.lower().rstrip("/") + "/")
             for p in secret_paths or () if isinstance(p, str) and p.strip("/"))


def _line_keys(text: str) -> list:
  """`KEY=` / `key:` names, line by line; a line inside a multi-line value is never read as a name."""
  names, quote, backslash, after_empty = [], None, False, False
  for line in text.splitlines():
    if quote:  # inside a quoted value opened on an earlier line
      quote = None if re.search(r'(?<!\\)' + quote, line) else quote  # an escaped quote does not close it
      continue
    if backslash:  # a backslash-continued value
      backslash = line.rstrip().endswith("\\")
      continue
    match = _LINE_KEY_RE.match(line)
    if not match:
      continue
    value = match.group(3).strip()
    if after_empty and not value.strip("=") and _WRAPPED_RE.fullmatch(match.group(2)):
      continue  # after an empty value, a bare base32/64 run with no value of its own is that value wrapped, not a name
    names.append(match.group(2))
    after_empty = not value
    if value[:1] in ("\"", "'") and not re.search(r'(?<!\\)' + value[0], value[1:]):
      quote = value[0]
    elif value.endswith("\\"):
      backslash = True
  return names


def key_names(text: str) -> list:
  """Key names in a body (JSON keys, `KEY=`/`key:` lines, debug-table rows); values are never kept."""
  text = _STYLE_SCRIPT_RE.sub("", _PEM_RE.sub("", text))
  names = []
  try:
    _json_keys(json.loads(text), names)
  except ValueError:
    names = _ROW_KEY_RE.findall(text) + _line_keys(text)
  return [n for n in dict.fromkeys(names) if len(n) <= 40 and not _VALUE_LIKE_RE.match(n)][:_MAX_KEYS]


def is_debug_marker(text: str) -> bool:
  """A kept body names a secret or a debug setting (PT-A02-01 marker); key names only."""
  for name in key_names(text):
    norm = _CAMEL_BOUNDARY_RE.sub("_", name).lower().replace("-", "_").replace(".", "_")
    if (_SECRET_KEY_RE.search(norm) or norm.startswith("aws_")
        or _DEBUG_TOKENS.intersection(norm.split("_"))):
      return True
  return False


def mask_text(text: str, scrub=scrub_graybox_secrets) -> str:
  out = redact_credential_text(scrub(_PEM_RE.sub("****", text)))
  for pattern, repl in _EXTRA_PATTERNS:
    out = pattern.sub(repl, out)
  return out


def mask_body(body: str, urls, secret_paths, window: int, scrub=scrub_graybox_secrets) -> str:
  """The body as it may be stored, before the stored-window cut. Never raises."""
  try:
    if _is_binary(body):
      return f"<binary body, {len(body)} chars, not stored>"
    if any(is_secret_path(u, secret_paths) for u in ([urls] if isinstance(urls, str) else urls or ())):
      names = key_names(body)
      return f"keys_only({len(names)}): " + ", ".join(names) if names else "keys_only(0): body not stored"
    return mask_text(body[:window], scrub)
  except Exception:
    return MASKING_FAILED


def bounded(text, limit: int, scrub=scrub_graybox_secrets) -> str:
  """Response-derived evidence string: masked, then cut. Fails closed."""
  try:
    return mask_text(str(text), scrub)[:limit]
  except Exception:
    return MASKING_FAILED
