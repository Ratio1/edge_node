"""Keep the passwords of a scan job out of model requests and model replies.

Only two sources name a secret: the job's configuration (with its stored secret payload) and the fields
where our credential probes write what a service accepted, each read at its one fixed place
(`PROBE_PAIR_FIELDS`). Those are replaced by exact match. Scanned text never names one, so a target cannot
choose what is blanked elsewhere: what reads as a password in that text (`password=...`,
`user:password@host`) is blanked in that place only, and never when it is a CVE/CWE id, or a version number
that no password assignment introduces. Nothing here changes stored data: every function returns a copy.

A secret is masked wherever it stands only when it cannot be mistaken for ordinary text (`_distinct`).
A short or common one (`admin`, `1234`, `toor`) is masked only beside its user (`user:value`,
`user / value`) or after a word such as "password", so ports, versions and prose stay readable. A word of
our own lists (what a probe tried, the default weak candidates) needs an explicit login context:
`user:value`, `password: value`, `password is value` or a quoted value.
Instructions are never rewritten: the callers mask data before it is put into a prompt.

Not covered: a secret that no source names and no pattern shows, and one the model invents or knows.
"""
from __future__ import annotations

import base64
import html
import json
import re
from dataclasses import dataclass
from functools import cached_property
from urllib.parse import quote, quote_plus

from .credential_redaction import BAD_CHARS
from .graybox.models.target_config import ApiTokenEndpoint

MASK = "***"
_NOT_SECRETS = {"", MASK, "****", "(empty)", "<redacted>"}
# The fields our credential probes write: `service_info[port][probe][field]`. A key of the same name anywhere
# else holds what a target answered and names nothing.
_LOGIN_FIELDS = ("accepted_credentials", "arbitrary_credentials_accepted")
PROBE_PAIR_FIELDS = {
  "_service_info_http_basic_auth": ("accepted",),
  "_service_info_ftp": _LOGIN_FIELDS,
  "_service_info_ssh": _LOGIN_FIELDS,
  "_service_info_telnet": _LOGIN_FIELDS,
  "_service_info_mysql_creds": ("accepted_credentials",),
  "_service_info_postgresql_creds": ("accepted_credentials",),
}
# A target decides how many ports accept a login, so the pairs it can add are bounded. Our probes send short ones.
_MAX_PROBE_PAIRS = 64
_MAX_PROBE_PAIR_CHARS = 128
_DEFAULT_WEAK_CANDIDATES = frozenset(ApiTokenEndpoint().weak_secret_candidates)
_CONFIG_LIST_KEYS = ("weak_candidates", "weak_secret_candidates")
_SECRET_KEY_RE = re.compile(r"(?i)(?:^|_)(?:password|passwd|pwd|token|api_key|secret)$")
_PASSWORD_LABELS = ("password", "passwd", "pwd", "passphrase")
_LABEL = rf"(?:{'|'.join(_PASSWORD_LABELS)}|secret|token|api[_ -]?key)"
# Quotes and brackets that may open a value, plain or JSON-escaped.
_OPENING = r"(?:\\?[\"'`“‘„«‹(\[{<*]){0,3}"

# Scanned text that shows a password. Every run of spaces is matched by one quantifier only, so a long
# one cannot make the search quadratic.
_NAMED_PAIR_RE = re.compile(
  r"(?i)\b(?:credentials?|creds|log[- ]?in|logged in|authenticated?)\b(?:\s+(?:pair|of|with|as|using|accepted))?"
  r"\s*(?:[:=]\s*)?[\"'`“‘(*]{0,4}(?P<user>[^\s:\"'`“‘(*/]{1,64}):(?![/\s])(?P<secret>[^\s\"'`”’<>]{1,128})")
_URL_PAIR_RE = re.compile(r"://(?P<user>[^/@\s:\"']{0,64}):(?P<secret>[^/@\s\"']{1,128})@")
# `name=value` is a value. `name: value` is often prose, so there the value must be quoted or distinct.
_ASSIGNED_RE = re.compile(
  rf"(?i)(?P<label>{_LABEL})[\"']?\s*(?P<sep>[=:])\s*(?P<quote>[\"'`]?)(?P<secret>[^\s\"'`&;,<>]{{1,128}})")
_TOKEN_RES = (
  re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b"),
  re.compile(r"(?i)\bauthorization[\"']?\s*:\s*[\"']?(?:bearer|basic|token)\s+(?P<secret>[A-Za-z0-9._~+/=-]{8,})"),
)
# A finding reference is never a password just because scanned text calls it one, and a version only where a
# password assignment introduces it. The tail of a version takes one letter or digit per step: a repeated run
# inside a repeat backtracks exponentially.
_REFERENCE_RE = re.compile(r"(?i)(?:CVE|CWE)-\d+(?:-\d+)?|GHSA(?:-[0-9a-z]{4}){3}")
_VERSION_RE = re.compile(r"(?i)v?\d+(?:\.\d+)+(?:[-+~]?[a-z0-9])*")


def _distinct(value: str) -> bool:
  mixed = any(c.isalpha() for c in value) and any(not c.isalpha() for c in value)
  return len(value) >= 20 or (len(value) >= 8 and mixed)


def _spellings(value: str) -> set[str]:
  """The value as it stands and as JSON, XML or HTML text writes it."""
  xml = html.escape(value, quote=False)
  return {
    value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1], xml, html.escape(value),
    xml.replace('"', "&quot;").replace("'", "&apos;"),
  }


def _encodings(user: str, secret: str) -> set[str]:
  """URL-encoded and base64 forms. None reads as ordinary text, so they are masked wherever they stand."""
  forms = set()
  for encoded in (quote(secret, safe=""), quote(secret), quote_plus(secret)):
    forms |= {encoded, re.sub(r"%[0-9A-F]{2}", lambda m: m[0].lower(), encoded)}
  raw = secret.encode("utf-8", "replace")
  if len(raw) >= 4:
    forms.add(base64.b64encode(raw).decode("ascii"))
  if user:  # HTTP Basic
    pair = base64.b64encode(f"{user}:{secret}".encode("utf-8", "replace")).decode("ascii")
    forms |= {pair, pair.rstrip("=")}
  # Inside a longer encoded value the characters depend on where the secret starts: one form per
  # alignment, without the characters that also carry a neighbour's bits.
  for offset, start in enumerate((0, 2, 3)):
    part = base64.b64encode(bytes(offset) + raw).decode("ascii")[start:(offset + len(raw)) * 8 // 6]
    if len(part) >= 10:
      forms.add(part)
  return forms - _spellings(secret)


def _mask_cuts(text: str, form: str) -> str:
  """Mask what a length limit left of the form: its beginning, then `...`. Only the text before each `...`
  is compared, so the cost does not grow with the square of the form."""
  head, parts, done = form[:4], [], 0
  cut = text.find("...")
  while cut >= 0:
    start = text.find(head, max(done, cut - len(form) + 1), cut)
    while start >= 0 and not form.startswith(text[start:cut]):
      start = text.find(head, start + 1, cut)
    if start >= 0:
      parts += (text[done:start], MASK)
      done = cut
    cut = text.find("...", cut + 3)
  return "".join(parts) + text[done:]


def _on_visible(text: str, mask) -> str:
  """Run `mask` on the text without invisible characters. Text in which nothing is found stays as it was."""
  visible = BAD_CHARS.sub("", text)
  masked = mask(visible)
  return text if masked == visible else masked


@dataclass(frozen=True, repr=False)
class KnownSecrets:
  """(user, secret, listed) of one job; the user is "" when unknown, `listed` marks a word of our own lists.
  Its repr shows no value."""
  pairs: frozenset = frozenset()

  def __or__(self, other):
    return KnownSecrets(self.pairs | other.pairs) if other else self

  def __bool__(self):
    return bool(self.pairs)

  def __repr__(self):
    return f"KnownSecrets({len(self.pairs)})"

  @cached_property
  def _rules(self) -> tuple:
    """(form, user, masked wherever it stands, listed), longest first so that no secret is cut in two."""
    rules = set()
    for user, secret, listed in self.pairs:
      rules |= {(form, user, not listed and _distinct(secret), listed) for form in _spellings(secret)}
      rules |= {(form, user, True, listed) for form in _encodings(user, secret)}
    return tuple(sorted(rules, key=lambda rule: (-len(rule[0]), rule)))

  def mask(self, text: str, distinct_only: bool = False) -> str:
    return _on_visible(text, lambda visible: self._replace(visible, distinct_only))

  def _replace(self, text: str, distinct_only: bool) -> str:
    for form, user, anywhere, listed in self._rules:
      if anywhere:
        text = text.replace(form, MASK)
        if "..." in text:
          text = _mask_cuts(text, form)
      elif not distinct_only and form in text:
        if listed:  # an ordinary word, unless it is plainly given as a credential
          lead = (rf"{_LABEL}(?:\\?[\"'])?(?:\s+(?:is|of))?\s*[:=]\s*|{_LABEL}\s+is\s+"
                  rf"|{_LABEL}\s*(?=\\?[\"'`“‘«(])")
        else:
          lead = rf"{_LABEL}(?:\\?[\"'])?(?:\s+(?:is|of))?\s*(?:[:=]\s*)?"
        if user:
          lead += rf"|(?<![\w.-]){re.escape(user)}(?::| ?/ ?)"
        text = re.sub(
          rf"(?P<lead>(?i:{lead}){_OPENING}){re.escape(form)}(?![\w-]|\.\w)", lambda m: m["lead"] + MASK, text)
    return text


def _config_pairs(value, key: str = ""):
  if isinstance(value, dict):
    for name, child in value.items():
      name = str(name)
      field = _SECRET_KEY_RE.search(name)
      if name == "target_config_secrets" and isinstance(child, dict):
        yield from (("", v, False) for v in child.values() if isinstance(v, str))
      elif field and isinstance(child, str):
        prefix = name[:field.start()]
        user = value.get(f"{prefix}_username" if prefix else "username")
        yield user if isinstance(user, str) else "", child, False
      else:
        yield from _config_pairs(child, name)
  elif isinstance(value, (list, tuple)):
    for child in value:
      yield from _config_pairs(child, key)
  elif isinstance(value, str) and key in _CONFIG_LIST_KEYS:
    user, colon, secret = value.partition(":")
    if colon and key == "weak_candidates":
      yield user, secret, False
    else:
      yield "", value, key == "weak_secret_candidates" and value in _DEFAULT_WEAK_CANDIDATES


def _probe_pairs(data):
  """(user, secret, listed) from the fields our credential probes write in a scan report."""
  ports = data.get("service_info") if isinstance(data, dict) else None
  for probes in ports.values() if isinstance(ports, dict) else ():
    for probe, result in probes.items() if isinstance(probes, dict) else ():
      for field in PROBE_PAIR_FIELDS.get(probe, ()) if isinstance(result, dict) else ():
        values = result.get(field)
        for value in values if isinstance(values, list) else (values,):
          if isinstance(value, str) and ":" in value and len(value) <= _MAX_PROBE_PAIR_CHARS:
            user, secret = value.split(":", 1)
            # The arbitrary pair is random; an accepted value that reads as a word is one of the probe's own list.
            yield user, secret, field != "arbitrary_credentials_accepted" and not _distinct(secret)


def _known(pairs) -> KnownSecrets:
  return KnownSecrets(frozenset(
    pair for pair in pairs if pair[1] not in _NOT_SECRETS and not pair[1].startswith(MASK)))


def config_secrets(*configs) -> KnownSecrets:
  """The credentials named by the fields of a job configuration or its stored secret payload."""
  return _known(pair for config in configs for pair in _config_pairs(config))


def probe_secrets(*scan_data) -> KnownSecrets:
  """The credentials our probes recorded as accepted. Nothing else in scan data names a secret."""
  pairs = _known(pair for data in scan_data for pair in _probe_pairs(data)).pairs
  # Listed words first: they are few, the random pairs grow with the number of ports.
  return KnownSecrets(frozenset(sorted(pairs, key=lambda p: (not p[2], p))[:_MAX_PROBE_PAIRS]))


def _blank_in_place(match) -> str:
  text = match[0]
  secret = match["secret"].rstrip(".,;:)]}\"'`”’")
  if not secret or secret in _NOT_SECRETS or secret.startswith(MASK) or _REFERENCE_RE.fullmatch(secret):
    return text
  groups = match.groupdict()
  if _VERSION_RE.fullmatch(secret) and (groups.get("label") or "").lower() not in _PASSWORD_LABELS:
    return text
  if groups.get("sep") == ":" and not groups["quote"] and not _distinct(secret):
    return text
  start = match.start("secret") - match.start()
  return text[:start] + MASK + text[start + len(secret):]


def _mask_strings(value, mask):
  if isinstance(value, str):
    return mask(value)
  if isinstance(value, dict):
    return {
      key: MASK if _SECRET_KEY_RE.search(str(key)) and isinstance(child, str) and child not in _NOT_SECRETS
      else _mask_strings(child, mask)
      for key, child in value.items()
    }
  if isinstance(value, (list, tuple)):
    return type(value)(_mask_strings(child, mask) for child in value)
  return value


def mask_secrets(value, secrets: KnownSecrets):
  """A copy of `value` with the known secrets replaced in every string. The mask for model output."""
  return _mask_strings(value, secrets.mask)


def mask_scan_data(value, secrets: KnownSecrets):
  """A copy of scan data that may be put into a prompt: the known secrets, and in place whatever else
  the text itself shows as a password."""
  def mask(text):
    text = secrets.mask(text)
    for pattern in (_NAMED_PAIR_RE, _URL_PAIR_RE, _ASSIGNED_RE, *_TOKEN_RES):
      text = pattern.sub(_blank_in_place, text)
    return text
  return _mask_strings(value, lambda text: _on_visible(text, mask))


def mask_llm_request(payload: dict | None, secrets: KnownSecrets | None) -> dict | None:
  """The last step before a request leaves for the model. `scan_results` is still data here. Messages were
  built from masked data, so only a secret that cannot be ordinary text is looked for in them."""
  if not isinstance(payload, dict):
    return payload
  secrets = secrets or KnownSecrets()
  out = dict(payload)
  if "scan_results" in out:
    out["scan_results"] = mask_scan_data(out["scan_results"], secrets)
  if secrets and isinstance(out.get("messages"), list):
    out["messages"] = [
      {**message, "content": secrets.mask(message["content"], distinct_only=True)}
      if isinstance(message, dict) and isinstance(message.get("content"), str) else message
      for message in out["messages"]
    ]
  return out
