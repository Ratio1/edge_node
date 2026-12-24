"""Keep the passwords of a scan job out of model requests and model replies.

Only two sources name a secret: the job's configuration (with its stored secret payload) and the fields
where our credential probes write what a service accepted, each read at its one fixed place
(`PROBE_PAIR_FIELDS`). Those are replaced by exact match. Scanned text never names one, so a target cannot
choose what is blanked elsewhere: what reads as a password in that text (`password=...`,
`user:password@host`, "the password is ...") is blanked in that place only. A pattern never blanks a CVE/CWE id,
or a version number that no password assignment introduces. Nothing here changes stored data: every function returns a copy.

A secret is masked wherever it stands only when it cannot be mistaken for ordinary text (`_distinct`).
A short or common one (`admin`, `1234`, `toor`) is masked only beside its user (`user:value`,
`user / value`) or after a word such as "password", so ports, versions and prose stay readable. A word of
our own lists (what a probe tried, the default weak candidates) needs an explicit login context:
`user:value`, `password: value`, `password is value` or a quoted value. The user of such a context may be
any user of the job that has a secret of the same kind.
All forms of all secrets are searched together, and every occurrence is blanked whole, also where two
overlap. Text on its way into a length-limited prompt field is cut first (`mask_prompt_text`).
Instructions are never rewritten: the callers mask data before it is put into a prompt.

Not covered: a secret that no source names and no pattern shows, and one the model invents or knows.
"""
from __future__ import annotations

import base64
import html
import json
import os
import re
from bisect import bisect_left
from dataclasses import dataclass
from functools import cached_property
from itertools import groupby
from urllib.parse import quote, quote_plus

from .credential_redaction import BAD_CHARS, mask_password_wording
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
_SECRET_KEY_RE = re.compile(r"(?i)(?:^|_)(?:password|passwd|pwd|token|api_key|secret|private_key)$")
# A private key is also learnt by its body lines; shorter ones are too little of it to matter.
_MIN_KEY_LINE_CHARS = 16
# `mask_prompt_text` reads this far past a field's limit, so that what masking shortens is still filled, and then
# drops this much of the end: more than the longest pair a pattern below needs to see whole.
_CUT_SLACK_CHARS = 1024
_CUT_TAIL_CHARS = 256
_PASSWORD_LABELS = ("password", "passwd", "pwd", "passphrase")
_LABEL = rf"(?:{'|'.join(_PASSWORD_LABELS)}|secret|token|api[_ -]?key)"
# Quotes and brackets that may open a value, plain or JSON-escaped.
_OPENING = r"(?:\\?[\"'`“‘„«‹(\[{<*]){0,3}"

# Scanned text that shows a password. Every run of spaces is matched by one quantifier only, so a long
# one cannot make the search quadratic.
_NAMED_PAIR_RE = re.compile(
  r"(?i)\b(?:credentials?|creds|log[- ]?in|logged in|authenticated?)\b(?:\s+(?:pair|of|with|as|using|accepted))?"
  r"\s*(?:[:=]\s*)?[\"'`“‘(*]{0,4}(?P<user>[^\s:\"'`“‘(*/]{1,64}):(?![/\s])(?P<secret>[^\s\"'`”’<>]+)")
_URL_PAIR_RE = re.compile(r"://(?P<user>[^/@\s:\"']{0,64}):(?P<secret>[^/@\s\"']{1,128})@")
# `name=value` is a value. `name: value` is often prose, so there the value must be quoted or distinct.
# A quoted value runs to the same quote, spaces included.
_ASSIGNED_RE = re.compile(
  rf"(?i)(?P<label>{_LABEL})[\"']?\s*(?P<sep>[=:])\s*(?P<quote>[\"'`]?)"
  r"""(?P<secret>(?<=")[^"\r\n]{1,128}(?=")|(?<=')[^'\r\n]{1,128}(?=')|(?<=`)[^`\r\n]{1,128}(?=`)"""
  r"""|[^\s"'`&;,<>]+)""")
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
  signed = any(c.isdigit() for c in value) and any(not c.isalnum() and not c.isspace() for c in value)
  return len(value) >= 20 or mixed and (len(value) >= 8 or len(value) >= 6 and signed)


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


def _trie(forms: list) -> str:
  """A pattern that matches the longest of the sorted `forms` standing at a position."""
  prefix = os.path.commonprefix(forms)
  rest = [form[len(prefix):] for form in forms]
  ends_here = "" in rest
  branches = [_trie(list(group)) for _, group in groupby(filter(None, rest), key=lambda form: form[0])]
  if not branches:
    return re.escape(prefix)
  return f"{re.escape(prefix)}(?:{'|'.join(branches)}){'?' if ends_here else ''}"


class _Forms:
  """Many literal forms, searched in one pass."""

  def __init__(self, forms):
    self.sorted = sorted(forms)
    self.longest = max(map(len, self.sorted))
    self.first = {form[0] for form in self.sorted}
    self.full = re.compile(_trie(self.sorted))
    self.heads = re.compile(f"(?=(?:{_trie(sorted({form[:4] for form in self.sorted}))}))")

  def _begins(self, piece: str) -> bool:
    """Whether one of the forms begins with `piece`."""
    index = bisect_left(self.sorted, piece)
    return index < len(self.sorted) and self.sorted[index].startswith(piece)

  def spans(self, text: str) -> list:
    """Where a form stands, overlapping ones included."""
    spans, position = [], 0
    while match := self.full.search(text, position):
      spans.append(match.span())
      position = match.start() + 1
    return spans

  def cut_spans(self, text: str) -> list:
    """What a length limit left of a form: its beginning, then `...`."""
    cut = text.find("...")
    if cut < 0:
      return []
    starts = [match.start() for match in self.heads.finditer(text)]
    spans, done = [], 0
    while starts and cut >= 0:
      index = bisect_left(starts, max(done, cut - self.longest + 1))
      while index < len(starts) and starts[index] <= cut - 4:
        if self._begins(text[starts[index]:cut]):
          spans.append((starts[index], cut))
          done = cut
          break
        index += 1
      cut = text.find("...", cut + 3)
    return spans

  def whole_prefix(self, text: str) -> str:
    """`text`, which was cut at its end, without what the cut may have left of a form there."""
    end = next((at for at in range(max(0, len(text) - self.longest + 1), len(text))
                if text[at] in self.first and self._begins(text[at:])), len(text))
    for start, stop in sorted(self.spans(text), reverse=True):
      if start < end < stop:  # never cut through a whole occurrence
        end = start
    return text[:end]


def _blank_spans(text: str, spans: list) -> str:
  """Mask the spans; overlapping ones become one mask."""
  merged = []
  for start, stop in sorted(spans):
    if merged and start < merged[-1][1]:
      merged[-1][1] = max(merged[-1][1], stop)
    else:
      merged.append([start, stop])
  parts, done = [], 0
  for start, stop in merged:
    parts += (text[done:start], MASK)
    done = stop
  return "".join(parts) + text[done:]


def _context_rule(listed: bool, forms: set, users: set) -> tuple:
  """A search for any of the forms, and the pattern of the places where they read as a credential."""
  if listed:  # an ordinary word, unless it is plainly given as a credential
    lead = (rf"{_LABEL}(?:\\?[\"'])?(?:\s+(?:is|of))?\s*[:=]\s*|{_LABEL}\s+is\s+"
            rf"|{_LABEL}\s*(?=\\?[\"'`“‘«(])")
  else:
    lead = rf"{_LABEL}(?:\\?[\"'])?(?:\s+(?:is|of))?\s*(?:[:=]\s*)?"
  if users:
    lead += rf"|(?<![\w.-])(?:{'|'.join(map(re.escape, sorted(users, key=lambda u: (-len(u), u))))})(?::| ?/ ?)"
  search = _Forms(forms)
  return search, re.compile(rf"(?P<lead>(?i:{lead}){_OPENING}){_trie(search.sorted)}(?![\w-]|\.\w)")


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
    """(every form, those masked wherever they stand, the rules of those masked only in a credential context).
    A secret holding invisible characters is learnt with and without them."""
    anywhere, contextual = set(), {}
    for user, secret, listed in self.pairs:
      visible = BAD_CHARS.sub("", secret)
      for value in {secret, visible} - {""}:
        if "\n" not in value:  # a whole private key is looked for as written; its lines have encodings
          anywhere |= _encodings(user, value)
        if not listed and _distinct(visible):
          anywhere |= _spellings(value)
        else:
          forms, users = contextual.setdefault(listed, (set(), set()))
          forms |= _spellings(value)
          users |= {user} - {""}
    every = anywhere.union(*(forms for forms, _ in contextual.values()))
    return (
      _Forms(every) if every else None,
      _Forms(anywhere) if anywhere else None,
      [_context_rule(listed, *contextual[listed]) for listed in sorted(contextual)],
    )

  def mask(self, text: str, distinct_only: bool = False) -> str:
    return _on_visible(text, lambda visible: self._replace(visible, distinct_only))

  def _replace(self, text: str, distinct_only: bool) -> str:
    _, anywhere, contextual = self._rules
    if anywhere:
      text = _blank_spans(text, anywhere.spans(text) + anywhere.cut_spans(text))
    for search, pattern in () if distinct_only else contextual:
      if search.full.search(text):
        text = pattern.sub(lambda m: m["lead"] + MASK, text)
    return text

  def whole_prefix(self, text: str) -> str:
    every = self._rules[0]
    return every.whole_prefix(text) if every else text


def _private_key_parts(key: str):
  """The key body as one piece and line by line: a host may repeat any of it without the frame."""
  body = [line.strip() for line in key.splitlines() if ":" not in line and not line.startswith("-----")]
  return (part for part in ("".join(body), *body) if len(part) >= _MIN_KEY_LINE_CHARS)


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
        if name.lower().endswith("private_key"):
          yield from (("", part, False) for part in _private_key_parts(child))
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


def _mask_scan_text(text: str, secrets: KnownSecrets) -> str:
  text = secrets.mask(text)
  # Every pattern needs one of these, and a long text without them is not worth four passes.
  if ":" in text or "=" in text or "AKIA" in text or "ASIA" in text:
    for pattern in (_NAMED_PAIR_RE, _URL_PAIR_RE, _ASSIGNED_RE, *_TOKEN_RES):
      text = pattern.sub(_blank_in_place, text)
  return mask_password_wording(text)


def mask_scan_data(value, secrets: KnownSecrets):
  """A copy of scan data that may be put into a prompt: the known secrets, and in place whatever else
  the text itself shows as a password."""
  return _mask_strings(value, lambda text: _on_visible(text, lambda visible: _mask_scan_text(visible, secrets)))


def _strip_invisible(text: str) -> str:
  return BAD_CHARS.sub("", text)


def mask_prompt_text(text: str, secrets: KnownSecrets, max_chars: int = 0, clean=_strip_invisible) -> str:
  """`mask_scan_data` for one string that the caller then cuts to `max_chars`, without invisible characters.
  `clean` removes them, or also what else the caller strips, piece by piece: it must work one character at a time.
  A long string is cut before it is masked, so the cost follows the limit and not the string; no part of a
  secret is left at that cut. The result of a cut string ends in `...`."""
  window = max_chars + _CUT_SLACK_CHARS + _CUT_TAIL_CHARS
  visible, at = "", 0
  while at < len(text) and (not max_chars or len(visible) <= window):
    step = 4 * window if max_chars else len(text)
    visible += clean(text[at:at + step])
    at += step
  if not max_chars or len(visible) <= window:
    return _mask_scan_text(visible, secrets)
  return _mask_scan_text(secrets.whole_prefix(visible[:window]), secrets)[:-_CUT_TAIL_CHARS] + "..."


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
