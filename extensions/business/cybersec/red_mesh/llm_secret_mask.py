"""Keep the passwords of a scan job out of model requests and model replies.

Secrets are learnt from structured credential fields and from recognised text patterns, then replaced
by exact match. Nothing here changes stored data: every function returns a copy.

A value is masked wherever it stands only when it cannot be mistaken for ordinary text (`_distinct`).
A short or common one (`admin`, `1234`, `toor`) is masked only beside its user (`user:value`,
`user / value`) or after a word such as "password", so ports, versions and prose stay readable.

Not covered: a secret that no field and no pattern identifies, and one the model invents or knows.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .credential_redaction import _CONTINUATION_RE, ACCEPTED_PAIR_KEYS, CREDENTIAL_CONTEXT_RE

MASK = "***"
_NOT_SECRETS = {"", MASK, "****", "(empty)", "<redacted>"}
_PAIR_LIST_KEYS = ACCEPTED_PAIR_KEYS + ("weak_candidates", "arbitrary_credentials_accepted")
_SECRET_KEY_RE = re.compile(r"(?i)(?:^|_)(?:password|passwd|pwd|token|api_key|secret)$")
_LABEL = r"(?:password|passwd|pwd|passphrase|secret|token|api[_ -]?key)"
_QUOTES = "\"'`“‘"
# Where a string ends in the compact JSON a prompt carries: no pattern may read on into the next field.
_JSON_STRING_END_RE = re.compile(r'(?<!\\)"(?=\s*[,:}\]])')

# A pair called credentials, in any wording of the phrase: "the credentials `u:p` against ...".
_NAMED_PAIR_RE = re.compile(
  r"(?i)\b(?:credentials?|creds|log[- ]?in|logged in|authenticated?)\b(?:\s+(?:pair|of|with|as|using))?"
  r"\s*[:=]?\s*[\"'`“‘(*]*(?P<user>[^\s:\"'`“‘(*/]{1,64}):(?![/\s])(?P<secret>[^\s\"'`”’<>]{1,128})")
_URL_PAIR_RE = re.compile(r"://(?P<user>[^/@\s:\"']{0,64}):(?P<secret>[^/@\s\"']{1,128})@")
# `name=value` is a value. `name: value` is often prose, so there the value must be quoted or distinct.
_ASSIGNED_RE = re.compile(
  rf"(?i){_LABEL}[\"']?\s*(?P<sep>[=:])\s*(?P<quote>[\"'`]?)(?P<secret>[^\s\"'`&;,<>]{{1,128}})")
_TOKEN_RES = (
  re.compile(r"\b(?P<secret>(?:AKIA|ASIA)[0-9A-Z]{16})\b"),
  re.compile(r"(?i)\bauthorization[\"']?\s*:\s*[\"']?(?:bearer|basic|token)\s+(?P<secret>[A-Za-z0-9._~+/=-]{8,})"),
)


def _distinct(value: str) -> bool:
  mixed = any(c.isalpha() for c in value) and any(not c.isalpha() for c in value)
  return len(value) >= 20 or (len(value) >= 8 and mixed)


def _forms(value: str) -> set[str]:
  """The value as it stands and as JSON text writes it, which is how a prompt carries it."""
  return {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}


@dataclass(frozen=True, repr=False)
class KnownSecrets:
  """(user, secret) pairs of one job; the user is "" when unknown. Its repr shows no value."""
  pairs: frozenset = frozenset()

  def __or__(self, other):
    return KnownSecrets(self.pairs | other.pairs) if other else self

  def __bool__(self):
    return bool(self.pairs)

  def __repr__(self):
    return f"KnownSecrets({len(self.pairs)})"

  def mask(self, text: str) -> str:
    # Longest first, so that a secret holding another one is not cut in two.
    for user, secret in sorted(self.pairs, key=lambda p: (-len(p[1]), p)):
      for form in _forms(secret):
        if _distinct(form):
          # `\n` in JSON text ends in a letter, which must not read as part of a longer word.
          text = re.sub(rf"(?:(?<!\w)|(?<=\\[nrt])){re.escape(form)}(?!\w)", lambda m: MASK, text)
          if "..." in text:  # a length limit cut the secret
            for size in range(len(form) - 1, 3, -1):
              text = text.replace(form[:size] + "...", MASK + "...")
          continue
        end = r"(?![\w-]|\.\w)"
        lead = rf"{_LABEL}(?:\\?[\"'])?(?:\s+(?:is|of))?\s*[:=]?\s*(?:\\?[{_QUOTES}])?"
        if user:
          lead += rf"|(?<![\w.-]){re.escape(user)}(?::| ?/ ?)"
        text = re.sub(rf"(?P<lead>(?i:{lead})){re.escape(form)}{end}", lambda m: m["lead"] + MASK, text)
    return text


def _pairs_in_text(text: str):
  for part in _JSON_STRING_END_RE.split(text):
    yield from _pairs_in_prose(part)


def _pairs_in_prose(text: str):
  for pattern in (CREDENTIAL_CONTEXT_RE, _NAMED_PAIR_RE, _URL_PAIR_RE):
    for match in pattern.finditer(text):
      yield match["user"], match["secret"]
  # A list after the first pair ("u:a, v:b") has no phrase of its own: the shared rules find it once
  # the pair before it is masked.
  masked = CREDENTIAL_CONTEXT_RE.sub(r"\g<lead>\g<user>:***", text)
  while True:
    for match in _CONTINUATION_RE.finditer(masked):
      yield match["user"], match["secret"]
    following = _CONTINUATION_RE.sub(r"\g<lead>\g<user>:***", masked)
    if following == masked:
      break
    masked = following
  for match in _ASSIGNED_RE.finditer(text):
    if match["sep"] == "=" or match["quote"] or _distinct(match["secret"].rstrip(".)")):
      yield "", match["secret"]
  for pattern in _TOKEN_RES:
    for match in pattern.finditer(text):
      yield "", match["secret"]


def _pairs_in(value, key: str = ""):
  if isinstance(value, dict):
    for name, child in value.items():
      name = str(name)
      if name == "target_config_secrets" and isinstance(child, dict):
        yield from (("", v) for v in child.values() if isinstance(v, str))
      elif _SECRET_KEY_RE.search(name) and isinstance(child, str):
        prefix = name[:_SECRET_KEY_RE.search(name).start()]
        user = value.get(f"{prefix}_username" if prefix else "username")
        yield user if isinstance(user, str) else "", child
      else:
        yield from _pairs_in(child, name)
  elif isinstance(value, (list, tuple)):
    for child in value:
      yield from _pairs_in(child, key)
  elif isinstance(value, str):
    if key in _PAIR_LIST_KEYS and ":" in value:
      yield tuple(value.split(":", 1))
    yield from _pairs_in_text(value)


def collect_secrets(*sources) -> KnownSecrets:
  """The secrets named by structured fields and recognised patterns anywhere in `sources`."""
  pairs = set()
  for source in sources:
    for user, secret in _pairs_in(source):
      # Also without the stop or bracket that may belong to the sentence.
      for form in (secret, secret.rstrip(".,;:!?)]}\"'`”’")):
        if form not in _NOT_SECRETS and not form.startswith(MASK):
          pairs.add((user, form))
  return KnownSecrets(frozenset(pairs))


def mask_secrets(value, secrets: KnownSecrets):
  """A copy of `value` with the known secrets replaced in every string. Also the mask for model output."""
  if isinstance(value, str):
    return secrets.mask(value)
  if isinstance(value, dict):
    return {
      key: MASK if _SECRET_KEY_RE.search(str(key)) and isinstance(child, str) and child not in _NOT_SECRETS
      else mask_secrets(child, secrets)
      for key, child in value.items()
    }
  if isinstance(value, (list, tuple)):
    return type(value)(mask_secrets(child, secrets) for child in value)
  return value


def mask_llm_request(payload: dict | None, secrets: KnownSecrets | None) -> dict | None:
  """The last step before a request leaves for the model. Secrets recognisable in the request itself are
  masked even when the caller passes none. Only scan data is touched, not settings or the reply schema."""
  if not isinstance(payload, dict):
    return payload
  data = {key: payload[key] for key in ("messages", "scan_results") if key in payload}
  return {**payload, **mask_secrets(data, collect_secrets(data) | secrets)}
