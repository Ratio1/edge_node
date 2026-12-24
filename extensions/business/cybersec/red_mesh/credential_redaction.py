"""
Credential redaction for probe-authored finding text.

Kept dependency-free and separate from `mixins.report` so it can also be applied
at egress boundaries — notably the SIEM event builder — without importing the
worker and report machinery.

Default-credential probes interpolate the plaintext pair straight into the
finding text, `title` above all. The title is what reaches the customer's SIEM,
the PDF cover, the MISP export and the LLM input, so a leak here is a credential
egress event and a rotation event for the customer, not a rendering defect.
"""

import re
import unicodedata

# Control characters and every format character (category Cf: zero-width, soft hyphen, direction marks, tags).
# The prompt builder strips them, so the mask compares text without them. Those above U+FFFF are listed only in
# the look-behind: in the first class they make the search some sixty times slower.
_FORMAT = "".join(
  c for c in map(chr, (*range(0x20000), *range(0xE0000, 0xE0080))) if unicodedata.category(c) == "Cf")
_BMP = r"\x00-\x08\x0b\x0c\x0e-\x1f\x7f" + "".join(c for c in _FORMAT if c <= "\uffff")
BAD_CHARS = re.compile(f"[{_BMP}\U00010000-\U0010FFFF](?<=[{_BMP}{_FORMAT}])")

# One credential pair. The user half runs to the colon; the secret runs to
# whitespace or a closing bracket, and stops at a `.` or `,` only when that
# character ends the sentence. Treating every `.` as a terminator truncated the
# mask mid-password: `admin:P@ssw0rd.1` became `admin:***.1`, publishing the
# tail of the secret.
#
# `(?![\s/])` after the colon is the URL guard: without it the `with` lead
# turned `with https://host:8443/x` into `with https:***`, the same defect
# `mixins/report.py` records as already fixed on `_CRED_RE`. There is
# deliberately *no* port guard here, unlike `_CRED_RE`: the HTTP Basic evidence
# reads `GET … with admin:1234 → HTTP 200` and `("admin", "1234")` is in the
# default list, so a port-shaped secret after a lead must still be masked. The
# cost is that a probe writing `with host:8443` (no path) would be over-masked;
# no emitter does, and the tests pin the URL form.
# An empty secret is still a secret. `("root", "")` is a live MySQL default
# and `("admin", "")` an HTTP Basic one; printing `root:` tells the reader the
# password is blank, which is the whole pair. The probes print it at the end of
# the text or before ` (anonymous)`, so the empty form is accepted only there:
# accepting it anywhere turned every `with <word>: <text>` label into
# `<word>:*** <text>` (found by the closeout e2e). `with https://…` stays
# untouched through `(?![/])`, and `Auth OK for root:` becomes `root:***`.
#
# `(empty)` is how HTTP Basic, MySQL and PostgreSQL print a blank secret. It is
# matched whole and first: the lazy `\S+?` otherwise stopped at the `)`
# terminator and left `admin:***)`, which told the reader the password was blank
# and, once identity is computed over redacted text, forked the finding id
# between a blank and a non-blank acceptance of the same user (RM-103).
_PAIR_TEMPLATE = (
  r"(?P<user>[^\s:]{1,64}):(?![/])%s(?P<secret>\(empty\)|\S+?|(?=\s*(?:$|\()))"
  r"(?=[\s;)\]}]|[.,](?:\s|$)|$)"
)
_PAIR = _PAIR_TEMPLATE % ""
# A pair whose secret is not already the mask. The continuation rule below
# consumes the `:***` of the previous pair as its lead, so if it also accepted
# `***` as a secret it would eat `b:***` and leave `; c:three` with no lead.
_UNMASKED_PAIR = _PAIR_TEMPLATE % r"(?!\*\*\*)"

# Each run of spaces in a lead is matched by one quantifier only: `\s*[:=]?\s*` tried every split of a long
# run, which made the search quadratic on text the scanned target controls.
#
# Anchoring on the credential *phrasing* rather than on a bare `a:b` shape is
# deliberate. The MySQL description reads "MySQL on {host}:{port} accepts
# {user}:{pass}", so a shape-only rule would mask the host and port too and
# destroy the field saying which service was affected.
#
# The phrasings come from the probes themselves: worker/service/common.py :480,
# :755, :945, :1633, :1645 and worker/service/database.py :242-244, :918,
# :937-939, :963-965. A probe that invents new wording leaks until its phrasing
# is added here, which is why the tests pin the exact strings each probe emits.
CREDENTIAL_CONTEXT_RE = re.compile(
  r"(?i)(?P<lead>"
  r"(?:default|accepted|weak|valid)\s+credentials?(?:\s+accepted)?\s*(?:[:=]\s*)?"
  r"|accepted\s+random\s+creds\s+"
  r"|auth(?:\s+response)?\s+ok\s+for\s+"
  # `Auth code 0 for <pair>` — the PostgreSQL trust-auth path at
  # worker/service/database.py:918, which the first version of this table
  # missed while enumerating its siblings at :242, :937 and :963.
  r"|auth\s+code\s+\d+\s+for\s+"
  r"|password\s+auth\s+accepted\s+for\s+"
  r"|\baccepts\s+"
  r"|\bwith\s+"
  r")"
  + _PAIR
)

# A pair listed after an already-masked one: `admin:***, admin:password`. Each
# match of the rule above needs its own lead, so a comma-separated list masked
# only its first entry. The lead here is the mask itself plus a list separator.
# The pair after a masked one needs only the separator (`_NEXT_PAIR_RE`), so a
# list of any length is masked in one pass.
_SEPARATOR = r"(?:\s*[,;]\s*|\s+(?:and|or)\s+)"
_CONTINUATION_RE = re.compile(r"(?i)(?P<lead>:\*\*\*" + _SEPARATOR + ")" + _UNMASKED_PAIR)
_NEXT_PAIR_RE = re.compile(r"(?i)" + _SEPARATOR + _UNMASKED_PAIR)

# Fields on a blackbox finding carrying probe-authored prose, and so capable of
# carrying an interpolated credential. `evidence` was the only one redacted
# before; `title` is the one that actually leaked.
CREDENTIAL_TEXT_FIELDS = ("title", "description", "remediation", "evidence", "error")


def redact_credential_text(value):
  """Mask the secret half of any credential pair introduced by known phrasing."""
  if not isinstance(value, str):
    return value
  text = CREDENTIAL_CONTEXT_RE.sub(r"\g<lead>\g<user>:***", value)
  parts, done = [], 0
  match = _CONTINUATION_RE.search(text)
  while match:
    parts += (text[done:match.start("user")], match["user"], ":***")
    done = match.end()
    match = _NEXT_PAIR_RE.match(text, done) or _CONTINUATION_RE.search(text, done)
  return "".join(parts) + text[done:]


# Report prose written by a model names credentials in more ways than the probes do, and names hosts, times and
# versions the same way. It has its own rule, so that finding text, and the finding identity computed over it,
# stays as it is.
#
# The secret runs to whitespace, so a password may hold or end in punctuation; a full stop, a comma or a closing
# bracket before whitespace stays outside it.
_REPORT_PAIR = (
  r"(?P<user>[^\s:]{1,64}):(?![/])"
  r"(?P<secret>\(empty\)|(?!\*\*\*)[^\w\s]+(?=\s|$)|\S+?|(?=\s*(?:$|\()))"
  r"(?=\s|$|[;)\]}]+[.,]?(?:\s|$)|[.,](?:\s|$))"
)
_REPORT_CONTEXT_RE = re.compile(
  r"(?i)(?P<lead>(?:"
  r"\b(?:credentials?|creds|passwords?|log-?ins?)(?!\w)"
  r"(?:\s+(?:pair|combination|accepted|of|like|such\s+as|for|is|are|was))*(?:\s*[:=]\s*|\s+)"
  r"|auth(?:\s+response)?\s+ok\s+for\s+"
  r"|auth\s+code\s+\d+\s+for\s+"
  r"|password\s+auth\s+accepted\s+for\s+"
  r"|\baccepts\s+"
  r"|(?P<weak>\b(?:with|using(?:\s+the)?)\s+)"
  r")[\"'`“‘(\[*_]*)"
  + _REPORT_PAIR
)
_REPORT_CONTINUATION_RE = re.compile(
  r"(?i)(?P<lead>:\*\*\*[.\"'`]?(?:\s*[,;]\s*|\s+(?:and|or)\s+))" + _REPORT_PAIR
)
_URL_PASSWORD_RE = re.compile(r"(://[^/\s:@]+:)(?!\*\*\*@)[^/\s@]+(?=@)")


def _is_no_password(user, secret, weak):
  """A hash, an address with its port, and after "with" or "using" also a time, a version or a dotted host."""
  if re.fullmatch(r"(?i)sha-?\d+|md5", user):
    return True
  port = re.fullmatch(r"\d{1,5}(?:/\S*)?", secret)
  if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}|localhost", user, re.I):
    return bool(port)
  return bool(weak) and bool(
    re.fullmatch(r"v?\d+(?:\.\d+)+", secret)
    or user.isdigit() and re.fullmatch(r"[\d:.]+Z?", secret)
    or "." in user.strip(".") and port)


def masked_pair(user, secret):
  """`user:***`. A password may end in "!" or "?": the mask takes it and leaves a "!", so the claim check still sees
  two sentences; removal does not cut at a "!", so the two go together."""
  return f"{user}:***" + ("!" if re.search(r"[!?…][\"'”’)\]]*$", secret) else "")


def redact_report_text(value, found=None):
  """Mask the password of any pair report prose introduces as a credential. `found` collects the masked pairs."""

  def mask(match):
    user, secret = match["user"], match["secret"]
    if _is_no_password(user, secret, match.groupdict().get("weak")):
      return match[0]
    if found is not None and secret and secret.rstrip("!") != "***":
      found.add(f"{user}:{secret}")
    return match["lead"] + masked_pair(user, secret)

  text = _REPORT_CONTEXT_RE.sub(mask, _URL_PASSWORD_RE.sub(r"\1***", value))
  while True:
    masked = _REPORT_CONTINUATION_RE.sub(mask, text)
    if masked == text:
      return text
    text = masked


# Keys whose subtree is policy-bound or an identity, never probe prose:
# hashes, ids, enums. The walker below skips them. They are listed for
# clarity rather than safety — a hex hash or `CRITICAL` cannot match a
# phrasing-anchored rule anyway — so a key missing from this list is
# masked, not leaked. That is the point.
IDENTITY_KEYS = frozenset({
  "finding_id", "finding_signature", "dedup_key", "content_hash", "fingerprint",
  "dedupe_fingerprint", "cid", "artifact_cid", "schema", "schema_version",
  "severity", "confidence", "status", "category", "kind",
  "owasp_id", "cwe_id", "cve_id", "cvss_vector", "scenario_id",
  "probe", "probe_name", "_source_probe",
})


def redact_credential_strings(obj, *, allow_keys=IDENTITY_KEYS):
  """Apply `redact_credential_text` to every string in `obj`, in place.

  Deny-by-default over *fields*: dicts, lists and tuples are walked and every
  string leaf goes through the rule unless it sits under a key in
  `allow_keys`. The three field-allowlist scrubbers this backs
  (`_scrub_flat_finding`, `_redact_report`, `build_finding_event`) each
  carry a comment naming a field that leaked because it was not on their
  list — `evidence_items`, `affected_assets`, `vulnerabilities`, `accepted`,
  `web_tests_info`. The next field added leaks by default under an
  allowlist; under this walk it is masked by default.

  Safe to run over whole reports because the rule is phrasing-anchored:
  `host:port`, URLs and timestamps carry no lead and pass through unchanged.
  The cost is the two ambiguous leads: prose of the form `with X:Y` where
  `Y` is not a path (`with nginx:1.25`, `with SHA256:abcd`, `with 10:30:00
  UTC`) is masked to `X:***`. No emitter writes that shape today (audited
  2026-09-21); a probe that needs it should phrase it without `with`.
  Dicts and lists are mutated in place and returned; tuples and strings are
  returned as new values.
  """
  if isinstance(obj, str):
    return redact_credential_text(obj)
  if isinstance(obj, dict):
    for key, value in obj.items():
      if key in allow_keys:
        continue
      obj[key] = redact_credential_strings(value, allow_keys=allow_keys)
    return obj
  if isinstance(obj, list):
    for index, value in enumerate(obj):
      obj[index] = redact_credential_strings(value, allow_keys=allow_keys)
    return obj
  if isinstance(obj, tuple):
    return tuple(redact_credential_strings(value, allow_keys=allow_keys) for value in obj)
  return obj


# Lists of accepted `user:pass` pairs carry no lead phrase, so the walker above passes them through.
# `_redact_report` masks them with this same rule (mixins/report.py, `accepted_credentials`/`accepted`).
ACCEPTED_PAIR_KEYS = ("accepted_credentials", "accepted")


def redact_accepted_pairs(obj):
  """Mask the password of every bare `user:pass` string in an `accepted_credentials` or `accepted` list
  anywhere in `obj`, in place (`root:toor` -> `root:***`). Returns `obj`."""
  if isinstance(obj, dict):
    for key, value in obj.items():
      if key in ACCEPTED_PAIR_KEYS and isinstance(value, list):
        obj[key] = [re.sub(r'^(\S+?):(.+)$', r'\1:***', c) if isinstance(c, str) else c for c in value]
      else:
        redact_accepted_pairs(value)
  elif isinstance(obj, list):
    for value in obj:
      redact_accepted_pairs(value)
  return obj
