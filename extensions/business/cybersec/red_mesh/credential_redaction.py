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
from bisect import bisect_right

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

# ---------------------------------------------------------------------
# Credentials in model-written report text
# ---------------------------------------------------------------------
# A model words credentials freely, so lead phrases cannot cover it. The text is cut into tokens and each token is
# judged by its neighbours:
#   1. a login pair in one token (`name:secret`, `account/secret`) or around a separator (`admin / secret`);
#   2. the token a password word points at (`password X`, `password is X`, `pwd=X`, `X is the password`);
#   3. a password option of a command line, the password part of a URL and its `token=` or `password=` query values;
#   4. a secret after "secret", "token" or "API key", and the cells under a table column that names a password.
# What is hidden in one place and has the shape of a secret is hidden wherever the report repeats it.
# A pair with no credential word and no known account name is hidden only when its secret has letters, digits and a
# sign (`_strong_secret`): `bob:s3cret` alone cannot be told from a label and stays.
# Only the password becomes `***`. What follows it:
#   - `.` `,` `;` `:` `…` are kept;
#   - a closing bracket, quote or Markdown mark is kept when it closes one that is open, else it is hidden;
#   - `!` and `?` may belong to the password, so they are hidden; where the sentence ends there, a `.` is written.
# Masking is idempotent and linear in the length of the text.
#
# simplicity: word lists, not language understanding. A password that is an ordinary word of `_PLAIN_WORDS`, one with
# no password word, account name or credential wording around it, and one split by spaces outside quotes are not
# recognised. Revisit when a report shows one.

def _words(text):
  return frozenset(text.split())


_ACCOUNTS = _words(
  "admin administrator root guest test tester user postgres sa oracle ftp ftpuser anonymous pi ubuntu tomcat manager "
  "mysql support operator vagrant demo backup webadmin sysadmin superuser dbadmin elastic kibana grafana jenkins "
  "cisco ubnt")

# Ordinary words that follow or precede a password word in normal prose, without diacritics.
_PLAIN_WORDS = _words(
  "a about absent accepted access account accounts across active after again against age aging all allowed allows "
  "also always an and another any anyone applied apply are around as ask assessment at attack attacker attackers "
  "attacks audit auth authentication authenticator based be because been before being best better between blank both "
  "breach brute bypass but by can cannot case change changed changes changing character characters check checked "
  "checks chosen cleartext cloud common complex complexity compromise compromised configuration configure configured "
  "confirmed contains control controls correct could cracked cracking create created credential credentials current "
  "currently data database days default defaults detected dictionary different directly disable disabled disclosed "
  "disclosure do does done during each easily easy either empty enable enabled encrypted encryption enforce enforced "
  "enforcement ensure entered entropy entry even every exists expired expires expiry expiration exposed exposes "
  "exposure factory fail failed fails feature field fields file files finding findings for form found from "
  "function gained gap generator given gives goes good guess guessable guessed guessing had has hash hashed hashes "
  "hashing have having help here high history how however hygiene i identical if immediately impact implement in "
  "including insecure instead interface into is issue issues it its itself just key kind known lack lacking lacks "
  "leak leaked least left length less level like likely limit list listed location lockout log logged login logins "
  "logon long longer low made make manager managers managing match matches may mechanism medium method might minimum "
  "missing mode more most multiple must name near necessary need needed needs neither never new no nobody none nor "
  "not now null obtained observed of off often old on once one only open option or other otherwise our out over "
  "page panel panels part pattern per plain plaintext poor possible practice practices present prevent previous "
  "process prompt prompts properly protect protected protection provide provided publicly quality rate reachable "
  "readable recommendation recovery reject rejected remains remote remove replace report reported request require "
  "required requirement requirements requires reset resets results reusable reuse reused reusing review risk risks "
  "root rotate rotated rotation rule rules safe safely salt salted same scheme screen secret secrets secure securely "
  "security seen sent server service services set sets setting settings share shared sharing short should shown "
  "simple since single so some spray spraying standard still storage store stored stores storing strength string "
  "strong stuffing such support system systems table target team temporary test tested testing than that the their "
  "them then there these they this those through thus time to too tool traffic transit transmitted trivial two "
  "type unable unchanged unclear under unencrypted unique unknown unless unprotected unsafe until up update updated "
  "upon us usage use used user username users uses using valid validation value vault verified verify very via visible "
  "vulnerable was we weak weaker weakness well were when where whether which while who whose why wide will with "
  "within without word work works would yes yet you your true false "
  "acces aceasta acest acestea acum ale al analiza analizat aplicatia au autentificare avea ca care ce cel ceruta "
  "complexitate conturi conturile cont contul contului cu cum da de deoarece din dupa e ei el ele era este eu expirare "
  "fara fi fiecare foarte fost goala hashuri implicita implicite in inca intr intro la le lipsa lipseste mai mult "
  "necesara nu o ori orice pe pentru politica poate prea prin resetare reutilizare reutilizata sa sau schimbare "
  "schimbat schimbata se si simpla slaba slabe slabire stocare stocata stocate sub sunt text clar toate trebuie un "
  "unei unor unui utilizator utilizatori "
  "backend frontend request response read write obligatorie obligatoriu optionala descoperite folosite gasite "
  "identificate precum")

# Matched at the end of a token, so that glued text (`user/password`, `DB_PASSWORD`, `{"x":"password`) still counts.
_PASSWORD_WORD_RE = re.compile(r"(?<![a-z:])(?:password|passwords|passwd|pwd|passphrase|passcode|"
                               r"parola|parole|parolei|parolele|parolelor)$")
# Ends a token after a password key, so that `pwd=X` reads like `password: X`.
_KEY_END_RE = re.compile(
  r"(?i)(?:password|passwd|pwd|passphrase|passcode|parol[aă]|(?<![a-z])(?:pass|secret)(?=[\"'`*_]{0,3}=))"
  r"[\"'`*_]{0,3}[:=]")
_CUE_RE = re.compile(
  r"(?i)credential|\bcreds\b|\blog(?:s|ged|ging)?[- ]?[io]n\b|password|passwd|\bpwd\b|passphrase|parol|account|"
  r"authenticat|autentific|\bsign(?:s|ed|ing)?[- ]?in\b|compromis|bypass|\bcont(?:ul|uri|urile)?\b|date(?:le)? de acces")
# Up to the last `@` before the next URL, so a password may hold `/`, `?` or `#`. A port before a path is none.
# A quote belongs to the password only when more of it follows; elsewhere it closes a string around the URL.
_URL_PASSWORD_RE = re.compile(
  r"(://[^\s/:@\"']*:)(?!\*\*\*@|\d{1,5}[/?#])(?:(?!://|[\"'](?![\w!$%^&*#@-]))\S)+(?=@)")
# A key that holds a secret but is also an ordinary word: its value is hidden only when it looks like a secret.
_KEYED_SECRET_RE = re.compile(
  r"(?i)((?<![a-z])(?:secret|token|api[_ -]?key)[\"'`*_]{0,3}(?:\s*[:=]|\s+(?:is|was|este))\s*[\"'`*(\[]{0,3})"
  r"([^\s\"'`<>,;&()\[\]{}*]{6,}(?<![.:!?]))")
_PASSWORD_COLUMN_RE = re.compile(r"(?i)password|passwd|\bpwd\b|passphrase|parol|secret|token|api[_ -]?key")
# What follows a password that is named before anything says it is one: `X was accepted`, `X a fost acceptata`.
_PROVEN_RE = re.compile(
  r"\s+(?:(?:was|is|a fost)\s+)?(?:accepted|acceptat[aă]?|used|worked|works|guessed|folosit[aă]?|ghicit[aă]?)\b")
# The title row of a Markdown table: the row above the one of dashes.
_TABLE_HEAD_RE = re.compile(r"(?m)^[ \t]*\|[^\n]*(?=\n[ \t]*\|[ \t]*:?-{2,})")
_PERMISSION_RE = re.compile(r"(?i)\bown(?:s|ed|er|ership)?\b|permission|group|belong|chown|chmod|\bmode\b")
_URL_QUERY_SECRET_RE = re.compile(
  r"(?i)([?&;](?:password|passwd|pwd|pass|token|access_token|refresh_token|api_?key|client_secret|secret)=)"
  r"(?!\*\*\*)[^&#\s\"'<>)\]]*[^&#\s\"'<>)\].,;:]")
_BASIC_AUTH_RE = re.compile(r"(?i)(\bauthorization[\"']?\s*:\s*[\"']?(?:basic|bearer)\s+)[\w+/.=-]{8,}")

_OPENERS_OF = {")": "(", "]": "[", "}": "{", ">": "<", '"': '"', "'": "'", "`": "`", "*": "*", "_": "_",
               "”": "“", "’": "‘", "»": "«"}
_LEADING = "\"'“”‘’«„([{<*_`"
_QUOTES = {'"': '"', "'": "'", "`": "`", "“": "”", "‘": "’", "«": "»", "„": "”"}
_USER_RE = re.compile(r"[^\W_][\w.@\\$+-]{0,63}")
_HEX_PARTS_RE = re.compile(r"[\da-fA-F]{0,4}(?::[\da-fA-F]{0,4}){2,}(?:/\d+)?")
_VECTOR_RE = re.compile(r"(?:CVSS:[\d.]+/)?[A-Z]{1,3}:[A-Z](?:/[A-Z]{1,3}:[A-Z])*/?")
_LABELS = _words(
  "port ports tcp udp cve cwe cpe urn capec owasp severity score status cvss mailto tel sha1 sha224 sha256 sha384 "
  "sha512 md5 blake2b line column page section step phase finding id ref see note warning error info type key value "
  "name title version ver host server scope target source date time ratio result evidence file path url uri method "
  "code issue impact risk action fix remediation example summary credential credentials username login password "
  "authorization location origin referer accept allow via upgrade connection pragma expires etag vary date")
_SERVICES = _words("ssh ftp sftp telnet http https smtp smb rdp mysql postgres postgresql redis mongodb vnc snmp dns "
                   "ldap imap pop3 tls ssl")
# Right sides of a pair that name who may do something, not a password.
_GROUPS = _words("wheel staff sudo adm daemon nogroup nobody www-data shadow docker")
_SCOPES = _words("read write")  # `user:read`
_PRODUCTS = _SERVICES | _words("nginx apache openssh openssl php tomcat mariadb memcached elasticsearch node python "
                               "alpine ubuntu debian jenkins grafana kibana elastic oracle")
_SERVICE_PORTS = frozenset((21, 22, 23, 25, 53, 80, 110, 143, 161, 389, 443, 445, 465, 587, 993, 995, 1433, 1521,
                            3000, 3306, 3389, 5000, 5432, 5672, 5900, 6379, 8000, 8080, 8443, 9200, 11211, 27017, 9000, 9090, 9443))
_HOST_RE = re.compile(
  r"(?i)(?:\d{1,3}\.){3}\d{1,3}|localhost|[\w.-]+\.(?:com|net|org|io|local|lan|internal|corp|test|example|invalid|ro|"
  r"eu|de|fr|uk|us|gov|edu|info|dev|app|cloud|py|js|ts|java|php|go|rb|conf|cfg|yml|yaml|json|xml|html|txt|log|sh)")
_HOST_LABEL_RE = re.compile(r"(?i)(?:db|node|host|srv|web|app|gw|vm|mx|ns|dc|server|broker|cache)(?:-[\w-]+|\d[\w-]*)?")
# Names with digits or punctuation that are no password.
_TECHNICAL_RE = re.compile(
  r"(?i)(?:CVE|CWE|CAPEC|GHSA)-[\w-]+|(?:TLS|SSL|SSH|HTTP|SMB|SNMP|IKE|LDAP)[v/-]?\d[\d.]*|SHA-?\d+|MD[45]|"
  r"(?:AES|RSA)-?\d+(?:-\w+)?|OAuth2?|Base64|PBKDF2|WPA[23]?|OWASP\S*|A\d\d(?::\d{4})?|v?\d+\.\d[\w.+~-]*|v\d+|IPv[46]|x(?:86|64)(?:_64)?|"
  r"\d+(?:ms|s|m|h|d|%|x|-bit|-character|-char|-day|-digit)|(?:\d{1,3}\.){3}\d{1,3}(?:[:/]\d+)?|/[\w./-]*|"
  r"https?://\S*|sha\d+:\S+")

_PORT_RE = re.compile(r"(\d{1,5})(?:/\S*)?")
_NUMERIC_USER_RE = re.compile(r"[\d.-]+(?:[Tt]\d\d)?|\d+[smhd]")
_NUMERIC_VALUE_RE = re.compile(r"[\d:.,+-]+[Zz]?|\d+[smhd]")
_VERSION_VALUE_RE = re.compile(r"(?i)v?\d+\.\d[\w.+-]*|latest|alpine")
# A value that is all mask. A query string or the rest of a compact JSON object may follow it.
# Never a password: a value that is a clock time, an IPv6 address.
_CLOCK_RE = re.compile(r"(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:[.,]\d+)?)?[Zz]?(?![\w!@#$%^&*])")
_IPV6_RE = re.compile(r"[\da-fA-F]{0,4}(?::[\da-fA-F]{0,4}){2,}(?:%\w+)?(?![\w!@#$%^&*])")
# `Walnut_9833` beside an account such as `svc_backup` or `john.doe` needs no other sign of a login.
_SHAPED_RE = re.compile(r"[A-Z][a-z]{3,}[_@#+!$%&*]?\d{3,}[!@#$%&*?]*")
_HANDLE_RE = re.compile(r"[a-z]+(?:[._][a-z0-9]+)+")
# What a password is changed from and to.
_CHANGE_WORDS = _words("changed modificat modificata reset rotated schimbat schimbata updated")
# What hidden once is still no password where the report repeats it: a bulletin id, a product version.
_PRODUCT_ID_RE = re.compile(r"(?i)MS\d{2}-\d{3}|(?:[a-z]+[_/-])?v?\d+(?:\.\d+)+(?:[-+~_]?[a-z0-9])*")
_IS_MASK_RE = re.compile(r"\*{3,}(?:&[\w.\[\]-]+=.*|\\*[\"'][,}\]:].*)?")
_ID_RE = re.compile(r"(?i)CVE-\d{4}-\d+|CWE-\d+|CAPEC-\d+|GHSA(?:-\w{4}){3}")
# A quoted text that holds one of these is a quoted sentence, not a password with spaces.
_FACT_RE = re.compile(r"(?i)\b(?:CVE-\d{4}-\d|CWE-\d|GHSA-\w{4})|\b\d{1,4}\.\d{1,4}\.\d|\b[\w-]{1,64}:\d{2,5}\b")
_MARK_CHARS = _LEADING + "”’»)]}>"
_USER_WORDS = _words("user username account login cont contul utilizator utilizatorul")
# What may stand between an account and its password word: `user root has password X`.
_JOINERS = _words("has have had with using and via accepts accepted uses cu si are / & +")
_ARTICLES = _words("a an the o un default")
_AFTER_VALUE = _words("on to for against at and which via over was were is pe la pentru si during")
_PROSE_ENDINGS = ("ed", "ing", "ly", "ment", "tion", "sion", "ies", "ity", "ance", "ence", "ness", "able", "ible",
                  "ful", "less", "ous", "ive")
# Adjective and participle endings, read only after a Romanian password word.
_ROMANIAN_ENDINGS = ("ata", "ate", "ita", "ite", "uta", "iva", "ive", "toare", "bila", "bile", "ica", "ice")
_WEAK_PASSWORDS = _words("password root test manager")  # ordinary words that are also common passwords
# Names of login methods: two of them after "accepted" say how one may log in, not who did with what.
_LOGIN_METHODS = _words("password publickey keyboard-interactive none user username authentication")
# Words that announce `name / secret` when the name is not a known account.
_PAIR_LEADS = _words("account login credentials creds as pair user acces cont contul")
_OPTION_USERS = _words("-u --user --username")
_PASSWORD_TOOLS = _words("sshpass mysql mysqldump mariadb psql mongo mongosh smbclient rdesktop ldapsearch hydra medusa")
# To these `-p` names a port.
_PORT_OPTION_TOOLS = _words("psql smbclient ldapsearch nmap")
# What follows a glued `-p` when it is a port, a list or a range: digits only, so `-p9Harbor42` is not one.
_GLUED_PORTS_RE = re.compile(r"\d+(?:[-,:]\d+)*(?:/(?:tcp|udp))?[.,;:)\]}\"'`”’]*")
# Never a password after `-p`: `-port`, `-protocol`, and a list or range of ports or a port mapping.
_PORT_FLAG_RE = re.compile(r"-p(?:ort|rotocol)\b|\d{1,5}(?:[-,:]\d{1,5})+(?:/(?:tcp|udp))?")


def _plain(word):
  return word.lower().translate(str.maketrans("ăâîșşțţ", "aaisstt"))


def _is_ordinary(word):
  """True for a word of normal prose, also hyphenated or with a slash."""
  parts = [part for part in re.split(r"[-/']", _plain(word)) if part]
  return bool(parts) and all(part in _PLAIN_WORDS for part in parts)


def _looks_secret(word):
  """True for a shape ordinary words do not have: digits with letters, inner capitals or signs, four or more digits."""
  if _TECHNICAL_RE.fullmatch(word):
    return False
  digit = any(c.isdigit() for c in word)
  return bool(digit and (any(c.isalpha() for c in word) or len(word) >= 4)
              or any(c in "!@#$%^&*+=~?|\\" for c in word)
              or any(a.islower() and b.isupper() for a, b in zip(word, word[1:])))


_MASK_RE = re.compile(r"(?<![^\W_])\*\*\*")


# Wrappers before a value. Three stars that no letter or digit follows are a written mask, not Markdown.
_HEAD_RE = re.compile(rf"(?:(?!\*\*\*(?![^\W_]))[{re.escape(_LEADING)}])*")


class _Token:
  __slots__ = ("start", "end", "text", "head", "core", "tail", "open_before")

  def __init__(self, text, start, end, open_before):
    self.start, self.end, self.text = start, end, text[start:end]
    body = self.text[_HEAD_RE.match(self.text).end():]
    self.head = self.text[:len(self.text) - len(body)]
    self.open_before = open_before  # marks open before this token, by opening character
    # Peel what closes the sentence around the token; everything else may be password.
    cut, unused = len(body), {}
    mask = _MASK_RE.search(body)  # a written mask is never read as Markdown
    floor = mask.end() if mask else 0
    while cut > floor:
      char = body[cut - 1]
      opener = _OPENERS_OF.get(char)
      if opener:
        if opener not in unused:  # counted once: the head can be as long as the token
          unused[opener] = open_before.get(opener, 0) + self.head.count(opener)
        left = unused[opener]
        if left > 0:
          unused[opener] = left - 1
          cut -= 1
          continue
      if char not in ".,;:…!?":
        break
      cut -= 1
    self.core, self.tail = body[:cut], body[cut:]

  @property
  def word(self):
    return _plain(self.core)

  @property
  def masked(self):
    if not self.core:
      return "***" in self.text
    return bool(_IS_MASK_RE.fullmatch(self.core))

  @property
  def stops(self):
    """True when a sentence or clause mark follows the core."""
    return any(c in ".;!?…" for c in self.tail)


def _tokenise(text):
  tokens, open_marks = [], {}
  for chunk in re.finditer(r"\S+", text):
    start = chunk.start()
    ends = [chunk.start() + key.end() for key in _KEY_END_RE.finditer(chunk[0])]
    for end in (*ends, chunk.end()):
      if end <= start:
        continue
      token = _Token(text, start, end, open_marks)
      tokens.append(token)
      changed = {}
      for char in token.text:
        opener = _OPENERS_OF.get(char)
        if opener and opener == char:  # a symmetric mark opens or closes; inside a word it is neither
          continue
        if opener:
          changed[opener] = changed.get(opener, open_marks.get(opener, 0)) - 1
        elif char in "([{<“‘«":
          changed[char] = changed.get(char, open_marks.get(char, 0)) + 1
      for mark in "\"'`*_":
        edges = (len(token.head) - len(token.head.replace(mark, ""))) - token.tail.count(mark)
        if edges:
          changed[mark] = max(0, open_marks.get(mark, 0) + edges)
      if changed:
        open_marks = {**open_marks, **{k: max(0, v) for k, v in changed.items()}}
      start = end
  return tokens


def _settled(value):
  """True when nothing is left to hide: the value is the mask, or a known account with a masked password."""
  if _IS_MASK_RE.fullmatch(value):
    return True
  left, sep, right = value.rpartition(":") if ":" in value else value.rpartition("/")
  return bool(sep) and left.strip(_MARK_CHARS).lower() in _ACCOUNTS and bool(_IS_MASK_RE.fullmatch(right.lstrip(_MARK_CHARS.replace("*", ""))))


def _prose_like(value):
  """True for a value that reads as a word of a sentence, or as a fact that must stay."""
  return (_is_ordinary(value) or value.lower().endswith(_PROSE_ENDINGS) or bool(_TECHNICAL_RE.fullmatch(value))
          or bool(_HEX_PARTS_RE.fullmatch(value) or _ID_RE.fullmatch(value)) or ":" in value)


def _strong_secret(value):
  """Letters, digits and a sign: the only shape hidden in a pair that has neither a known account nor a clue."""
  return (any(c.isalpha() for c in value) and any(c.isdigit() for c in value)
          and any(c in "!$%&*?|" for c in value) and not any(c in "\"'=:<>/{}[]" for c in value))


def _not_a_pair(user, secret):
  """True for a time, MAC, hash, labelled value, header, host:port or product version."""
  name = user.lower()
  if len(user) < 2 or secret.startswith(("//", ":")) or name in _LABELS or name.startswith(("x-", "content-")):
    return True
  if _ID_RE.fullmatch(secret) or _NUMERIC_USER_RE.fullmatch(user) and _NUMERIC_VALUE_RE.fullmatch(secret):
    return True
  port = _PORT_RE.fullmatch(secret)
  if port and int(port[1]) <= 65535:
    common = int(port[1]) in _SERVICE_PORTS
    if _HOST_RE.fullmatch(user) or common and (name in _PRODUCTS or _HOST_LABEL_RE.fullmatch(user)):
      return True
  if name in _PRODUCTS and _VERSION_VALUE_RE.fullmatch(secret):
    return True
  if secret.lower() in _GROUPS | _SCOPES:
    return True
  if name in _ACCOUNTS:
    return False
  if port and int(port[1]) in _SERVICE_PORTS or re.fullmatch(r"(?:19|20)\d\d", secret):  # a port, a year
    return True
  return _is_ordinary(secret) or secret.lower() in _SERVICES or bool(_TECHNICAL_RE.fullmatch(secret))


def _is_key(token):
  """True for `pwd=` and the like, which names a value and is none."""
  return token.text.endswith(("=", ":")) and bool(_KEY_END_RE.search(token.text))


class _Masker:
  def sentence(self, i):
    """The text of the sentence around token `i`, at most 24 tokens to either side."""
    first = last = i
    while first > max(0, i - 24) and not self.tokens[first - 1].stops:
      first -= 1
    while last < min(len(self.tokens) - 1, i + 24) and not self.tokens[last].stops:
      last += 1
    return self.text[self.tokens[first].start:self.tokens[last].end]

  def introduced(self, i):
    """True when the wording before token `i` hands over an account: `using X`, `the account X`, `succeeded: X`."""
    j = i - 1
    while j >= 0 and self.word(j) in _ARTICLES:
      j -= 1
    return j >= 0 and (self.word(j) in _PAIR_LEADS | _USER_WORDS | {"using", "with", "via", "in", "into", "cu"}
                       or self.tokens[j].text.endswith(":"))

  def __init__(self, text, about_access):
    self.text = text
    self.tokens = _tokenise(text)
    self.cue = about_access or bool(_CUE_RE.search(text))
    self.cuts = {}  # start -> (end, replacement)
    # Found once: a search from each password word to the end of its line would be quadratic.
    self.titles = [m.span() for m in _TABLE_HEAD_RE.finditer(text)]
    self.hidden = set()  # tokens already replaced
    self.option_cuts = set()  # where `-p` hands over a value: a password of any shape

  def token(self, i):
    return self.tokens[i] if 0 <= i < len(self.tokens) else None

  def word(self, i):
    token = self.token(i)
    return token.word if token else ""

  def done(self, i):
    return i in self.hidden or self.tokens[i].masked

  def hide(self, i, offset=0):
    """Replace the core of token `i` from `offset` on."""
    token = self.tokens[i]
    if self.done(i) or _settled(token.core[offset:]) or _ID_RE.fullmatch(token.core[offset:]) or _is_key(token):
      return
    # a clock time is the whole value: `12:30:Vex9q` only opens like one
    if _CLOCK_RE.fullmatch(token.core.rstrip(_MARK_CHARS + ".,;:…")) or _IPV6_RE.match(token.text.lstrip(_LEADING)):
      return
    start = token.start + len(token.head)
    core, tail = token.core, token.tail
    if not core:  # a password of punctuation only
      core, tail = token.text[len(token.head):], ""
      if not core:
        return
    end = start + len(core)
    signs = tail[:len(tail) - len(tail.lstrip("!?"))]
    mark = "***"
    if signs:
      end += len(signs)
      after = self.token(i + 1)
      line_end = after is None or "\n" in self.text[token.end:after.start]
      if (line_end or after.core[:1].isupper()) and not tail[len(signs):].startswith("."):
        mark = "***."
    self.cuts[start + offset] = (end, mark)
    self.hidden.add(i)

  def quoted_end(self, i):
    """Where the quote opening token `i` closes, within 80 characters on the same line; None when there is none."""
    token = self.tokens[i]
    if not token.head or token.head[-1] not in _QUOTES:
      return None
    start = token.start + len(token.head)
    mark = _QUOTES[token.head[-1]]
    at = self.text.find(mark, start + 1, start + 80)
    while at >= 0 and at + 1 < len(self.text) and self.text[at + 1].isalnum():
      at = self.text.find(mark, at + 1, start + 80)
    return None if at < 0 or "\n" in self.text[start:at] else at

  def hide_quoted(self, i):
    """Hide a quoted value up to its closing mark, spaces included. False when it opens no quote."""
    at = self.quoted_end(i)
    if at is None or self.done(i):
      return False
    start = self.tokens[i].start + len(self.tokens[i].head)
    self.cuts[start] = (at, "***")
    j = i
    while j < len(self.tokens) and self.tokens[j].start < at:
      self.hidden.add(j)
      j += 1
    return True

  # -- login pairs ----------------------------------------------------

  def pairs(self):
    for i, token in enumerate(self.tokens):
      if token.masked or _VECTOR_RE.fullmatch(token.core) or _HEX_PARTS_RE.fullmatch(token.core):
        continue
      if ":" in token.core:
        self.colon_pair(i)
      elif "/" in token.core:
        self.slash_pair(i)
      elif token.word in ("credentials", "creds"):
        self.credential_value(i)
      self.sign_pair(i)
      self.separated_pair(i)

  def accepted_pair(self, i, name, secret):
    """`the host accepted name / secret`: what was accepted reads as a login, not as `GET / POST` or `TLS 1.2`."""
    j = i - 1
    while j >= 0 and self.word(j) in _ARTICLES:
      j -= 1
    other = _PRODUCTS | _GROUPS
    return (j >= 0 and self.word(j) in ("accepted", "accepts") and bool(_USER_RE.fullmatch(name))
            and not name.isdigit() and name.lower() not in other and secret.lower() not in other
            and not (name.isupper() and secret.isupper()) and not _prose_like(secret) and not secret.isdigit()
            and not (_PRODUCT_ID_RE.fullmatch(secret) or _TECHNICAL_RE.fullmatch(secret)))

  def sign_pair(self, i):
    """`root:!?!`: a password of signs only, which reads as the punctuation after the name."""
    token = self.tokens[i]
    signs = token.tail[1:].rstrip(".,")
    if token.tail.startswith(":") and len(signs) >= 2 and token.core.lower() in _ACCOUNTS:
      start = token.start + len(token.head) + len(token.core) + 1
      self.cuts[start] = (start + len(signs), "***")
      self.hidden.add(i)

  def colon_pair(self, i):
    """`name:secret`. The secret runs to the end of the token, further colons included."""
    token = self.tokens[i]
    left, _, secret = token.core.partition(":")
    glued = left.startswith("-u") and len(left) > 2  # `-uroot:toor`
    user = left[2:] if glued else left.strip("*_`")
    bare = secret.lstrip(_LEADING)
    # The mask itself starts with a wrapper character, so it is looked for before those are peeled off.
    if not (_USER_RE.fullmatch(user) and bare) or _IS_MASK_RE.fullmatch(secret.lstrip("\"'`([{<_")):
      return
    option = (glued or self.word(i - 1) in _OPTION_USERS) and not (user.isdigit() and bare.isdigit())
    if not option:
      if not (self.cue or self.accepted_pair(i, user, bare.rstrip(_MARK_CHARS + ".,;")) or user.lower() in _ACCOUNTS or _strong_secret(bare.rstrip(_MARK_CHARS))
              or _HANDLE_RE.fullmatch(user) and _SHAPED_RE.fullmatch(bare.rstrip(_MARK_CHARS))):
        return
      value = bare.rstrip(_MARK_CHARS + ".,;")
      if secret != "(empty" and _not_a_pair(user, bare.rstrip("*_`") or bare):
        return
      if value.lower() in ("root", "admin", "users") and _PERMISSION_RE.search(self.sentence(i)):
        return
    # `token.core` may have lost the `)` of `(empty)`.
    if token.text[len(token.head):].startswith(f"{left}:(empty)"):
      start = token.start + len(token.head) + len(left) + 1
      self.cuts[start] = (start + len("(empty)"), "***")
      self.hidden.add(i)
      return
    self.hide(i, len(left) + 1 + len(secret) - len(bare))

  def slash_pair(self, i):
    left, _, secret = self.tokens[i].core.partition("/")
    user = left.strip(_MARK_CHARS)
    bare = secret.lstrip(_LEADING)
    if not (self.cue and _USER_RE.fullmatch(user) and bare) or "/" in bare or any(c in "<>" for c in self.tokens[i].core):
      return
    value = bare.rstrip(_MARK_CHARS)
    if self.word(i + 1) in ("access", "privileges", "rights", "accounts", "account", "level", "users", "roles"):
      return
    if value.lower() in _GROUPS:  # `root/shadow`
      return
    if _plain(value) in ("login", "panel", "console", "page", "index", "dashboard", "users", "config", "api", "group"):
      return
    if user.lower() not in _ACCOUNTS:
      if user.lower() in _PRODUCTS:  # `SSH/Telnet`
        return
      if user.isupper() and value.isupper() or _NUMERIC_USER_RE.fullmatch(user):  # `TCP/UDP`, a date, a network
        return
      led = self.led(i)
      same = user.lower() == value.lower() and not _is_ordinary(value)
      secretive = _looks_secret(value) and any(c.islower() for c in value) and (led or self.near_login(i))
      if not (secretive or led and (same or not _prose_like(value))):
        return
    self.hide(i, len(left) + 1 + len(secret) - len(bare))

  def led(self, i):
    """True when a word that announces a login stands before token `i`."""
    j = i - 1
    while j >= 0 and self.word(j) in _ARTICLES | {"with", "using", ":", "-"}:
      j -= 1
    return self.word(j).rstrip(":") in _PAIR_LEADS

  def near_login(self, i):
    words = (self.word(i - back).rstrip(":") for back in range(1, 7))
    return any(w in _PAIR_LEADS or w in ("log", "logged", "logs", "sign", "signed") for w in words)

  def separated_pair(self, i):
    """`admin / X` after a login word, or `admin and X` among credentials."""
    token, separator = self.tokens[i], self.token(i + 1)
    name = token.core.strip(_MARK_CHARS).lower()
    if not separator:
      return
    lead = {self.word(i - back) for back in range(1, 7)}
    glued = token.tail == "," and name in _ACCOUNTS
    j = i + 1 if glued else i + 2
    value = self.token(j)
    if not value or not value.core or token.stops:
      return
    secret = value.core.strip(_MARK_CHARS) or value.core
    if separator.text == ":":  # `Credentials: admin : X`
      if self.cue and name in _ACCOUNTS and _looks_secret(secret) and not secret.isdigit():
        self.hide(j)
      return
    if separator.text.strip("*_`") == "/":
      if (name in _LOGIN_METHODS and secret.lower() in _LOGIN_METHODS
          and lead & {"accepted", "accepts"}):
        return
      if name in _ACCOUNTS:
        wanted = not (_is_ordinary(secret) and secret.lower() not in _ACCOUNTS)
      elif self.cue and _USER_RE.fullmatch(name):
        led = self.led(i) or bool(lead & {"as", "credentials", "creds", "login", "acces"})
        wanted = (led and (name == secret.lower() and not _is_ordinary(secret) or not _prose_like(secret))
                  or _looks_secret(secret) and any(c.islower() for c in secret) and self.near_login(i))
      else:
        wanted = False
      wanted = wanted or bool(
        _USER_RE.fullmatch(name) and not _is_ordinary(name) and name not in _PRODUCTS | _GROUPS
        and not (_prose_like(secret) or secret.lower() in _PRODUCTS | _GROUPS | _ACCOUNTS or secret.isdigit())
        and (self.introduced(i) or _looks_secret(secret) or any(c.isdigit() or c == "_" for c in name))
        and (_SHAPED_RE.fullmatch(secret) and _HANDLE_RE.fullmatch(name) or _CUE_RE.search(self.sentence(i))))
      wanted = wanted or self.accepted_pair(i, token.core.strip(_MARK_CHARS), secret.rstrip(".,;"))
      if secret.lower() in _GROUPS or name not in _ACCOUNTS and secret.lower() in _PRODUCTS | {"password", "parola"}:
        wanted = False
      if wanted and not _TECHNICAL_RE.fullmatch(secret):
        self.hide(j)
      return
    if name not in _ACCOUNTS or not _looks_secret(secret):
      return
    listed = glued or separator.word in ("and", "si", "|", "&", "+", ",")
    if (listed and lead & {"credential", "credentials", "creds", "acces", "login", "pair"}
        or separator.word in ("with", "cu") and lead & {"as", "login", "account", "contul", "user", "utilizatorul"}):
      self.hide(j)

  def credential_value(self, i):
    """`the credentials X against the service`."""
    value, after = self.token(i + 1), self.word(i + 2)
    led = {self.word(i - back) for back in range(1, 4)} & {"using", "with", "used", "tried", "submitted"}
    if led and value and after == "against" and value.core and not value.tail and "/" not in value.core:
      if not _prose_like(value.core) and value.word not in _PRODUCTS and not _HOST_LABEL_RE.fullmatch(value.core):
        self.hide(i + 1)

  # -- password words -------------------------------------------------

  def password_words(self):
    for i, token in enumerate(self.tokens):
      name = token.word.rstrip(":=\"'`*_")
      if i in self.hidden:  # `admin:password` names a value, not a password word
        continue
      if token.text.startswith("-p") and self.option(i):
        continue
      key = token.text.endswith(("=", ":"))
      found = _PASSWORD_WORD_RE.search(name.lstrip("-"))
      # A path, a URL or a markup attribute that ends in a password word names no value.
      if found and (name.startswith("/") or "://" in name or any(c in "=<>$" for c in name)):
        found = None
      if not (found or name == "--pass" or key and name in ("pass", "secret")):
        continue
      self.value_after(i)
      self.value_before(i)

  def option(self, i):
    """`-p X` and `-pX` beside a user option or a tool that takes a password. True when token `i` was one."""
    text = self.tokens[i].text
    around = self.tokens[max(0, i - 8):i] + self.tokens[i + 1:i + 9]
    user = any(t.text.startswith("-u") and len(t.text) > 2
               or t.text in _OPTION_USERS and k + 1 < len(around) and not around[k + 1].text.startswith("-")
               for k, t in enumerate(around))
    names = {t.word.strip(_MARK_CHARS) for t in around}
    tool = bool(names & _PASSWORD_TOOLS)
    if text == "-p":
      value = self.token(i + 1)
      port = value and (_PORT_FLAG_RE.fullmatch(value.core) or value.core.isdecimal() and len(value.core) <= 5
                        and (int(value.core) in _SERVICE_PORTS or names & _PORT_OPTION_TOOLS and not names & (_PASSWORD_TOOLS - _PORT_OPTION_TOOLS)))
      if value and (user or tool) and not port and not value.core.startswith("-"):
        self.option_cuts.add(value.start + len(value.head))
        if not self.hide_quoted(i + 1):
          self.hide(i + 1)
      return True
    if (text.startswith("-p") and tool and not text.startswith("-p-") and not _PORT_FLAG_RE.match(text)
        and not _GLUED_PORTS_RE.fullmatch(text[2:])):
      self.option_cuts.add(self.tokens[i].start + 2)
      self.hide(i, 2 - len(self.tokens[i].head))
      return True
    return False

  def named(self, i):
    """True for a password word that an account name or a user word introduces."""
    j = i - 1
    while j >= 0 and self.word(j) in _ARTICLES:
      j -= 1
    if j < 0 or not (self.word(j) in _JOINERS or "," in self.tokens[j].tail):
      return False
    words = (self.word(k).strip(_MARK_CHARS + ":") for k in range(max(0, j - 5), j + 1))
    return any(w in _USER_WORDS or w in _ACCOUNTS for w in words)

  def ends_clause(self, j):
    return bool(self.tokens[j].tail) or not self.token(j + 1) or self.word(j + 1) in _AFTER_VALUE

  def value_after(self, i):
    word = self.tokens[i]
    at = bisect_right(self.titles, (word.start, len(self.text)))
    if at and word.start < self.titles[at - 1][1]:  # a column title; `_mask_tables` reads its cells
      return
    option = word.text.startswith("--")
    strong = option or word.text.rstrip("\"'`*_)]").endswith((":", "="))
    if word.stops and not strong:
      return
    led = bool({self.word(i - 1), self.word(i - 2)} & {"with", "using", "cu", "via"})
    linked = article = False
    romanian = word.word.lstrip("-").startswith("parol")
    j, limit = i + 1, i + 8
    while j < limit and self.token(j):
      token = self.tokens[j]
      here = token.word
      if self.tokens[j - 1].text.endswith("|") and "\n" in self.text[self.tokens[j - 1].end:token.start]:
        return
      if token.text.strip("*_`\"'") == "" and not token.masked:  # the mark that closes `**Password:**`
        j += 1
        continue
      if token.text in (":", "=", "->", "=>", "→", "-", "–", "—", "|"):
        strong = True
      elif not token.head and here in ("is", "was", "are", "were", "este", "e", "era", "sunt", "remains", "equals",
                                       "being", "to", "as", "set", "changed", "reads", "turned"):
        linked = True
      elif not token.head and here in _CHANGE_WORDS and self.word(j + 1) in ("from", "din"):
        pass  # `a fost schimbata din X`
      elif not token.head and here in ("from", "din") and self.word(j - 1) in _CHANGE_WORDS:
        self.hide_change(j + 1)
        return
      elif not token.head and (linked and here in ("be", "been", "found", "confirmed", "observed", "known", "la", "out")):
        pass
      elif not token.head and here == "fost":  # `parola a fost setată la X`
        linked, article = True, False
      elif not token.head and here in ("such", "like", "including", "namely", "precum"):  # `passwords such as X`
        linked = True
      elif not token.head and here in ("which", "that", "implicita", "implicit", "currently", "still", "also", "now", "just", "simply", "literally", "inca",
                                       "setata", "value", "string", "word"):
        pass
      elif not token.head and here in ("a", "an", "the", "o", "un"):
        article = True
      elif (not token.head and token.tail.startswith(":") and not token.tail[1:].strip("*_`\"'")
            and _is_ordinary(token.core)):  # `parola implicită: X`
        strong = True
        j += 1
        continue
      elif not (strong or linked) and here in ("for", "of", "on", "pentru", "al", "a", "lui", "contului", "contul", "de"):
        owner, value = self.skip_owner(j), self.token(j + 1)
        if here == "of" and self.word(i - 1) in ("default", "factory") and value and (  # `the default password of X`
            _SHAPED_RE.fullmatch(value.core)
            or owner is None and _looks_secret(value.core) and not _HOST_LABEL_RE.fullmatch(value.core)):
          owner = j + 1
        if owner is None:
          return
        j, linked = owner, True
        continue
      elif (not (strong or linked) and romanian and token.core.isalpha() and token.core.islower()
            and (owner := self.skip_owner(j)) is not None):
        j, linked = owner, True  # `parola administratorului este X`
        continue
      else:
        break
      if token.stops:
        return
      j += 1
    token = self.token(j)
    # `username/password: X / Y` names the user first: the password is what follows the slash.
    if "/" in word.core and self.token(j + 1) and self.tokens[j + 1].text == "/":
      j += 2
      token = self.token(j)
    if not token or j >= limit + 2 or self.done(j):
      return
    quoted = bool(token.head) and token.head[-1] in _QUOTES or token.head.startswith(("*", "_"))
    core = token.core
    if not core:
      if (strong or linked) and token.text.strip(_LEADING + ")]}>.,;:") and token.text not in ("***",):
        self.hide(j)
      return
    if _settled(core) or '":' in core or _PASSWORD_WORD_RE.search(token.word) and not (strong or linked or led):
      return
    secretive = _looks_secret(core)
    end = self.quoted_end(j)
    phrase = self.text[token.start + len(token.head):end] if end else core
    if " " in phrase and _FACT_RE.search(phrase):
      end, quoted, phrase = None, False, core
    ordinary = all(_is_ordinary(part) or bool(_TECHNICAL_RE.fullmatch(part)) for part in phrase.split())
    # A Romanian word with diacritics or an adjective ending, and no sign of a secret, is prose.
    ordinary = ordinary or not secretive and not quoted and (
      any(c in "ăâîșşțţ" for c in core.lower()) or romanian and core.lower().endswith(_ROMANIAN_ENDINGS))
    if strong:
      wanted = secretive or not ordinary and not article
    elif linked:
      wanted = secretive or not ordinary and not article and (quoted or not core.lower().endswith(_PROSE_ENDINGS))
    else:
      wanted = secretive or not ordinary and (quoted or led or core[0].isupper()) or token.tail.startswith("!")
      wanted = wanted or not ordinary and not _prose_like(core) and bool(
        _PROVEN_RE.match(self.text, token.end))
    named = self.named(i)
    if (quoted and not ordinary or named and not _prose_like(core) and self.ends_clause(j)
        or (named or strong or linked) and core.lower() in _WEAK_PASSWORDS
        and (not self.token(j + 1) or token.tail.startswith((".", ";")))):
      wanted = True
    if not wanted:
      return
    if end is None or not self.hide_quoted(j):
      query = re.search(r"&(?=[\w.\[\]-]+=)", core) if word.text.endswith("=") else None
      if query:  # only a further `name=` ends the value; a lone `&` is part of the password
        self.cuts[token.start + len(token.head)] = (token.start + len(token.head) + query.start(), "***")
        self.hidden.add(j)
      else:
        self.hide(j)
    self.hide_listed(j)

  def hide_change(self, k):
    """`changed from X to Y`: both are passwords."""
    while self.word(k) in _ARTICLES:
      k += 1
    for k in (k, k + 2):
      token = self.token(k)
      if not token or not token.core:
        return
      if _looks_secret(token.core) or not _prose_like(token.core):
        self.hide(k)
      if token.stops or self.word(k + 1) not in ("to", "in", "la", "cu"):
        return

  def skip_owner(self, j):
    """Pass `for <account>` after a password word: the index of what links to the value, or of a value that follows
    the account name directly. None when the sentence ends first."""
    for k in range(j + 1, j + 7):
      token = self.token(k)
      if not token or self.tokens[k - 1].stops:
        return None
      if token.text in (":", "=", "->", "→", "-", "–") or token.word in ("is", "was", "este", "e", "era", "remains"):
        return k
      if token.text.endswith((":", "=")) and not token.stops:
        return k + 1
      if (self.word(k - 1) in _ACCOUNTS or self.word(k - 2) in ("user", "account", "contul", "utilizatorul")) \
          and _looks_secret(token.core):
        return k
    return None

  def hide_listed(self, j):
    """Further passwords of a list: `passwords A1, B2 and C3`."""
    for _ in range(8):
      if self.tokens[j].stops:
        return
      j += 1
      if self.word(j) in ("and", "or", "si", "sau", "&"):
        j += 1
      token = self.token(j)
      if not token or not _looks_secret(token.core) or ":" in token.core or self.done(j):
        return
      self.hide(j)

  def value_before(self, i):
    """`X is the password`, `with X as password`."""
    j = i - 1
    while j >= 0 and i - j < 5 and self.word(j) in (
        "the", "a", "an", "its", "their", "his", "her", "default", "current", "admin", "root", "actual", "o", "un"):
      j -= 1
    if j < 1 or self.word(j) not in ("is", "as", "was", "este", "e", "era", "drept", "ca", "=", "being"):
      return
    value = self.tokens[j - 1]
    if (not value.core or value.stops or _settled(value.core) or ":" in value.core or self.done(j - 1)
        or _PASSWORD_WORD_RE.search(value.word)):  # `the password is password` names it twice
      return
    after = self.token(i + 1)
    closed = self.tokens[i].tail or not after or after.word in (
      "of", "for", "and", "pentru", "al", "a", "on", "to", "contului")
    quoted = bool(value.head) and (value.head[-1] in _QUOTES or value.head.startswith(("*", "_")))
    if _looks_secret(value.core) or (closed or quoted) and not _is_ordinary(value.core) \
        and not _TECHNICAL_RE.fullmatch(value.core) and value.word not in _SERVICES:
      self.hide(j - 1)

  def result(self):
    pieces, at = [], 0
    for start, (end, mark) in sorted(self.cuts.items()):
      if start < at:
        continue
      pieces += (self.text[at:start], mark)
      at = end
    pieces.append(self.text[at:])
    return "".join(pieces)


def _mask_tables(text, found):
  """Mask the cells under a column title that names a password, in Markdown tables."""
  if "|" not in text:
    return text
  lines, columns = text.split("\n"), ()
  for number, line in enumerate(lines):
    if not line.lstrip().startswith("|"):
      columns = ()
      continue
    cells = line.split("|")
    if not columns:
      columns = tuple(i for i, cell in enumerate(cells) if _PASSWORD_COLUMN_RE.search(cell)) or (0,)
      continue
    for i in columns:
      cell = cells[i].strip().strip("*_") if 0 < i < len(cells) else ""
      quoted = len(cell) > 1 and _QUOTES.get(cell[0]) == cell[-1]  # a quoted value may hold spaces
      value = cells[i].strip().strip("*_`\"'") if 0 < i < len(cells) else ""
      if (not value or " " in value and not quoted or "*" in value or not value.strip("-:") or value.startswith("(")
          or _is_ordinary(value) or _TECHNICAL_RE.fullmatch(value)):
        continue
      found.add(value)
      cells[i] = cells[i].replace(value, "***")
    lines[number] = "|".join(cells)
  return "\n".join(lines)


def _mask_text(text, about_access, found):
  """One string through every rule, without the invisible characters that would split a word. A string in which
  nothing is found stays as it was. `found` collects what was hidden."""
  visible = BAD_CHARS.sub("", text)
  masked = _mask_visible(visible, about_access, found)
  return text if masked == visible else masked


def _mask_visible(text, about_access, found):

  def whole(match):
    found.add(match[0][len(match[1]):])
    return match[1] + "***"

  def keyed(match):
    if not _looks_secret(match[2]) or _ID_RE.fullmatch(match[2]):
      return match[0]
    return whole(match)

  text = _URL_QUERY_SECRET_RE.sub(whole, _URL_PASSWORD_RE.sub(whole, text))
  text = _KEYED_SECRET_RE.sub(keyed, _BASIC_AUTH_RE.sub(whole, text))
  text = _mask_tables(text, found)
  for _ in range(3):  # a mask can take a bracket that changes how a neighbour reads; settle that here
    masker = _Masker(text, about_access)
    masker.pairs()
    masker.password_words()
    masked = masker.result()
    if masked == text:
      break
    found.update(text[start:end] for start, (end, _) in masker.cuts.items())
    text = masked
  return text


def _repeats_of(found):
  """A pattern for the hidden values that cannot be mistaken for anything else, or None.

  Distinctive means six characters or more with the shape of a secret, and no id, version, host or port.
  """
  values = set()
  for value in found:
    value = value.strip(_MARK_CHARS + ".,;:!?")
    if (6 <= len(value) <= 128 and "***" not in value and _looks_secret(value)
        and not (_ID_RE.fullmatch(value) or _PRODUCT_ID_RE.fullmatch(value) or _HOST_RE.fullmatch(value) or _HOST_LABEL_RE.fullmatch(value)
                 or re.fullmatch(r"[^:]+:\d{1,5}", value))):
      values.add(value)
  if not values:
    return None
  # simplicity: the 64 longest values, so the search stays linear; revisit when a report hides more
  picked = sorted(values, key=lambda v: (-len(v), v))[:64]
  return re.compile(rf"(?<![^\W_])(?:{'|'.join(map(re.escape, picked))})(?![^\W_])")


# Every wording `password_words` reads holds one of these; without one, scan text is not worth the tokens.
_PASSWORD_HINT_RE = re.compile(r"(?i)pass|pwd|parol|secret|(?<![\w-])-p")


# What directly hands over a value of any shape: `the password is X`, `password 'X'`.
_DIRECTLY_NAMED_RE = re.compile(
  r"(?i)(?:password|passwd|\bpwd|passphrase|parol[aă])(?:\s+(?:is|was|este)\s+|(?:\s+(?:is|was|este))?\s*[\"'`“‘]+|\s*:\s*)$")


def mask_password_wording(text):
  """Mask what a password word points at, for scanned text before a model reads it. The same recogniser as for
  model prose, without its pair rules, as scanned text is full of `name:value` that is no login. It is
  full of setting and plugin names too (`PermitEmptyPasswords yes`), so a value is hidden only when it has the shape
  of a secret, is named directly, or follows a tool's `-p` option."""
  if not _PASSWORD_HINT_RE.search(text):
    return text
  text = _mask_tables(text, set())
  masker = _Masker(text, False)
  masker.password_words()
  def secret_here(start, end):
    value = text[start:end]
    setting = value.isalpha() and "password" in value.lower()  # `PermitEmptyPasswords`
    # the words right before the value: reading all of them at every cut is quadratic
    return _looks_secret(value) and not setting or bool(_DIRECTLY_NAMED_RE.search(text[max(0, start - 32):start]))

  masker.cuts = {start: cut for start, cut in masker.cuts.items()
                 if start in masker.option_cuts or secret_here(start, cut[0])}
  return masker.result()


def mask_report_credentials(text, *, about_access=False):
  """Mask the passwords in text a model wrote; see the rules above. Anything that is not a string comes back as is.
  `about_access` says that the report around this text speaks of credentials or logins."""
  if not isinstance(text, str):
    return text
  found = set()
  text = _mask_text(text, about_access, found)
  repeats = _repeats_of(found)
  return repeats.sub("***", text) if repeats else text


# Keys of a report that name things and hold no prose.
_REPORT_NAME_KEYS = frozenset(("code", "field", "prompt_profile", "provider_path", "model_name", "model", "chunk",
                               "generated_at", "validation_codes"))


def mask_report_object(obj):
  """A copy of a report (dicts, lists, tuples, strings) with `mask_report_credentials` applied to its prose.
  Credential wording anywhere in the report counts for every string of it."""
  seen = []

  def walk(value, change):
    if isinstance(value, dict):
      return {k: v if k in _REPORT_NAME_KEYS else walk(v, change) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
      return type(value)(walk(v, change) for v in value)
    return change(value)

  walk(obj, lambda value: seen.append(value) if isinstance(value, str) else None)
  about_access = bool(_CUE_RE.search("\n".join(seen)))
  found = set()
  out = walk(obj, lambda value: _mask_text(value, about_access, found) if isinstance(value, str) else value)
  # A password hidden in one place is hidden wherever the report repeats it.
  repeats = _repeats_of(found)
  if not repeats:
    return out
  return walk(out, lambda value: repeats.sub("***", value) if isinstance(value, str) else value)


def mask_log_excerpt(raw):
  """Mask a raw model reply for a log line. JSON escapes and punctuation are opened up first, so that no password
  word or value stays glued to its neighbour."""
  text = re.sub(r"\\+[ntr]", " ", raw)
  text = re.sub(r'\\+"', '"', text)
  text = re.sub(r'(?<=")([:,])(?=["\[{])|([\[{])(?=")', lambda m: m[0] + " ", text)
  return mask_report_credentials(text)


# Keys of a stored job, archive or report whose text a model wrote.
_MODEL_TEXT_KEYS = frozenset(("llm_analysis", "quick_summary", "llm_report_sections", "latest_quick_summary"))


def mask_stored_report(obj):
  """A copy of a stored job, archive or report with its model-written fields masked. For a response only: the
  stored bytes are hash-anchored and are never rewritten. Everything else in `obj` is returned as it is."""
  if isinstance(obj, dict):
    return {k: mask_report_object(v) if k in _MODEL_TEXT_KEYS else mask_stored_report(v) for k, v in obj.items()}
  if isinstance(obj, (list, tuple)):
    return type(obj)(mask_stored_report(v) for v in obj)
  return obj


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
