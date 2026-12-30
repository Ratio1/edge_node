"""RM-111: the advisory content check of an uploaded engagement document.

An uploaded PDF is hostile input. `run_check` starts this file as a script (`python -I`, `report_identify.run_child`):
the child caps its memory, reads the PDF with decode, page and text limits, and answers only which required items
and which targets it found. Document text never leaves the child, so none can reach a log, an error or a record.

The items and their phrases are the draft list in the hub,
`docs/resources/redmesh/templates/engagement-documents/content-check-items.md`; change both together.
"""
import json
import logging
import re
import subprocess
import sys
import unicodedata
from collections import Counter
from io import BytesIO
from pathlib import Path

CHECK_SECONDS = 20
MAX_PAGES = 200
# A page with an image and less text than this in the whole file is a scan (a signature stamp has some text).
MIN_SCAN_TEXT = 200
logger = logging.getLogger(__name__)

AUTHORIZATION = "authorization"
THIRD_PARTY = "third_party_consent"

# Phrases are matched as whole words on the normalized text (`normalize`).
ITEMS = {
  AUTHORIZATION: {
    "rules_of_engagement": ("rules of engagement", "permitted activities", "reguli de angajament",
                            "regulile de angajament", "reguli de angajare", "activitati permise",
                            "activitatile permise"),
    "systems_in_scope": ("authorized systems", "systems in scope", "in scope", "scope of testing", "target systems",
                         "sisteme autorizate", "sistemele autorizate", "sistemele testate", "domeniul de aplicare"),
    "exclusions": ("excluded", "exclusions", "out of scope", "excluse", "excluderi", "excluderile"),
    "environments": ("environment", "environments", "mediu", "mediul", "medii"),
    "testing_window": ("testing window", "test window", "period", "start date", "perioada", "perioadei",
                       "fereastra de testare", "data de inceput"),
    "prohibited_activities": ("prohibited", "forbidden", "not permitted", "interzis", "interzisa", "interzise",
                              "nu sunt permise"),
    "contacts": ("emergency contact", "emergency and stop contact", "stop contact", "point of contact",
                 "persoana de contact", "persoane de contact", "contact de urgenta", "pentru urgente"),
    "permission": ("permits", "authorizes", "permission to test", "permite", "autorizeaza",
                   "permisiunea de testare"),
    "signature": ("signature", "signed by", "semnatura", "semnaturi", "semnat de"),
    "data_handling": ("personal data", "data handling", "data protection", "date cu caracter personal",
                      "date personale", "protectia datelor"),
  },
  THIRD_PARTY: {
    "consent": ("consent", "consents", "permission", "authorizes", "permits", "consimtamant", "consimtamantul",
                "acord", "acordul", "autorizeaza", "permite"),
    "systems": ("system", "systems", "host", "hosts", "domain", "domains", "ip address", "sistem", "sistemul",
                "sisteme", "sistemele", "gazda", "domeniu", "adresa ip"),
    "period": ("period", "until", "valid from", "perioada", "perioadei", "pana la", "valabil", "valabila"),
    "signature": ("signature", "signed", "signed by", "semnatura", "semnaturi", "semnat", "semnat de"),
  },
}
_KIND_PROFILES = {"agreement": AUTHORIZATION, "other": AUTHORIZATION, "third_party_consent": THIRD_PARTY}


def profile_for(kind):
  """The item list of a document of this kind (`agreement`, `other`, `third_party_consent`). Only the recorded
  kind chooses it, never the document's text."""
  return _KIND_PROFILES[kind]


def target_of(asset):
  """The text a document must print to name this asset. A target with no such text is `?<kind>`, which no
  document names: it is reported missing, never dropped."""
  target = asset["target"]
  value = next((target[key] for key in ("address", "url", "endpointUrl", "cidr") if target.get(key)), None)
  value = value.rstrip("/") if isinstance(value, str) else ""
  return value or "?%s" % target.get("kind")


def normalize(text):
  decomposed = unicodedata.normalize("NFKD", text)
  plain = "".join(char for char in decomposed if not unicodedata.combining(char))
  return " ".join(plain.lower().split())


def _has(text, phrase):
  return re.search(r"(?<!\w)%s(?!\w)" % re.escape(phrase), text) is not None


def _names(text, target):
  """True when `target` occurs in `text`, not as part of a longer one. A line break inside it is allowed only
  after `. / : -`; nothing is joined over a space; a word, host, address, path or `@` character before or after
  it makes it another name. In doubt: False."""
  if target.startswith("?"):
    return False
  compact = "".join(target.split())
  # A URL's scheme and host match without case, its path and query with case; any other target without case.
  url = re.match(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*", compact)
  head = url.group() if url else compact
  brk = r"(?:(?<=[./:\-])\n)?"
  join = lambda part: brk.join(map(re.escape, part))
  # ASCII case only: Unicode folding reads a dotless i as `i`, which is another DNS name.
  body = "(?ai:%s)" % join(head) + (brk + join(compact[len(head):]) if compact[len(head):] else "")
  pattern = r"(?<![\w.\-@])(?<![.\-@]\n)%s(?!/?[\w\-@]|\.\w|:\d)" % body
  return bool(compact) and re.search(pattern, text) is not None


def detect(text, profile, targets):
  """`{profile, found, missing, targets_found, targets_missing}` for extracted `text`."""
  plain = normalize(text)
  found = [item for item, phrases in ITEMS[profile].items() if any(_has(plain, phrase) for phrase in phrases)]
  targets = targets if profile == AUTHORIZATION else []
  printed = unicodedata.normalize("NFKC", text)
  named = [target for target in targets if _names(printed, target)]
  return {"profile": profile, "found": found, "missing": [item for item in ITEMS[profile] if item not in found],
          "targets_found": named, "targets_missing": [target for target in targets if target not in named]}


def _lines(text):
  return [line for line in (normalize(line) for line in text.splitlines()) if line]


def not_checkable(reason):
  return {"status": "not_checkable", "reason": reason}


def run_check(raw, profile, targets=(), baseline=None, timeout=None):
  """Check the PDF `raw` in a child killed after `timeout` (default `CHECK_SECONDS`); with `baseline` (the
  generated pack), also compare the text lines. Never raises: `{"status": "checked", profile, found, missing,
  targets_found, targets_missing, baseline_matches, baseline_added_lines}` or
  `{"status": "not_checkable", reason}`."""
  from ..report_identify import run_child  # lazy: the child runs this file as a script, outside the package
  from .pdf_signature import MAX_PDF_BYTES
  if not raw.startswith(b"%PDF-"):
    return not_checkable("not_pdf")
  if len(raw) > MAX_PDF_BYTES:
    return not_checkable("too_large")
  if baseline is not None and len(baseline) > MAX_PDF_BYTES:
    baseline = None
  header = json.dumps({"profile": profile, "targets": list(targets), "size": len(raw)}).encode() + b"\n"
  try:
    outcome = run_child(__file__, header + raw + (baseline or b""),
                        CHECK_SECONDS if timeout is None else timeout)
  except subprocess.TimeoutExpired:
    outcome = not_checkable("timeout")
  except Exception as exc:  # noqa: BLE001 - the check is advisory; it never fails its caller
    logger.warning("document content check unavailable: %s", type(exc).__name__)
    outcome = not_checkable("unavailable")
  if outcome.get("status") not in ("checked", "not_checkable"):
    return not_checkable("unavailable")
  return outcome


class _NotCheckable(Exception):
  def __init__(self, reason):
    self.reason = reason


def _text(raw):
  """The text layer of a PDF within the limits, in this process."""
  import pypdf
  from report_identify import MAX_TEXT, _pypdf_limits
  # No external image decoder: the text needs none, and a killed one would leave document bytes in a temp file.
  with _pypdf_limits(), pypdf.apply_configuration(jbig2dec_binary=None):
    reader = pypdf.PdfReader(BytesIO(raw), strict=False)
    # An empty password that only limits editing is opened, as the signature check does.
    if reader.is_encrypted and not reader.decrypt(""):
      raise _NotCheckable("encrypted")
    if len(reader.pages) > MAX_PAGES:
      raise _NotCheckable("too_many_pages")
    parts, length, image = [], 0, False
    for page in reader.pages:
      # Only page text is read. Text typed as an annotation is on the page a reader sees, so such a file is refused;
      # a signature field's widget is not one.
      marks = page.get("/Annots")
      if marks is not None and any(mark.get_object().get("/Subtype") == "/FreeText" for mark in marks.get_object()):
        raise _NotCheckable("annotations")
      # `extract_text` answers "" for a page stream over a decode cap; decoding it first refuses the file instead.
      contents = page.get_contents()
      if contents is not None:
        contents.get_data()
      parts.append(page.extract_text() or "")
      length += len(parts[-1])
      if length > MAX_TEXT:
        raise _NotCheckable("too_much_text")
      resources = page.get("/Resources")
      images = resources.get_object().get("/XObject") if resources is not None else None
      image = image or any(entry.get_object().get("/Subtype") == "/Image"
                           for entry in (images.get_object().values() if images is not None else ()))
  text = "\n".join(parts)
  letters = len("".join(text.split()))
  if not letters or (image and letters < MIN_SCAN_TEXT):
    raise _NotCheckable("no_text")
  return text


def _child(data):
  head, _, body = data.partition(b"\n")
  request = json.loads(head)
  raw, baseline = body[:request["size"]], body[request["size"]:]
  try:
    text = _text(raw)
    outcome = {"status": "checked", **detect(text, request["profile"], request["targets"]),
               "baseline_matches": None, "baseline_added_lines": None}
  except _NotCheckable as exc:
    return not_checkable(exc.reason)
  except MemoryError:
    return not_checkable("too_large")
  except Exception:  # noqa: BLE001 - a file the parser chokes on is not checkable
    return not_checkable("unreadable")
  if baseline:
    try:
      lines, generated = Counter(_lines(text)), Counter(_lines(_text(baseline)))
      added = sum((lines - generated).values())
      outcome.update(baseline_matches=not added and not generated - lines, baseline_added_lines=added)
    except Exception:  # noqa: BLE001 - an unreadable baseline compares to nothing
      pass
  return outcome


def main():
  here = Path(__file__).resolve().parent
  sys.path.extend([str(here), str(here.parent)])
  from pdf_signature import _limit_memory
  _limit_memory()
  logging.getLogger("pypdf").setLevel(logging.CRITICAL + 1)  # its warnings can quote the document
  print(json.dumps(_child(sys.stdin.buffer.read())))


if __name__ == "__main__":
  main()
