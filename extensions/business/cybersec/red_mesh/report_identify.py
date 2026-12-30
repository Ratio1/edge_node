"""RM-340: the identification of a signed report, run in a child process that imports only pypdf.

`services.report_upload` starts this file as a script (`python -I`): it reads the raw PDF from stdin
and prints one JSON line, `{"ok": identity}` or `{"refused": code}`. Keeping the import graph to pypdf and the standard library is what bounds the
child's start-up (the node's own modules take seconds and hundreds of MB to import)."""
from __future__ import annotations

import json
import os
import logging
import re
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path

DEADLINE_SECONDS = 10
MAX_EOF_CANDIDATES = 8
ID_PAGES = 3
PYPDF_STREAM_CAP = 16 * 1024 * 1024
MAX_TEXT = 1_000_000
_PRINTED = re.compile(r"RedMesh report\s+([A-Za-z0-9._:-]{1,128})\s+·\s+pass\s+(\d{1,6})")
_JOB_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_XMP = r"<(?:\w+:)?RedMesh%s>\s*([^<]{1,128}?)\s*</"
_PRECEDENCE = ("metadata", "printed_id")
# The type name that opens a traceback's last line. The rest of stderr can quote the document and is never logged.
_ERROR_TYPE = re.compile(rb"(?:\w+\.)*(\w*(?:Error|Exception))(?::|$)")
logger = logging.getLogger(__name__)


def run_child(script, raw, timeout, *args):
  """`script` run as `python -I` with `raw` on stdin: the JSON object it prints, `{}` when it fails or prints anything
  else. The child is killed after `timeout` seconds (`subprocess.TimeoutExpired`), and its process group with it,
  so that no helper it started survives."""
  with subprocess.Popen([sys.executable, "-I", str(script), *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, start_new_session=True) as child:
    try:
      stdout, stderr = child.communicate(raw, timeout=timeout)
    finally:
      try:
        os.killpg(child.pid, signal.SIGKILL)
      except OSError:  # nothing left in the group
        pass
  if child.returncode == 0:
    try:
      return json.loads(stdout)
    except ValueError:
      pass
  lines = stderr.strip().splitlines()
  kind = _ERROR_TYPE.match(lines[-1]) if lines else None
  logger.warning("%s gave no verdict: return code %s, %s", Path(script).name, child.returncode,
                 kind.group(1).decode() if kind else "no exception type")
  return {}


class _Refused(Exception):
  def __init__(self, code):
    self.code = code


@contextmanager
def _pypdf_limits():
  """pypdf decode caps well under its 75 MB per stream, scoped to the call (pypdf 7, pinned in requirements)."""
  import pypdf
  caps = {f"{name}_maximum_output_length": PYPDF_STREAM_CAP
          for name in ("zlib", "lzw", "run_length", "jbig2", "array_based_stream")}
  with pypdf.apply_configuration(maximum_declared_stream_length=PYPDF_STREAM_CAP, **caps):
    yield


def _candidates(raw):
  """Stop offsets of the original revision: through each of the first `%%EOF` markers, and with one following EOL."""
  stops, at = [], 0
  for _ in range(MAX_EOF_CANDIDATES):
    at = raw.find(b"%%EOF", at)
    if at < 0:
      break
    at += 5
    stops.append(at)
    for eol in (b"\r\n", b"\n", b"\r"):
      if raw.startswith(eol, at):
        stops.append(at + len(eol))
        break
  return stops


def _metadata_pair(prefix):
  """`(job_id, pass_nr)` from the Info dictionary and XMP of `prefix`; None if neither names one.
  Info and XMP that disagree are `report_identity_conflict`."""
  import pypdf
  found = []
  try:
    with _pypdf_limits():
      reader = pypdf.PdfReader(BytesIO(prefix), strict=False)
      info = reader.metadata or {}
      if str(info.get("/RedMeshKind", "")) == "assessment":
        found.append((str(info.get("/RedMeshJobId", "")), str(info.get("/RedMeshPass", ""))))
      xmp = reader.trailer["/Root"].get("/Metadata")
      xmp = xmp.get_object().get_data()[:65536].decode("utf-8", "replace") if xmp is not None else ""
  except Exception:  # noqa: BLE001 - a prefix pypdf cannot read names nothing
    return None
  kind = re.search(_XMP % "Kind", xmp)
  if kind and kind.group(1) == "assessment":
    found.append(tuple((re.search(_XMP % name, xmp) or [None, ""])[1] for name in ("JobId", "Pass")))
  pairs = {(job, int(nr)) for job, nr in found if _JOB_ID.match(job) and nr.isdigit() and len(nr) <= 6}
  if len(pairs) > 1:
    raise _Refused("report_identity_conflict")
  return next(iter(pairs), None)


def _printed_pairs(raw, check):
  import pypdf
  found = set()
  try:
    with _pypdf_limits():
      reader = pypdf.PdfReader(BytesIO(raw), strict=False)
      for number in range(min(ID_PAGES, len(reader.pages))):
        check()
        text = (reader.pages[number].extract_text() or "")[:MAX_TEXT]
        found.update((m.group(1), int(m.group(2))) for m in _PRINTED.finditer(text))
  except _Refused:
    raise
  except Exception:  # noqa: BLE001 - a page pypdf cannot decode names nothing
    pass
  return found


def _identify(raw, clock=time.monotonic):
  """The file's own id, in this process: `{"job_id", "pass_nr", "identified_by", "unchanged"}` or `_Refused`.

  Only what the file says about itself (Info/XMP metadata, then the printed footer); the recorded prefix hashes are
  matched by `report_upload.decide_identity`'s caller. The deadline is checked between sources and pages; one pypdf
  call cannot be interrupted, so `report_upload.identify_report` runs this in a child it can kill."""
  deadline = clock() + DEADLINE_SECONDS

  def check():
    if clock() > deadline:
      raise _Refused("report_identify_timeout")

  sources = {}
  for stop in _candidates(raw):
    pair = _metadata_pair(raw[:stop])
    check()
    if pair is not None:
      sources["metadata"] = pair
      break
  printed = _printed_pairs(raw, check)
  check()
  if len(printed) > 1:
    raise _Refused("report_identity_conflict")
  if printed:
    sources["printed_id"] = next(iter(printed))
  if not sources:
    raise _Refused("report_unidentified")
  if len(set(sources.values())) > 1:
    raise _Refused("report_identity_conflict")
  by = next(name for name in _PRECEDENCE if name in sources)
  job_id, pass_nr = sources[by]
  return {"job_id": job_id, "pass_nr": pass_nr, "identified_by": by, "unchanged": False}


def main():
  raw = sys.stdin.buffer.read()
  try:
    outcome = {"ok": _identify(raw)}
  except _Refused as exc:
    outcome = {"refused": exc.code}
  except Exception:  # noqa: BLE001 - a file the parser chokes on names nothing
    outcome = {"refused": "report_unidentified"}
  print(json.dumps(outcome))


if __name__ == "__main__":
  main()
