"""RM-340 test support: jsPDF-shaped assessment reports (identity in Info, XMP and the printed footer) and their signed variants."""
from io import BytesIO

from .signed_pdf_fixture import _shared_signer, build_signed

TENANT = "tn_12345678-1234-4234-8234-123456789abc"
XMP = ('<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
       '<rdf:Description rdf:about="" xmlns:redmesh="https://redmesh.ai/ns/report/1/">'
       '<redmesh:RedMeshJobId>{job}</redmesh:RedMeshJobId><redmesh:RedMeshPass>{nr}</redmesh:RedMeshPass>'
       '<redmesh:RedMeshKind>assessment</redmesh:RedMeshKind></rdf:Description></rdf:RDF></x:xmpmeta>')


def build_report(job_id="job-1", pass_nr=1, *, info=True, xmp=True, footer=True, footer_job=None, footer_pass=None,
                 comment="", label=""):
  """An unsigned one-page report ending in `%%EOF` with no end-of-line, as jsPDF writes it.

  `footer_job`/`footer_pass` print a different id than the metadata names; `comment` goes into the
  uncompressed content stream (a literal `%%EOF` there must not fool the original-revision search)."""
  from pyhanko.pdf_utils import generic
  from pyhanko.pdf_utils.writer import PdfFileWriter
  writer = PdfFileWriter()
  text = f"RedMesh report {footer_job or job_id} \u00b7 pass {footer_pass or pass_nr}" if footer else "No id here"
  content = generic.StreamObject(stream_data=(f"{comment}\nBT /F1 8 Tf 20 20 Td ({text}) Tj ET").encode("latin-1"))
  font = writer.add_object(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/Font"), generic.NameObject("/Subtype"): generic.NameObject("/Type1"),
    generic.NameObject("/BaseFont"): generic.NameObject("/Helvetica"),
    generic.NameObject("/Encoding"): generic.NameObject("/WinAnsiEncoding")}))
  writer.insert_page(generic.DictionaryObject({
    generic.NameObject("/Type"): generic.NameObject("/Page"),
    generic.NameObject("/MediaBox"): generic.ArrayObject([generic.NumberObject(n) for n in (0, 0, 300, 100)]),
    generic.NameObject("/Contents"): writer.add_object(content),
    generic.NameObject("/Resources"): generic.DictionaryObject({generic.NameObject("/Font"): generic.DictionaryObject(
      {generic.NameObject("/F1"): font})})}))
  fields = {generic.NameObject("/Title"): generic.TextStringObject(label or "report")}
  if info:
    fields.update({generic.NameObject("/RedMeshJobId"): generic.TextStringObject(job_id),
                   generic.NameObject("/RedMeshPass"): generic.TextStringObject(str(pass_nr)),
                   generic.NameObject("/RedMeshKind"): generic.TextStringObject("assessment")})
  writer.set_info(generic.DictionaryObject(fields))
  if xmp:
    stream = generic.StreamObject(stream_data=XMP.format(job=job_id, nr=pass_nr).encode(), dict_data={
      generic.NameObject("/Type"): generic.NameObject("/Metadata"), generic.NameObject("/Subtype"): generic.NameObject("/XML")})
    writer.root[generic.NameObject("/Metadata")] = writer.add_object(stream)
  out = BytesIO()
  writer.write(out)
  return out.getvalue().rstrip(b"\r\n")


def sign(pdf):
  """One incremental signature over `pdf` (what a standard signing tool appends)."""
  return build_signed(pdf, signer=_shared_signer())


def rewrite(pdf):
  """A full rewrite by another tool: new bytes, no RedMesh metadata, the page text kept."""
  from pypdf import PdfWriter
  writer = PdfWriter(clone_from=BytesIO(pdf))
  writer.metadata = None
  writer._info = None
  writer._root_object.pop("/Metadata", None)  # the XMP packet too: pypdf copies it with the catalog
  out = BytesIO()
  writer.write(out)
  return out.getvalue()


def edit_then_sign(pdf):
  """An unsigned incremental edit, then the signature: the hash matches the original, the file is not unchanged."""
  from .signed_pdf_fixture import build_with_later_revision
  return sign(build_with_later_revision(pdf))
