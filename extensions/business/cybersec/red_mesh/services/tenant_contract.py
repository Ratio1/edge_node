"""RM-095 phase 1: the signed commercial contract a tenant is created around.

Storage I/O happens here, outside the administration lock: a contract can be tens of megabytes,
and `prepare_tenant` holds a process-wide lock. The administration service only ever sees the
resulting document reference.
"""
from datetime import datetime, timezone
import hashlib

from ..tenancy.ports import DocumentStoreError
from ..tenancy.super_tenant_branding import LOGO_FORMATS, LOGO_MAX_BYTES, LOGO_MAX_HEIGHT, LOGO_MAX_WIDTH
from .authorization_upload import AuthorizationUploadError, validate_document
from ..tenancy.engagements import signed_flag
from .pdf_signature import NOT_PDF, SignatureRefused, log_refusal, verify_signed_document

CONTRACT_KIND = "redmesh_tenant_contract"
CONTRACT_FORMATS = ("application/pdf",)
CERTIFICATE_KIND = "redmesh_account_certificate"
CERTIFICATE_MAX_BYTES = 10 * 1024 * 1024
_REF_FIELDS = ("sha256", "filename", "mime", "size_bytes", "uploaded_at", "uploaded_by")
# RM-338: the tenant-draft slots that hold an agreement by name, so take only a signed PDF.
SIGNED_SLOTS = ("contract", "framework_agreement")
# The binding keys an envelope may carry (RM-109 drafts, RM-133 contract drafts); a resolver names
# the ones it expects, the rest must be absent.
_UNBOUND = {"draft_id": None, "engagement_draft_id": None, "tenant_id": None, "contract_id": None}


class ContractRefused(Exception):
  def __init__(self, status_code, error):
    self.status_code = status_code
    self.error = error


def contract_result(operation):
  """The administration response shape (`tenancy.administration._endpoint`) for contract calls."""
  try:
    return {"success": True, "status_code": 200, "data": operation()}
  except ContractRefused as exc:
    return {"success": False, "status": "error", "status_code": exc.status_code, "error": exc.error}
  except DocumentStoreError:
    return {"success": False, "status": "error", "status_code": 503, "error": "unavailable"}


def store_contract(documents, *, filename, content_b64, uploaded_by, now_fn=None):
  """Validate one contract (PDF only) and store it; return its document reference."""
  return _store(documents, filename, content_b64, uploaded_by, now_fn, refusal=None, signed=True,
                envelope_fields={"schema_version": "1.0"})


def store_draft_document(documents, *, draft_id, document_kind, filename, content_b64, uploaded_by,
                         now_fn=None):
  """RM-109. One signed tenant-draft document, checked as a contract; return its document reference.

  The envelope is the contract's at `schema_version` 1.1, naming the draft and the slot; the
  reference keeps the contract's key set (the slot it sits in names its kind). Any failed check is
  `contract_invalid` for the contract slot and `document_invalid` for the other two. RM-338: the
  `contract` and `framework_agreement` slots take only a signed PDF (the signature codes are named,
  not folded into that refusal); `data_handling` is a schedule and stays ungated.
  """
  return _store(documents, filename, content_b64, uploaded_by, now_fn,
                refusal="contract_invalid" if document_kind == "contract" else "document_invalid",
                signed=document_kind in SIGNED_SLOTS,
                envelope_fields={"schema_version": "1.1", "document_kind": document_kind, "draft_id": draft_id})


def store_engagement_pack(documents, *, engagement_draft_id, filename, content_b64, uploaded_by, now_fn=None):
  """RM-109 phase 4. The signed engagement pack of an engagement draft, checked as a contract. The
  envelope is the 1.1 draft envelope naming the engagement draft and the `engagement_pack` slot; no
  tenant draft or tenant is named, since none may exist yet. Any failed check is `document_invalid`
  (RM-338: but the named signature codes for an unsigned or non-PDF file)."""
  return _store(documents, filename, content_b64, uploaded_by, now_fn, refusal="document_invalid", signed=True,
                envelope_fields={"schema_version": "1.1", "document_kind": "engagement_pack",
                                 "engagement_draft_id": engagement_draft_id})


def store_tenant_contract_document(documents, *, tenant_id, contract_id, filename, content_b64, uploaded_by,
                                   now_fn=None):
  """RM-133. The signed copy of a further contract of an active tenant (a contract draft), checked
  as a contract. The envelope is the 1.1 draft envelope naming the tenant and the contract id in the
  `contract` slot (no `draft_id`): no other resolver accepts it. Any failed check is `contract_invalid`
  (RM-338: but the named signature codes for an unsigned or non-PDF file)."""
  return _store(documents, filename, content_b64, uploaded_by, now_fn, refusal="contract_invalid", signed=True,
                envelope_fields={"schema_version": "1.1", "document_kind": "contract", "tenant_id": tenant_id,
                                 "contract_id": contract_id})


def store_generated_document(documents, *, draft_id, engagement_draft_id, document_kind, filename, content_b64,
                             snapshot, uploaded_by, now_fn=None, tenant_id=None, contract_id=None):
  """RM-110. The unsigned pack the Navigator rendered, checked as a contract, stored with the
  baseline it was rendered from in ONE envelope: the 1.1 draft envelope naming the draft (a tenant
  draft's `draft_id` or an engagement draft's `engagement_draft_id`) and the slot, `role: generated`,
  and `snapshot` next to `content_b64`. The bytes and the snapshot are hashed here, never trusted
  from the caller; answers the document reference (the contract's key set) and `snapshot_sha256`.
  `snapshot` was checked by the service (`drafts.normalize_snapshot`): hashed exactly as sent."""
  # RM-133: the third id form, a contract draft of an active tenant.
  binding = ({"draft_id": draft_id} if draft_id else {"engagement_draft_id": engagement_draft_id} if engagement_draft_id
             else {"tenant_id": tenant_id, "contract_id": contract_id})
  document = _store(documents, filename, content_b64, uploaded_by, now_fn,
                    refusal="contract_invalid" if document_kind == "contract" else "document_invalid",
                    envelope_fields={"schema_version": "1.1", "document_kind": document_kind, **binding,
                                     "role": "generated", "snapshot": snapshot})
  return {"document": document, "snapshot_sha256": hashlib.sha256(snapshot.encode("utf-8")).hexdigest()}


def store_branding_logo(documents, *, filename, content_b64, uploaded_by, now_fn=None):
  """RM-134. The super-tenant's logo: PNG or JPEG, at most 2 MB and 2048x512 px, in an envelope
  of this store's kind naming the `branding_logo` slot and nothing else, so no contract or draft
  resolver accepts it (and a contract resolver refuses its mime anyway). Every refusal is
  `logo_invalid`; nothing is written before every check passed."""
  # Refused before decoding when the text alone is over the cap (base64 is 4 chars per 3 bytes).
  if not isinstance(content_b64, str) or len(content_b64) > (LOGO_MAX_BYTES + 2) // 3 * 4:
    raise ContractRefused(400, "logo_invalid")
  try:
    document = validate_document(filename, content_b64, accepted=LOGO_FORMATS)
  except AuthorizationUploadError:
    raise ContractRefused(400, "logo_invalid") from None
  size = image_size(document.raw, document.mime)
  if (document.size_bytes > LOGO_MAX_BYTES or size is None
      or not (0 < size[0] <= LOGO_MAX_WIDTH and 0 < size[1] <= LOGO_MAX_HEIGHT)):
    raise ContractRefused(400, "logo_invalid")
  return _store(documents, filename, content_b64, uploaded_by, now_fn, refusal="logo_invalid",
                envelope_fields={"schema_version": "1.1", "document_kind": "branding_logo"}, accepted=LOGO_FORMATS)


def store_account_certificate(documents, *, account_id, qualification_id, filename, content_b64, uploaded_by,
                              now_fn=None):
  """RM-155. A qualification's certificate (PDF, PNG or JPEG, at most 10 MB) in an envelope of its own
  kind naming the account and the qualification, so no contract resolver accepts it."""
  # Refused before decoding when the text alone is over the cap (base64 is 4 chars per 3 bytes).
  if isinstance(content_b64, str) and len(content_b64) > (CERTIFICATE_MAX_BYTES + 2) // 3 * 4:
    raise ContractRefused(400, "too_large")
  return _store(documents, filename, content_b64, uploaded_by, now_fn, refusal=None, accepted=None,
                kind=CERTIFICATE_KIND, max_bytes=CERTIFICATE_MAX_BYTES,
                envelope_fields={"schema_version": "1.0", "account_id": account_id,
                                 "qualification_id": qualification_id})


def read_account_certificate(documents, certificate):
  """RM-155. The stored certificate, served only while its bytes still match the profile row (the row
  is the authority). A file the store does not return is 404 `not_found`; anything else 409
  `document_integrity`."""
  return read_contract(documents, certificate, absent=(404, "not_found"), kind=CERTIFICATE_KIND, accepted=None,
                       integrity="document_integrity")


def image_size(raw, mime):
  """`(width, height)` of a PNG (IHDR) or a baseline/extended/progressive JPEG (SOF0/1/2); None for
  anything else, a truncated file or another JPEG coding (which the PDF renderer cannot embed)."""
  if mime == "image/png":
    if len(raw) < 24 or raw[12:16] != b"IHDR":
      return None
    return int.from_bytes(raw[16:20], "big"), int.from_bytes(raw[20:24], "big")
  if mime != "image/jpeg":
    return None
  at = 2
  while at + 4 <= len(raw):
    if raw[at] != 0xFF:
      return None
    marker = raw[at + 1]
    if marker == 0xFF:
      at += 1
      continue
    if marker in (0x01, *range(0xD0, 0xD8)):
      at += 2
      continue
    length = int.from_bytes(raw[at + 2:at + 4], "big")
    if marker in (0xC0, 0xC1, 0xC2):
      if length < 7 or at + 9 > len(raw):
        return None
      return int.from_bytes(raw[at + 7:at + 9], "big"), int.from_bytes(raw[at + 5:at + 7], "big")
    # Other frame codings (SOF3, SOF5-7, SOF9-11, SOF13-15); DHT (C4), JPG (C8) and DAC (CC) are table
    # segments and are skipped like any other.
    if marker in (0xD9, 0xDA, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF) or length < 2:
      return None
    at += 2 + length
  return None


def check_signed_pdf(document):
  """RM-338. `(signers, document)` of a validated agreement upload, its bytes as uploaded and its `signed_part` marked
  (RM-410), or the refusal that stops it before storage: `document_type_not_pdf` for an image, else the signature check
  (`pdf_signature.verify_signed_document`)."""
  if document.mime != "application/pdf":
    log_refusal(NOT_PDF)
    raise ContractRefused(400, NOT_PDF)
  try:
    return verify_signed_document(document)
  except SignatureRefused as exc:
    raise ContractRefused(exc.status_code, exc.error) from None


def document_signer(documents, ref):
  """RM-338. The signers recorded in the envelope behind a bound document reference: a list of
  `{fingerprint, subject}`, or None for a file uploaded before the check (or one not gated). Read
  once from the stored envelope; the file is never verified again. An envelope that cannot be read
  raises (503), never None: an outage must not read as an unsigned file."""
  if ref.get("store") != documents.name:
    raise ContractRefused(503, "unavailable")
  envelope = documents.get(ref["ref"])
  if not isinstance(envelope, dict):
    raise ContractRefused(503, "unavailable")
  signer = envelope.get("signer")
  return signer if isinstance(signer, list) else None


def _store(documents, filename, content_b64, uploaded_by, now_fn, *, refusal, envelope_fields,
           accepted=CONTRACT_FORMATS, kind=CONTRACT_KIND, max_bytes=None, signed=False):
  try:
    document = validate_document(filename, content_b64, accepted=None if signed else accepted)
  except AuthorizationUploadError as exc:
    if signed:
      log_refusal(NOT_PDF if exc.code == "bad_mime" else exc.code)
    raise ContractRefused(400, NOT_PDF if signed and exc.code == "bad_mime" else refusal or exc.code) from None
  signer = None
  if signed:
    signer, document = check_signed_pdf(document)
  if max_bytes is not None and document.size_bytes > max_bytes:
    raise ContractRefused(400, refusal or "too_large")
  uploaded_at = (now_fn or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))()
  envelope = {
    "kind": kind, **envelope_fields, "filename": document.filename,
    "mime": document.mime, "size_bytes": document.size_bytes, "sha256": document.sha256_hex,
    "uploaded_at": uploaded_at, "uploaded_by": uploaded_by,
    "content_b64": content_b64 if isinstance(content_b64, str) else "",
  }
  if signer is not None:
    envelope["signer"] = signer
    # RM-410: the same signed contract with other validation data is the same contract (`signed_hashes`).
    envelope["signed_sha256"] = hashlib.sha256(document.signed_part).hexdigest()
    envelope["changed_after_signing"] = document.changed_after_signing
  ref = documents.put(envelope)
  return {"store": documents.name, "ref": ref, **{key: envelope[key] for key in _REF_FIELDS}, **signed_flag(envelope)}


def signed_hashes(documents, contracts):
  """RM-410. `{sha256 of the file: sha256 of its signed part}` of the stored references `contracts`. An envelope from
  before the field holds no more than the signed part, so its `sha256` is that. One that cannot be read refuses
  (503): the duplicate guard must not pass what it could not compare."""
  hashes = {}
  for ref in contracts:
    envelope = documents.get(ref["ref"]) if ref.get("store") == documents.name else None
    if not isinstance(envelope, dict):
      raise ContractRefused(503, "unavailable")
    signed = envelope.get("signed_sha256")
    hashes[ref["sha256"]] = signed if isinstance(signed, str) else ref["sha256"]
  return hashes


def resolve_contract(documents, ref):
  """The document reference for a stored contract, re-verified from its bytes (one-step path).

  Unreadable, foreign-kind, non-PDF and tampered envelopes are all `contract_invalid`: the caller
  learns nothing about which one it was. RM-109: so is a tenant-draft upload (an envelope naming a
  draft, or a slot other than the contract); a draft's documents are bound through its draft.
  """
  if not isinstance(ref, str) or not ref.strip():
    raise ContractRefused(400, "contract_required")
  document, binding = _resolve(documents, ref, "contract_invalid")
  if binding != {**_UNBOUND, "document_kind": "contract"}:
    raise ContractRefused(400, "contract_invalid")
  return document


def resolve_draft_document(documents, ref, *, draft_id, document_kind):
  """RM-109. One tenant-draft document re-verified from its bytes, as `resolve_contract`; its
  envelope must name this draft and this slot. Refused `contract_invalid` for the contract slot,
  `document_invalid` for the other two."""
  refusal = "contract_invalid" if document_kind == "contract" else "document_invalid"
  if not isinstance(ref, str) or not ref.strip():
    raise ContractRefused(400, refusal)
  document, binding = _resolve(documents, ref, refusal)
  if binding != {**_UNBOUND, "draft_id": draft_id, "document_kind": document_kind}:
    raise ContractRefused(400, refusal)
  return document


def resolve_engagement_pack(documents, ref, *, engagement_draft_id):
  """RM-109 phase 4. An engagement draft's pack (the signed copy or the generated one) re-verified
  from its bytes; its envelope must name this engagement draft and the `engagement_pack` slot.
  Every refusal is `document_invalid`."""
  if not isinstance(ref, str) or not ref.strip():
    raise ContractRefused(400, "document_invalid")
  document, binding = _resolve(documents, ref, "document_invalid")
  if binding != {**_UNBOUND, "engagement_draft_id": engagement_draft_id, "document_kind": "engagement_pack"}:
    raise ContractRefused(400, "document_invalid")
  return document


def resolve_tenant_contract_document(documents, ref, *, tenant_id, contract_id):
  """RM-133. A contract draft's signed copy or generated pack re-verified from its bytes; its
  envelope must name this tenant and this contract id in the `contract` slot. Every refusal is
  `contract_invalid`: a `c_1` file, a draft's or an engagement pack never passes here, and a
  contract draft's file never passes the other resolvers."""
  if not isinstance(ref, str) or not ref.strip():
    raise ContractRefused(400, "contract_invalid")
  document, binding = _resolve(documents, ref, "contract_invalid")
  if binding != {**_UNBOUND, "tenant_id": tenant_id, "contract_id": contract_id, "document_kind": "contract"}:
    raise ContractRefused(400, "contract_invalid")
  return document


def _resolve(documents, ref, refusal):
  """The verified reference and the envelope's draft binding; an absent `document_kind` (a
  schema 1.0 envelope) reads as `contract`. A generated pack's envelope (RM-110, `role: generated`,
  `snapshot` beside the bytes) resolves and reads like an upload's: the extra keys are not checked
  here, so tenant delete, data maintenance and the baseline readers (RM-111, RM-068) can follow
  its ref."""
  envelope = documents.get(ref)
  if not isinstance(envelope, dict) or envelope.get("kind") != CONTRACT_KIND:
    raise ContractRefused(400, refusal)
  try:
    document = validate_document(envelope.get("filename"), envelope.get("content_b64"), accepted=CONTRACT_FORMATS)
  except AuthorizationUploadError:
    raise ContractRefused(400, refusal) from None
  if (document.sha256_hex != envelope.get("sha256") or document.size_bytes != envelope.get("size_bytes")
      or document.filename != envelope.get("filename") or document.mime != envelope.get("mime")
      or any(not isinstance(envelope.get(key), str) or not envelope[key] for key in ("uploaded_at", "uploaded_by"))):
    raise ContractRefused(400, refusal)
  binding = {key: envelope.get(key) for key in _UNBOUND}
  binding["document_kind"] = envelope.get("document_kind", "contract")
  return {"store": documents.name, "ref": ref, **{key: envelope[key] for key in _REF_FIELDS}, **signed_flag(envelope)}, binding


def read_branding_logo(documents, logo):
  """RM-134. The stored logo, served only if it still matches the branding record (the record is
  the authority, as `read_contract`) and its envelope names the `branding_logo` slot. A file the
  store does not return is 404 `not_found`; anything else is 409 `contract_integrity`."""
  if logo.get("store") != documents.name:
    raise ContractRefused(503, "unavailable")
  envelope = documents.get(logo["ref"])
  if envelope is None:
    raise ContractRefused(404, "not_found")
  if (not isinstance(envelope, dict) or envelope.get("kind") != CONTRACT_KIND
      or envelope.get("document_kind") != "branding_logo"):
    raise ContractRefused(409, "contract_integrity")
  try:
    document = validate_document(logo["filename"], envelope.get("content_b64"), accepted=LOGO_FORMATS)
  except AuthorizationUploadError:
    raise ContractRefused(409, "contract_integrity") from None
  if document.sha256_hex != logo["sha256"] or document.size_bytes != logo["size_bytes"]:
    raise ContractRefused(409, "contract_integrity")
  return {"mime": document.mime, "size_bytes": document.size_bytes, "sha256": document.sha256_hex,
          "content_b64": envelope["content_b64"]}


def read_contract(documents, contract, absent=None, *, kind=CONTRACT_KIND, accepted=CONTRACT_FORMATS,
                  integrity="contract_integrity"):
  """The stored contract file, served only if it still matches the tenant record.

  The tenant record is the authority: the file's bytes are hashed and sized here and compared with
  the record, never with the envelope's own claims. Anything else is 409 `contract_integrity`.
  `absent` (status, error) answers a file the store does not return (RM-109 draft downloads: 404).
  `kind`, `accepted` and `integrity` let another document family (RM-155 certificates) reuse the checks.
  """
  if contract.get("store") != documents.name:
    raise ContractRefused(503, "unavailable")
  envelope = documents.get(contract["ref"])
  if envelope is None and absent is not None:
    raise ContractRefused(*absent)
  if not isinstance(envelope, dict) or envelope.get("kind") != kind:
    raise ContractRefused(409, integrity)
  try:
    document = validate_document(contract["filename"], envelope.get("content_b64"), accepted=accepted)
  except AuthorizationUploadError:
    raise ContractRefused(409, integrity) from None
  if document.sha256_hex != contract["sha256"] or document.size_bytes != contract["size_bytes"]:
    raise ContractRefused(409, integrity)
  return {"filename": contract["filename"], "mime": document.mime, "size_bytes": document.size_bytes,
          "sha256": document.sha256_hex, "content_b64": envelope["content_b64"]}
