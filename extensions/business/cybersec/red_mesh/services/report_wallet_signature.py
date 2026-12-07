"""Wallet-signed report approval, edge side (RM-292 phase 3).

Contract: `docs/resources/redmesh/contracts/wallet-signed-report-approval.md` (project-red-mesh).
This module owns the report content and its hash, the EIP-712 typed data, and every check the edge
makes on a signature; `report_review.py` owns the row and the audit sequence.

The edge cannot see the Navigator account store, so it never checks that `address` belongs to the
account: it checks that the signature is consistent with the job, the report hash, the revision, the
NIS2 reference and the reviewer snapshot (contract §Trust model). `eth_account` and `eth_utils` ship
with the ratio1 SDK and are imported where used, so loading the plugin never depends on them.
"""
from __future__ import annotations

import hashlib
import re
from copy import deepcopy

from .jcs import JcsError, canonicalize
from .rulebook_assessment import _artifact_repo
from ..tenancy.job_artifacts import TenantJobArtifacts

SCHEMA_APPROVAL = "redmesh.report-approval/1"
SCHEMA_CONTENT = "redmesh.report-content/1"
DOMAIN = {"name": "RedMesh Report Approval", "version": "1"}
ZERO_BYTES32 = "0x" + "00" * 32
SIGNED_AT_PAST_SECONDS = 600
SIGNED_AT_FUTURE_SECONDS = 60
MAX_SAFE_INTEGER = 2**53 - 1
SECP256K1_HALF_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2

TYPES = {
  "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}],
  "Reviewer": [{"name": "accountId", "type": "string"}, {"name": "fullName", "type": "string"},
               {"name": "signatureLine", "type": "string"}, {"name": "organization", "type": "string"}],
  "ReportApproval": [
    {"name": "schema", "type": "string"}, {"name": "deployment", "type": "string"},
    {"name": "tenantIdHash", "type": "bytes32"}, {"name": "jobId", "type": "string"},
    {"name": "reportSha256", "type": "bytes32"}, {"name": "reportRevision", "type": "uint64"},
    {"name": "nis2Submission", "type": "bytes32"}, {"name": "reviewer", "type": "Reviewer"},
    {"name": "decision", "type": "string"}, {"name": "signedAt", "type": "uint64"}],
}
_STRING_FIELDS = ("schema", "deployment", "jobId", "decision")
_BYTES32_FIELDS = ("tenantIdHash", "reportSha256", "nis2Submission")
_INT_FIELDS = ("reportRevision", "signedAt")
_REVIEWER_FIELDS = ("accountId", "fullName", "signatureLine", "organization")
_MESSAGE_KEYS = frozenset(_STRING_FIELDS + _BYTES32_FIELDS + _INT_FIELDS + ("reviewer",))
# The order the edge names the first differing field in `wallet_typed_data_mismatch`.
_MATCH_ORDER = ("schema", "deployment", "tenantIdHash", "jobId", "reportSha256", "reportRevision",
                "nis2Submission", "reviewer", "decision")
_BYTES32 = re.compile(r"0x[0-9a-f]{64}\Z")
_SIGNATURE = re.compile(r"0x[0-9a-fA-F]{130}\Z")


class WalletRefusal(Exception):
  """A typed refusal: `code` is the contract's error code, `detail` extra fields for the response."""

  def __init__(self, code, message, **detail):
    super().__init__(message)
    self.code = code
    self.message = message
    self.detail = detail


def _unavailable(message="The report content cannot be produced."):
  return WalletRefusal("report_content_unavailable", message)


def sha256_hex(text):
  return "0x" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def archived_passes(owner, job, snapshot_mode):
  """The raw archive's `passes` list through the tenant-checked loader.

  Never `get_archive_model`: it follows `job_cid` with no ownership check. A refused, mislinked or
  absent archive is `report_content_unavailable`.
  """
  try:
    archive = TenantJobArtifacts(job, _artifact_repo(owner).get_json, snapshot_mode=snapshot_mode).archive()
  except Exception:
    raise _unavailable("The report archive is unavailable.") from None
  passes = archive.get("passes") if isinstance(archive, dict) else None
  if not isinstance(passes, list):
    raise _unavailable("The report archive is unavailable.")
  return archive


def report_content_json(owner, job, job_id, pass_nr, snapshot_mode, *, absent=None):
  """The RFC 8785 text of the `redmesh.report-content/1` projection for exactly `pass_nr`.

  `archive` is the stored object as the loader returns it: no model round trip, no triage, so a
  model upgrade changes neither the bytes nor whether an old archive is readable. A pass number is
  matched exactly; a higher pass elsewhere in the archive does not satisfy it. `absent` is the
  refusal for a missing pass (default: `report_content_unavailable`).
  """
  archive = archived_passes(owner, job, snapshot_mode)
  if not any(isinstance(entry, dict) and type(entry.get("pass_nr")) is int and entry["pass_nr"] == pass_nr
             for entry in archive["passes"]):
    raise absent if absent is not None else _unavailable("The report has no such pass.")
  try:
    return canonicalize({"schema": SCHEMA_CONTENT, "job_id": job_id, "pass_nr": pass_nr, "archive": archive})
  except JcsError:
    raise _unavailable("The report content cannot be serialised.") from None


def nis2_submission_hash(ref):
  """`0x` + sha256(JCS(ref)) of the `{profile_id, revision, cid}` an approval writes, or 32 zero bytes."""
  if not ref:
    return ZERO_BYTES32
  return sha256_hex(canonicalize({"cid": ref["cid"], "profile_id": ref["profile_id"], "revision": ref["revision"]}))


def tenant_id_hash(tenant_id):
  from eth_utils import keccak
  return "0x" + keccak(text=tenant_id).hex()


def build_message(*, deployment, tenant_id, job_id, report_sha256, report_revision, nis2_ref, reviewer, signed_at):
  """The §2 message. `reviewer` is `{accountId, fullName, signatureLine, organization}`."""
  return {
    "schema": SCHEMA_APPROVAL, "deployment": deployment, "tenantIdHash": tenant_id_hash(tenant_id),
    "jobId": job_id, "reportSha256": report_sha256, "reportRevision": report_revision,
    "nis2Submission": nis2_submission_hash(nis2_ref), "reviewer": dict(reviewer),
    "decision": "approve", "signedAt": signed_at,
  }


def build_typed_data(message):
  return {"types": deepcopy(TYPES), "primaryType": "ReportApproval", "domain": dict(DOMAIN), "message": message}


def typed_data_digest(typed_data):
  """The EIP-712 hash that is signed: keccak256(0x1901 || domainSeparator || hashStruct(message))."""
  from eth_account.messages import encode_typed_data
  from eth_utils import keccak
  encoded = encode_typed_data(full_message=typed_data)
  return "0x" + keccak(b"\x19\x01" + encoded.header + encoded.body).hex()


def actor_signature(signature):
  """The audit commitment: the audit validator takes `[a-zA-Z0-9_.:-]{1,128}`, so the signature is hashed."""
  return "sha256:" + hashlib.sha256(bytes.fromhex(signature[2:])).hexdigest()


def _is_int(value):
  return type(value) is int and 0 <= value <= MAX_SAFE_INTEGER


def _invalid(message="The wallet signature is malformed."):
  return WalletRefusal("wallet_signature_invalid", message)


def _check_shape(wallet_signature):
  """§4.2 step 1: exact shape, before any recovery. Returns `(address, signature, typed_data)`."""
  from eth_utils import is_checksum_address
  if not isinstance(wallet_signature, dict) or set(wallet_signature) != {"address", "signature", "typed_data"}:
    raise _invalid()
  address, signature, typed = (wallet_signature[key] for key in ("address", "signature", "typed_data"))
  if not isinstance(address, str) or not is_checksum_address(address):
    raise _invalid("The wallet address is not an EIP-55 address.")
  if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
    raise _invalid()
  if not isinstance(typed, dict) or set(typed) != {"types", "primaryType", "domain", "message"}:
    raise _invalid()
  if typed["types"] != TYPES or typed["primaryType"] != "ReportApproval" or typed["domain"] != DOMAIN:
    raise _invalid("The typed data is not the report approval request.")
  message = typed["message"]
  if not isinstance(message, dict) or set(message) != _MESSAGE_KEYS:
    raise _invalid()
  reviewer = message["reviewer"]
  if (not all(isinstance(message[key], str) for key in _STRING_FIELDS)
      or not all(isinstance(message[key], str) and _BYTES32.fullmatch(message[key]) for key in _BYTES32_FIELDS)
      or not all(_is_int(message[key]) for key in _INT_FIELDS)
      or not isinstance(reviewer, dict) or set(reviewer) != set(_REVIEWER_FIELDS)
      or not all(isinstance(reviewer[key], str) for key in _REVIEWER_FIELDS)):
    raise _invalid()
  return address, signature, typed


def recover_signer(wallet_signature, check_shape=_check_shape):
  """§4.2 steps 1-2, before the report is read: shape, canonical signature form, recovered signer.

  `check_shape` is the exact-shape check of the typed data's own types (the other signed actions of
  contract §14.3 pass theirs). Raises `WalletRefusal`. Returns `{address, signature, typed_data}` with
  the signature lowercased."""
  from eth_account import Account
  from eth_account.messages import encode_typed_data
  address, signature, typed = check_shape(wallet_signature)
  # One accepted form per signature: low `s` and `v` in {27, 28}, so a signature cannot be stored
  # under a second string that recovers to the same address.
  if int(signature[66:130], 16) > SECP256K1_HALF_N or int(signature[130:], 16) not in (27, 28):
    raise _invalid("The wallet signature is not in canonical form.")
  signature = signature.lower()
  try:
    recovered = Account.recover_message(encode_typed_data(full_message=typed), signature=signature)
  except Exception:
    raise _invalid("The wallet signature cannot be recovered.") from None
  if recovered != address:
    raise WalletRefusal("wallet_signer_mismatch", "The signature was made by another address.")
  return {"address": address, "signature": signature, "typed_data": typed}


def match_approval(signed, expected_message, *, now):
  """§4.2 steps 3-4 for a recovered signature; raises `WalletRefusal`, returns it with the digest.

  `expected_message` is what the edge would write now, with `signedAt` ignored (it is bounded by
  freshness instead). The caller builds it after `recover_signer`, so a malformed or wrong-key
  signature is refused without reading the archive; `report_content_unavailable` therefore comes
  before the match, since the report hash is one of the fields it compares."""
  message = signed["typed_data"]["message"]
  for field in _MATCH_ORDER:
    if message[field] != expected_message[field]:
      raise WalletRefusal("wallet_typed_data_mismatch",
                          "The signed request does not match this approval.", detail={"field": field})
  signed_at = message["signedAt"]
  if not now - SIGNED_AT_PAST_SECONDS <= signed_at <= now + SIGNED_AT_FUTURE_SECONDS:
    raise WalletRefusal("wallet_signature_stale", "The signature request is outside the accepted time window.")
  return {**signed, "digest": typed_data_digest(signed["typed_data"])}
