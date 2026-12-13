"""Audit Trail v2 keys: the signature of design 3.15 C.0, member ids (O21) and body encryption (C.1 `enc`).

Libraries are the ones the V1 attestation code already uses and imports lazily (`services/redmesh_registry.py`):
`eth_account` (secp256k1, RFC 6979 nonces, EIP-191 message) and `eth_utils` (keccak), plus `cryptography` (HKDF,
AES-256-GCM) which the SDK uses for R1FS. Nothing here draws randomness: nonces and keys are arguments.
"""
import hashlib
import hmac

from .audit_v2_encoding import (BINDING, CORRUPT, SIGNATURE, TAG_PREFIX, AuditFormatError, check, from_text, tagged,
                                to_text)

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
_PREFIX = b"\x19Ethereum Signed Message:\n32"


def keccak(data):
  from eth_utils import keccak as _keccak
  return _keccak(data)


# --- C.0 signature ---------------------------------------------------------------------------------------------------

def signing_message(digest):
  """`keccak256("\\x19Ethereum Signed Message:\\n32" || digest)`: what the key signs [M1]."""
  if type(digest) is not bytes or len(digest) != 32:
    raise AuditFormatError(SIGNATURE, "the digest is 32 bytes")
  return keccak(_PREFIX + digest)


def parse_sig(text, where="sig"):
  """`(r, s, v)` of a `sig` that passes C.0 checks 1 to 3: exactly `0x` + 130 lowercase hex, `v` 27 or 28, `1 <= r < n`,
  `1 <= s <= n/2`. Checked before any recovery."""
  if type(text) is not str or len(text) != 132 or text[:2] != "0x" or any(c not in "0123456789abcdef" for c in text[2:]):
    raise AuditFormatError(SIGNATURE, f"{where}: not 0x + 130 lowercase hex")
  raw = bytes.fromhex(text[2:])
  r, s, v = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big"), raw[64]
  if v not in (27, 28):
    raise AuditFormatError(SIGNATURE, f"{where}: v must be 27 or 28")
  if not 1 <= r < SECP256K1_N:
    raise AuditFormatError(SIGNATURE, f"{where}: r out of range")
  if not 1 <= s <= HALF_N:
    raise AuditFormatError(SIGNATURE, f"{where}: s must be low (1 <= s <= n/2)")
  return r, s, v


def normalise_rsv(r, s, v):
  """The signer's rule: `v` in `{0, 1}` gets 27 added; a high `s` becomes `n - s` and `v` flips."""
  if v < 27:
    v += 27
  if s > HALF_N:
    s, v = SECP256K1_N - s, 55 - v
  return r, s, v


def sig_text(r, s, v):
  return "0x" + r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex() + bytes([v]).hex()


def address_of(private_key):
  """Lowercase `addr` of a private key (`0x` + 64 hex)."""
  from eth_account import Account
  return Account.from_key(private_key).address.lower()


def sign_digest(private_key, digest):
  """C.0: sign `digest` (32 raw bytes) with the node key; the result is a normalised `sig` text."""
  from eth_account import Account
  from eth_account.messages import encode_defunct
  signed = Account.sign_message(encode_defunct(primitive=digest), private_key)
  return sig_text(*normalise_rsv(signed.r, signed.s, signed.v))


def recover_signer(sig, digest, where="sig"):
  """Lowercase `addr` that signed `digest`; the form checks of C.0 run first."""
  from eth_account import Account
  from eth_account.messages import encode_defunct
  r, s, v = parse_sig(sig, where)
  try:
    return Account.recover_message(encode_defunct(primitive=digest), vrs=(v, r, s)).lower()
  except Exception:
    raise AuditFormatError(SIGNATURE, f"{where}: no key recovers from it") from None


def check_signer(sig, digest, expected, where="sig"):
  """C.0 check 4: the recovered address is the one the object names as its signer."""
  if recover_signer(sig, digest, where) != expected:
    raise AuditFormatError(SIGNATURE, f"{where}: not signed by {expected}")


# --- member ids (O21) ------------------------------------------------------------------------------------------------

def _hkdf(ikm, info, length=32):
  from cryptography.hazmat.primitives import hashes
  from cryptography.hazmat.primitives.kdf.hkdf import HKDF
  return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(ikm)


def member_key(audit_secret):
  """`HKDF-SHA256(ikm = audit secret, salt = empty, info = "redmesh.audit-member-key/2", length 32)`."""
  return _hkdf(audit_secret, (TAG_PREFIX + "member-key/2").encode("ascii"))


def key_id(key):
  """`kid`: first 8 bytes of `SHA-256("redmesh.audit-kid/2" || key bytes)` as 16 hex. Names a key, never reveals it.
  `enc.kid` and `audit_kid` take the audit secret (the ring key); `member_kid` takes `member_key`."""
  return tagged(TAG_PREFIX + "kid/2", key)[:8].hex()


def member_id(key, trail, node):
  """`HMAC-SHA256(member_key, "redmesh.audit-member/2" || trail bytes || node address bytes)` as `0x` text."""
  message = (TAG_PREFIX + "member/2").encode("ascii") + from_text(trail, "hash", "trail") + from_text(node, "addr", "node")
  return to_text(hmac.new(key, message, hashlib.sha256).digest())


def check_member_id(key, trail, node, claimed, where):
  if member_id(key, trail, node) != claimed:
    raise AuditFormatError(BINDING, f"{where}: not the member id of {node} under this key and trail")


# --- C.1 `enc` -------------------------------------------------------------------------------------------------------

def body_key(audit_secret, genesis):
  """`HKDF-SHA256(ikm = audit secret, salt = empty, info = "redmesh.audit-body/2|" || genesis as 66 ASCII characters)`."""
  return _hkdf(audit_secret, (TAG_PREFIX + "body/2|").encode("ascii") + check("hash", genesis, "genesis").encode("ascii"))


def encrypt_body(plaintext, audit_secret, genesis, digest, nonce):
  """`enc` = `{ kid, nonce, ct }`: AES-256-GCM, 12-byte `nonce` (24 hex), associated data = the 32 `digest` bytes, `ct` =
  ciphertext followed by the 16-byte tag, base64."""
  import base64
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM
  check("nonce", nonce, "nonce")
  ct = AESGCM(body_key(audit_secret, genesis)).encrypt(bytes.fromhex(nonce), plaintext, digest)
  return {"kid": key_id(audit_secret), "nonce": nonce, "ct": base64.b64encode(ct).decode("ascii")}


def decrypt_body(enc, audit_secret, genesis, digest):
  """The plaintext, or `stored_copy_corrupt` for that copy: a wrong key, nonce, associated data or any changed byte."""
  import base64
  from cryptography.hazmat.primitives.ciphers.aead import AESGCM
  try:
    return AESGCM(body_key(audit_secret, genesis)).decrypt(bytes.fromhex(enc["nonce"]), base64.b64decode(enc["ct"]), digest)
  except Exception:
    raise AuditFormatError(CORRUPT, "the stored body does not decrypt") from None
