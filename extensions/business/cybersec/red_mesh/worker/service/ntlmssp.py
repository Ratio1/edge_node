"""The one NTLMSSP parser (RM-166 Phase 4), shared by the RDP (CredSSP), WinRM (Negotiate) and SMB probes.

Read side only. The probes send the NEGOTIATE message below and nothing after it: no AUTHENTICATE message is built
here, so no credential can be sent (the engagement bans credential attempts). From the server's CHALLENGE only the
version and a domain-joined flag are kept; the target and AV_PAIR names are target text and are never returned.
"""
import struct
from ._base import AUTH_ONLY_SKIPPED

SKIPPED = AUTH_ONLY_SKIPPED  # raw `ntlm` value when the exchange is not sent
SIGNATURE = b"NTLMSSP\x00"
MAX_MESSAGE = 2048
# NEGOTIATE (type 1): UNICODE, OEM, REQUEST_TARGET, NTLM, ALWAYS_SIGN, NTLM2, TARGET_INFO, VERSION, 128, KEY_EXCH, 56.
# Empty domain and workstation fields, then a Windows 10 version field.
NEGOTIATE = (SIGNATURE + struct.pack("<II", 1, 0xE2088297) + struct.pack("<HHI", 0, 0, 40) * 2
             + struct.pack("<BBH3xB", 10, 0, 19041, 15))
_AV_NB_COMPUTER, _AV_NB_DOMAIN, _FLAG_VERSION = 1, 2, 0x02000000


def _der(tag, body):
  assert len(body) < 128  # every body built here is short
  return bytes([tag, len(body)]) + body


def credssp_request():
  """A CredSSP TSRequest (version 2) whose negoTokens hold the NEGOTIATE message, sent in the TLS tunnel of RDP."""
  token = _der(0x30, _der(0x30, _der(0xA0, _der(0x04, NEGOTIATE))))
  return _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0xA1, token))


def spnego_init():
  """A SPNEGO NegTokenInit that offers only the NTLMSSP mechanism, with the NEGOTIATE message as its first token."""
  mech = _der(0x06, b"\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a")
  init = _der(0x30, _der(0xA0, _der(0x30, mech)) + _der(0xA2, _der(0x04, NEGOTIATE)))
  return _der(0x60, _der(0x06, b"\x2b\x06\x01\x05\x05\x02") + _der(0xA0, init))


def parse_challenge(data):
  """`{"version": "10.0.17763" | None, "domain_joined": bool | None}` for the first CHALLENGE found in `data`, else None.

  The message may sit inside a SPNEGO, CredSSP or SMB wrapper, so it is found by its signature and type. Every read is
  bounds-checked: a truncated or hostile message gives None or None fields, never an exception.
  """
  start = data.find(SIGNATURE + b"\x02\x00\x00\x00")
  msg = data[start:start + MAX_MESSAGE] if start >= 0 else b""
  if len(msg) < 48:
    return None
  out = {"version": None, "domain_joined": None}
  if struct.unpack_from("<I", msg, 20)[0] & _FLAG_VERSION and len(msg) >= 56:
    major, minor, build = struct.unpack_from("<BBH", msg, 48)
    out["version"] = f"{major}.{minor}.{build}"
  length, _, offset = struct.unpack_from("<HHI", msg, 40)
  info, names = msg[offset:offset + length], {}
  while len(info) >= 4:  # AV_PAIRs: id, length, value; id 0 ends the list
    av_id, av_len = struct.unpack_from("<HH", info)
    if av_id == 0:
      break
    names[av_id] = info[4:4 + av_len].lower()
    info = info[4 + av_len:]
  if _AV_NB_COMPUTER in names and _AV_NB_DOMAIN in names:  # a standalone host names itself as its domain
    out["domain_joined"] = names[_AV_NB_COMPUTER] != names[_AV_NB_DOMAIN]
  return out
