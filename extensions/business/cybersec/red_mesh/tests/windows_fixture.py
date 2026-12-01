"""Protocol bytes for the Windows probes (RM-166 Phase 4), built from the MS-NLMP, MS-RDPBCGR and MS-SMB2 layouts.

No Windows host runs on the lab (RM-166 ruling "Windows tier"), so these are synthetic reproductions of what a server
sends, not captures. The NTLM names are fake target text: tests assert none of them reaches a finding or raw data.
"""
import struct

HOST_NAME, DOMAIN_NAME = "SECRETHOST", "SECRETCORP"


def _av(av_id, text):
  data = text.encode("utf-16-le")
  return struct.pack("<HH", av_id, len(data)) + data


def challenge(version=(10, 0, 17763), host=HOST_NAME, domain=DOMAIN_NAME, with_version=True):
  """An NTLMSSP CHALLENGE (type 2) with a target name, the Version field and an AV_PAIR list."""
  info = _av(1, host) + _av(2, domain) + _av(3, host + "." + domain + ".local") + _av(4, domain + ".local") + b"\0\0\0\0"
  flags = 0xE2898215 if with_version else 0xE0898215 & ~0x02000000
  name = domain.encode("utf-16-le")
  head = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(name), len(name), 56) + struct.pack("<I", flags)
  ver = struct.pack("<BBH3xB", *version[:3], 15) if with_version else bytes(8)
  return head + b"\x11" * 8 + bytes(8) + struct.pack("<HHI", len(info), len(info), 56 + len(name)) + ver + name + info


def tpkt(payload):
  return b"\x03\x00" + struct.pack(">H", len(payload) + 4) + payload


def x224_confirm(neg_type=2, value=1):
  """X.224 Connection Confirm with an RDP_NEG_RSP (type 2: selectedProtocol) or RDP_NEG_FAILURE (type 3: code)."""
  neg = struct.pack("<BBHI", neg_type, 0, 8, value) if neg_type else b""
  return tpkt(bytes([6 + len(neg)]) + b"\xd0\x00\x00\x12\x34\x00" + neg)


def credssp_reply(ntlm):
  """A CredSSP TSRequest whose negoTokens carry `ntlm` (the exact DER does not matter to the parser)."""
  return b"\x30\x82\x01\x00\xa0\x03\x02\x01\x06\xa1\x82\x00\xf0\x30\x82\x00\xec\x30\x82\x00\xe8\xa0\x82\x00\xe4\x04\x82\x00\xe0" + ntlm


def smb2_header(command, status=0):
  return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, status, command, 1, 1, 0, 0, 0, 0, 0, bytes(16))


def smb2_negotiate_response():
  body = struct.pack("<HHHHI", 65, 1, 0x0202, 0, 0) + bytes(16) + bytes(40)  # signing enabled, not required
  return b"\x00" + struct.pack(">I", 64 + len(body))[1:] + smb2_header(0) + body


def smb2_session_challenge(ntlm):
  """The SESSION_SETUP reply to a NEGOTIATE: STATUS_MORE_PROCESSING_REQUIRED and the NTLM CHALLENGE in the blob."""
  body = struct.pack("<HHHH", 9, 0, 72, len(ntlm)) + ntlm
  return b"\x00" + struct.pack(">I", 64 + len(body))[1:] + smb2_header(1, 0xC0000016) + body


# --- a scripted TCP server on 127.0.0.1 (tests never dial another host) ---------------------------------------------
import datetime
import socket
import ssl
import tempfile
import threading
import time

_CERT = []


def _cert_files():
  """A throwaway self-signed certificate for the TLS step of a script, made once per process."""
  if not _CERT:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    directory = tempfile.mkdtemp()
    _CERT.extend((directory + "/c.pem", directory + "/k.pem"))
    open(_CERT[0], "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(_CERT[1], "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
  return _CERT


class Scripted:
  """Listens on 127.0.0.1. Connection n runs `scripts[n]`: a step is bytes (read once, then send them), `b""` (read
  once, send nothing), "greet:<bytes>" given as `Greet(b"..")` (send first, no read), or "TLS" (upgrade the
  connection). `received[n]` holds the chunks the server read on connection n; `connections` counts accepts."""

  def __init__(self, *scripts):
    self.scripts, self.received, self.connections = list(scripts), [], 0
    self._server = socket.socket()
    self._server.bind(("127.0.0.1", 0))
    self._server.listen(8)
    self.port = self._server.getsockname()[1]
    self._thread = threading.Thread(target=self._run, daemon=True)
    self._thread.start()

  def _run(self):
    while True:
      try:
        conn, _ = self._server.accept()
      except OSError:
        return
      index = self.connections
      self.connections += 1
      self.received.append([])
      script = self.scripts[index] if index < len(self.scripts) else []
      threading.Thread(target=self._serve, args=(conn, script, self.received[index]), daemon=True).start()

  def _serve(self, conn, script, seen):
    conn.settimeout(3)
    try:
      for step in script:
        if step == "TLS":
          ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
          ctx.load_cert_chain(*_cert_files())
          conn = ctx.wrap_socket(conn, server_side=True)
        elif isinstance(step, Greet):
          conn.sendall(step.data)
        elif isinstance(step, Split):  # read once, then send the reply in two writes with a gap between them
          seen.append(conn.recv(4096))
          conn.sendall(step.data[:step.at])
          time.sleep(step.gap)
          conn.sendall(step.data[step.at:])
        elif isinstance(step, Drip):  # one byte per interval, for up to 8 s: a server that never finishes
          for _ in range(int(8 / step.interval)):
            conn.sendall(step.byte)
            time.sleep(step.interval)
        elif isinstance(step, Loop):  # answer every chunk with `fn(chunk)` until the client closes
          while True:
            chunk = conn.recv(4096)
            seen.append(chunk)
            if not chunk:
              break
            reply = step.fn(chunk)
            if reply:
              conn.sendall(reply)
        else:
          seen.append(conn.recv(4096))
          if step:
            conn.sendall(step)
      conn.settimeout(0.3)  # hold the connection open briefly, so a late client read sees no early EOF
      try:
        seen.append(conn.recv(4096))  # anything sent after the script ran out
      except OSError:
        pass
    except OSError:
      pass
    finally:
      conn.close()

  def close(self):
    self._server.close()


class Greet:
  def __init__(self, data):
    self.data = data


class Loop:
  def __init__(self, fn):
    self.fn = fn


class Drip:
  def __init__(self, byte=b"x", interval=0.2):
    self.byte, self.interval = byte, interval


class Split:
  def __init__(self, data, at, gap=0.3):
    self.data, self.at, self.gap = data, at, gap
