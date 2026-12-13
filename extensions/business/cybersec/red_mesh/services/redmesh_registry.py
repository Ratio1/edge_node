"""RM-295: the edge-node side of the per-deployment RedMesh registry (RM-294).

Pure helpers first (commitments, EIP-712 digest, node signature), then the chain calls through a
`w3` object (a `web3.Web3`, or a fake in tests). Nothing here reads the node's EVM key: the
deployment key `ATTESTATION.PRIVATE_KEY` signs the typed data and sends the transaction.

Commitments follow the `redmesh-attestation-sc` README ("Encoding and commitments"). The preimage
and the salt of each commitment stay on the node, in the attestation's metadata
(`commitment_plaintext`); only hashes go on chain.
"""
import hmac
import json
import re
from hashlib import sha256
from pathlib import Path

from .redmesh_registry_abi import CONTRACT_VERSION, REGISTRY_ABI

# RM-313 Thin V2: the audit record log (`record(bytes32[])`, `recordedAt`, `sender`, `Recorded`), the byte-identical copy of
# the contract repository's ABI (`abi/SOURCE.md`). Its functions and events are looked up beside the registry's.
RECORD_LOG_ABI = json.loads((Path(__file__).resolve().parent.parent / "abi" / "AuditRecordLog.json").read_text())

# The EVM chain an edge `evm_network` must be on for the registry to be usable. Base Sepolia serves
# testnet and devnet (RM-141 uses the same mapping); Base is mainnet.
EVM_NETWORK_CHAIN_IDS = {"mainnet": 8453, "testnet": 84532, "devnet": 84532}

# simplicity: one fixed sentinel for a launch without an engagement hash (the contract rejects zero);
# revisit when RM-105 makes every attested job carry an engagement.
NO_ENGAGEMENT_TEXT = "redmesh.engagement/none"

TYPE_STRINGS = {
  "JobStarted": ("JobStarted(bytes32 executionIdHash,bytes32 tenantIdHash,bytes32 operationDigest,"
                 "bytes32 workerSetHash,uint8 testMode,uint32 nodeCount,bytes32 engagementHash,"
                 "bytes32 nodeAddressHash)"),
  "TestCompleted": ("TestCompleted(bytes32 executionIdHash,bytes32 tenantIdHash,bytes32 reportCommitment,"
                    "bytes32 vulnerabilityScoreCommitment,uint8 testMode,uint32 nodeCount,"
                    "bytes32 nodeAddressHash)"),
}
TYPE_FIELDS = {
  "JobStarted": [("executionIdHash", "bytes32"), ("tenantIdHash", "bytes32"), ("operationDigest", "bytes32"),
                 ("workerSetHash", "bytes32"), ("testMode", "uint8"), ("nodeCount", "uint32"),
                 ("engagementHash", "bytes32"), ("nodeAddressHash", "bytes32")],
  "TestCompleted": [("executionIdHash", "bytes32"), ("tenantIdHash", "bytes32"), ("reportCommitment", "bytes32"),
                    ("vulnerabilityScoreCommitment", "bytes32"), ("testMode", "uint8"), ("nodeCount", "uint32"),
                    ("nodeAddressHash", "bytes32")],
}
# RM-105 phase 2: the attestor-only engagement anchors carry no node signature, so they have no `TYPE_STRINGS`
# entry. Their signed fields are the call's arguments, which is what the receipt read-back compares.
_ENGAGEMENT_FIELDS = [("tenantIdHash", "bytes32"), ("engagementIdHash", "bytes32"), ("engagementHash", "bytes32")]
TYPE_FIELDS["EngagementAnchored"] = TYPE_FIELDS["EngagementRevoked"] = _ENGAGEMENT_FIELDS
# RM-291 phase 2: the audit checkpoint is signed by a node (EIP-712 `AuditCheckpoint`) and anchored under the
# `AuditCheckpointAnchored` event, whose signed fields are the same four. `nodeSignature` is the call's fifth
# argument and not one of them.
TYPE_STRINGS["AuditCheckpoint"] = "AuditCheckpoint(bytes32 chainIdHash,uint64 seqFrom,uint64 seqTo,bytes32 rootHash)"
_AUDIT_FIELDS = [("chainIdHash", "bytes32"), ("seqFrom", "uint64"), ("seqTo", "uint64"), ("rootHash", "bytes32")]
TYPE_FIELDS["AuditCheckpoint"] = TYPE_FIELDS["AuditCheckpointAnchored"] = _AUDIT_FIELDS
EVENT_NAMES = {"jobStarted": "JobStarted", "testCompleted": "TestCompleted",
               "anchorEngagement": "EngagementAnchored", "revokeEngagement": "EngagementRevoked",
               "anchorAuditCheckpoint": "AuditCheckpointAnchored"}


class RegistryError(Exception):
  """A registry call failed; `name` is the decoded contract error or a local reason."""

  def __init__(self, name, message=None, args_=None):
    super().__init__(message or name)
    self.name = name
    self.error_args = args_ or ()


# --- hashing -----------------------------------------------------------------------------------

def keccak(data: bytes) -> bytes:
  from eth_utils import keccak as _keccak
  return _keccak(data)


def abi_encode(types, values) -> bytes:
  from eth_abi import encode
  return encode(types, values)


def derive_salt(private_key: str, purpose: str, job_id: str) -> bytes:
  """A 32-byte salt that depends only on the deployment key, the purpose and the job.

  The source of a NEW salt; once a job's inputs are stored (`redmesh_attestation_inputs`) every retry
  reads them back and never derives again. The key is normalised to its 32 raw bytes (`0x...` and bare
  hex are one key) and a subkey `HMAC(key, "redmesh.salt-key/1")` does the work, so the signing key is
  never the HMAC key of the salt. Nobody without the key can recompute a salt.
  """
  key = _bytes(private_key.strip())
  if len(key) != 32:
    raise ValueError("the deployment key must be 32 bytes of hex")
  subkey = hmac.new(key, b"redmesh.salt-key/1", sha256).digest()
  return hmac.new(subkey, f"redmesh.salt/1|{purpose}|{job_id}".encode("utf-8"), sha256).digest()


def _hex(data: bytes) -> str:
  return "0x" + data.hex()


def _bytes(value) -> bytes:
  """Bytes of a 0x hex string (or bytes), for stored hashes and salts."""
  if isinstance(value, (bytes, bytearray)):
    return bytes(value)
  return bytes.fromhex(value[2:] if value.startswith("0x") else value)


NODE_SIGNATURE_DOMAIN = keccak(b"redmesh.node-signature/1")


def tenant_id_hash(tenant_id: str) -> bytes:
  return keccak(b"redmesh.tenant/1" + tenant_id.encode("utf-8"))


def audit_chain_id_hash(chain_id: str) -> bytes:
  """keccak256 of the UTF-8 tag `redmesh.audit-chain/1` followed by the UTF-8 audit chain id; no separator."""
  return keccak(b"redmesh.audit-chain/1" + chain_id.encode("utf-8"))


def audit_checkpoint_key(chain_id_hash: bytes, seq_to: int) -> bytes:
  return keccak(abi_encode(["string", "bytes32", "uint64"], ["redmesh.audit-checkpoint/1", chain_id_hash, seq_to]))


def _salted(domain: str, salt: bytes, canonical: bytes) -> bytes:
  return keccak(abi_encode(["string", "bytes32", "bytes32"], [domain, salt, keccak(canonical)]))


def execution_id_hash(job_id: str, salt: bytes) -> bytes:
  return _salted("redmesh.execution/1", salt, job_id.encode("utf-8"))


def engagement_id_hash(engagement_id: str, salt: bytes) -> bytes:
  return _salted("redmesh.engagement-id/1", salt, engagement_id.encode("utf-8"))


def report_sha256(report_bytes) -> bytes:
  """SHA-256 of the exact report bytes (the file stored in R1FS), as the RM-294 README names it."""
  if not isinstance(report_bytes, (bytes, bytearray)) or not report_bytes:
    raise ValueError("a report commitment needs the report bytes")
  return sha256(bytes(report_bytes)).digest()


def report_commitment(report_digest: bytes, salt: bytes) -> bytes:
  """keccak256(abi.encode("redmesh.report/1", salt, reportSha256)); `report_digest` is `report_sha256(...)`."""
  return keccak(abi_encode(["string", "bytes32", "bytes32"], ["redmesh.report/1", salt, report_digest]))


def score_commitment(score: int, salt: bytes) -> bytes:
  return _salted("redmesh.vulnerability-score/1", salt, abi_encode(["uint256"], [score]))


def node_address_hash(eth_address: str) -> bytes:
  return keccak(abi_encode(["string", "address"], ["redmesh.node/1", eth_address]))


def worker_set_hash(eth_addresses) -> bytes:
  """keccak256(abi.encodePacked(address[])) over the lowercased, de-duplicated, sorted addresses;
  32 zero bytes for an empty set."""
  unique = sorted({addr.lower() for addr in eth_addresses})
  if not unique:
    return bytes(32)
  return keccak(b"".join(bytes(12) + bytes.fromhex(addr[2:]) for addr in unique))


def no_engagement_hash() -> bytes:
  return keccak(NO_ENGAGEMENT_TEXT.encode("utf-8"))


# --- typed data and node signature -------------------------------------------------------------

def eip712_digest(chain_id: int, registry_address: str, primary: str, message: dict) -> bytes:
  domain_separator = keccak(abi_encode(
    ["bytes32", "bytes32", "bytes32", "uint256", "address"],
    [keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
     keccak(b"RedMeshRegistry"), keccak(b"1"), chain_id, registry_address]))
  fields = TYPE_FIELDS[primary]
  struct_hash = keccak(abi_encode(
    ["bytes32"] + [kind for _, kind in fields],
    [keccak(TYPE_STRINGS[primary].encode("utf-8"))] + [message[name] for name, _ in fields]))
  return keccak(b"\x19\x01" + domain_separator + struct_hash)


def audit_checkpoint_args(private_key: str, chain_id: int, registry_address: str, message: dict) -> list:
  """The five arguments of `anchorAuditCheckpoint`: the four signed fields and the node's signature."""
  signature = node_signature(private_key, eip712_digest(chain_id, registry_address, "AuditCheckpoint", message))
  return [message[name] for name, _ in _AUDIT_FIELDS] + [signature]


def node_signature(private_key: str, digest: bytes) -> bytes:
  """EIP-191 signature, by the deployment key, over keccak256(NODE_SIGNATURE_DOMAIN || eip712Digest)."""
  from eth_account import Account
  from eth_account.messages import encode_defunct
  signed = Account.sign_message(encode_defunct(primitive=keccak(NODE_SIGNATURE_DOMAIN + digest)), private_key)
  return bytes(signed.signature)


# --- ABI helpers -------------------------------------------------------------------------------

def _abi_entry(kind, name):
  for entry in REGISTRY_ABI + RECORD_LOG_ABI:
    if entry["type"] == kind and entry.get("name") == name:
      return entry
  raise KeyError(f"{kind} {name} is not in the vendored registry ABI")


def _signature(entry):
  return f"{entry['name']}({','.join(item['type'] for item in entry['inputs'])})"


def encode_call(function_name: str, args) -> bytes:
  entry = _abi_entry("function", function_name)
  return keccak(_signature(entry).encode())[:4] + abi_encode([i["type"] for i in entry["inputs"]], list(args))


def _error_selectors():
  return {keccak(_signature(e).encode())[:4]: e for e in REGISTRY_ABI + RECORD_LOG_ABI if e["type"] == "error"}


def decode_revert(exc) -> RegistryError | None:
  """The registry error named by a revert, from the exception's data, or None when it carries none."""
  texts = [str(item) for item in getattr(exc, "args", ())] + [str(exc)]
  data = getattr(exc, "data", None)
  if isinstance(data, str):
    texts.insert(0, data)
  selectors = _error_selectors()
  for text in texts:
    for match in re.finditer(r"0x([0-9a-fA-F]{8,})", text):
      digits = match.group(1)
      raw = bytes.fromhex(digits[:len(digits) - len(digits) % 2])
      entry = selectors.get(raw[:4])
      if entry is None:
        continue
      types = [i["type"] for i in entry["inputs"]]
      try:
        from eth_abi import decode
        values = tuple(decode(types, raw[4:])) if types else ()
      except Exception:
        values = ()
      return RegistryError(entry["name"], f"registry reverted: {entry['name']}", values)
  return None


# --- chain calls -------------------------------------------------------------------------------

def _tx_hash_hex(value) -> str:
  if isinstance(value, str):
    return value if value.startswith("0x") else "0x" + value
  return "0x" + bytes(value).hex()


def sign_registry_call(w3, private_key: str, registry_address: str, function_name: str, args, *, chain_id=None,
                       max_cost_wei=None, quote=None, **plan) -> tuple[bytes, str, int]:
  """Sign one registry transaction from the deployment key without sending it; `(raw bytes, tx hash, nonce)`.

  The hash is the keccak of the signed bytes, so a caller can record it before `w3.eth.send_raw_transaction(raw)`
  (RM-105 phase 2: the row is written first, so a lost response never leaves a sent transaction unrecorded).
  `chain_id` (default: the RPC's) is signed as given; `max_cost_wei`, `quote` and `plan` (`nonce`, `fees`, `floor`,
  `l1`: the chain service's) are `_prepare`'s.
  """
  raw, nonce = _prepare(w3, private_key, registry_address, function_name, args,
                        int(w3.eth.chain_id) if chain_id is None else int(chain_id), max_cost_wei, quote, **plan)
  return raw, "0x" + keccak(bytes(raw)).hex(), nonce


L1_GAS_PRICE_ORACLE = "0x420000000000000000000000000000000000000F"  # OP-stack (Base) predeploy
CAP_HEADROOM = 2  # a send needs this multiple of its quoted worst case left in the budget
L1_FEE_MARGIN_PERCENT = 25  # on the L1 part: the oracle's answer moves with the L1 base fee until the block


def _l1_fee_wei(w3, raw) -> int:
  """The L1 data fee of one signed raw transaction, from Base's GasPriceOracle `getL1Fee(bytes)`.

  Fails closed: any oracle error is `l1_fee_unavailable`, never a zero fee. A chain whose oracle address holds no code
  (not an OP-stack chain) has no L1 data fee: zero. A code read that fails is not that answer; the call below decides."""
  from eth_abi import decode, encode
  try:
    try:
      if not bytes(w3.eth.get_code(L1_GAS_PRICE_ORACLE)):
        return 0
    except Exception:
      pass
    data = keccak(b"getL1Fee(bytes)")[:4] + encode(["bytes"], [bytes(raw)])
    answer = w3.eth.call({"to": L1_GAS_PRICE_ORACLE, "data": "0x" + data.hex()})
    return int(decode(["uint256"], bytes(answer))[0])
  except Exception as exc:
    raise RegistryError("l1_fee_unavailable", f"the L1 data fee could not be read: {type(exc).__name__}") from None


FEE_BUMP_PERCENT = 25  # a replacement of a pending transaction pays this much more (nodes ask for 10 percent)


def _bumped(value, floor):
  """`value`, or `floor` plus `FEE_BUMP_PERCENT` when that is more: a replacement must outbid the transaction it replaces."""
  return max(int(value), -(-int(floor) * (100 + FEE_BUMP_PERCENT) // 100)) if floor else int(value)


def fee_plan(w3, floor=None):
  """The fee fields to sign: EIP-1559 (`max_fee`, `tip`) when the latest block has a base fee, else legacy (`gas_price`). `floor` is the
  fees of the transaction being replaced (same fields): each field is raised to `FEE_BUMP_PERCENT` above it."""
  floor = floor or {}
  base = None
  try:
    block = w3.eth.get_block("latest")
    base = block.get("baseFeePerGas") if isinstance(block, dict) else None
    base = int(base, 16) if isinstance(base, str) else base
  except Exception:
    base = None
  if base is None:
    return {"gas_price": _bumped(w3.eth.gas_price, floor.get("gas_price"))}
  try:
    tip = int(w3.eth.max_priority_fee)
  except Exception:
    tip = max(int(w3.eth.gas_price) - int(base), 0)
  tip = _bumped(tip, floor.get("tip"))
  return {"max_fee": max(_bumped(2 * int(base) + tip, floor.get("max_fee")), tip), "tip": tip}


def _prepare(w3, private_key, registry_address, function_name, args, chain_id, max_cost_wei=None, quote=None, *, nonce=None,
             fees=False, floor=None, l1=False):
  """The signed raw transaction and its nonce.

  Pending nonce; a gas estimate that reverts raises the decoded `RegistryError` (an `AlreadyAnchored` among
  them); the sender's balance must cover the gas. `max_cost_wei` bounds the worst-case cost (gas limit times
  price) of the values that are signed, plus the L1 data fee of the signed bytes (OP-stack chains only: a cap
  makes the oracle call, and a failing oracle refuses). Headroom rule: the L2 worst case plus the L1 fee with its
  margin, times `CAP_HEADROOM`, must fit `max_cost_wei`; the L1 fee can rise between quote and inclusion, so the
  cap cannot be exact, but an overshoot needs the L1 fee to more than double within one block. A `quote` dict, when
  given, receives `l1_fee` (with margin) for the caller's own accounting.

  The chain service's options (V1 callers leave them off): `nonce` signs at that nonce (a replacement); `fees` signs
  with EIP-1559 fields where the chain has a base fee (`fee_plan`), `floor` being the fees to outbid; `l1` reads the L1 data fee
  whether or not a cap is set and counts it in the funds check. A `quote` dict then also receives `gas` and `fee`.
  """
  from eth_account import Account
  account = Account.from_key(private_key)
  nonce = int(w3.eth.get_transaction_count(account.address, "pending")) if nonce is None else int(nonce)
  tx = {"from": account.address, "to": registry_address, "data": _hex(encode_call(function_name, args)), "value": 0,
        "chainId": chain_id, "nonce": nonce}
  try:
    gas = int(w3.eth.estimate_gas(tx))
  except Exception as exc:
    decoded = decode_revert(exc)
    if decoded is not None:
      raise decoded from exc
    raise
  fee = fee_plan(w3, floor) if fees else {"gas_price": int(w3.eth.gas_price)}
  gas_price = fee.get("max_fee", fee.get("gas_price"))  # the worst-case price per gas
  tx["gas"] = gas + gas // 5
  if "max_fee" in fee:
    tx["maxFeePerGas"], tx["maxPriorityFeePerGas"], tx["type"] = fee["max_fee"], fee["tip"], 2
  else:
    tx["gasPrice"] = gas_price
  if max_cost_wei is not None and tx["gas"] * gas_price > max_cost_wei:
    raise RegistryError("over_cost_cap", "the transaction's worst-case cost is over the allowed cost")
  balance = int(w3.eth.get_balance(account.address))
  if balance < tx["gas"] * gas_price:
    raise RegistryError("insufficient_funds", "the transaction key cannot pay for the gas")
  tx.pop("from")
  signed = Account.sign_transaction(tx, private_key)
  raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
  if quote is not None:
    quote.update(gas=tx["gas"], fee=fee, nonce=nonce)
  if max_cost_wei is not None or l1:
    l1_fee = _l1_fee_wei(w3, raw)
    l1_quoted = l1_fee + l1_fee * L1_FEE_MARGIN_PERCENT // 100
    if quote is not None:
      quote["l1_fee"] = l1_quoted
    if max_cost_wei is not None and CAP_HEADROOM * (tx["gas"] * gas_price + l1_quoted) > max_cost_wei:
      raise RegistryError("over_cost_cap", "the transaction's worst-case cost is over the allowed cost")
    if l1 and balance < tx["gas"] * gas_price + l1_quoted:
      raise RegistryError("insufficient_funds", "the transaction key cannot pay for the gas and the L1 data fee")
  return raw, nonce


def _broadcast(w3, private_key, registry_address, function_name, args, nonce_retries, chain_id=None, max_cost_wei=None,
               quote=None):
  """Sign and send; the hash as the RPC returned it. Retried when the node says "nonce too low" (several nodes
  share the key). `send_registry_call` adds the wait. A pinned `chain_id` is signed as given and refused when
  the RPC answers another one."""
  live = int(w3.eth.chain_id)
  if chain_id is not None and live != chain_id:
    raise RegistryError("wrong_chain", f"the RPC is on chain {live}, not the pinned {chain_id}")
  chain_id = live
  attempt = 0
  while True:
    raw, nonce = _prepare(w3, private_key, registry_address, function_name, args, chain_id, max_cost_wei, quote)
    try:
      return w3.eth.send_raw_transaction(raw), nonce
    except Exception as exc:
      if "nonce too low" in str(exc).lower() and attempt < nonce_retries:
        attempt += 1
        continue
      raise


def send_registry_call(w3, private_key: str, registry_address: str, function_name: str, args, *,
                       nonce_retries: int = 2, receipt_timeout: int = 120, chain_id=None, max_cost_wei=None, quote=None) -> str:
  """Send one registry transaction from the deployment key and wait for it; the transaction hash.

  A mined revert raises; so does a status-1 receipt without the registry's event.
  """
  tx_hash, _ = _broadcast(w3, private_key, registry_address, function_name, args, nonce_retries,
                              chain_id, max_cost_wei, quote)
  receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=receipt_timeout)
  if receipt["status"] != 1:
    raise RegistryError("reverted", f"registry transaction {_tx_hash_hex(tx_hash)} was mined as a revert")
  if receipt_event(receipt, registry_address, function_name, expected_message(function_name, args)) is None:
    # A status-1 receipt from a contract that does not emit the event anchored nothing.
    raise RegistryError("event_missing_in_receipt",
                        f"registry transaction {_tx_hash_hex(tx_hash)} holds no {EVENT_NAMES[function_name]} event "
                        "from the configured registry")
  return _tx_hash_hex(tx_hash)


def expected_message(function_name: str, args) -> dict:
  """The signed fields of a call's arguments (the node signature is not one of them), by name."""
  return {name: value for (name, _), value in zip(TYPE_FIELDS[EVENT_NAMES[function_name]], args)}


def event_matches(event_name: str, event: dict, expected: dict) -> bool:
  """True when every signed field of `expected` (commitments, mode, count) equals the event's."""
  for name, kind in TYPE_FIELDS[event_name]:
    onchain = event.get(name)
    if onchain is None:
      return False
    if kind == "bytes32":
      if bytes(onchain) != bytes(expected[name]):
        return False
    elif int(onchain) != int(expected[name]):
      return False
  return True


def hex_hash(value):
  """A block hash (`HexBytes`, bytes or hex text) as lowercase hex without `0x`; None when there is none."""
  if value is None:
    return None
  return (bytes(value).hex() if isinstance(value, (bytes, bytearray)) else str(value).lower().removeprefix("0x"))


def _log_topics(log):
  return [bytes(t) if not isinstance(t, str) else _bytes(t) for t in log["topics"]]


def receipt_event(receipt, registry_address: str, function_name: str, expected: dict):
  """The decoded event of the configured registry in a receipt that equals `expected`, else None."""
  event_name = EVENT_NAMES[function_name]
  for log in receipt.get("logs") or []:
    if str(log["address"]).lower() != registry_address.lower():
      continue  # an event of another contract is never read
    try:
      event = decode_event(event_name, log)
    except Exception:
      continue
    if event_matches(event_name, event, expected):
      return event
  return None


def anchor_key(action_tag: str, scope_hash: bytes, identity_hash: bytes) -> bytes:
  return keccak(abi_encode(["string", "string", "bytes32", "bytes32"],
                           ["redmesh.anchor/1", action_tag, scope_hash, identity_hash]))


def _call(w3, registry_address, function_name, args):
  entry = _abi_entry("function", function_name)
  raw = w3.eth.call({"to": registry_address, "data": _hex(encode_call(function_name, args))})
  from eth_abi import decode
  return decode([o["type"] for o in entry["outputs"]], bytes(raw))


def recorded_at(w3, record_log_address: str, content_hash: bytes, tag: str = "latest") -> int:
  """`AuditRecordLog.recordedAt(hash)` read at the block `tag` (`finalized`, `safe`, `latest`): the block time, 0 when unknown."""
  entry = _abi_entry("function", "recordedAt")
  from eth_abi import decode
  raw = w3.eth.call({"to": record_log_address, "data": _hex(encode_call("recordedAt", [content_hash]))}, tag)
  return int(decode([o["type"] for o in entry["outputs"]], bytes(raw))[0])


def record_log_sender(w3, record_log_address: str) -> str:
  """`AuditRecordLog.sender()`: the one wallet the contract accepts `record` from."""
  from eth_abi import decode
  raw = w3.eth.call({"to": record_log_address, "data": _hex(encode_call("sender", []))})
  return decode(["address"], bytes(raw))[0]


def event_topic(event_name: str) -> bytes:
  return keccak(_signature(_abi_entry("event", event_name)).encode())


def decode_event(event_name: str, log) -> dict:
  """The named arguments of one registry log."""
  from eth_abi import decode
  entry = _abi_entry("event", event_name)
  topics = [bytes(t) if not isinstance(t, str) else _bytes(t) for t in log["topics"]]
  if topics[0] != event_topic(event_name):
    raise RegistryError("unexpected_event", f"log is not a {event_name} event")
  indexed = [i for i in entry["inputs"] if i["indexed"]]
  plain = [i for i in entry["inputs"] if not i["indexed"]]
  out = {}
  for item, topic in zip(indexed, topics[1:]):
    out[item["name"]] = decode([item["type"]], topic)[0]
  data = log["data"]
  values = decode([i["type"] for i in plain], _bytes(data) if isinstance(data, str) else bytes(data))
  out.update({item["name"]: value for item, value in zip(plain, values)})
  return out


def event_evidence(tx_hash: str, event: dict) -> dict:
  """A decoded event as JSON-safe evidence (bytes as hex)."""
  return {"tx_hash": tx_hash,
          "event": {name: (_hex(bytes(value)) if isinstance(value, (bytes, bytearray)) else value)
                    for name, value in event.items()}}


def _block_time(w3, number: int):
  """A block's timestamp, or None when the RPC does not serve it. Pruning removes a prefix of history, so an
  unreadable block is treated as older than any readable one; a transient error only makes the exact
  timestamp check after the search fail."""
  try:
    return int(w3.eth.get_block(number)["timestamp"])
  except Exception as exc:
    if getattr(exc, "propagate", False):
      raise  # a caller's own stop (the anchor sweep's time budget) is not a missing block
    return None


def anchored_at(w3, registry_address: str, function_name: str, scope_hash: bytes, identity_hash: bytes) -> int:
  """The block timestamp the registry holds for an anchor key; 0 when it is not anchored."""
  return int(_call(w3, registry_address, "anchoredAt", [anchor_key(function_name, scope_hash, identity_hash)])[0])


def find_anchor_event(w3, registry_address: str, function_name: str, scope_hash: bytes, identity_hash: bytes,
                      expected: dict, from_block: int = 0, progress: dict = None):
  """The event that anchored a key, found from `anchoredAt` (a timestamp) by binary search to the one
  block that holds it. `{"tx_hash", "event", "block", "block_hash", "matches"}`, or None when the key is not anchored or no log
  qualifies. A log qualifies only when the configured registry emitted it and its topics are the
  anchor's own tenant and execution; `matches` is True when its signed fields all equal `expected`
  (a mismatch is returned, not hidden, so the caller can keep it as evidence). The search starts at
  `from_block` (the registry's create block); blocks a pruned RPC no longer serves count as older than the
  anchor. An RPC error, an unreadable anchoring block, or only malformed logs is `RegistryError
  ("reconcile_rpc_error")`, and a `from_block` above the anchoring block or the chain head is
  `RegistryError("reconcile_deploy_block_too_high")`: never None, so neither is taken for "not anchored".

  `progress` is a dict the caller keeps for this key between calls: the bisection saves its `low` and `high`
  there after every step, and the anchoring `block` once identified, so a call that is cut short (a time
  budget) resumes where it stopped instead of starting over. It is cleared when the search ends, found or
  failed, and when the key reads as not anchored."""
  event_name = EVENT_NAMES[function_name]
  try:
    anchored = int(_call(w3, registry_address, "anchoredAt", [anchor_key(function_name, scope_hash, identity_hash)])[0])
    if anchored == 0:
      if progress is not None:
        progress.clear()  # not anchored (any more): a saved range belongs to nothing
      return None
    start, head = int(from_block), int(w3.eth.block_number)
    resume = progress is not None and progress.get("anchored") == anchored and progress.get("start") == start
    if progress is not None and not resume:
      progress.clear()  # a new search: nothing of an older one (its range or candidate block) carries over
    low, high = (progress["low"], progress["high"]) if resume else (start, head)
    too_high, found_block = start > head, False
    while not too_high and low < high:
      mid = (low + high) // 2
      at = _block_time(w3, mid)
      if at is None or at < anchored:
        low = mid + 1
      else:
        high = mid
      if progress is not None:
        progress.update(anchored=anchored, start=start, low=low, high=high)
    if not too_high and resume and "block" in progress:
      low, found_block = progress["block"], True  # an earlier call identified the block; only the logs are left
    elif not too_high:
      # anchoredAt is the anchoring block's timestamp, so only that block may be searched for logs. Ending on
      # the start block after the anchor time means the deploy block is too high; any other difference means
      # the anchoring block could not be read.
      at = _block_time(w3, low)
      found_block = at == anchored
      too_high = not found_block and low == start and at is not None and at > anchored
      if found_block and progress is not None:
        progress.update(anchored=anchored, start=start, low=low, high=high, block=low)
    logs = w3.eth.get_logs({"address": registry_address, "fromBlock": low, "toBlock": low,
                            "topics": [_hex(event_topic(event_name)), _hex(scope_hash), _hex(identity_hash)]}) if found_block else None
  except Exception as exc:
    raise RegistryError("reconcile_rpc_error", f"the anchoring event could not be searched ({type(exc).__name__})") from None
  if progress is not None:
    progress.clear()  # the search ended; an error above keeps the narrowed range for the next call
  if too_high:
    raise RegistryError("reconcile_deploy_block_too_high",
                        "ATTESTATION.REGISTRY_DEPLOY_BLOCK is above the anchoring block or the chain head")
  if not found_block:
    raise RegistryError("reconcile_rpc_error", "the anchoring block could not be read")
  # A malformed log is skipped, so it cannot hide a valid anchor in the same response. The registry anchors a
  # key once, so a valid same-key event from it is the anchor even when it does not match. If no valid event
  # is found and any log was malformed, the result is unknown: reconcile_rpc_error, never None.
  first, malformed = None, False
  for log in logs or []:
    try:
      address, topics, tx_hash = str(log["address"]), _log_topics(log), _tx_hash_hex(log["transactionHash"])
    except Exception:
      malformed = True
      continue
    if address.lower() != registry_address.lower():
      continue
    if len(topics) != 3 or topics[0] != event_topic(event_name) or topics[1] != scope_hash or topics[2] != identity_hash:
      continue
    try:
      event = decode_event(event_name, log)
    except Exception:
      malformed = True
      continue
    found = {"tx_hash": tx_hash, "event": event, "block": int(low), "block_hash": hex_hash(log.get("blockHash")),
             "matches": event_matches(event_name, event, expected)}
    if found["matches"]:
      return found
    first = first or found
  if first is None and malformed:
    raise RegistryError("reconcile_rpc_error", "the RPC returned a malformed log")
  return first


def check_registry(w3, registry_address: str, expected_chain_id) -> tuple[bool, str]:
  """Startup check: the RPC is on the node's EVM chain and the address holds contract code."""
  chain_id = int(w3.eth.chain_id)
  if expected_chain_id is None or chain_id != int(expected_chain_id):
    return False, f"chain_id_mismatch (rpc {chain_id}, expected {expected_chain_id})"
  code = w3.eth.get_code(registry_address)
  if not bytes(code):
    return False, "registry_has_no_code"
  return True, "ok"


REGISTRY_CREATED_TOPIC = keccak(b"RegistryCreated(bytes32,address,address,address,uint64)")


AUDIT_EVENT_PAGE_BLOCKS = 5000  # one getLogs call spans at most this many blocks (public RPCs cap the range)


FACTORY_MAX_PAGES = 20          # the factory check reads at most this many pages (a launch-path call): the scan is bounded


def check_factory(w3, config) -> tuple[bool, str]:
  """RM-291 phase 6: the pinned factory emitted `RegistryCreated` for the configured registry and the pinned
  `deploymentIdHash`. `(True, "unpinned")` when no pin is configured, `(False, "factory_pin_invalid")` for a
  half-set or malformed pin, `(False, "registry_not_created_by_factory")` when no such log exists. An RPC
  error or an unfinished scan (`RegistryError` `factory_scan_incomplete`) propagates (the caller keeps its state). Only the registry and hash topics are filtered on; each
  returned log is checked again, so a node that ignores the filter cannot vouch for a look-alike."""
  state = config["FACTORY_STATE"]
  if state != "ok":
    return (True, "unpinned") if state == "unpinned" else (False, "factory_pin_invalid")
  factory = config["FACTORY_ADDRESS"]
  topics = [REGISTRY_CREATED_TOPIC, _bytes(config["DEPLOYMENT_ID_HASH"]), _bytes(config["REGISTRY_ADDRESS"]).rjust(32, b"\0")]
  # Pages of `AUDIT_EVENT_PAGE_BLOCKS` blocks from the registry's create block to the head (public RPCs cap the
  # getLogs range); stops at the first page with a match. A read error propagates from any page. A negative
  # answer reads every page up to the head, so `REGISTRY_DEPLOY_BLOCK` should sit near the create block. The scan
  # is bounded to `FACTORY_MAX_PAGES` pages; a scan that ends there unanswered raises (an unanswered scan is not a "no").
  head = int(w3.eth.block_number)
  start = int(config["REGISTRY_DEPLOY_BLOCK"])
  pages = 0
  while start <= head:
    if pages >= FACTORY_MAX_PAGES:
      raise RegistryError("factory_scan_incomplete", "the factory log scan hit its page cap: set ATTESTATION.REGISTRY_DEPLOY_BLOCK near the registry's create block")
    pages += 1
    end = min(head, start + AUDIT_EVENT_PAGE_BLOCKS - 1)
    logs = w3.eth.get_logs({"address": factory, "fromBlock": start, "toBlock": end,
                            "topics": [_hex(t) for t in topics]})
    for log in logs:
      try:
        have = [bytes(t) if not isinstance(t, str) else _bytes(t) for t in log["topics"][:3]]
      except Exception:
        continue
      if str(log["address"]).lower() == factory.lower() and have == topics and not log.get("removed"):
        return True, "ok"
    start = end + 1
  return False, "registry_not_created_by_factory"


AUDIT_EVENT_MAX_PAGES = 20      # one call reads at most this many pages: the scan is bounded, not exhaustive


def audit_checkpoint_events(w3, registry_address: str, chain_id_hash: bytes, from_block: int):
  """RM-291 phase 8: `(events, complete)` for every `AuditCheckpointAnchored` log of the audit chain `chain_id_hash`, read
  from `from_block` (`REGISTRY_DEPLOY_BLOCK`, as `check_factory` does) to the head in pages of `AUDIT_EVENT_PAGE_BLOCKS`
  blocks. Each event is `{seq_from, seq_to, root_hash, attestor, tx_hash, block}` (hex for bytes). `complete` is False when
  the `AUDIT_EVENT_MAX_PAGES` cap ended the scan before the head. Only the event and chain topics are filtered on; each
  returned log is checked again (address, topics, not removed), so a node that ignores the filter adds and hides nothing.
  Fails closed: an RPC error, a malformed log from the registry or a `from_block` above the head is a `RegistryError`
  (`audit_events_rpc_error`, `audit_events_malformed`, `reconcile_deploy_block_too_high`), never an empty list."""
  topic = event_topic("AuditCheckpointAnchored")
  try:
    head = int(w3.eth.block_number)
    start = int(from_block)
    if start > head:
      raise RegistryError("reconcile_deploy_block_too_high", "ATTESTATION.REGISTRY_DEPLOY_BLOCK is above the chain head")
    events, pages = [], 0
    while start <= head and pages < AUDIT_EVENT_MAX_PAGES:
      end = min(head, start + AUDIT_EVENT_PAGE_BLOCKS - 1)
      logs = w3.eth.get_logs({"address": registry_address, "fromBlock": start, "toBlock": end,
                              "topics": [_hex(topic), _hex(chain_id_hash)]})
      for log in logs:
        try:
          topics = _log_topics(log)
          mine = str(log["address"]).lower() == registry_address.lower() and topics[:2] == [topic, chain_id_hash]
          if not mine or log.get("removed") or not start <= int(log["blockNumber"]) <= end:
            continue
          if len(topics) != 3:  # every indexed field; `decode_event` would drop a missing one silently
            raise ValueError("AuditCheckpointAnchored log without all its topics")
          event, tx_hash = decode_event("AuditCheckpointAnchored", log), _tx_hash_hex(log["transactionHash"])
          events.append({"seq_from": int(event["seqFrom"]), "seq_to": int(event["seqTo"]), "root_hash": _hex(bytes(event["rootHash"])),
                         "attestor": str(event["attestor"]), "tx_hash": tx_hash, "block": int(log["blockNumber"])})
        except Exception:
          raise RegistryError("audit_events_malformed", "the registry returned a malformed AuditCheckpointAnchored log") from None
      start, pages = end + 1, pages + 1
  except RegistryError:
    raise
  except Exception as exc:
    if getattr(exc, "propagate", False):
      raise
    raise RegistryError("audit_events_rpc_error", f"the checkpoint events could not be read ({type(exc).__name__})") from None
  return events, start > head


# --- verification ------------------------------------------------------------------------------

def recompute_commitments(kind: str, plaintext: dict) -> dict:
  """Every commitment of one attestation, recomputed from its stored preimage and salts; hex strings."""
  execution_salt = _bytes(plaintext["execution_salt"])
  out = {
    "executionIdHash": execution_id_hash(plaintext["job_id"], execution_salt),
    "tenantIdHash": tenant_id_hash(plaintext["tenant_id"]),
    "nodeAddressHash": node_address_hash(plaintext["node_eth_address"]),
  }
  if kind == "job_start":
    out["operationDigest"] = _bytes(plaintext["operation_digest"])
    out["workerSetHash"] = worker_set_hash(plaintext["worker_eth_addresses"])
    out["engagementHash"] = _bytes(plaintext["engagement_hash"])
  else:
    out["reportCommitment"] = report_commitment(_bytes(plaintext["report_sha256"]), _bytes(plaintext["report_salt"]))
    out["vulnerabilityScoreCommitment"] = score_commitment(
      int(plaintext["vulnerability_score"]), _bytes(plaintext["score_salt"]))
  return {name: _hex(value) for name, value in out.items()}


def verify_attestation_record(w3, kind: str, record: dict, *, configured_registry=None, report_bytes=None,
                              job_id=None) -> dict:
  """Check one stored attestation against the chain.

  `record` is the attestation metadata with its `commitment_plaintext`. Returns `{"ok", "checks"}`;
  `checks` maps a check name to a bool, so a caller can name what failed. Checks: the stored hashes
  equal the recomputed ones; a registry is pinned in the configuration and is the recorded one; the
  record's chain id is the RPC's; the receipt holds the registry's event; the event's hashes equal the
  stored ones; the event's node is in the registry node set; for a job start, the node is in the
  worker-set preimage; for a test, `report_bytes` (when given) hash to the stored report digest.
  With `job_id`, the preimage's job is the requested one.
  """
  checks = {}
  plaintext = record.get("commitment_plaintext") or {}
  stored = record.get("commitments") or {}
  try:
    recomputed = recompute_commitments(kind, plaintext)
  except Exception:
    return {"ok": False, "checks": {"preimage_readable": False}}
  if job_id is not None:
    # The proof is for the requested job, not another job whose archive the record points at.
    checks["plaintext_is_requested_job"] = plaintext.get("job_id") == job_id and record.get("job_id") in (None, job_id)
  checks["preimage_matches_stored_hashes"] = all(
    str(stored.get(name, "")).lower() == value.lower() for name, value in recomputed.items())
  registry = record.get("registry_address") or ""
  checks["registry_is_pinned"] = bool(configured_registry)
  checks["registry_is_configured_registry"] = bool(configured_registry) and registry.lower() == configured_registry.lower()
  try:
    checks["chain_id_is_rpc_chain"] = int(record.get("chain_id")) == int(w3.eth.chain_id)
  except Exception:
    checks["chain_id_is_rpc_chain"] = False
  if kind == "test" and report_bytes is not None:
    checks["report_bytes_match_digest"] = (
      bool(report_bytes) and sha256(bytes(report_bytes)).hexdigest() == str(plaintext.get("report_sha256", ""))[2:].lower())
  event_name = "JobStarted" if kind == "job_start" else "TestCompleted"
  event = None
  try:
    receipt = w3.eth.get_transaction_receipt(record["tx_hash"])
    for log in receipt["logs"]:
      if str(log["address"]).lower() != registry.lower():
        continue  # an event of another contract is never read
      try:
        event = decode_event(event_name, log)
        break
      except RegistryError:
        continue
  except Exception:
    event = None
  checks["event_found_on_registry"] = event is not None
  if event is not None:
    for name, value in recomputed.items():
      onchain = event.get(name)
      checks[f"event_{name}"] = onchain is not None and _hex(bytes(onchain)).lower() == value.lower()
    try:
      checks["node_in_registry_node_set"] = bool(_call(w3, registry, "nodes", [event["node"]])[0])
    except Exception:
      checks["node_in_registry_node_set"] = False
  if kind == "job_start":
    checks["node_in_worker_set"] = plaintext.get("node_eth_address", "").lower() in {
      a.lower() for a in plaintext.get("worker_eth_addresses", [])}
  return {"ok": all(checks.values()), "checks": checks}


def verify_linkage(start: dict, test: dict) -> dict:
  """The job-start and end attestations of one job name the same job, tenant and execution, and the
  end attestation's node is one of the start's workers."""
  start_plain, test_plain = start["commitment_plaintext"], test["commitment_plaintext"]
  start_hashes, test_hashes = start.get("commitments") or {}, test.get("commitments") or {}
  workers = {a.lower() for a in start_plain.get("worker_eth_addresses", [])}
  checks = {
    "same_job": start_plain.get("job_id") == test_plain.get("job_id"),
    "same_tenant": start_hashes.get("tenantIdHash") == test_hashes.get("tenantIdHash"),
    "same_execution": bool(start_hashes.get("executionIdHash"))
                      and start_hashes.get("executionIdHash") == test_hashes.get("executionIdHash"),
    "same_registry": (start.get("registry_address") or "").lower() == (test.get("registry_address") or "").lower(),
    "end_node_in_start_worker_set": str(test_plain.get("node_eth_address", "")).lower() in workers,
  }
  return {"ok": all(checks.values()), "checks": checks}


def public_attestation(attestation: dict) -> dict:
  """The attestation without its local plaintext (preimages and salts), for timeline events."""
  return {key: value for key, value in attestation.items() if key != "commitment_plaintext"}


def has_plaintext(value) -> bool:
  """True when a stored value carries an attestation's `commitment_plaintext` anywhere inside."""
  if isinstance(value, dict):
    return "commitment_plaintext" in value or any(has_plaintext(item) for item in value.values())
  if isinstance(value, (list, tuple)):
    return any(has_plaintext(item) for item in value)
  return False


def strip_plaintext(value):
  """`value` without any `commitment_plaintext` (preimages and salts) at any depth, for every outward
  representation. The stored value is not touched; a value without one is returned as it is."""
  if not has_plaintext(value):
    return value
  if isinstance(value, dict):
    return {key: strip_plaintext(item) for key, item in value.items() if key != "commitment_plaintext"}
  return type(value)(strip_plaintext(item) for item in value)
