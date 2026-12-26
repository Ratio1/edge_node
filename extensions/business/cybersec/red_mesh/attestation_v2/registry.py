"""RM-345: the real `AnchorSink`, Ratio1's `AttestationRegistry` (repo `Ratio1/attestation-sc`), one registry per
deployment on Base.

The contract takes `attest(category, item, recordHash, nodeSignature)` from the registry's one `attestor` wallet (the
deployment attestation key). `recordHash` is our body hash (keccak256 of the domain prefix and the canonical body); the
contract treats it as opaque bytes32. `category` and `item` are codes of the contract's catalog, not ours: `contract_kind`
maps our (category, event type, item type) onto them, and an event without a catalog pair is never sent.

The node signs, with its own node key, keccak256(abi.encodePacked(SIGNATURE_DOMAIN, chainId, registry, category, item,
recordHash)) as an Ethereum signed message (`bc.eth_sign_message`). The contract records the signer and does not check
it, so the `node` field is not node proof on chain.
"""
import threading
import time

from . import codes
from .sink import AnchorSink, SinkDuplicate, SinkReverted, SinkTransientError, SinkUnmapped

SIGNATURE_DOMAIN = "0x2a2782c401d39b51fad07db970530fadaf33a919a740e32867a5954ccdf5c4fc"  # keccak256("ratio1.attestation.v1")
SIGNATURE_TYPES = ["bytes32", "uint256", "address", "uint8", "uint8", "bytes32"]
CONFIRM_BLOCK = "safe"  # a row is anchored only once the attestation is in a block that will not reorg away
GAS_MARGIN = 1.2  # over `estimate_gas`: the estimate is exact for this call, the margin covers state that moved since
LOCAL_NONCE_SECONDS = 60  # this sink's last nonce outranks the RPC's pending count for this long after its send
DEFAULT_RPC_URLS = {84532: "https://sepolia.base.org", 8453: "https://mainnet.base.org"}
NETWORK_NAMES = {84532: "base-sepolia", 8453: "base"}
# keccak256("Attested(uint256,bytes32,uint8,address,uint8,uint64,string,string)"); `recordHash` is the first indexed topic
ATTESTED_TOPIC = "0x603dbdf3b2a658fd2f23293c6264335ef9367bbfc6a942df77da21eca7fd2994"
LOG_WINDOW = 100  # blocks each side of the attestation block in one `eth_getLogs`: sepolia.base.org refuses 400 (413)
SEEK_STEPS = 4  # block-time steps towards the block whose time is `attestedAt` before the log query

# Our (category, event type) -> the contract's category (catalog of the handoff, section 5, registered on Base Sepolia
# 2026-12-20): 1 agreement_uploaded, 2 signed_report_uploaded, 3 qualification_uploaded, 4 scan_launched,
# 5 scan_stopped, 6 scan_completed. Category 7 (report review) stays registered on chain, unused: never reuse it.
# Agreement revoked, suspended, resumed and withdrawn have no catalog pair yet (a request to the contract owner): their
# rows stay queued.
_CONTRACT_CATEGORY = {
  ("agreement", "activated"): 1, ("agreement", "uploaded"): 1,
  ("signed_report", "uploaded"): 2,
  ("qualification", "uploaded"): 3,
  ("scan", "launched"): 4, ("scan", "stopped"): 5, ("scan", "completed"): 6,
}
_SCAN_ITEMS = {"blackbox": 1, "greybox": 2}
# The contract's item codes per contract category. Our `third_party_consent` item covers consent and elevated-risk
# authorization (one item, attestation-v2.md section 4), so it maps to the catalog's `third_party_consent`.
_CONTRACT_ITEM = {
  1: {"contract": 1, "engagement": 2, "framework_agreement": 3, "data_handling_schedule": 4, "contract_amendment": 5,
      "third_party_consent": 6, "other": 255},
  2: {"assessment_report": 1},
  3: {"qualification_certificate": 1},
  4: _SCAN_ITEMS, 5: _SCAN_ITEMS, 6: _SCAN_ITEMS,
}
_NAMES = {table_id: {code: name for name, code in table.items()}
          for table_id, table in (("c", codes.CATEGORY), ("e", codes.EVENT_TYPE), ("i", codes.ITEM_TYPE))}

# Revert selectors (`attestation-sc` errors and OpenZeppelin ECDSA). A refusal a fix of the deployment or the catalog
# can lift (wallet, kind) leaves the row queued; one no retry can change fails it.
_DUPLICATE = ("00b83ed4",)  # AlreadyAttested(bytes32)
_PERMANENT = ("d356b417", "f645eedf", "fce698f7", "d78bce0c")  # ZeroRecordHash, ECDSAInvalidSignature*
_NOT_ATTESTOR = "6ae28ec9"  # NotAttestor(address): the registry's attestor is no longer this wallet
_UNKNOWN_KIND = "0808a249"  # UnknownKind: the catalog lacks the pair on chain
_NONCE_REFUSED = ("nonce too low", "replacement transaction underpriced", "already known")

REGISTRY_ABI = [
  {"type": "function", "name": "attest", "stateMutability": "nonpayable", "outputs": [], "inputs": [
    {"name": "category", "type": "uint8"}, {"name": "item", "type": "uint8"},
    {"name": "recordHash", "type": "bytes32"}, {"name": "nodeSignature", "type": "bytes"}]},
  {"type": "function", "name": "getAttestation", "stateMutability": "view",
   "inputs": [{"name": "recordHash", "type": "bytes32"}],
   "outputs": [{"name": "", "type": "tuple", "components": [
     {"name": "recordHash", "type": "bytes32"}, {"name": "attestedAt", "type": "uint64"},
     {"name": "category", "type": "uint8"}, {"name": "item", "type": "uint8"}, {"name": "node", "type": "address"}]}]},
  {"type": "function", "name": "attestor", "stateMutability": "view", "inputs": [],
   "outputs": [{"name": "", "type": "address"}]},
  {"type": "function", "name": "factory", "stateMutability": "view", "inputs": [],
   "outputs": [{"name": "", "type": "address"}]},
]
FACTORY_ABI = [
  {"type": "function", "name": "idOf", "stateMutability": "view", "inputs": [{"name": "registry", "type": "address"}],
   "outputs": [{"name": "", "type": "bytes32"}]},
]


def contract_kind(category, event_type, item_type):
  """The contract's (category, item) for our codes, or None when the catalog has no pair for them."""
  names = (_NAMES["c"].get(category), _NAMES["e"].get(event_type), _NAMES["i"].get(item_type))
  contract_category = _CONTRACT_CATEGORY.get(names[:2])
  item = _CONTRACT_ITEM.get(contract_category, {}).get(names[2])
  return None if item is None else (contract_category, item)


def _classify(exc):
  """The sink error a failed chain call stands for, from the revert selector in its text."""
  text = " ".join(str(part) for part in (getattr(exc, "data", None), *getattr(exc, "args", ()))).lower()
  if any(selector in text for selector in _DUPLICATE):
    return SinkDuplicate()
  if any(selector in text for selector in _PERMANENT):
    return SinkReverted(type(exc).__name__)
  if _NOT_ATTESTOR in text:
    return SinkTransientError("NotAttestor")
  if _UNKNOWN_KIND in text:
    return SinkTransientError("UnknownKind")
  if "insufficient funds" in text:
    return SinkTransientError("insufficient_funds")  # the wallet needs ETH: a hint, never the RPC text
  return SinkTransientError(type(exc).__name__)


def _hex(value):
  text = value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
  return text if text.startswith("0x") else "0x" + text


class RegistrySink(AnchorSink):
  """Sends anchors to one deployment registry from the attestor wallet. One send at a time per process. The nonce is
  the larger of the RPC's pending count and this sink's last nonce + 1: public Base RPCs keep no pending pool, so two
  sends in one drain would otherwise both take the latest count. A refused nonce drops the local one.
  simplicity: the local nonce counts only for `LOCAL_NONCE_SECONDS` after its send, so a dropped send leaves a nonce
  gap at most that long; a send stuck in the mempool is not replaced with a higher fee; revisit when Base fees spike
  past the default.
  `stale` names why the registry stopped taking this wallet (`NotAttestor`); the sender then rebuilds the sink."""

  def __init__(self, w3, registry_address, chain_id, account, sign):
    """`account`: the attestor's `eth_account` account; `sign(types, values)`: the node's signature, 0x hex."""
    self._w3, self._chain_id, self._account, self._sign = w3, int(chain_id), account, sign
    self._address = self.registry_address = registry_address
    self._registry = w3.eth.contract(address=registry_address, abi=REGISTRY_ABI)
    self._lock = threading.Lock()
    self._nonce, self._nonce_at = None, 0.0
    self.stale = None

  def attested_at(self, hash_hex, block="latest", registry=None):
    """The block time `registry` (None: this sink's) attested `hash_hex` at, as of `block`; 0 when it has not."""
    contract = self._registry if registry in (None, self._address) else \
      self._w3.eth.contract(address=registry, abi=REGISTRY_ABI)
    return int(contract.functions.getAttestation(bytes.fromhex(hash_hex)).call(block_identifier=block)[1])

  def send(self, hash_hex, category, event_type, item_type):
    kind = contract_kind(category, event_type, item_type)
    if kind is None:
      raise SinkUnmapped(f"{category}/{event_type}/{item_type}")
    with self._lock:
      try:
        if self.attested_at(hash_hex):  # an earlier send whose outcome this node never saw: never resend
          raise SinkDuplicate(hash_hex)
        signature = self._sign(SIGNATURE_TYPES, [SIGNATURE_DOMAIN, self._chain_id, self._address, kind[0], kind[1],
                                                 "0x" + hash_hex])
        call = self._registry.functions.attest(kind[0], kind[1], bytes.fromhex(hash_hex),
                                               bytes.fromhex(signature.removeprefix("0x")))
        sender = self._account.address
        gas = call.estimate_gas({"from": sender})
        nonce = self._w3.eth.get_transaction_count(sender, "pending")
        if self._nonce is not None and time.time() - self._nonce_at < LOCAL_NONCE_SECONDS:
          nonce = max(nonce, self._nonce + 1)
        tx = call.build_transaction({
          "from": sender, "chainId": self._chain_id, "gas": int(gas * GAS_MARGIN), "nonce": nonce})
        tx_hash = _hex(self._w3.eth.send_raw_transaction(self._account.sign_transaction(tx).raw_transaction))
        self._nonce, self._nonce_at = nonce, time.time()
        return tx_hash
      except (SinkDuplicate, SinkReverted, SinkTransientError):
        raise
      except Exception as exc:
        error = _classify(exc)
        text = " ".join(str(part) for part in getattr(exc, "args", ())).lower()
        if any(marker in text for marker in _NONCE_REFUSED):
          self._nonce = None
        if error.args == ("NotAttestor",):
          self.stale = "NotAttestor"
        raise error from None  # never the message: it can carry the RPC URL

  def confirm(self, hash_hex):
    return self.attested_at(hash_hex, CONFIRM_BLOCK) != 0

  def landed(self, hash_hex):
    return self.attested_at(hash_hex) != 0

  def find_tx(self, hash_hex, registry=None):
    """The hash of the tx that attested `hash_hex` in `registry` (None: this sink's), from its `Attested` log, or
    None; also None when this chain has no contract at `registry`. `attestedAt` is the block time,
    so a few steps of the average block time reach that block; one log query, filtered by the record hash, covers
    `LOG_WINDOW` blocks each side of it. Bounded calls on a rate-limited RPC; errors reach the caller."""
    registry, eth = registry or self._address, self._w3.eth
    if registry != self._address and not eth.get_code(registry):
      return None
    attested_at = self.attested_at(hash_hex, registry=registry)
    if not attested_at:
      return None
    head = eth.get_block("latest")
    number, stamp = head["number"], head["timestamp"]
    probe = eth.get_block(max(0, number - 1000))
    spacing = max((stamp - probe["timestamp"]) / max(1, number - probe["number"]), 0.001)  # seconds per block
    for _ in range(SEEK_STEPS):
      step = round((stamp - attested_at) / spacing)
      if stamp == attested_at or step == 0:
        break
      number = min(head["number"], max(0, number - step))
      stamp = eth.get_block(number)["timestamp"]
    logs = eth.get_logs({"address": registry, "topics": [ATTESTED_TOPIC, "0x" + hash_hex],
                         "fromBlock": max(0, number - LOG_WINDOW), "toBlock": min(head["number"], number + LOG_WINDOW)})
    return _hex(logs[0]["transactionHash"]) if logs else None


def check_registry(w3, registry_address, chain_id, attestor_address, factory_address=None):
  """The reason the registry cannot take our anchors, or None: the RPC's chain is not `chain_id`, the registry's
  `attestor()` is not our wallet, or (with a pinned factory) the factory did not create the registry."""
  if int(w3.eth.chain_id) != int(chain_id):
    return f"RPC chain id {w3.eth.chain_id} is not the configured {chain_id}"
  registry = w3.eth.contract(address=registry_address, abi=REGISTRY_ABI)
  attestor = registry.functions.attestor().call()
  if str(attestor).lower() != str(attestor_address).lower():
    return f"registry attestor {attestor} is not this deployment's attestation wallet {attestor_address}"
  if factory_address:
    factory = w3.eth.contract(address=factory_address, abi=FACTORY_ABI)
    if int.from_bytes(bytes(factory.functions.idOf(registry_address).call()), "big") == 0:
      return f"registry {registry_address} was not created by factory {factory_address}"
  return None


def wallet_balance(cfg):
  """`{address, balanceWei}` of the attestation wallet (RM-368 preview); `balanceWei` is a decimal string (wei does not
  fit a JSON number), None without an RPC URL. Raises on a bad key or an RPC failure."""
  from eth_account import Account
  address = Account.from_key(cfg["PRIVATE_KEY"].strip()).address
  rpc_url = cfg.get("RPC_URL") or DEFAULT_RPC_URLS.get(cfg.get("CHAIN_ID"))
  if not rpc_url:
    return {"address": address, "balanceWei": None}
  from web3 import Web3
  w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
  return {"address": address, "balanceWei": str(w3.eth.get_balance(address))}


def build_registry_sink(owner, cfg):
  """The deployment's `RegistrySink` from its `ATTESTATION` config, or (None, reason) when it has no registry, an
  incomplete config or one the chain does not match. Imports web3 lazily: the edge image has it, unit tests fake it."""
  registry, key = cfg.get("REGISTRY_ADDRESS"), cfg.get("PRIVATE_KEY")
  if not registry:
    return None, None  # no registry configured: anchors stay queued, as before the sender existed
  chain_id = cfg.get("CHAIN_ID")
  if not chain_id or not key:
    return None, "ATTESTATION.REGISTRY_ADDRESS needs ATTESTATION.CHAIN_ID and ATTESTATION.PRIVATE_KEY"
  rpc_url = cfg.get("RPC_URL") or DEFAULT_RPC_URLS.get(chain_id)
  if not rpc_url:
    return None, f"no RPC URL for chain {chain_id}: set ATTESTATION.RPC_URL"
  from eth_account import Account
  from web3 import Web3
  w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))
  registry = Web3.to_checksum_address(registry)
  account = Account.from_key(key.strip())
  factory = cfg.get("FACTORY_ADDRESS")
  reason = check_registry(w3, registry, chain_id, account.address,
                          Web3.to_checksum_address(factory) if factory else None)
  if reason is not None:
    return None, reason
  sign = lambda types, values: owner.bc.eth_sign_message(types=types, values=values)["signature"]
  return RegistrySink(w3, registry, chain_id, account, sign), None
