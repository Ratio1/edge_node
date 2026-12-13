"""RM-308 phase 4: seed the shipped Demo audit history, anchored on Base Sepolia.

Builds a scripted, deterministic audit chain (`demo-seed-v1`, about 40 entries, Demo-range tenant ids) with the edge's
own entry builder, cuts checkpoints of at most 10 entries, anchors each one on the Demo audit registry with
`anchorAuditCheckpoint`, and writes the export document (schema of `export_audit_chain`) with the real `tx_hash` and
`block` of every checkpoint. Contract: multi-tenant-workspaces.md §Demo audit trail. Run from the repository root:

    python -m tools.demo_audit_seed --dry-run
    python -m tools.demo_audit_seed --send --key-file .local/base-sepolia/attestor.env --rpc-url URL \
        --registry 0x... --deploy-block N

Rules the code below keeps:
- A dry run (the default) reads no key and makes no network call; it prints the plan and a digest of the entries.
- `--send` refuses any chain id but 84532 (Base Sepolia), reads the key only from the file named by `--key-file`
  (a bare hex file, or a `NAME=value` line, `--key-var`), never prints it and never puts it in an error.
- `--eth-cap` (default 0.0005 ETH) bounds the spend: the plan is refused when its estimate is over the cap, and the run
  stops when the spend so far plus the next estimate would pass it. Nothing is written after a stop; a rerun skips
  what is already anchored. Each send counts its L2 worst case plus the L1 data fee (the GasPriceOracle's quote, +25%);
  the L1 fee can rise between quote and inclusion, so the cap is enforced with a 2x per-tx headroom: a send goes out
  only when the remaining budget is at least twice its quoted cost. An overshoot is impossible unless the L1 fee more
  than doubles within one block. A receipt without `l1Fee` counts the quoted L1 fee (with margin), with a warning.
- A checkpoint already on chain with the same range and root is skipped and its transaction reused; the same end with
  another root is a refusal (the registry keeps one anchor per `(chain, seq_to)`, so it cannot be corrected).
- The document is written only after every transaction has a successful receipt read back.
- Prerequisite: the signing wallet is an attestor and a listed node of the registry (`DEMO.AUDIT.REGISTRY_ADDRESS`);
  a one-time testnet admin call. The tool checks both before it sends.

simplicity: the chain is cut in fixed ranges of 10 entries, not by the edge cutter's time grid; revisit when the
shipped export must look like a chain cut by a running node.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from extensions.business.cybersec.red_mesh.services import redmesh_registry as registry
from extensions.business.cybersec.red_mesh.services.audit_export import FORMAT, VERSION
from extensions.business.cybersec.red_mesh.tenancy.audit import entry_hash, new_body, validate_entry

CHAIN_ID = "demo-seed-v1"
NODE_ID = "demo-seed-node"
DEMO_TENANT_PREFIX = "tn_00000000-0000-4000-8000-de"  # the Navigator's reserved Demo range (lib/demo/persona.ts)
TENANT = "tn_00000000-0000-4000-8000-0000000000de"  # `DEMO_TENANT_ID`, the one tenant the sample history is about
BASE_SEPOLIA_CHAIN_ID = 84532
NETWORK_LABEL = "testnet"  # what `bc.get_evm_network()` answers on the Demo network (DEMO.ATTESTATION.NETWORK)
MAX_RANGE = 10
DEFAULT_ETH_CAP = 0.0005
ESTIMATE_ETH_PER_TX = 4e-7  # RM-291 e2e: 10 checkpoint txs for 3.794e-6 ETH
FUNCTION = "anchorAuditCheckpoint"
START_MS = int(datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc).timestamp() * 1000)
DEFAULT_OUT = Path(__file__).resolve().parents[2] / "extensions/business/cybersec/red_mesh/demo_audit/seed_v1.json"
GAS_MARGIN = 1.2  # the factor `redmesh_registry._prepare` puts on the estimate

ADMIN = {"account_id": "acc_demo_admin", "role": "tenant_admin", "source": "console"}
ANALYST = {"account_id": "acc_demo_analyst", "role": "analyst", "source": "console"}
VIEWER = {"account_id": "acc_demo_viewer", "role": "viewer", "source": "console"}
SYSTEM = {"account_id": "system", "role": "system", "source": "system"}
NET, WEB = "eng_demo_network", "eng_demo_webapp"

# (minutes after the previous entry, actor, action, object kind, object id, outcome, reason, payload)
SCRIPT = [
  (0, ADMIN, "tenant_settings_updated", "tenant", TENANT, "allowed", None, {"display_name": "Example Corp Demo"}),
  (12, ADMIN, "member_added", "account", "acc_demo_analyst", "allowed", None, {"role": "analyst"}),
  (3, ADMIN, "member_added", "account", "acc_demo_viewer", "allowed", None, {"role": "viewer"}),
  (45, ADMIN, "asset_created", "asset", "as_demo_edge_gateway", "allowed", None, {"kind": "host"}),
  (20, ADMIN, "asset_created", "asset", "as_demo_portal", "allowed", None, {"kind": "web_app"}),
  (180, ADMIN, "engagement_created", "engagement", NET, "allowed", None, {"name": "External perimeter baseline"}),
  (30, ADMIN, "engagement_approved", "engagement", NET, "allowed", None, {"window_days": 14}),
  (1440, ANALYST, "engagement_launched", "engagement", NET, "allowed", None, {"scan": "network"}),
  (95, SYSTEM, "pass_completed", "engagement", NET, "allowed", None, {"findings": 7}),
  (60, ANALYST, "report_exported", "engagement", NET, "allowed", None, {"format": "pdf"}),
  (240, VIEWER, "engagement_launched", "engagement", NET, "refused", "role_not_permitted", {"scan": "network"}),
  (35, ADMIN, "member_role_changed", "account", "acc_demo_viewer", "allowed", None, {"role": "analyst"}),
  (1500, ADMIN, "engagement_created", "engagement", WEB, "allowed", None, {"name": "Customer portal review"}),
  (25, ADMIN, "engagement_approved", "engagement", WEB, "allowed", None, {"window_days": 7}),
  (90, ANALYST, "engagement_launched", "engagement", WEB, "allowed", None, {"scan": "webapp"}),
  (15, SYSTEM, "engagement_launch_failed", "engagement", WEB, "failed", "worker_unreachable", {"attempt": 1}),
  (40, ANALYST, "engagement_launched", "engagement", WEB, "allowed", None, {"scan": "webapp"}),
  (130, SYSTEM, "pass_completed", "engagement", WEB, "allowed", None, {"findings": 12}),
  (20, ANALYST, "report_exported", "engagement", WEB, "allowed", None, {"format": "pdf"}),
  (1300, ADMIN, "integration_settings_updated", "integration", "int_demo_siem", "allowed", None, {"enabled": True}),
  (50, ADMIN, "integration_settings_updated", "integration", "int_demo_siem", "allowed", None, {"enabled": False}),
  (600, ADMIN, "asset_created", "asset", "as_demo_api", "allowed", None, {"kind": "api"}),
  (45, ADMIN, "engagement_created", "engagement", "eng_demo_retest", "allowed", None, {"name": "External perimeter retest"}),
  (30, ADMIN, "engagement_approved", "engagement", "eng_demo_retest", "refused", "approval_window_closed", {"window_days": 0}),
  (70, ADMIN, "engagement_approved", "engagement", "eng_demo_retest", "allowed", None, {"window_days": 7}),
  (1400, ANALYST, "engagement_launched", "engagement", "eng_demo_retest", "allowed", None, {"scan": "network"}),
  (110, SYSTEM, "pass_completed", "engagement", "eng_demo_retest", "allowed", None, {"findings": 3}),
  (15, ANALYST, "evidence_exported", "engagement", "eng_demo_retest", "allowed", None, {"format": "json"}),
  (300, ADMIN, "member_removed", "account", "acc_demo_viewer", "allowed", None, {}),
  (20, ADMIN, "member_added", "account", "acc_demo_viewer", "allowed", None, {"role": "viewer"}),
  (1200, ADMIN, "tenant_settings_updated", "tenant", TENANT, "allowed", None, {"timezone": "UTC"}),
  (80, ANALYST, "asset_updated", "asset", "as_demo_portal", "allowed", None, {"tags": ["customer-facing"]}),
  (500, ANALYST, "engagement_launched", "engagement", WEB, "allowed", None, {"scan": "webapp"}),
  (60, SYSTEM, "pass_completed", "engagement", WEB, "allowed", None, {"findings": 9}),
  (25, ANALYST, "report_exported", "engagement", WEB, "allowed", None, {"format": "pdf"}),
  (900, ADMIN, "audit_exported", "tenant", TENANT, "allowed", None, {"range": "1-35"}),
  (40, VIEWER, "engagement_created", "engagement", "eng_demo_unauthorised", "refused", "role_not_permitted", {}),
  (1300, ADMIN, "tenant_settings_updated", "tenant", TENANT, "allowed", None, {"notifications": True}),
  (45, ADMIN, "member_role_changed", "account", "acc_demo_analyst", "allowed", None, {"role": "tenant_admin"}),
  (30, ADMIN, "audit_verified", "tenant", TENANT, "allowed", None, {"chain": CHAIN_ID}),
]
assert len(SCRIPT) == 40


class SeedError(Exception):
  """A refusal: the message is safe to print (it never holds the key)."""


def _request_id(number):
  return str(UUID(bytes=hashlib.sha256(f"{CHAIN_ID}:{number}".encode()).digest()[:16], version=4))


def build_entries():
  """The scripted chain as the audit store would hold it, entry by entry, from fixed times and fixed ids."""
  entries, previous, now = [], None, START_MS
  for number, (minutes, actor, action, kind, object_id, outcome, reason, payload) in enumerate(SCRIPT, 1):
    now += minutes * 60_000
    body = new_body(tenant_id=TENANT, actor=actor, action=action, object_kind=kind, object_id=object_id,
                    outcome=outcome, reason=reason, requested_id=_request_id(number), occurred_at=now, payload=payload)
    if outcome == "failed":
      body["ref_seq"] = number - 1  # a failure points at the launch it belongs to
    body.update({"seq": number, "chain_id": CHAIN_ID, "node": NODE_ID})
    entry = {**body, "prev_hash": previous, "entry_hash": entry_hash(body, previous)}
    validate_entry(entry, CHAIN_ID)
    if not is_demo_tenant(entry["tenant_id"]):
      raise SeedError("a seed entry is outside the Demo tenant range")
    entries.append(entry)
    previous = entry["entry_hash"]
  return entries


def cut_checkpoints(entries):
  """Checkpoints `{seq_from, seq_to, root_hash}` of at most `MAX_RANGE` entries, from entry 1 to the head."""
  rows = []
  for low in range(1, len(entries) + 1, MAX_RANGE):
    high = min(low + MAX_RANGE - 1, len(entries))
    rows.append({"seq_from": low, "seq_to": high, "root_hash": entries[high - 1]["entry_hash"]})
  return rows


def is_demo_tenant(tenant_id):
  """The Navigator's `isDemoTenantId`: the Demo tenant or an id in its reserved prefix."""
  return tenant_id == TENANT or tenant_id.startswith(DEMO_TENANT_PREFIX)


def read_key(path, var="ATTESTOR_PRIVATE_KEY"):
  """The private key from a bare hex file or a `NAME=value` line. Errors name the file's shape, never its content."""
  try:
    text = Path(path).read_text()
  except OSError:
    raise SeedError("the key file cannot be read") from None
  value = next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith(var + "=")), None)
  if value is None and "=" not in text:
    value = text
  value = (value or "").strip().strip("'\"")
  if value and not value.startswith("0x"):
    value = "0x" + value
  try:
    from eth_account import Account
    Account.from_key(value)
  except Exception:
    raise SeedError(f"the key file holds no valid private key ({var})") from None
  return value


def _connect(url):
  from web3 import Web3
  return Web3(Web3.HTTPProvider(url, request_kwargs={"timeout": 30}))


def _balance(w3, address):
  return int(w3.eth.get_balance(address))


def _wei(eth):
  return int(round(eth * 10**18))


def _estimate_wei(w3, address, registry_address, args):
  """Worst-case cost of one send: the gas estimate with the margin `send_registry_call` reserves, at the current price."""
  tx = {"from": address, "to": registry_address, "data": "0x" + registry.encode_call(FUNCTION, args).hex(),
        "value": 0, "chainId": BASE_SEPOLIA_CHAIN_ID}
  try:
    gas = int(w3.eth.estimate_gas(tx))
  except Exception as exc:
    decoded = registry.decode_revert(exc)
    raise SeedError(f"the registry refuses the checkpoint: {decoded.args[0] if decoded else type(exc).__name__}") from None
  return int(gas * GAS_MARGIN) * int(w3.eth.gas_price)


def _quantity(value):
  """A JSON-RPC quantity (`0x` hex string or int), such as the receipt's `l1Fee` on Base."""
  return int(value, 16) if isinstance(value, str) else int(value)


def _hex(value):
  return value if isinstance(value, str) else "0x" + bytes(value).hex()


def _plan_text(entries, rows, cap):
  digest = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
  estimate = len(rows) * ESTIMATE_ETH_PER_TX
  lines = [f"chain: {CHAIN_ID}", f"entries: {len(entries)}", f"checkpoints: {len(rows)}",
           "ranges: " + ", ".join(f"{row['seq_from']}-{row['seq_to']}" for row in rows),
           f"entries sha256: {digest}", f"estimate: {estimate:.3g} ETH", f"eth cap: {cap:g}"]
  if _wei(estimate) > _wei(cap):
    lines.append("the estimate is over the cap: --send would refuse")
  return "\n".join(lines)


def _document(entries, rows):
  return {"format": FORMAT, "version": VERSION, "mode": "full", "chain_id": CHAIN_ID,
          "chain_id_hash": registry.audit_chain_id_hash(CHAIN_ID).hex(),
          "exported_at": datetime.fromtimestamp(entries[-1]["occurred_at"] / 1000, timezone.utc).isoformat(),
          "seq_from": 1, "seq_to": len(entries), "head_seq": len(entries), "entries": entries, "checkpoints": rows}


def _verified_receipt(w3, tx_hash):
  receipt = w3.eth.get_transaction_receipt(tx_hash)
  if int(receipt["status"]) != 1:
    raise SeedError(f"the receipt of {tx_hash} is not a success")
  return receipt


def send(args, entries, rows, out):
  """Anchor every checkpoint that is not on chain and return the document with real `tx_hash` and `block`."""
  from eth_account import Account
  key = read_key(args.key_file, args.key_var)
  address = Account.from_key(key).address
  w3 = _connect(args.rpc_url)
  if int(w3.eth.chain_id) != BASE_SEPOLIA_CHAIN_ID:
    raise SeedError(f"the RPC is not on Base Sepolia (chain id {BASE_SEPOLIA_CHAIN_ID}); nothing was sent")
  ok, why = registry.check_registry(w3, args.registry, BASE_SEPOLIA_CHAIN_ID)
  if not ok:
    raise SeedError(f"the registry check failed: {why}")
  for name in ("attestors", "nodes"):
    if not registry._call(w3, args.registry, name, [address])[0]:
      raise SeedError(f"the wallet {address} is not listed in the registry's {name} view "
                      f"(a one-time testnet admin call is the prerequisite)")
  chain_hash = registry.audit_chain_id_hash(CHAIN_ID)
  events, complete = registry.audit_checkpoint_events(w3, args.registry, chain_hash, args.deploy_block)
  if not complete:
    raise SeedError("the checkpoint events were not read to the chain head; raise --deploy-block")
  anchored = {event["seq_to"]: event for event in events}
  cap, spent, sent, document_rows = _wei(args.eth_cap), 0, 0, []
  pending = []
  for row in rows:
    event = anchored.get(row["seq_to"])
    if event is not None:
      if event["root_hash"] != "0x" + row["root_hash"] or event["seq_from"] != row["seq_from"]:
        raise SeedError(f"seq_to {row['seq_to']} is anchored with a different root or range; it cannot be corrected")
    else:
      pending.append(row)
  message = lambda row: {"chainIdHash": chain_hash, "seqFrom": row["seq_from"], "seqTo": row["seq_to"],
                         "rootHash": bytes.fromhex(row["root_hash"])}
  if pending:
    first = registry.audit_checkpoint_args(key, BASE_SEPOLIA_CHAIN_ID, args.registry, message(pending[0]))
    plan = _estimate_wei(w3, address, args.registry, first) * len(pending)
    if plan > cap:
      raise SeedError(f"the plan ({plan / 10**18:.3g} ETH for {len(pending)} sends) is over the cap ({args.eth_cap:g} ETH); "
                      "nothing was sent")
    if _balance(w3, address) < plan:
      raise SeedError("the wallet cannot pay for the plan")
  for row in rows:
    event = anchored.get(row["seq_to"])
    if event is None:
      call = registry.audit_checkpoint_args(key, BASE_SEPOLIA_CHAIN_ID, args.registry, message(row))
      quote = {}
      so_far = lambda: f"{sent} sent, {spent / 10**18:.3g} ETH spent so far"
      try:  # the sender checks the cap against the gas limit and price it signs: no read between check and signature
        tx_hash = registry.send_registry_call(w3, key, args.registry, FUNCTION, call, chain_id=BASE_SEPOLIA_CHAIN_ID,
                                              max_cost_wei=cap - spent, quote=quote)
      except registry.RegistryError as exc:
        if exc.name == "over_cost_cap":
          raise SeedError(f"the next send would pass the cap ({args.eth_cap:g} ETH); stopped, nothing written ({so_far()}); "
                          "rerun skips what is anchored") from None
        if exc.name == "l1_fee_unavailable":
          raise SeedError(f"the L1 data fee cannot be read, so the cap cannot be kept; stopped ({so_far()}); "
                          "rerun skips what is anchored") from None
        raise
      receipt = _verified_receipt(w3, tx_hash)
      if receipt.get("l1Fee") is None:  # fail closed: count the quoted L1 fee (with margin), never zero
        print(f"warning: the receipt of {_hex(tx_hash)} has no l1Fee; counting the quoted L1 fee", file=sys.stderr)
        l1_fee = quote.get("l1_fee", 0)  # no quote only when the sender is a test double
      else:
        l1_fee = _quantity(receipt["l1Fee"])
      spent += int(receipt["gasUsed"]) * int(receipt["effectiveGasPrice"]) + l1_fee
      sent += 1
      if spent > cap:
        raise SeedError(f"the spend passed the cap ({args.eth_cap:g} ETH) after seq_to {row['seq_to']}; stopped, nothing written ({so_far()}); "
                        "rerun skips what is anchored")
      print(f"anchored {row['seq_from']}-{row['seq_to']}: {tx_hash}")
    else:
      tx_hash = event["tx_hash"]
      receipt = _verified_receipt(w3, tx_hash)
      print(f"skipped {row['seq_from']}-{row['seq_to']}: already anchored in {tx_hash}")
    document_rows.append({**row, "chain_id_hash": chain_hash.hex(), "registry": args.registry,
                          "chain_id_evm": BASE_SEPOLIA_CHAIN_ID, "network": NETWORK_LABEL, "status": "verified",
                          "attester": address, "node": address, "tx_hash": _hex(tx_hash).lower(),
                          "block": int(receipt["blockNumber"])})
  print(f"spent: {spent / 10**18:.3g} ETH")
  return _document(entries, document_rows)


def main(argv=None):
  parser = argparse.ArgumentParser(prog="demo_audit_seed", description=__doc__.split("\n")[0])
  mode = parser.add_mutually_exclusive_group()
  mode.add_argument("--dry-run", action="store_true", help="print the plan; no key read, no network (default)")
  mode.add_argument("--send", action="store_true", help="anchor the checkpoints on Base Sepolia and write the export")
  parser.add_argument("--key-file", help="path to the key file (never printed)")
  parser.add_argument("--key-var", default="ATTESTOR_PRIVATE_KEY", help="variable name in a NAME=value key file")
  parser.add_argument("--rpc-url", default=os.environ.get("BASE_SEPOLIA_RPC_URL"))
  parser.add_argument("--registry", help="the DEMO.AUDIT registry address")
  parser.add_argument("--deploy-block", type=int, default=None, help="block to scan checkpoint events from")
  parser.add_argument("--eth-cap", type=float, default=DEFAULT_ETH_CAP, help="most ETH this run may spend; a send needs 2x its quoted cost left (L1 fee can rise before inclusion)")
  parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
  args = parser.parse_args(argv)
  entries = build_entries()
  rows = cut_checkpoints(entries)
  if not args.send:
    print(_plan_text(entries, rows, args.eth_cap))
    return 0
  missing = [flag for flag, value in (("--key-file", args.key_file), ("--rpc-url", args.rpc_url),
                                      ("--registry", args.registry), ("--deploy-block", args.deploy_block)) if value is None]
  if missing:
    print("--send needs " + ", ".join(missing), file=sys.stderr)
    return 2
  try:
    from eth_utils import is_address, to_checksum_address
    if not is_address(args.registry):
      raise SeedError("--registry is not an address")
    args.registry = to_checksum_address(args.registry)
    print(_plan_text(entries, rows, args.eth_cap))
    document = send(args, entries, rows, args.out)
  except SeedError as exc:
    print(f"refused: {exc}", file=sys.stderr)
    return 1
  except Exception as exc:  # a revert, a receipt timeout, an RPC error: the type only, a message may carry a transaction
    print(f"failed: {type(exc).__name__} (nothing written; a rerun skips what is anchored)", file=sys.stderr)
    return 1
  args.out.parent.mkdir(parents=True, exist_ok=True)
  args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
  print(f"wrote {args.out}")
  return 0
