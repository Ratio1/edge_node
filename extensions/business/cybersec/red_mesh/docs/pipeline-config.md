# RedMesh pipeline configuration

How a node's RedMesh pipeline is laid out, which keys matter, and how to fill it in. The source of
truth for every default is `_CONFIG` in `pentester_api_01.py` and the `DEFAULT_*` blocks in
`services/config.py`; a key left out of the pipeline takes that default.

## Where it lives

A pipeline is one JSON file per node under the node's data volume:

```text
<node data>/_data/box_configuration/streams/<PIPELINE_NAME>.json
```

The node reads it at start. After any edit, restart the node so the plugins pick it up. The file holds
secrets (wallet keys, integration credentials): keep it out of git, back it up before editing, and never
print it whole.

## Shape

```json
{
  "NAME": "<PIPELINE_NAME>",
  "TYPE": "Loopback",
  "DEFAULT_PLUGIN": false,
  "VALIDATED": true,
  "SESSION_ID": "<set by the node>",
  "INITIATOR_ADDR": "<set by the node>",
  "INITIATOR_ID": "<set by the node>",
  "MODIFIED_BY_ADDR": "<set by the node>",
  "MODIFIED_BY_ID": "<set by the node>",
  "LAST_UPDATE_TIME": "<set by the node>",
  "PLUGINS": [
    { "SIGNATURE": "PENTESTER_API_01", "INSTANCES": [ { "INSTANCE_ID": "<id>", "...": "..." } ] },
    { "SIGNATURE": "REDMESH_LLM_AGENT_API", "INSTANCES": [ { "INSTANCE_ID": "llm_agent", "PORT": 5083, "LLM_PROVIDER": "local" } ] },
    { "SIGNATURE": "LLM_INFERENCE_API", "INSTANCES": [ { "INSTANCE_ID": "<id>", "PORT": 5090, "AI_ENGINE": "<engine>" } ] }
  ]
}
```

- `PENTESTER_API_01` is the RedMesh API: scans, jobs, tenancy, reports, integrations, attestation.
  Exactly one instance per node.
- `REDMESH_LLM_AGENT_API` and `LLM_INFERENCE_API` serve the AI analysis; they are needed only when
  `LLM_AGENT.ENABLED` is true. `PENTESTER_API_01.LLM_AGENT_API_PORT` points at the agent's `PORT`.
- The `INITIATOR_*`, `MODIFIED_*`, `SESSION_ID` and `LAST_UPDATE_TIME` fields are written by the node;
  copy them from an existing pipeline rather than inventing them.

## `PENTESTER_API_01` instance

### Required

| Key | What | Example |
|---|---|---|
| `INSTANCE_ID` | Instance name | `"redmesh_api"` |
| `PORT` | API port the Navigator calls | `5082` |
| `CHAINSTORE_PEERS` | Node addresses that share job state | `["<node address>", "..."]` |

There is no tenancy namespace key and no account hash key. The Navigator account store (identity
reads) is the CStore hash `<pipeline name>:auth`, derived and not configurable. Tenant records live
in a CStore partition named after the pipeline (deeploy `app_id`), so a new deeploy job starts with
an empty tenant partition. A pipeline with an empty name answers `unavailable` on every tenant-scoped
call.

### Common

| Key | Default | Notes |
|---|---|---|
| `NR_LOCAL_WORKERS` | code default | Local scan workers |
| `CHECK_JOBS_EACH` | `15` | Seconds between job checks |
| `WARMUP_DELAY` | `30` | Seconds before the first check |
| `DISTRIBUTION_STRATEGY` / `PORT_ORDER` | slice / shuffle | How ports are split and ordered |
| `LLM_AGENT` | disabled | `ENABLED`, `TIMEOUT`, `MODEL`, `STRUCTURED_MAX_FINDINGS`, `STRUCTURED_MAX_TOKENS`, `LOCAL_STRUCTURED_CHUNK_TIMEOUT` (seconds per local narrative chunk, default `270`, max `1800`; keep it below both LLM Agent API timeouts, `REQUEST_TIMEOUT` (HTTP front) and `REQUEST_TIMEOUT_SECONDS` (model call), default `300` each), ... |
| `LLM_AGENT_API_HOST` / `LLM_AGENT_API_PORT` | `127.0.0.1` / none | Required when `LLM_AGENT.ENABLED` |
| `GRAYBOX_BUDGETS` | 10 / 100 / 1 | Web app probe budgets |
| `SCAN_TARGET_ALLOWLIST` | `[]` | Extra allowed targets |
| `REDMESH_DEMO_ONLY` | `false` | Demo-only deployment: every real launch is refused |
| `SUPER_TENANT_PERMISSIONS` | all `true`, except `edit_branding` (`false`) | What the super-tenant may edit about itself. With `edit_branding` off, branding edits return `403 branding_locked` and reports use the default logo and footer; set it to `true` per deployment to allow white-label branding |

### Attestation (live jobs)

```json
"ATTESTATION": {
  "ENABLED": true,
  "REGISTRY_DEPLOY_BLOCK": 0,
  "PRIVATE_KEY": "<live attestation wallet key>",
  "MIN_SECONDS_BETWEEN_SUBMITS": 86400,
  "RETRIES": 2
}
```

Live jobs attest on the node's own network (`EE_EVM_NET`). An empty key skips live attestation.

`REGISTRY_DEPLOY_BLOCK` (int >= 0, default 0) is the lowest block a reconcile searches when a submit finds the
key already anchored. Set it to the registry's create block. Blocks a pruned RPC no longer serves (the public
Base Sepolia RPC prunes old history) count as older than the anchor, so the search still finds an anchoring
block the RPC can read; if the anchoring block itself cannot be read, the attestation is recorded as failed
with reason `reconcile_rpc_error`, with nothing sent. A value above the block that anchored the key, or above
the chain head, is recorded as `reconcile_deploy_block_too_high`, also with nothing sent: use the create block,
never a later one.

`FACTORY_ADDRESS` (the canonical factory, EIP-55 checksummed or all lowercase) and `DEPLOYMENT_ID_HASH` (`0x` + 64 hex)
pin the registry's origin (RM-291). With both set, the anchor sweep and the audit verify and export require the factory's
`RegistryCreated` log for `REGISTRY_ADDRESS` and that hash; a registry it does not name sends nothing and fails every
checkpoint as `registry_not_created_by_factory`. One set, or either malformed, fails as `factory_pin_invalid`. With neither
set the check does not run and verify and export report `factory_check: "skipped"`. The check reads factory logs from
`REGISTRY_DEPLOY_BLOCK` to the head in pages of 5000 blocks, at most 20 pages (100000 blocks). `REGISTRY_DEPLOY_BLOCK` MUST
be the registry's create block (the block of its `RegistryCreated` log; Base Sepolia dev registry
`0x6c0aa8508e8865a2A8D622b22fa8102FE0Ea20B5`: `68714778`). The default 0 on a long chain cannot finish the scan within the
cap: the check ends `rpc_unavailable` (not cached; the sweep skips, verify reports `not_checked`, a launch runs without
proof). A scan that finds no matching log inside its range answers `registry_not_created_by_factory`, and a value above the
block of the `RegistryCreated` log refuses the real registry.

### `DEMO`: what the edge does for the Navigator Demo

One root block, one sub-block per capability. Today it has `ATTESTATION`; later Demo capabilities sit
beside it.

```json
"DEMO": {
  "ATTESTATION": {
    "ENABLED": true,
    "PRIVATE_KEY": "<demo wallet key>",
    "NETWORK": "testnet",
    "RETRIES": 2,
    "SETTLE_SECONDS": 5
  }
}
```

`DEMO.ATTESTATION` makes Navigator Demo jobs produce real Base Sepolia transactions: one when a job
starts, one when it completes or is stopped. The node signs, the Demo wallet pays.

| Key | Default | Notes |
|---|---|---|
| `ENABLED` | `false` | Off means the Navigator keeps simulated receipts |
| `PRIVATE_KEY` | `""` | The Demo wallet. Must not be the live `ATTESTATION.PRIVATE_KEY`: a shared key is refused (`demo_wallet_shared`) because two senders would race its nonce |
| `NETWORK` | `testnet` | `testnet` or `devnet`, both Base Sepolia. Anything else falls back to `testnet`; mainnet is impossible. Independent of the node's `EE_EVM_NET` |
| `RETRIES` | `2` | Send attempts per event |
| `SETTLE_SECONDS` | `5` | Gap between two Demo sends (the SDK does not wait for mining) |

To fill it in:

1. Create a Base Sepolia wallet for the Demo (a new one, not the live attestation wallet) and fund it
   with a little Base Sepolia ETH. One Demo transaction cost about 0.0000007 ETH in October 2026, so
   0.0003 ETH covers hundreds of jobs.
2. Put its key in `DEMO.ATTESTATION.PRIVATE_KEY` and set `ENABLED: true`, on every node the Navigator
   may call.
3. Restart the node.
4. Check: `POST /get_demo_attestation_status` answers `{"configured": true, "network": "base-sepolia",
   "evm_network": "testnet"}`. `configured` is false when the block is off, the key is empty, or the
   key equals the live key.
5. Launch a Demo job in the Navigator: its timeline shows "Job-start attestation submitted" with a
   `sepolia.basescan.org` link and the execution id. Jobs launched before the block was configured keep
   simulated receipts.

The endpoints `submit_demo_attestation` and `get_demo_attestation_status` accept only `demo-` job ids
and never return the key. They do not check `REDMESH_BACKEND_TOKEN` yet; like most plugin endpoints
they rely on the private network boundary (ADR 0001 in the operations hub).

### Integrations

All disabled by default; each block's keys and defaults are in `services/config.py`.

| Block | Purpose | Secrets |
|---|---|---|
| `MISP_EXPORT` | Push findings to MISP | `MISP_API_KEY` |
| `EVENT_EXPORT` | SOC event envelope, redaction, signing | HMAC via `HMAC_SECRET_ENV` |
| `WAZUH_EXPORT` | Syslog / HTTP delivery to Wazuh | `PASSWORD` |
| `SURICATA_CORRELATION` | Match scans against Suricata alerts | none |
| `STIX_EXPORT` / `OPENCTI_EXPORT` / `TAXII_EXPORT` | CTI exports | `TOKEN`, `PASSWORD` |
| `MODEL_TESTING` | AI model red-teaming; evaluator models by env-var key | `api_key_env` names an env var |

## Environment, not pipeline

Some settings are process environment variables on the node, not pipeline keys:

- `REDMESH_BACKEND_TOKEN`: shared with the Navigator; required by `launch_model_test` and
  `preflight_model_test_provider`.
- `EE_EVM_NET`: the node's own network (live attestation).
- MinIO and MQTT settings (`EE_MINIO_*`, `EE_MQTT_*`) the node needs to start.

## Keys you may find that the plugin ignores

`PORT_DISTRIBUTION` and `TENANT_ADMINISTRATION_ENABLED` appear in older pipelines; the plugin reads
neither (port splitting is `DISTRIBUTION_STRATEGY`). `DEMO_ATTESTATION` at the instance root is not
read: the block is `DEMO.ATTESTATION`.

## Editing safely

1. Copy the file next to itself with a timestamped `.bak` suffix.
2. Change only the keys you mean to, with a JSON-aware tool so the rest stays byte-identical.
3. Validate the JSON, then restart the node.
4. Never paste keys into tickets, chats or commits; read them from where they are kept when writing the
   file.
