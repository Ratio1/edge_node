# RedMesh pipeline configuration

How a node's RedMesh pipeline is laid out, which keys matter, and how to fill it in. The source of
truth for every default is `_CONFIG` in `pentester_api_01.py` and the `DEFAULT_*` blocks in
`services/config.py`; a key left out of the pipeline takes that default.

## AI analysis: the seven keys

These are the only LLM settings. To use the local model, set only `LLM_AGENT.ENABLED` to `true`: every other
key has a working default.

| Key | Plugin | Default | Allowed |
|---|---|---|---|
| `LLM_AGENT.ENABLED` | `PENTESTER_API_01` | `false` | `true`, `false` |
| `LLM_PROVIDER` | `REDMESH_LLM_AGENT_API` | `local` | `local`, `remote` (third-party API) |
| `LLM_TIMEOUT_SECONDS` | `REDMESH_LLM_AGENT_API` | `540` | Limit of one model call, 60 to 900 seconds. Outside the range the nearest limit applies, with a warning |
| `REMOTE_LLM_API_URL` | `REDMESH_LLM_AGENT_API` | none | Remote only, required: the chat completions address, http or https, without user, password, `@`, query or fragment |
| `REMOTE_LLM_MODEL` | `REDMESH_LLM_AGENT_API` | none | Remote only, required: the model id |
| `REMOTE_LLM_API_KEY` | `REDMESH_LLM_AGENT_API` | none | Remote only. Secret, set on the card |
| `MODEL_N_CTX`, in `STARTUP_AI_ENGINE_PARAMS` | `LLM_INFERENCE_API` | `4096` | Context window of the local model, in tokens |

```text
Scan finishes
  -> PENTESTER_API_01        LLM_AGENT.ENABLED: is AI on?
  -> REDMESH_LLM_AGENT_API   LLM_PROVIDER: local or remote?
                             LLM_TIMEOUT_SECONDS: how long may one model call take?
       local  -> LLM_INFERENCE_API   MODEL_N_CTX: how much fits in one call?
       remote -> third-party API     REMOTE_LLM_API_URL, REMOTE_LLM_MODEL, REMOTE_LLM_API_KEY
  -> report, plus a log line with the values that were used
```

The number of findings and the output length of a local report follow from the window. Hosts and ports come
from the semaphores below. Each analysis logs a line, `LLM effective config`, with every active value, its
source and the names of ignored keys. It is written again only when a later reply names another model.

### Wiring

The three plugins find each other through semaphores. The names are free, but must match:

```json
{ "SIGNATURE": "LLM_INFERENCE_API", "INSTANCES": [ {
  "INSTANCE_ID": "llm_inference", "SEMAPHORE": "redmesh_llm", "AI_ENGINE": "cybersec_qwen_4b",
  "REQUEST_TIMEOUT": 960, "STARTUP_AI_ENGINE_PARAMS": { "MODEL_N_CTX": 4096 }
} ] },
{ "SIGNATURE": "REDMESH_LLM_AGENT_API", "INSTANCES": [ {
  "INSTANCE_ID": "llm_agent", "SEMAPHORE": "redmesh_llm_agent", "SEMAPHORED_KEYS": ["redmesh_llm"],
  "LLM_PROVIDER": "local"
} ] },
{ "SIGNATURE": "PENTESTER_API_01", "INSTANCES": [ {
  "INSTANCE_ID": "redmesh_api", "PORT": 5082, "SEMAPHORED_KEYS": ["redmesh_llm_agent"],
  "LLM_AGENT": { "ENABLED": true }
} ] }
```

- Wire the agent only to its own inference plugin. The variables of all semaphores in `SEMAPHORED_KEYS` are
  merged and the last plugin that publishes `API_*` wins, so a second semaphore can send the scan data to
  another plugin.
- Give the Pentester the agent's semaphore only where an agent is deployed: the Pentester is not ready before
  its semaphores are.
- For the remote provider, set `LLM_PROVIDER` to `remote`, `REMOTE_LLM_API_URL`, `REMOTE_LLM_MODEL` and
  `REMOTE_LLM_API_KEY` on the agent.

### Changing the timeout

- Set the inference `REQUEST_TIMEOUT` to 960 and restart that plugin before `LLM_TIMEOUT_SECONDS` goes above
  540. Otherwise the inference plugin ends the call first, at its default of 600.
- A timed-out call is not repeated, but the engine keeps generating, so the next analysis queues behind it.
- The engine stops the model process after 1000 seconds for a whole batch. That is why 900 is the maximum.
- A local report makes up to three calls after one status read. No call starts after 3960 seconds (66 minutes);
  for a remote report, 2970 seconds.

### Changing the window

- Set `MODEL_N_CTX` on the inference card. A window set for the whole node in `SERVING_ENVIRONMENT` is not seen
  by the card, so the reports would be sized for another window.
- After a change, restart the engine, the inference card and the agent card together (restart the node), then
  check `n_ctx` in the load log of the engine. A live edit does not change the window of a running engine, and the
  card does not publish it again. If the same live edit also adds the `SEMAPHORE`, the card publishes the new
  window while the engine still runs the old one.
- Every card that uses the same engine instance must set the same window: the engine starts with the last card
  it reads.

### Upgrading a card with old keys

Do this in order, on every node:

1. Wire the semaphores of the three cards as above. An old host or port key is not a replacement: without the
   semaphores AI analysis fails, and the log names `SEMAPHORED_KEYS`.
2. For the remote provider, move a key that exists only in an environment variable of the node to
   `REMOTE_LLM_API_KEY` on the agent card. The agent no longer reads that variable. A `REMOTE_LLM_API_KEY` under
   `PLUGINS_ENVIRONMENT` in the startup configuration of the node still reaches the agent, unless the card sets
   its own. Set `REMOTE_LLM_API_URL` and `REMOTE_LLM_MODEL` too: they have no default.
3. Install the new version, then delete the old keys below.

### Keys to delete

These keys no longer have an effect. Each one that is still on a card is ignored with one warning that names it:

- `PENTESTER_API_01`: every key of `LLM_AGENT` other than `ENABLED` (`PROVIDER`, `MODEL`, `TIMEOUT`,
  `AUTO_ANALYSIS_TYPE`, `STRUCTURED_*`, `LOCAL_STRUCTURED_CHUNK_TIMEOUT`, the prompt profiles),
  `LLM_AGENT_API_HOST`, `LLM_AGENT_API_PORT`, `LLM_API_RETRIES`.
- `REDMESH_LLM_AGENT_API`: `LOCAL_LLM_*`, `REMOTE_LLM_PROVIDER`, `REMOTE_LLM_API_KEY_ENV`,
  `DEFAULT_MAX_TOKENS`, `DEFAULT_TEMPERATURE`, `DEFAULT_TOP_P`, `REQUEST_TIMEOUT`, `REQUEST_TIMEOUT_SECONDS`.

Also remove `PORT` from the inference card: the agent finds the port through the semaphore.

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
    { "SIGNATURE": "REDMESH_LLM_AGENT_API", "INSTANCES": [ { "INSTANCE_ID": "llm_agent", "...": "..." } ] },
    { "SIGNATURE": "LLM_INFERENCE_API", "INSTANCES": [ { "INSTANCE_ID": "llm_inference", "...": "..." } ] }
  ]
}
```

- `PENTESTER_API_01` is the RedMesh API: scans, jobs, tenancy, reports, integrations, attestation.
  Exactly one instance per node.
- `REDMESH_LLM_AGENT_API` and `LLM_INFERENCE_API` serve the AI analysis; they are needed only when
  `LLM_AGENT.ENABLED` is true. Their keys and wiring are in "AI analysis: the seven keys" above.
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
| `LLM_AGENT` | `{"ENABLED": false}` | AI analysis on or off. It has no other key |
| `SEMAPHORED_KEYS` | `[]` | The semaphore of the LLM agent, when `LLM_AGENT.ENABLED` is true |
| `GRAYBOX_BUDGETS` | 10 / 100 / 1 | Web app probe budgets |
| `SCAN_TARGET_ALLOWLIST` | `[]` | Extra allowed targets |
| `REDMESH_DEMO_ONLY` | `false` | Demo-only deployment: every real launch is refused |
| `SUPER_TENANT_PERMISSIONS` | all `true`, except `edit_branding` (`false`) | What the super-tenant may edit about itself. With `edit_branding` off, branding edits return `403 branding_locked` and reports use the default logo and footer; set it to `true` per deployment to allow white-label branding |

### Attestation (live jobs)

```json
"ATTESTATION": {
  "ENABLED": true,
  "PRIVATE_KEY": "<live attestation wallet key>",
  "REGISTRY_ADDRESS": "<the deployment's AttestationRegistry>",
  "CHAIN_ID": 8453,
  "RPC_URL": "",
  "FACTORY_ADDRESS": "",
  "SALT_SECRET": "",
  "MIN_SECONDS_BETWEEN_SUBMITS": 86400,
  "RETRIES": 2
}
```

The node records each attested event on the deployment's `AttestationRegistry` contract (Ratio1
`attestation-sc`): one record per event, whose `recordHash` is the SHA-256 of the stored file for a file
event (signed report, agreement document, qualification, completed scan report) and a
hash of the event body for the others.

| Key | Default | Notes |
|---|---|---|
| `ENABLED` | `true` | Only sets `v1Enabled` in the log answer. It does not switch anchoring or the launch check; an empty `PRIVATE_KEY` switches both off |
| `PRIVATE_KEY` | `""` | The attestation wallet, one per deployment, the same on every node. Empty: anchoring is disabled |
| `REGISTRY_ADDRESS` | `""` | **Needed to send.** The deployment's registry. Empty with `PRIVATE_KEY` set: a launch is refused `attestation_not_recordable`, the next pass of a continuous job is held, and every other event stays `queued`, nothing sent |
| `CHAIN_ID` | `0` | **Needed with a registry.** `8453` Base, `84532` Base Sepolia. It must be the chain the RPC answers for |
| `RPC_URL` | `""` | Empty: the public RPC of `CHAIN_ID`. Set your own on a busy deployment: the public ones rate-limit |
| `FACTORY_ADDRESS` | `""` | Optional. When set, the node refuses a registry this factory did not create |
| `SALT_SECRET` | `""` | Optional. Keys the salt of the body hashes. Empty: the attestation key keys it. Do not change it once events exist |

A deployment that had only `ENABLED` and `PRIVATE_KEY` keeps starting, but launches no scan until
`REGISTRY_ADDRESS` is set, and sends nothing until `CHAIN_ID` is set too. Only a missing registry address or an
intent that cannot be recorded refuses a launch: a wrong chain id, a wrong attestor or an unreachable RPC never
does. Stop, stop-all and finalization are never refused.

What must be true on chain, or the node sends nothing and says why in its log (`[ATTEST] ...`):

1. The registry's `attestor()` is the address of `PRIVATE_KEY`.
2. The attestation wallet holds ETH on that chain for gas.
3. The registry's catalog has every pair the node sends: categories 1 `agreement_uploaded`,
   2 `signed_report_uploaded`, 3 `qualification_uploaded`, 4 `scan_launched`, 5 `scan_stopped`
   and 6 `scan_completed`. A missing pair (`UnknownKind`)
   leaves those events `queued` until the contract owner adds it.

To check: after a restart the log has `[ATTEST] Anchor sender ready: registry <address> on chain <id>`,
and `list_attestation_log` shows new events moving from `queued` to `anchored` with a transaction hash.

### `DEMO`: what the edge does for the Navigator Demo

One root block, one sub-block per capability. Today it has `ATTESTATION`; later Demo capabilities sit
beside it.

```json
"DEMO": {
  "ATTESTATION": {
    "ENABLED": true,
    "PRIVATE_KEY": "<demo wallet key>",
    "REGISTRY_ADDRESS": "<the Demo wallet's registry on Base Sepolia>",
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
| `REGISTRY_ADDRESS` | `""` | **Needed.** The Demo wallet's registry on Base Sepolia. Empty: `configured` is false |
| `RPC_URL` | `""` | Empty: the public Base Sepolia RPC |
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
   "evm_network": "testnet"}`. `configured` is false when the block is off, the key or the registry
   address is empty, or the key equals the live key.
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
