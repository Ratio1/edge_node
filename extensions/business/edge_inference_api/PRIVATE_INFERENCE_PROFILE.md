# Private inference profile

Set `PRIVATE_INFERENCE` to the JSON boolean `true` in an `LLM_INFERENCE_API` instance on a
`Loopback` pipeline. Any instance name can opt in. An absent value or `false` selects ordinary
inference, except for the exact legacy instance ID `phishops-email-drafts`, which stays private.
Other values, including `0`, `1`, `null` and strings, cause private inference to refuse requests.
Only the effective instance configuration, including the selected `PER_NODE_CONFIG` overlay,
selects the profile. Edge selects the verified worker for private requests. Ordinary requests
keep their existing model and explicit target routing.

## Instance configuration

Replace the model path and token hash before creating the instance. Provide a locally available
GGUF and the 64-character lowercase SHA-256 digest of a strong bearer token. Keep the bearer token
with the client. The profile uses only `PREDEFINED_AUTH_TOKEN_SHA256` for authentication.

```json
{
  "INSTANCE_ID": "local-private-drafting",
  "PRIVATE_INFERENCE": true,
  "AI_ENGINE": "llama_cpp_gguf",
  "STARTUP_AI_ENGINE_PARAMS": {
    "MODEL_PATH": "/models/local-model.gguf",
    "MODEL_INSTANCE_ID": "private-drafting-worker",
    "REDACT_CONTENT_LOGS": true,
    "VERBOSE_MODEL_LOGS": false
  },
  "IS_LOOPBACK_PLUGIN": true,
  "TUNNEL_ENGINE_ENABLED": false,
  "LOCAL_AUTH_REQUIRED": true,
  "ALLOW_ANONYMOUS_ACCESS": false,
  "PREDEFINED_AUTH_TOKEN_SHA256": ["<lowercase-sha256-token-digest>"],
  "AUTH_TOKEN_ENV": null,
  "PREDEFINED_AUTH_TOKENS": [],
  "PERSISTENCE_ENABLED": false,
  "PUBLIC_REQUEST_TRACKING_ENABLED": false,
  "DEBUG_LOGGING_ENABLED": false,
  "REQUEST_BALANCING_ENABLED": false,
  "REQUEST_TIMEOUT": 90,
  "REQUEST_TTL_SECONDS": 30,
  "RATE_LIMIT_PER_MINUTE": 5,
  "RESPONSE_FORMAT": "RAW"
}
```

The single engine may also use `AI_ENGINE: ["llama_cpp_gguf"]`, with the startup mapping under
`STARTUP_AI_ENGINE_PARAMS.llama_cpp_gguf`. The string form accepts either the flat example or the
keyed mapping. Edge enforces both worker log settings on the effective startup copy and preserves
the signed source configuration. The active worker must also report both safe settings and the
`PRIVATE_SERVING_FAILURE_REDACTION = 1` capability. A replacement worker checks the private marker,
its own settings and the exact physical target before using queued content.

## HTTP behavior

- `GET /health` has two profile fields, `serving_ready` and the numeric
  `private_inference_profile`. They equal `true` and `1` when the generic profile and worker
  are ready. A worker can be ready while the profile marker is `0`. The FastAPI wrapper also
  adds standard node metadata to the HTTP response. Send private requests only when both checks
  pass.
- `POST /predict` accepts synchronous RAW requests with the configured bearer token. Incomplete
  policy, malformed opt-in, unsupported Core or an unsuitable worker causes HTTP 503 at admission.
  The private rate limit is five requests per minute per token. Post-admission worker loss can
  fail an outstanding request.
- The asynchronous routes and public request tracking return HTTP 404. Request and result data
  stay in memory. Private responses require the exact tracked request ID. The 90-second deadline
  includes preparing the stored result. An exact boundary result is eligible and any later result
  times out. Terminal records are retained for 30 seconds, with a timed-out record aged from the
  original deadline.
- The legacy instance keeps its two profile fields, `serving_ready` and the numeric
  `phishops_private_draft_profile` marker, including with an absent or `false` selector. Ordinary
  instances keep their established health and prediction behavior.

## Upgrade and rollback

Upgrade Core before Edge. Generic private inference requires Core's
`PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True` capability so incoming and postponed endpoint errors
omit content-bearing diagnostics and return a fixed error. Updated Core still supports the legacy
profile on older Edge. Updated Edge with older Core can serve the legacy profile when its existing
capabilities and controls are present. It refuses generic private inference before dispatch.

Recreate the instance to change between ordinary and private inference. A live mode change or
malformed selector leaves prediction unavailable until the installed selection is restored or the
instance is recreated. Same-mode changes reapply the effective settings and require a ready profile
before admission. The replacement begins without the prior instance's pending requests or retained
private results. Ordinary inference ignores private completions that arrive from a prior instance's
queue. Existing synchronous callers should finish before recreation if they need their results.

Stop traffic to generic private instances and remove those instances before rolling back Edge to a
version that ignores `PRIVATE_INFERENCE`. To roll back Core, stop generic private traffic before
using a Core build without generic exception redaction. Preserve the legacy instance's name and
privacy settings during the transition. Remove the legacy adapter only after its deployed instance
configuration and health-check client have migrated to the generic contract.
