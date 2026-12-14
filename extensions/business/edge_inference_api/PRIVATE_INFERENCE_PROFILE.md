# Private inference profile

Set `PRIVATE_INFERENCE` to the JSON boolean `true` in an `LLM_INFERENCE_API` instance on a
`Loopback` pipeline. Every instance name follows the same rule. An absent value or `false`
selects ordinary inference. Other values, including `0`, `1`, `null` and strings, cause
private inference to refuse requests.
Only the effective instance configuration, including the selected `PER_NODE_CONFIG` overlay,
selects the profile. Edge selects the verified worker for private requests. Ordinary requests
keep their existing model and explicit target routing.

## Instance configuration

Choose `Loopback` as the pipeline input and add an `LLM_INFERENCE_API` plugin. Paste this JSON into
the plugin instance settings. Choose an instance name, point the model path to a locally available
GGUF, and replace the token placeholder with the 64-character lowercase SHA-256 digest of a strong
bearer token. Keep the original token with the client. Include `"authorization": "Bearer <token>"`
in the JSON body of each `POST /predict` request.

```json
{
  "INSTANCE_ID": "local-private-llm",
  "PRIVATE_INFERENCE": true,
  "AI_ENGINE": "llama_cpp_gguf",
  "STARTUP_AI_ENGINE_PARAMS": {
    "MODEL_PATH": "/models/local-model.gguf",
    "MODEL_INSTANCE_ID": "private-llm-worker",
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
- Ordinary instances keep their established health and prediction behavior.

## Upgrade, recreate and verify

Consumers own the instance configuration and readiness check. Use this sequence for an existing
private deployment.

1. Pause the client before updating either runtime. Let outstanding private requests finish, then
   drain the loopback and result queues and stop the old instance. Start the new pair with fresh
   runtime state. An earlier queued input may lack the internal privacy marker.
2. Upgrade Core first, then Edge, with private traffic paused. Private inference requires Core's
   `PRIVATE_INFERENCE_REDACTED_EXCEPTIONS = True` capability to protect incoming and postponed
   endpoint exceptions. Updated Edge refuses opt-in on Core builds that lack this capability.
   Older Edge releases may ignore `PRIVATE_INFERENCE` and process traffic as ordinary inference.
3. Recreate the instance with an effective `PRIVATE_INFERENCE: true`. Update the client to read the
   JSON from `GET /health`. Resume traffic only when `serving_ready` is `true` and
   `private_inference_profile` is the number `1`.

Recreate the instance to change between ordinary and private inference. A live mode change or
malformed selector leaves prediction unavailable until the installed selection is restored or the
instance is recreated. Same-mode changes reapply the effective settings and require a ready profile
before admission. The replacement begins without the prior instance's pending requests or retained
private results. Ordinary inference ignores marked private completions from a prior instance's queue.

For rollback, pause private requests and drain outstanding requests and queues before switching
versions. Keep private traffic paused until the restored configuration, runtime pair and client
readiness check have been qualified together.
