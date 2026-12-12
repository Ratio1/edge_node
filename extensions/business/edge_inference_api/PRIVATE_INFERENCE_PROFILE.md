# Private inference profile

`LLM_INFERENCE_API` can expose a fail-closed private drafting profile without changing ordinary
inference instances. The profile is active only for instance `phishops-email-drafts` and reports
`phishops_private_draft_profile: 1` only when every required control is effective.

The business-plugin settings are:

- loopback mode with tunnelling disabled;
- exactly one `llama_cpp_gguf` engine, whose hardened log controls cover this profile;
- anonymous access disabled and local authentication required;
- only lowercase SHA-256 token pins in `PREDEFINED_AUTH_TOKEN_SHA256`;
- no legacy token source, persistence, public request tracking, debug logging or request balancing;
- no asynchronous request endpoint, because its polling surface is intentionally unavailable;
- bounded request timeout/retention, raw response format and the fixed rate limit.

The serving block in `STARTUP_AI_ENGINE_PARAMS` must additionally contain:

```json
{
  "REDACT_CONTENT_LOGS": true,
  "VERBOSE_MODEL_LOGS": false
}
```

Both settings default to their legacy-compatible values (`false` and `true`) for every other serving
profile. The private health marker also requires `naeural_core>=7.7.368`, including its exact
`PRIVATE_SERVING_FAILURE_REDACTION = 1` capability. That capability suppresses private prompt dumps
and content-bearing prediction errors; the existing request-exception redaction and stable
live-worker lifecycle remain required as well. A partial or older Core build, or partial runtime
configuration, leaves the marker at `0` and refuses private inference before request admission.

Roll out the core change first, then an Edge image that contains this change. Rollback uses the prior
verified image rather than editing runtime source files.
