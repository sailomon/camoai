# Operations

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Metrics

```sh
curl -fsS http://127.0.0.1:8080/metrics
```

The loopback endpoint serves Prometheus text metrics. The hit ratio is
hits divided by hits plus misses. Bypasses and single-flight waiters are
excluded. `camoai_cache_memory_bytes` reports charged entry bytes.
`camoai_cache_evictions_total` counts expiry and capacity removals.
`camoai_cache_singleflight_waits_total` counts coalesced requests.
`camoai_ner_inferences_total` counts model windows excluding startup warm-up.
`camoai_assisted_tasks_total` counts tasks executed by helpers.

## Enable management

All endpoints share the [server port](server.md#server-limits) on IPv4 loopback.
The default configuration exposes only `/healthz` and `/metrics` for monitoring.
To enable the six additional routes, copy the `management` object from
[the example](../camoai.management.example.json) into your JSON file. Supply
a dedicated secret in the named environment variable. Startup fails if the
key is missing or invalid. Keep it separate from [provider credentials](providers.md).

For a local trial, run these commands in one shell after building CamoAI.

```sh
export CAMOAI_ADMIN_KEY="$(openssl rand -hex 32)"
CAMOAI_CONFIG=./camoai.management.example.json ./build/camoai &
proxy_pid=$!
base=http://127.0.0.1:8080
admin_get() {
  printf 'Authorization: Bearer %s\n' "$CAMOAI_ADMIN_KEY" |
    curl -fsSN -H @- "$base$1"
}
admin_get /version
admin_get /stats
```

Generate a local validation failure with an empty JSON object. This exercises
the audit path without sending a prompt to a provider.

```sh
curl -sS -H 'Content-Type: application/json' -d '{}' "$base/v1/chat/completions"
admin_get '/logs?level=warn&limit=5'
admin_get '/audit?decision=failed'
admin_get /audit/stream
```

Press Ctrl+C to stop following the stream. Run `kill "$proxy_pid"` to stop the
trial server. With a custom port, update `base` as well.

## HTTP reference

Use HTTP/1.1 GET with a local Host header and no Origin header. The six
management routes require exactly one `Authorization: Bearer <key>` header.
Keep credentials out of URLs. Management authorization applies only to
these six endpoints. Other local processes can still use inference routes.

| Route | Result |
|---|---|
| `/healthz` | Local liveness JSON, independent of upstream availability |
| `/metrics` | Prometheus text, see [Metrics](#metrics) |
| `/version` | Application name and CMake project version |
| `/stats` | Active requests, completed requests, failures, policy blocks, open streams and retained log and audit counts |
| `/logs` | JSON object with an `events` array of request outcomes |
| `/logs/stream` | Live SSE with event type `log` |
| `/audit` | JSON object with an `events` array of privacy decisions |
| `/audit/stream` | Live SSE with event type `audit` |

Disabled routes return 404. Missing or incorrect credentials return 401.
Malformed, duplicate or unsupported filters return 400. A full stream pool
returns 503. Each live connection uses a dedicated stream worker after the
initial HTTP handshake. Disconnected clients release their slots when a write fails.

### Filters and replay

Use exact, case-sensitive values as plain query parameters. For example,
`/audit?provider=openai&decision=masked&limit=20`. Both snapshots and streams
accept `application`, `provider`, `request_id`, `since` (inclusive Unix milliseconds) and
`limit` (1–1000, default 100). Logs also accept `component=proxy` and
`level=info|warn`. Audit decisions are `allowed`, `masked`, `redacted`,
`blocked` or `failed`.

The newest matching records appear in chronological order. Streams replay
that initial page and continue with new matches. Idle streams send comment
heartbeats every ten seconds. A slow reader receives an SSE `gap` event if
retention or a batch exceeding 1000 matches skips records. Reconnect using
`since` and deduplicate by `request_id` within one process lifetime.

### Event fields and scope

A request gets a decimal string ID when it finishes. Use this ID to join the two
histories. Entries include `timestamp` in Unix milliseconds, configured provider
alias (or `default`), protocol, transport (`http` or `websocket`), HTTP status and optional duration. Status 0
means no response was started. An interrupted SSE response can have HTTP 200
and a failed decision. Logs contain fixed messages, component and severity.

Audit entries include per-request cache hits, misses and single-flight waits.
Detection counts describe matches before merging overlaps. Built-in rules
use their [detector names](privacy.md#custom-masking-rules). Custom and local
model detections are grouped as `custom` and `ner`. Action counts describe
merged masked and redacted spans. Redaction takes precedence over masking.
A policy block or failure takes precedence over both. Counts can be partial
when validation or detection stops early. Processing time covers JSON parsing,
masking and serialization. Upstream time includes the curl transfer and any
stream writes during that transfer.

Only requests matched to a provider route enter the histories. Early HTTP
parser failures, unknown routes, local model catalogs and monitoring calls
are excluded. Completed includes failures and blocks. Failed excludes blocks.
Counters reset on restart. For WebSocket turns the status describes the bridged request outcome. The buffers contain metadata only and are volatile.
Prompts, replies, headers, raw URLs, token mappings and exception text are
excluded. Provider aliases, timings and detection counts can still reveal
activity, so restrict access to the key.

### Active rules and processing errors

Every audit entry includes `rules`, even when `include_detection_counts` is
false. It describes the active detection policy for that request, including scoped rules. Each enabled built-in
detector counts once even though RE2 combines them. Each custom expression
counts once. Each NER category with a mask, redact or block action counts
once across its BIO tags. A request can fail before any rules run.

Example fields from a request rejected at the concurrency limit with the
[example policy](../camoai.example.json) and management enabled:

```json
{
  "status": 503,
  "decision": "failed",
  "error_code": "overloaded",
  "rules": {"builtin": 13, "custom": 2, "ner": 0, "total": 15}
}
```

Successful records omit `error_code`. Filter both histories and streams with
an exact match, for example `/audit?error_code=overloaded`. Use the HTTP
status alongside the code to distinguish the following outcomes.

| Code | Typical status | Meaning |
|---|---:|---|
| `overloaded` | 503 | Local [concurrency limit](server.md#server-limits) reached |
| `ner_failed` | 503 | Local entity inference failed |
| `upstream_http` | 400–599 | Provider returned this status, including 429 or 503 |
| `upstream_timeout` | 504 | Upstream timeout before streaming started |
| `upstream_transport` | 502 | Upstream connection or transfer failed |
| `invalid_upstream_response` | 502 | Invalid status, content type, size or payload |
| `stream_interrupted` | 200 | SSE started but ended without a valid completion |
| `tool_injection` | 403 | Tool output matched the [tool guard](privacy.md#tool-result-guard) |
| `invalid_compression` | 400 | Malformed compressed request |
| `policy_blocked` | 403 | Local policy rejected the content, counted as blocked |
| `invalid_request`, `invalid_body`, `unsupported_http` | 400 | Request validation failed |
| `method_not_allowed`, `body_too_large`, `unsupported_media_type` | 405, 413, 415 | Method, body size or format rejected after routing |
| `client_read_failed`, `client_write_failed` | 0 or started status | Local connection failed during request or response |
| `internal_error` | 0 or started status | Unexpected exception during a routed request |

The separate management stream limit can also return 503. Monitoring requests
do not create audit records. When all HTTP workers are busy, additional
connections may wait for a worker before CamoAI can check concurrency.
Set `max_concurrent_requests` below `workers` to leave capacity for rejection
and monitoring.

## Management settings

| Field | Default | Effect |
|---|---|---|
| `enabled` | false | Enable management routes and recording |
| `api_key_env` | `CAMOAI_ADMIN_KEY` | Environment variable holding the bearer token |
| `logs`, `audit` | true | Independently enable each history and its stream |
| `level` | `info` | Use `warn` to retain only failed and blocked requests in logs |
| `buffer_size` | 10000 | Maximum records per history, 1–100000 |
| `retention_minutes` | 60 | Age limit, 1–10080 minutes, checked on writes and reads |
| `max_streams` | 4 | Shared stream pool size, 1–32 |
| `include_timings` | true | Include duration and processing and upstream timings |
| `include_detection_counts` | true | Include detection and action counts in audit records |

See [server tuning](server.md) for request concurrency and [privacy policy](privacy.md)
for the actions that produce these events.
