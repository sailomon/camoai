# Operations

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Local dashboard and JSON logs

Merge these options into your [server configuration](server.md). Both outputs and the dashboard default to off. The management key comes from `CAMOAI_ADMIN_KEY` and must be set when management is enabled. Restart the process after changing management settings.

```json
{
  "management": {
    "enabled": true,
    "dashboard": true,
    "log_console": true,
    "log_file": "/var/log/camoai/events.jsonl",
    "log_queue": 1024,
    "log_bytes": 10485760,
    "log_retention": 3
  }
}
```

Open [the console](http://127.0.0.1:8080/dashboard) on the configured loopback port. The login page contains no event data. Enter the management key without the Bearer prefix. The page keeps the key in memory until disconnect or navigation. With `dashboard` enabled, **Prometheus must also send the management bearer token** to `/metrics`. All other management data already requires authentication. The console reads recent audit decisions, polls the latest logs every two seconds and shows raw Prometheus metrics. Use the SSE endpoint below to consume every available log event. Enable [Discovery](discovery.md) separately for findings, false-positive dismissal and recommendations. Dismissal hides a finding without changing active rules.

`log_console` sends one JSON object per completed routed request or pre-routing rejection (provider `ingress`, including unknown routes and header size limits) to stderr. `log_file` independently enables the same output on disk. These outputs work even when management HTTP access is disabled. `level` and `include_timings` apply to both outputs. `logs` controls the in-memory HTTP view. Events include request ID, timestamp, routing metadata, decision, status and error code when available. They omit bodies, headers, credentials and matched values. Protect the directory because routing names and timing can still be sensitive.

Use a dedicated absolute path in an existing private writable directory. Reserve the base file and numbered siblings for one process. New files use mode 0600. Validation checks the directory and existing files, including rotated archives. The minimum `log_bytes` is 1024 when file logging is enabled. Rotation replaces `.1` through `.log_retention` (for example `.3`), newest first. Defaults are shown above. Positive limits control queued events, bytes per file and retained archives. On overflow the worker drops new events. `/stats` exposes `log_dropped` and `log_errors`. Prometheus exposes `camoai_log_dropped_total` and `camoai_log_errors_total`. An oversized record or failed sink increments the error counter. SIGINT and SIGTERM stop admission, interrupt client reads and close management streams. Workers finish outstanding HTTP processing within configured timeouts, then the log queue drains. Forced termination or a blocked output device can prevent delivery.

## Metrics

The example below assumes the dashboard is disabled. With it enabled, use `admin_get /metrics` as defined below.

```sh
curl -fsS http://127.0.0.1:8080/metrics
```

The loopback endpoint serves Prometheus text metrics. The hit ratio is
hits divided by hits plus misses. Bypasses and single-flight waiters are
excluded. `camoai_cache_memory_bytes` reports charged entry bytes.
`camoai_cache_evictions_total` counts expiry and capacity removals.
`camoai_cache_singleflight_waits_total` counts coalesced requests.
`camoai_ner_inferences_total` counts model window evaluations excluding startup warm-up, local quality checks and NER window-cache hits.
`camoai_assisted_tasks_total` counts tasks executed by helpers.
`camoai_request_errors_total{code="..."}` counts routed and ingress requests whose stable
error code matches the label. It includes policy blocks and matches the `error_code`
field in audit and log records.

## NER quality

Merge these fields into the `ner` object of the [NER example](../examples/camoai.ner.example.json). Use synthetic examples reviewed by a person. The configuration file stores them in plain text.

```json
{
  "threshold": 0.8,
  "thresholds": {"LOC": 0.9},
  "exceptions": {"LOC": ["dzień"]},
  "verified_samples": [
    {"text":"🙂 Café — dzień dobry. My name is Wolfgang and I work for Microsoft.","word":"dzień","category":"LOC","expected":false,"language":"pl"},
    {"text":"I live in London.","word":"London","category":"LOC","expected":true,"language":"en"}
  ]
}
```

Try one adjustment at a time. Raising a threshold can miss real entities. An exception suppresses every subtoken of that exact word for the selected category in every context. Other categories and independent rules still run. The [privacy guide](privacy.md) describes the model and defaults.

Each sample asks whether the effective policy detects a specific word in a specific active category. The word must occur exactly once in the text. Use 1–128 distinct annotations, each within one model window and 2048 bytes. Omit `verified_samples` to disable evaluation. CamoAI evaluates the examples locally when loading the model, including on reload. This adds startup time. No sample is forwarded to a provider.

An optional `language` label (letters, digits, `_` or `-`, up to 32 bytes, for example `en`, `pl` or `mixed`) emits per-language/per-category metric series alongside the aggregate ones; samples without it use `language="unspecified"`. See [multilingual coverage](multilingual.md) for the labeled fixture and measured results.

`/metrics` exposes aggregate gauges for the loaded configuration. They describe only the supplied annotations. Live traffic never contributes labels. No sample text appears in these gauges.

| Gauge | Meaning |
|---|---|
| `camoai_ner_verified_samples` | Number of reviewed word/category pairs |
| `camoai_ner_verified_false_positives` | Unexpected detections |
| `camoai_ner_verified_true_negatives` | Correctly ignored words |
| `camoai_ner_verified_true_positives` | Expected detections |
| `camoai_ner_verified_false_negatives` | Missed detections |
| `camoai_ner_verified_false_positive_ratio` | FP / (FP + TN), omitted without reviewed negatives |
| `camoai_ner_verified_false_negative_ratio` | FN / (TP + FN), omitted without reviewed positives |
| `{language="...",category="..."}` | Same gauges broken down by sample language and category |

## Enable management

All endpoints share the [server port](server.md#server-limits) on the IPv4
listen address, loopback by default (`CAMOAI_HOST` changes it).
The default configuration exposes only `/healthz` and `/metrics` for monitoring.
To enable the management routes, copy the `management` object from
[the example](../examples/camoai.management.example.json) into your JSON file. Supply
a dedicated secret in the named environment variable. Startup fails if the
key is missing or invalid. Keep it separate from [provider credentials](providers.md).

For a local trial, run these commands in one shell after building CamoAI.

```sh
export CAMOAI_ADMIN_KEY="$(openssl rand -hex 32)"
CAMOAI_CONFIG=./examples/camoai.management.example.json ./build/camoai &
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

Use HTTP/1.1 GET with a local Host header and no Origin header for the
read-only management routes. The management routes require exactly one
`Authorization: Bearer <key>` header. Keep credentials out of URLs.
Management authorization applies only to these endpoints. Other local
processes can still use inference routes. The dashboard POST routes
(`/inspect`, `/doctor`, `/settings` and discovery dismissal) additionally
require `management.dashboard: true`, HTTP/1.1, `Content-Type: application/json`
for JSON routes, no `Content-Encoding`, and either no `Origin` header or an
exact same-origin `Origin: http://<Host>`.

| Route | Result |
|---|---|
| `/healthz` | Local liveness JSON, independent of upstream availability |
| `/metrics` | Prometheus text, see [Metrics](#metrics) |
| `/version` | Application name and CMake project version |
| `/stats` | Active requests, completed requests, failures, policy blocks, open streams and retained log, audit and trace counts |
| `/logs` | JSON object with an `events` array of request outcomes |
| `/logs/stream` | Live SSE with event type `log` |
| `/audit` | JSON object with an `events` array of privacy decisions |
| `/audit/stream` | Live SSE with event type `audit` |
| `/traces` | JSON object with an `events` array of bounded safe request trace metadata |
| `/traces/stream` | Live SSE with event type `trace` |
| `/inspect` | Dashboard-gated dry-run POST returning masked content, detections, actions, restore verification and trace metadata |
| `/doctor` | Dashboard-gated deterministic synthetic self-test with structured results and summary |

Disabled routes return 404. Missing or incorrect credentials return 401.
Malformed, duplicate or unsupported filters return 400 (`invalid_request`). A full stream pool
returns 503. Each live connection uses a dedicated stream worker after the
initial HTTP handshake. Disconnected clients release their slots when a write fails.

### Filters and replay

Use exact, case-sensitive values as plain query parameters. For example,
`/audit?provider=openai&decision=masked&limit=20`. Log and audit snapshots and
streams accept `application`, `provider`, `request_id`, `mode=enforce|shadow`,
`since` (inclusive Unix milliseconds) and `limit` (1–1000, default 100). Logs
also accept `component=proxy` and `level=info|warn`. Audit decisions are
`allowed`, `masked`, `redacted`, `blocked` or `failed`; shadow audits additionally
filter by `would_decision=allowed|masked|redacted|flagged|blocked|routed`.
Trace snapshots and streams accept only `request_id` plus the numeric `since`,
`limit`, `before` and `page` parameters; unknown or duplicate parameters are
rejected with 400.

The newest matching records appear in chronological order. Streams replay
that initial page and continue with new matches. Idle streams send comment
heartbeats every ten seconds. A slow reader receives an SSE `gap` event if
retention or a batch exceeding the query limit skips matching records.
Reconnect using `since` and deduplicate by `request_id` within one process
lifetime.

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

Only requests that reach ingress or a provider route enter the histories. Early
HTTP parser failures, local model catalogs and monitoring calls are excluded.
Completed includes failures and blocks. Failed excludes blocks. Counters reset
on restart. For WebSocket turns the status describes the bridged request
outcome. The buffers contain metadata only and are volatile. Prompts, replies,
headers, raw URLs, token mappings and exception text are excluded. Provider
aliases, timings and detection counts can still reveal activity, so restrict
access to the key.

### Trace metadata

Traces use the same bounded capacity (`buffer_size`), retention
(`retention_minutes`) and eviction/gap semantics as logs and audit, and appear
in `/stats` as `traces`. Entries carry safe per-request metadata only:
`request_id`, `timestamp`, `provider`, `protocol`, `transport`, status,
`decision`, `rules`, `cache`, detection/action counts when
`include_detection_counts` is enabled, and optional `project`, `application`,
`model`, `effort`, `gateway_credential`, `error_code`, shadow would-fields,
restore metadata, `passthrough`, timings/stages and upstream attempt metadata.
Missing values are omitted. No raw prompt, response, matched value, token
mapping or secret is stored.

For proxy requests `request_id` matches logs and audit (a decimal string).
Management dry-runs use separate trace-only IDs `inspect-N` and `doctor-N` and a
separate trace sequence so they advance trace cursors and `before` positions
without advancing proxy sequences or stats. `/inspect` and `/doctor` events are
excluded from notifications,
logs, audit, proxy stats and metrics, but are appended to traces. Route-level
validation failures on those endpoints also create trace-only entries; failed
dashboard preflight checks (method, Origin, authentication, content type, body
limit or unsupported HTTP) are not recorded.

The optional `restore` object reports `enabled`, `masked_tokens`,
`redacted_values` and `irreversible_redactions` (true when redacted values
exist), plus `skipped: true` when restore is disabled. When enabled it adds
`applied: true` and/or `verified: true` when those facts are established.
Shadow traces report `mode: "shadow"` with `would_decision`, `would_route`,
`would_actions`, optional `would_route_provider` and `shadow_errors`; restore
is not applied. Passthrough traces report `mode: "passthrough"` and
`passthrough: true`, and omit masking/restoration metadata.

### Dry-run inspection and self-test

Both `/inspect` and `/doctor` load the current configuration into a fresh
detection policy and cache, run the real masking and protocol preparation paths,
and never contact an upstream. They require the same authentication and
CSRF/preflight rules as other dashboard POST routes; with
`management.dashboard` disabled they behave as unknown routes (404).

`POST /inspect` accepts a JSON object containing either a string `text` field
for plain-text inspection or a protocol-shaped body with optional
`"protocol": "chat" | "messages" | "responses" | "gemini"` (default `chat`).
The response preserves `masked` (`null` when blocked), `detections`,
`actions` (`masked`, `redacted`) and `blocked`, and adds `restore`, `detector`
and `trace`. `restore` contains `supported`, `masked_tokens`, `redacted_values`,
`irreversible_redactions`, `reversible_verified`, `verified` and an optional
`reason` (`blocked`, `irreversible_redactions` or `restore_mismatch`). Values
redacted to irreversible `[REDACTED]` placeholders are counted separately;
when reversible tokens restore correctly but redactions exist,
`reversible_verified` is `true` while `verified` is `false` with reason
`irreversible_redactions`. Restored content is never returned or persisted.
`detector` reports `{"enabled": bool}` plus `active_rules` and `neural_engine`
when a NER detector is configured. `trace` contains `dry_run: true`, `mode`,
`stages` (`mask_ms`, `restore_ms`), `duration_ms`, `cache`,
`detector` and optional nonzero `actions`. Unknown protocols, malformed bodies
and unexpected failures return 400 `invalid_request`.

`POST /doctor` accepts a JSON object (its contents do not select probes) and
runs nine deterministic synthetic cases using only reserved/test values:
`email`, `phone`, `ip`, `card`, `iban`, `pesel`, `api_key`, `json` and
`custom_policy`. Every case uses the current detection, masking and policy
configuration without network upstream forwarding, transport/TLS, SSE or
WebSocket, retries, live response restore or persistence. The response is
`{"results": [...], "summary": {"total", "passed", "failed", "skipped", "ok"},
"scope": "...", "trace": {...}}`. Each result contains `id`, `name`, `display`
(the synthetic probe or pretty JSON body), `data` (the full `/inspect`
payload), `pass`, `status` (`pass`, `fail` or `skip`), `reason`, optional
`error`, `restore` and `trace`. A configured rule/block policy probe passes
when handled; with no matching custom rule or block policy it skips. An
allowlisted value with no detection skips, a blocked case passes when no
sensitive probe leaks, and leaks, missing expected detections or missing
actions fail. `passed` counts only `status: "pass"`; `skipped` is counted
separately and `ok` is true when `failed` is zero. The aggregate trace has
`dry_run: true`, `mode`, `stages` (`prepare_ms`, `restore_ms`), `detector` and
`doctor` counts. `scope` states that only synthetic values are used, no prompt
text is stored, and upstream network/transport and live response paths are
excluded.

### Shadow (audit-only) mode

With `"enforcement": "shadow"` the proxy forwards the original request bytes,
routing and response unchanged, creates no token mappings or public background
job tickets, and performs no response restoration. Background Responses jobs are
tracked in memory only to keep follow-up polls auditable: they consume no job
capacity and keep the upstream response ID. Shadow tracking entries expire with
`jobs.ttl_seconds`, are removed when the upstream job reaches a terminal status,
and are bounded independently of the job capacity. Enforcement rules are still evaluated so
each shadow record can report `mode: "shadow"`, `would_decision`
(`blocked` > `routed` > `redacted` > `masked` > `flagged` > `allowed`),
`would_actions` (`masked`, `redacted`, `blocked`, `flagged`), `would_route`,
`would_route_provider` when a `sensitive_provider` route would be selected,
and `shadow_errors` for detector failures. The real `decision` field remains
the actual outcome (`allowed` or `failed`). No raw PII values are recorded.
Metrics expose `camoai_shadow_would_act_total` (requests with at least one
would-mask, would-redact, would-block or would-flag action),
`camoai_shadow_would_masked_total`, `camoai_shadow_would_redacted_total`,
`camoai_shadow_would_blocked_total`, `camoai_shadow_would_flagged_total`,
`camoai_shadow_would_routed_total` and `camoai_shadow_errors_total`. The
per-action counters count spans or entities, so a single request can contribute
multiple actions and multiple PII types; `would_act` counts requests, not
detections. Shadow detections do not update `camoai_masked_secrets_by_type_total`
or `stats.detections`, which describe real enforcement masking only. With
`include_detection_counts`, shadow audit records still report `detections` as the
breakdown of would-be detected types and `actions` as the real (zero) masking
counts; `would_actions` carries what shadow mode would have done.

### Pass-through baseline mode

With `"enforcement": "passthrough"` the proxy skips detection and forwards the
original request bytes and response unchanged. No masking, redaction, blocking,
routing or audit decisions are produced. This mode exists only as a same-binary
baseline for proxy latency comparisons; do not use it where privacy policy is
required. `shadow` still evaluates rules for audit, while `passthrough` does not.

### Active rules and processing errors

Every audit entry includes `rules`, even when `include_detection_counts` is
false. It describes the active detection policy for that request, including scoped rules. Each enabled built-in
detector counts once even though RE2 combines them. Each custom expression
counts once. Each NER category with a mask, redact or block action counts
once across its BIO tags. A request can fail before any rules run.

Example fields from a request rejected at the concurrency limit with the
[example policy](../examples/camoai.example.json) and management enabled:

```json
{
  "status": 503,
  "decision": "failed",
  "error_code": "overloaded",
  "rules": {"builtin": 44, "custom": 2, "ner": 0, "total": 46}
}
```

Successful records omit `error_code`. Filter both histories and streams with
an exact match, for example `/audit?error_code=overloaded`. Use the HTTP
status alongside the code to distinguish the following outcomes.

| Code | Typical status | Meaning |
|---|---:|---|
| `overloaded` | 503 | Local [concurrency limit](server.md#server-limits) reached |
| `stream_limit`, `job_capacity` | 503 | Management stream pool or background job capacity reached |
| `ner_failed`, `policy_source_failed` | 503 | Local detector inference or configured policy source failed |
| `upstream_http` | 400–599 | Provider returned this status, including 429 or 503 |
| `upstream_timeout` | 504 | Upstream timeout before streaming started |
| `upstream_transport` | 502 | Upstream connection or transfer failed |
| `invalid_upstream_response` | 502 | Invalid status, content type, size or payload |
| `stream_interrupted` | 200 | SSE started but ended without a valid completion |

| `policy_blocked` | 403 | Local policy rejected scanned content, counted as blocked |
| `sensitive_object_key` | 403 | JSON key matched policy and cannot be rewritten |
| `sensitive_signed_content` | 403 | Signed history matched policy and cannot be rewritten |
| `sensitive_opaque_content` | 403 | Opaque value matched policy and cannot be rewritten |
| `encoded_policy_blocked` | 403 | Encoded or nested content matched policy |
| `sensitive_identifier` | 403 | Validated model or identifier matched policy |
| `invalid_compression` | 400 | Malformed compressed request |
| `invalid_request`, `invalid_body`, `unsupported_http` | 400 | Request validation failed |
| `method_not_allowed`, `body_too_large`, `headers_too_large`, `unsupported_media_type` | 405, 413, 431, 415 | Method, size or format rejected |
| `unknown_route` | 404 | Local path is not configured |
| `cancelled` | 503 | Request was cancelled during shutdown or streaming |
| `authentication_failed`, `access_denied`, `not_found`, `conflict` | 401, 403, 404, 409 | Local authentication, routing or state failure |
| `gateway_scope_denied` | 403 | [Gateway credential](providers.md#gateway-credentials) is not allowed for this project or application scope |
| `rate_limited` | 429 | Gateway credential request rate limit reached |
| `stream_busy` | 409 | Responses stream id is already active |
| `client_read_failed`, `client_write_failed` | 0 or started status | Local connection failed during request or response |
| `internal_error` | 0 or started status | Unexpected exception during a routed request |

Response bodies use the same stable code and a fixed safe message. Policy blocks are
distinguished from invalid requests: protected fields return 403 rather than 400.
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
| `include_timings` | true | Include duration, processing, upstream transfer, attempt and backoff timings |
| `include_detection_counts` | true | Include detection and action counts in audit and trace records |
| `dashboard` | false | Serve `/dashboard`, protect `/metrics`, and enable dashboard POST routes including `/inspect`, `/doctor` and `/settings` |

See [server tuning](server.md) for request concurrency and [privacy policy](privacy.md)
for the actions that produce these events. `upstream_ms` sums transfer time across
upstream attempts and excludes backoff waits. Non-streaming `models` requests may
retry 5xx responses up to four total attempts, sleeping 200, 400 and 800 ms between
them; `upstream_attempts` and `upstream_backoff_ms` record those counts and waits.
`upstream_timeout_seconds` applies to each attempt, so there is no single overall
request deadline covering all attempts and backoff waits. Streaming requests use
one attempt.
