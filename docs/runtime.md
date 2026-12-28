# Runtime checks and agent controls

[Configuration index](README.md) · [Coding agents](coding-agents.md) · [Privacy](privacy.md) · [Discovery](discovery.md) · [Server limits](server.md)

## Local checks

```sh
camoai doctor --config policy.json --json
camoai benchmark --config policy.json --file tests/fixtures/performance_input.txt --iterations 10000 --json
```

Both commands work offline and accept `CAMOAI_CONFIG`. Doctor reports the operating system, CPU architecture, configured port, concurrency, feature switches, route and project counts and the policy outcome for a synthetic email. It does not bind the port or verify provider availability. Benchmark performs one warm-up followed by 1–100000 iterations (default 1000). Each iteration creates a fresh masking context, runs global policy on the default fixed message (or the supplied `--file PATH` input) and restores the result unless blocked. Shared caches stay warm. File refresh and configured local inference count toward latency. Network, provider, HTTP and CLI startup time are excluded. Compare p50, p95 and p99 in microseconds on the same hardware and policy. A benchmark with blocked requests measures a different path. See the [detection benchmark](offline.md#detection-benchmark) for accuracy checks.

## Long-lived streams

HTTP/1.1 keep-alive connections spend their idle time in `KeepAliveHub`, so a
single HTTP worker can serve many persistent developer-tool connections without
blocking on silent sockets; idle connections are closed on timeout, shutdown or
connection-capacity pressure. Streaming inference responses are handed to the asynchronous `StreamPool` after
request masking. HTTP workers return to accept and service new connections while
the stream is owned by an Asio coroutine driving curl multi I/O on
`server.stream_workers` threads. libcurl socket and timer callbacks are integrated
with Asio descriptors and timers, so an idle stream does not block its worker
thread and pooled multi handles reuse upstream connections. The original request processing slot remains
held until completion, cancellation or error cleanup, so `max_concurrent_requests`
is a hard stream bound; `server.stream_workers` is the number of coroutine I/O
threads, while `server.max_connections` bounds accepted local sockets. The integration
test `stream_handoff_frees_http_worker` measures the handoff with one HTTP worker,
checks that `/healthz` remains available, verifies a concurrent stream is
rejected with 503 and observes upstream release after local disconnect.

## Tool results and local notifications

```json
{
  "tool_guard": {"enabled": true},
  "notifications": {"enabled": true, "target": "stderr", "interval_seconds": 60}
}
```

The tool guard checks raw output and normalizes separators, invisible formatting and common digit substitutions. It also checks joined adjacent text blocks. The built-in patterns include English, Polish, German, Spanish, French and Chinese examples. The `multilingual_tool_guard` regression test contains eight adversarial inputs and eight benign documentation snippets. All eight attacks were blocked and none of these eight controls was blocked. A literal instruction quoted in documentation can still trigger the guard. This is a heuristic filter.

Notifications are disabled by default. Choose `stderr` or the system logging service `syslog`. Only fixed messages are emitted. Policy blocks and detector errors have separate process-wide limits of one message per configured interval (1–86400 seconds). System log forwarding follows host settings. Restart after changing notification settings.

## Parallel Responses streams

Use JSON text messages on `/v1/responses`. Omit `stream_id` for the default stream. A client using the CamoAI extension may supply an identifier of up to 64 provider-name characters. For example, send the following frames separately.

```json
{"type":"response.create","stream_id":"one","model":"mock","input":"First task"}
```

```json
{"type":"response.create","stream_id":"two","model":"mock","input":"Second task"}
```

```json
{"type":"response.cancel","stream_id":"one"}
```

The ID is local and is echoed in replies. Each active stream has its own HTTP request, mapping and bounded event queue. A second create on an active ID returns 409. Cancellation suppresses later output and requests a curl abort. It cannot retract bytes already sent. Wait for the worker to exit before reusing a cancelled stream. A continuation must reference the last completed response on the same stream and connection. The connection retains up to 32 histories within one aggregate request-size budget. Reconnect with full context if the history is unavailable. The bridge keeps upstream HTTP/SSE for compatibility with existing masking and error handling. It rejects binary frames because no binary payload decoder participates in the privacy policy. Native upstream WebSockets would require a separate authenticated transport and equivalent inspection before forwarding.

## Background Responses jobs

```json
{"jobs":{"enabled":true,"capacity":32,"ttl_seconds":900}}
```

Configure a [Responses route](providers.md). Send `POST /v1/responses` with `background` set to true and `stream` set to false. Poll `GET /v1/responses/{id}` using the returned `job_` identifier and the same project and application prefixes. Treat the opaque ticket as a bearer secret. Anyone with local access and that ticket can poll its route unless [gateway credentials](providers.md#gateway-credentials) are configured, in which case the job is bound to the credential that created it and other credentials receive 404. Do not log request URLs. The provider receives only its own validated ID. Unknown, expired and wrong-scope tickets return 404. Concurrent polls of a ticket return 409. Capacity exhaustion returns 503 before submission.

Mappings contain sensitive originals in RAM. Capacity is 1–1024 jobs, TTL is 1–86400 seconds from reservation. The first terminal result consumes the mapping, even if the client disconnects. Expiration, restart or reload removes local access without cancelling the upstream job. This feature is independent of WebSocket continuation and does not provide a general provider-side response lookup.

## Gateway smoke test and authentication decision

The [Claude Desktop deployment guide](https://support.claude.com/en/articles/18426225-move-from-claude-enterprise-to-claude-desktop-on-a-cloud-provider) describes third-party inference through a gateway. CamoAI's integration test exercises the HTTP contract, not the desktop application's enrollment, device policies or model picker. With a separately configured gateway and explicit approval for provider charges, run the following command against the local CamoAI port. The test only uses synthetic inputs. It requests models, forces a synthetic `lookup` call, provides the result in a follow-up and checks an invalid model error. It never executes a model-supplied command.

```sh
CAMOAI_TEST_GATEWAY_RUN=yes CAMOAI_TEST_GATEWAY_PORT=8080 CAMOAI_TEST_GATEWAY_MODEL=your-model \
  build/camo_integration_tests --run_test=integration/opt_in_gateway
```

This external probe is manual only and is intentionally not registered in CTest or CI: no external gateway, model or provider credentials are provisioned there. Running it without the variables now fails explicitly instead of reporting a skip. The local `gateway-fixture` mock in `integration/local_messages_gateway` covers the same `/v1/models`, forced tool call, follow-up and error contract in the automated suite. To verify an actual Desktop session, use a managed test profile and correlate a synthetic exchange with `/audit` and the mock server. Avoid changing a personal profile.

**Credential policy** — Preserve provider-specific `api_key_env` configuration. CamoAI does not read client login stores or forward incoming client authorization headers to providers. Use a distinct management key. [Codex authentication](https://developers.openai.com/codex/auth) offers provider-specific credentials and native gateway OAuth. A custom gateway would need issuer, audience, scope and tenant validation before delegated credentials could be considered. [Anthropic's authentication guidance](https://code.claude.com/docs/en/legal-and-compliance) distinguishes native subscription use from API credentials. Keep subscription login with the native application. This assessment does not enable token forwarding.
