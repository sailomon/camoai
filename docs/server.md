# Server and performance

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Privacy](privacy.md) · [Operations](operations.md)

## Server limits

Add a top-level `server` object to any configuration file. All fields are optional.
The [example configuration](../examples/camoai.example.json) lists the defaults. Restart
CamoAI to apply changes. Unknown settings and out-of-range values stop startup. Changes to `server`
require a restart. For rules, models and routes, see [live reload](#reload-without-a-restart).

| Integer field | Default | Scope |
|---|---:|---|
| `port` | 8080 | 0–65535 on the IPv4 listen address. `CAMOAI_PORT` takes precedence. |
| `workers` | 8 | 1–256 worker threads. Each handles one connection at a time. |
| `max_connections` | `workers` | 1–1024 accepted local connection cap. Connections above the cap receive HTTP 503 before request routing. |
| `stream_workers` | `min(workers, 4)` | 1–64 dedicated coroutine I/O threads for long-lived SSE upstream streams; separate from HTTP workers and bounded by the request limit. |
| `max_concurrent_requests` | 6 | Defaults to the smaller of 6 and the worker count. Explicit values must be between 1 and the worker count. Shared by all providers. `camoai config validate` warns when no worker is reserved for new connections. Use `--strict` in CI to reject warnings with exit code 2, including configurations with 1–6 workers and the default request limit. |
| `connect_timeout_seconds` | 10 | Upstream connection establishment. Defaults to the smaller of 10 and `upstream_timeout_seconds`. Explicit values cannot exceed the total upstream timeout. |
| `upstream_timeout_seconds` | 180 | Upstream transfer timeout per attempt, including connection and streaming. |
| `client_timeout_seconds` | 15 | Each local header read, body read, or write. |
| `max_header_bytes` | 16384 | Local request headers, up to 1 MiB. |
| `max_request_bytes` | 8388608 | Local request body before masking. |
| `max_response_bytes` | 8388608 | Buffered upstream JSON before restoration. |
| `max_sse_event_bytes` | 1048576 | Individual SSE lines and accumulated data per event. |

Timeouts accept 1–86400 seconds. Byte limits start at 1 and go up to 256 MiB
except for headers. The SSE limit applies per event across a stream of any length.

The listener binds `127.0.0.1` by default. Set `CAMOAI_HOST` to another IPv4
address, such as `0.0.0.0` in a container, to change the bind address. `Host`
header validation still only accepts `localhost` and `127.0.0.1` (with or
without the configured port), so publish container ports on `127.0.0.1` and
connect using those names.

With the defaults, six concurrent provider requests leave two of the eight
workers available for other HTTP work. Slow clients can still occupy workers
while sending headers or bodies before the concurrency check.

For example, `"server": {"workers": 12, "max_concurrent_requests": 10}` allows
ten simultaneous inference requests, including open SSE streams. A free worker
can still serve `/healthz` or reject excess inference requests with HTTP 503.
When all workers are occupied, connections wait in the OS accept queue.

## Concurrency and handoff ownership

Each worker thread accepts connections, owns a `Client` socket and executes one
HTTP request at a time. Completed HTTP/1.1 keep-alive responses return the
connection to `KeepAliveHub`, a background poller that waits for the next request
or idle timeout without occupying a worker; readable connections are queued back
to a free worker, and idle keep-alive sockets are evicted first when
`max_connections` is reached. `WorkSharing::acquire_accept()` elects one acceptor
worker while idle workers can assist bounded detection tasks without taking
another HTTP request. `max_connections` limits locally accepted sockets
independently of `max_concurrent_requests`, which limits routed processing
slots. Long-lived SSE inference responses are handed to the dedicated
`StreamPool`: its Asio coroutines drive a curl multi transfer and restoration
on `stream_workers` I/O threads, so the HTTP worker is freed while the stream
remains bounded by the processing slot and stream admission. Stream response
writes are non-blocking, so a stalled client is disconnected instead of blocking
shared stream workers; disconnect or the shutdown stop token cancels the transfer. Header, body, upstream and client
operations are bounded by configured deadlines.

Management and discovery SSE workers receive an exclusive `Client` reference
after `Management::subscribe` succeeds. The request worker sets `handed_off` and
never records or mutates that `Client::event` afterwards; the stream worker owns
it until disconnect or shutdown. The management thread pool bounds stream slots
with `max_streams`, and `stop_streams()` wakes readers during termination before
`join_streams()` waits for them. Response WebSocket turns run on per-turn
threads, enqueue restored events into a bounded queue, and use one active slot
per concurrent stream; disconnect requests stop and joins every turn. Configuration
reload swaps an immutable `Config` snapshot atomically; in-flight HTTP requests
and WebSocket connections retain their snapshot until completion.

## Detection cache

The [example configuration](../examples/camoai.example.json) lists the cache and worker
settings. The cache is enabled by default. To turn it off, add
`"cache": {"enabled": false}` to the top-level configuration.

Each text fragment is keyed by HMAC-SHA256 with separate ephemeral keys for
regex and NER. A cache entry holds byte ranges and redaction flags. Prompt
text, generated responses and pseudonym mappings stay outside the cache.
The detectors share a single immutable configuration across providers.
Restarting CamoAI creates a new cache and keys, including after any change
to the model, tokenizer, patterns or policy. Stable pseudonym keys are separate.

| Cache option | Default | Behavior |
|---|---:|---|
| `strategy` | `lru` | Evict the least recently used entry in each shard. |
| `max_memory_mb` | 128 | Budget in MiB for retained entries, including estimated index overhead. |
| `max_entries` | 50000 | Total entry budget divided across shards. |
| `ttl_seconds` | 1800 | Expire after insertion. Expired entries are removed on lookup or eviction. |
| `shards` | 16 | Independently locked partitions, capped at the entry count. |
| `min_fragment_bytes` | 64 | Shorter regex scans bypass the cache; this minimum does not apply to NER. Use 0 to include short regex fields. |
| `negative_caching` | true | Store successful scans with no matches. |
| `single_flight` | true | Concurrent misses for one key share a computation and its outcome. |
| `detectors.regex`, `detectors.ner` | true | Control caching independently. Detector selection is configured separately. |

Errors and policy blocks are never stored. An entry larger than its shard
budget is processed normally and skipped on insertion. The budget excludes
in-flight computations, temporary copies and the model's memory.

## Parallel detection

Idle HTTP workers help process independent overlapping NER windows. The
request owner also processes tasks, merges results in input order and assigns
pseudonyms. One worker continues accepting connections whenever possible.
A single window or single compiled regex stays on the calling thread.

| Parallelism option | Default | Behavior |
|---|---:|---|
| `mode` | `adaptive` | Adaptive applies the byte threshold. Fixed skips it. Disabled runs serially. |
| `work_stealing` | true | Set to false to prevent workers from taking another request's tasks. `fixed` mode requires this setting to be true. |
| `max_workers_per_request` | 6 | Includes the owner. The implicit default is capped at the worker count. |
| `reserved_workers` | 2 | Keep this many workers available for HTTP, counting the acceptor. The implicit default is capped at workers minus one. |
| `min_parallel_bytes` | 4096 | Minimum bytes in one fragment for adaptive scheduling. |
| `parallel_ner` | true | Distribute NER windows among available workers. |
| `parallel_regex` | true | Distribute independent expressions. Built-ins are sharded into up to `max_workers_per_request` expressions so separate detector groups can run on different workers. |
| `parallel_strategy` | `serial` | `serial` preserves alphabetical built-in order, count-based shard splits and in-order task dispatch. `lpt` (Longest Processing Time first) dispatches highest-cost detectors and shards first and balances shard costs across workers. `adaptive` starts from the static `lpt` layout, measures each detector with `steady_clock` inside per-detector shards (cache hits are not measured), and atomically publishes rebalanced shard snapshots using EMA weights with outlier clamping, hysteresis, swaps, per-detector cooldowns and a fixed shard budget. Per-detector shards avoid one combined alternation regex, so adaptive mode trades some combined-regex scan efficiency for per-detector timing and runtime balancing; `serial` and `lpt` keep the combined-regex fast path. |

Both parallel modes use available workers only. A worker waiting for an
upstream transfer or single-flight result cannot take additional tasks.
When changing the worker count, adjust explicit limits or omit them to
use the automatic caps.


## Compressed JSON requests

The proxy accepts identity, gzip, zlib-wrapped deflate and zstd on HTTP JSON
inference routes. It decodes the body locally before parsing or masking.
The provider receives uncompressed JSON. The same `max_request_bytes` limit
applies separately to wire bytes and expanded bytes. Zstd windows are capped
at 8 MiB. Stacked encodings, concatenated frames and trailing bytes are
unsupported. A size violation returns 413, an unknown encoding returns 415
and a malformed compressed payload returns 400. WebSocket compression is
disabled.

## Reload without a restart

Start CamoAI with `CAMOAI_CONFIG` set. After saving a complete replacement
file at that path, send SIGHUP to the running process.

```sh
CAMOAI_CONFIG=./local.json ./build/camoai &
proxy_pid=$!
# Edit local.json and save it before the following command.
kill -HUP "$proxy_pid"
```

CamoAI validates the replacement and loads new provider routes, model settings,
rules, [gateway credentials](providers.md#gateway-credentials) and an empty
detection cache before publishing the configuration. Each HTTP request picks up the current configuration
when the worker starts handling it, even on a reused keep-alive connection.
In-flight requests finish under the previous policy. Existing WebSockets keep
that policy until disconnect. Reconnect WebSocket clients after urgent changes.

Before sending SIGHUP, account for state that a successful reload discards:

- Collect pending [background Responses results](runtime.md) first. Reload
  removes local access to those jobs without cancelling them at the provider.
- Save any [discovery findings](discovery.md) you need. Reload resets discovery
  history and counters. Reconnect discovery SSE clients afterwards.

Changes to effective `server` or `management` settings, `parallelism` or the
pseudonym key require a restart. Including one of these changes rejects the
entire reload, even if the remaining edits are valid. The process logs
`CamoAI reload rejected, previous configuration retained` without naming the
section. Check `reloads` and `reload_failures` in [GET /stats](operations.md).
A valid configuration can still require a restart.

Changing environment variable values in another shell also requires restarting
the process. Reloading a local NER model temporarily requires memory for both
model instances. Configuration loading separates file parsing, typed settings,
cross-section validation and runtime initialization; `config validate --json`
reports all collected section errors in an `errors` array before startup.
