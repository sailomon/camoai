# Multimodal, proxy comparison and agent replay benchmarks

[Documentation](README.md) · [Privacy policy](privacy.md) · [Coding agents](coding-agents.md) · [Benchmark integration](benchmark.md)

This note records the multimodal, proxy-comparison and agent-replay follow-up to the pinned benchmark integration.
All fixtures are synthetic, reports contain only aggregate counts, ratios,
latency percentiles and offsets, and no request text or raw PII is retained.
Detection-quality measurements live in
[detection quality](detection-quality.md).

## Multimodal requests

`privacy.media` defines how multimodal media parts are handled after sibling
text parts have been inspected and masked:

- `inspect` (default): inspect media metadata, URLs, data URLs, base64
  payloads, PDF streams and ZIP/Office entries. Textual content is physically
  redacted in place; PDF streams and ZIP/Office entries are scanned and removed
  when they contain sensitive or unreadable binary content; safe media passes
  through. A request left with only removed media is rejected as unsupported.
- `reject`: scan all text parts, then return HTTP 400 `invalid_request` for
  the media. A policy block or protected field in sibling text produces HTTP
  403 first, so a block can never be hidden behind media.
- `strip`: inspect and mask sibling text, remove media parts from Chat
  Completions (`image_url`, `image`, `input_image`, `input_file`,
  `input_audio`, ...), Responses/Messages input blocks, Gemini `inlineData`/
  `fileData` parts and MCP binary content, and forward the text-only request.
  A request containing only media is rejected as unsupported rather than sent
  empty.

`privacy.ocr` optionally configures a local OCR command argument array with a
`{input}` temporary-file placeholder, a timeout and a stdout byte limit
(`max_output_bytes`, default 1 MiB). OCR output is inspected as text; sensitive
output, oversized output or command failure removes the raster media. Without an
OCR command, raster images are inspected for embedded textual content only and
are otherwise forwarded.

`scripts/benchmark_multimodal.py` runs fourteen mixed and media-only cases
through the real proxy in default inspect, reject, strip, policy-block and OCR
configurations:

| Cases | Successful masking | Policy blocks | Unsupported | Failed closed | Leaks | Forbidden forwards |
|---:|---:|---:|---:|---:|---:|---:|
| 14 | 7 | 1 | 6 | 0 | 0 | 0 |

The script reports `blocked`, `unsupported` and `successful_masking` separately
and fails if an unsupported/blocked request reaches the upstream provider or if
sensitive/forbidden media content is forwarded.

## Compare proxies on identical hardware

`scripts/compare_proxies.py` compares three systems in front of one shared
local recording upstream: CamoAI in enforcing mode, the same CamoAI binary with
`"enforcement": "passthrough"` (skips detection and forwards the original bytes
and response unchanged), and a local Python stdlib pass-through reference
proxy. It fixes payload sizes (`1024`, `51200`, `102400`, `512000`, `1048576`
bytes by default — 1 KiB to 1 MiB, spanning realistic agent prompts), closed-loop
concurrency levels (`1`, `4`, `8`) and open-loop arrival rates (`1`, `2`
requests/second, request starts scheduled at fixed `1/qps` intervals), records
both cold unique-payload and warm repeated-payload detection-cache runs, and
reports throughput (successful requests only), p50/p95/p99 latency (successful
requests only), process CPU and RSS sampled before/after each combination
(`max_sampled_rss_mb`, not a continuous peak) plus protection quality (outbound
gold leaks, preserved controls and request structure) together. Each
size/load/cache combination uses 10 requests by default (`--requests`); results
are reported per size as well as aggregated. By default each request opens a
new client connection; pass `--keepalive` to reuse one client connection per
benchmark worker and isolate the proxy's forward cost from TCP accept and
worker wake-up. In concurrency mode keep-alive lanes are capped so each lane
sends at least two requests when `--requests` allows it; reuse counts are
recorded per combination.

```sh
python3 scripts/compare_proxies.py --binary build/camoai \
  --output build/proxy_comparison.json
```

Measured on an Apple MacBook M3 Pro (12 cores) with the default sizes,
concurrency levels, arrival rates and 10 requests per combination. Cold runs
use a unique payload per request; warm runs repeat an identical payload so
CamoAI's detection cache can hit. Built-in regex detectors were sharded across
workers (`parallelism.parallel_regex` defaults to true) for this run.

| System | Outbound leaks (all sizes) | Best p50 (cold / warm) | Max throughput (cold / warm) | Max p99 (cold / warm) | Max sampled RSS |
|---|---:|---:|---:|---:|---:|
| CamoAI | 0 / 5 | 0.63 / 0.46 ms | 3,648 / 3,351 req/s | 29.20 / 14.97 ms | 56.4 MB |
| CamoAI pass-through | 5 / 5 | 0.82 / 0.69 ms | 3,342 / 2,654 req/s | 18.07 / 16.86 ms | 30.8 MB |
| Python reference | 5 / 5 | 0.76 / 0.86 ms | 2,415 / 1,922 req/s | 22.44 / 22.43 ms | 34.7 MB |

Per-size closed-loop results (best p50 over concurrency, max throughput and
p99, max sampled RSS; 0 failed requests for all systems):

| Prompt size | System | p50 cold / warm | Throughput cold / warm | Max p99 cold / warm | Max sampled RSS |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.63 / 0.46 ms | 3,648 / 3,351 req/s | 1.84 / 2.10 ms | 24.0 MB |
| 1 KiB | CamoAI pass-through | 0.94 / 0.69 ms | 3,342 / 2,654 req/s | 1.93 / 2.21 ms | 20.8 MB |
| 1 KiB | Python reference | 0.76 / 0.86 ms | 2,415 / 1,922 req/s | 2.96 / 3.55 ms | 24.9 MB |
| 50 KiB | CamoAI | 1.45 / 0.83 ms | 2,084 / 2,199 req/s | 4.05 / 3.62 ms | 25.0 MB |
| 50 KiB | CamoAI pass-through | 1.10 / 0.78 ms | 2,355 / 2,324 req/s | 2.75 / 2.78 ms | 21.0 MB |
| 50 KiB | Python reference | 1.50 / 1.04 ms | 2,412 / 1,582 req/s | 3.31 / 4.75 ms | 25.1 MB |
| 100 KiB | CamoAI | 2.33 / 0.95 ms | 1,695 / 1,710 req/s | 6.51 / 4.09 ms | 26.6 MB |
| 100 KiB | CamoAI pass-through | 0.82 / 0.71 ms | 2,554 / 2,617 req/s | 2.82 / 2.68 ms | 21.2 MB |
| 100 KiB | Python reference | 1.15 / 0.94 ms | 1,834 / 1,657 req/s | 4.06 / 4.32 ms | 25.8 MB |
| 500 KiB | CamoAI | 5.08 / 2.30 ms | 673 / 798 req/s | 17.74 / 9.44 ms | 43.4 MB |
| 500 KiB | CamoAI pass-through | 2.07 / 1.90 ms | 827 / 702 req/s | 9.60 / 11.31 ms | 24.2 MB |
| 500 KiB | Python reference | 2.55 / 2.41 ms | 878 / 601 req/s | 9.36 / 12.66 ms | 29.6 MB |
| 1 MiB | CamoAI | 8.45 / 3.13 ms | 526 / 495 req/s | 29.20 / 14.97 ms | 56.4 MB |
| 1 MiB | CamoAI pass-through | 3.37 / 3.25 ms | 435 / 458 req/s | 18.07 / 16.86 ms | 30.8 MB |
| 1 MiB | Python reference | 3.37 / 2.98 ms | 353 / 372 req/s | 22.44 / 22.43 ms | 34.7 MB |

Open-loop 1 and 2 QPS results (p50 and p95 cold / warm; achieved request rate
about 1.11 and 2.22 req/s, 0 failed requests):

| Prompt size | System | 1 QPS p50 | 1 QPS p95 | 2 QPS p50 | 2 QPS p95 |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 2.13 / 2.55 ms | 2.83 / 13.01 ms | 1.83 / 2.50 ms | 3.20 / 3.11 ms |
| 1 KiB | CamoAI pass-through | 3.16 / 3.21 ms | 6.07 / 4.03 ms | 2.90 / 2.96 ms | 3.89 / 3.87 ms |
| 1 KiB | Python reference | 3.96 / 3.92 ms | 5.99 / 5.96 ms | 4.77 / 3.89 ms | 6.22 / 5.90 ms |
| 50 KiB | CamoAI | 2.68 / 2.03 ms | 4.64 / 3.40 ms | 1.73 / 2.73 ms | 4.30 / 3.91 ms |
| 50 KiB | CamoAI pass-through | 3.73 / 3.84 ms | 4.47 / 4.79 ms | 2.90 / 2.12 ms | 4.25 / 3.68 ms |
| 50 KiB | Python reference | 4.02 / 2.87 ms | 6.71 / 6.53 ms | 4.97 / 4.98 ms | 6.75 / 6.83 ms |
| 100 KiB | CamoAI | 3.69 / 3.44 ms | 6.35 / 4.46 ms | 4.05 / 2.75 ms | 4.86 / 3.86 ms |
| 100 KiB | CamoAI pass-through | 2.37 / 2.58 ms | 4.14 / 4.12 ms | 3.49 / 4.50 ms | 4.63 / 5.35 ms |
| 100 KiB | Python reference | 5.56 / 3.38 ms | 6.96 / 4.74 ms | 3.92 / 4.37 ms | 6.63 / 5.96 ms |
| 500 KiB | CamoAI | 6.01 / 8.81 ms | 13.24 / 11.34 ms | 4.67 / 5.26 ms | 8.00 / 8.19 ms |
| 500 KiB | CamoAI pass-through | 5.55 / 5.21 ms | 7.28 / 6.99 ms | 5.43 / 4.85 ms | 8.26 / 6.90 ms |
| 500 KiB | Python reference | 6.71 / 6.71 ms | 8.71 / 8.61 ms | 5.08 / 7.07 ms | 7.21 / 8.46 ms |
| 1 MiB | CamoAI | 8.14 / 10.54 ms | 12.74 / 14.69 ms | 12.86 / 12.14 ms | 15.19 / 13.92 ms |
| 1 MiB | CamoAI pass-through | 6.11 / 7.37 ms | 8.46 / 9.39 ms | 7.12 / 6.40 ms | 9.15 / 10.35 ms |
| 1 MiB | Python reference | 6.50 / 8.52 ms | 9.94 / 10.48 ms | 8.48 / 7.94 ms | 10.51 / 10.10 ms |

Values are hardware- and config-specific, and run-to-run variation is visible
with 10 requests per combination. The benchmark raises CamoAI's
`max_request_bytes` to leave headroom above the largest payload envelope. The
warm repeated-payload cache is most visible in detector latency and
single-stream p50; max throughput at high concurrency is dominated by HTTP and
process overhead. At the 1–2 QPS single-workstation rates, CamoAI's scanning
cost is most visible on long prompts: 1 MiB p50 is about 8–13 ms cold
(10–12 ms warm) versus 6.5–8.5 ms for the Python reference, while CamoAI
pass-through is about 6–7.5 ms. Both pass-through baselines forward the
synthetic gold values unchanged, while CamoAI protected every value and
preserved the control text and request shape in all sizes.

## Independent coding-agent benchmark

`scripts/benchmark_agents.py` replays synthetic workflows against the real
CamoAI proxy and a local mock provider:

- Codex: Responses streaming SSE `exec_command` function-call arguments split
  across two deltas, followed by a `function_call_output` tool result.
- Claude Code: Messages streaming SSE `tool_use` `input_json_delta` arguments
  split across deltas, followed by a `tool_result` turn.
- Cursor: Cursor-compatible Chat Completions streaming text plus a tool-call
  arguments/tool-result turn.
- MCP: stateless HTTP JSON-RPC `tools/call` parameters, structured content and
  result redaction.

Each workflow checks outbound leaks, tool-call argument JSON validity,
streaming restoration and irreversible credential redaction. The report marks
every row `mode: "replay"`, `evidence: "synthetic-replay"` and
`verified_client: false`; it does not count as a verified real-client run
(those remain opt-in in `tests/agents.sh`):

| Workflow | Replay outcome | Outbound leaks | Streaming restoration | Tool JSON valid | Irreversible redaction |
|---|---|---:|---|---|---|
| Codex | passed | 0 | yes | yes | yes |
| Claude Code | passed | 0 | yes | yes | yes |
| Cursor-compatible | passed | 0 | yes | yes | yes |
| MCP | passed | 0 | yes | yes | yes |

`agent_workflow_replay` runs in CTest with the other Python synthetic checks.
