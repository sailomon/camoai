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
concurrency levels (`1`, `4`, `16`) and open-loop arrival rates (`1`, `2`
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
| CamoAI | 0 / 5 | 0.63 / 0.58 ms | 3,518 / 3,018 req/s | 81.1 / 76.1 ms | 90.1 MB |
| CamoAI pass-through | 5 / 5 | 0.73 / 0.62 ms | 3,300 / 3,911 req/s | 71.8 / 71.3 ms | 43.6 MB |
| Python reference | 5 / 5 | 1.01 / 0.86 ms | 2,345 / 2,557 req/s | 33.5 / 35.2 ms | 36.9 MB |

Per-size closed-loop results (best p50 over concurrency, max throughput and
p99, max sampled RSS; 0 failed requests for all systems):

| Prompt size | System | p50 cold / warm | Throughput cold / warm | Max p99 cold / warm | Max sampled RSS |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.63 / 0.58 ms | 3,518 / 3,018 req/s | 2.65 / 2.79 ms | 24.9 MB |
| 1 KiB | CamoAI pass-through | 0.73 / 0.62 ms | 3,300 / 3,911 req/s | 2.52 / 1.96 ms | 21.9 MB |
| 1 KiB | Python reference | 1.01 / 0.86 ms | 1,962 / 2,557 req/s | 4.26 / 3.11 ms | 24.5 MB |
| 50 KiB | CamoAI | 1.63 / 0.90 ms | 2,341 / 2,524 req/s | 5.41 / 3.05 ms | 26.9 MB |
| 50 KiB | CamoAI pass-through | 1.15 / 0.96 ms | 2,897 / 2,278 req/s | 2.44 / 3.56 ms | 22.5 MB |
| 50 KiB | Python reference | 1.36 / 1.04 ms | 2,345 / 2,109 req/s | 3.44 / 4.00 ms | 24.9 MB |
| 100 KiB | CamoAI | 2.78 / 1.49 ms | 1,212 / 1,510 req/s | 7.71 / 5.85 ms | 29.1 MB |
| 100 KiB | CamoAI pass-through | 1.66 / 1.27 ms | 1,574 / 1,621 req/s | 7.28 / 6.67 ms | 23.4 MB |
| 100 KiB | Python reference | 1.24 / 0.98 ms | 1,198 / 1,574 req/s | 33.48 / 5.66 ms | 25.7 MB |
| 500 KiB | CamoAI | 10.03 / 5.17 ms | 360 / 359 req/s | 38.31 / 35.48 ms | 51.8 MB |
| 500 KiB | CamoAI pass-through | 3.13 / 2.99 ms | 554 / 498 req/s | 29.22 / 35.38 ms | 31.8 MB |
| 500 KiB | Python reference | 1.70 / 2.38 ms | 556 / 664 req/s | 16.96 / 14.51 ms | 29.8 MB |
| 1 MiB | CamoAI | 19.71 / 9.82 ms | 187 / 188 req/s | 81.14 / 76.08 ms | 90.1 MB |
| 1 MiB | CamoAI pass-through | 5.40 / 5.32 ms | 273 / 248 req/s | 71.77 / 71.28 ms | 43.6 MB |
| 1 MiB | Python reference | 3.87 / 3.74 ms | 364 / 335 req/s | 26.96 / 35.19 ms | 36.4 MB |

Open-loop 1 and 2 QPS results (p50 and p95 cold / warm; achieved request rate
about 1.11 and 2.22 req/s, 0 failed requests):

| Prompt size | System | 1 QPS p50 | 1 QPS p95 | 2 QPS p50 | 2 QPS p95 |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 2.28 / 2.07 ms | 12.51 / 4.06 ms | 1.94 / 2.15 ms | 4.29 / 3.35 ms |
| 1 KiB | CamoAI pass-through | 1.06 / 1.82 ms | 3.14 / 3.38 ms | 2.54 / 2.27 ms | 3.53 / 4.93 ms |
| 1 KiB | Python reference | 2.43 / 4.54 ms | 5.18 / 5.59 ms | 4.20 / 4.12 ms | 6.43 / 5.60 ms |
| 50 KiB | CamoAI | 2.97 / 5.45 ms | 5.37 / 6.66 ms | 4.59 / 2.79 ms | 5.78 / 5.86 ms |
| 50 KiB | CamoAI pass-through | 3.65 / 3.83 ms | 4.83 / 5.22 ms | 4.01 / 4.08 ms | 4.92 / 5.15 ms |
| 50 KiB | Python reference | 4.52 / 4.49 ms | 6.04 / 5.21 ms | 3.04 / 4.64 ms | 5.95 / 6.43 ms |
| 100 KiB | CamoAI | 6.82 / 6.11 ms | 8.82 / 7.73 ms | 5.43 / 5.86 ms | 9.35 / 8.91 ms |
| 100 KiB | CamoAI pass-through | 5.12 / 4.00 ms | 6.82 / 6.22 ms | 3.98 / 4.49 ms | 6.77 / 6.26 ms |
| 100 KiB | Python reference | 5.36 / 3.17 ms | 6.66 / 6.71 ms | 4.32 / 5.04 ms | 6.27 / 6.37 ms |
| 500 KiB | CamoAI | 17.22 / 15.94 ms | 20.17 / 19.44 ms | 16.06 / 10.61 ms | 18.28 / 17.92 ms |
| 500 KiB | CamoAI pass-through | 3.12 / 3.02 ms | 13.71 / 3.57 ms | 9.21 / 10.13 ms | 12.32 / 13.10 ms |
| 500 KiB | Python reference | 4.76 / 6.44 ms | 7.85 / 7.13 ms | 7.04 / 6.39 ms | 8.50 / 8.63 ms |
| 1 MiB | CamoAI | 22.16 / 29.24 ms | 28.89 / 30.19 ms | 27.59 / 27.19 ms | 30.52 / 31.08 ms |
| 1 MiB | CamoAI pass-through | 17.50 / 12.27 ms | 20.06 / 18.11 ms | 12.40 / 12.38 ms | 16.03 / 18.65 ms |
| 1 MiB | Python reference | 6.67 / 8.47 ms | 14.01 / 9.63 ms | 9.60 / 8.17 ms | 10.68 / 10.43 ms |

Values are hardware- and config-specific, and run-to-run variation is visible
with 10 requests per combination. The benchmark raises CamoAI's
`max_request_bytes` to leave headroom above the largest payload envelope. The
warm repeated-payload cache is most visible in detector latency and
single-stream p50; max throughput at high concurrency is dominated by HTTP and
process overhead. At the 1–2 QPS single-workstation rates, CamoAI's scanning
cost is most visible on long prompts: 1 MiB p50 is about 22–29 ms versus
6.7–9.6 ms for the Python reference, while CamoAI pass-through is about
12–17 ms. Both pass-through baselines forward the synthetic gold values
unchanged, while CamoAI protected every value and preserved the control text
and request shape in all sizes.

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
