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
concurrency levels, arrival rates and 10 requests per combination. Three
sequential runs were recorded and the tables report the median of the three
runs. Cold runs use a unique payload per request; warm runs repeat an identical
payload so CamoAI's detection cache can hit. Built-in regex detectors were
sharded across workers (`parallelism.parallel_regex` defaults to true). In all
three closed-loop runs CamoAI's warm best p50 was lower than its cold p50.

| System | Outbound leaks (all sizes) | Best p50 (cold / warm) | Max throughput (cold / warm) | Max p99 (cold / warm) | Max sampled RSS |
|---|---:|---:|---:|---:|---:|
| CamoAI | 0 / 5 | 0.75 / 0.53 ms | 3,216 / 3,184 req/s | 32.00 / 18.70 ms | 60.2 MB |
| CamoAI pass-through | 5 / 5 | 0.77 / 0.55 ms | 2,877 / 3,043 req/s | 15.41 / 16.22 ms | 31.5 MB |
| Python reference | 5 / 5 | 0.80 / 0.65 ms | 2,364 / 2,294 req/s | 20.26 / 23.62 ms | 34.1 MB |

Per-size closed-loop results (median best p50 over concurrency, max throughput
and p99, max sampled RSS; CamoAI and CamoAI pass-through had 0 failed requests
in all runs, while the Python reference had 1, 0 and 3 transient failures at
concurrency 8 across the three runs):

| Prompt size | System | p50 cold / warm | Throughput cold / warm | Max p99 cold / warm | Max sampled RSS |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.75 / 0.53 ms | 3,216 / 3,184 req/s | 2.08 / 2.59 ms | 24.1 MB |
| 1 KiB | CamoAI pass-through | 0.80 / 0.55 ms | 2,877 / 3,043 req/s | 2.34 / 2.19 ms | 20.8 MB |
| 1 KiB | Python reference | 0.80 / 0.65 ms | 2,364 / 2,294 req/s | 3.00 / 3.05 ms | 24.8 MB |
| 50 KiB | CamoAI | 1.74 / 0.84 ms | 1,939 / 1,995 req/s | 4.50 / 3.25 ms | 25.1 MB |
| 50 KiB | CamoAI pass-through | 0.82 / 0.60 ms | 2,316 / 2,534 req/s | 3.08 / 2.83 ms | 21.1 MB |
| 50 KiB | Python reference | 0.97 / 0.89 ms | 2,021 / 1,931 req/s | 3.75 / 3.72 ms | 25.2 MB |
| 100 KiB | CamoAI | 1.77 / 0.86 ms | 1,738 / 1,839 req/s | 4.96 / 4.20 ms | 26.8 MB |
| 100 KiB | CamoAI pass-through | 1.02 / 0.85 ms | 1,911 / 1,942 req/s | 4.10 / 3.87 ms | 21.3 MB |
| 100 KiB | Python reference | 0.86 / 0.77 ms | 1,632 / 1,578 req/s | 4.20 / 4.69 ms | 25.8 MB |
| 500 KiB | CamoAI | 5.31 / 2.51 ms | 697 / 702 req/s | 18.13 / 10.25 ms | 43.4 / 44.9 MB |
| 500 KiB | CamoAI pass-through | 1.78 / 1.58 ms | 893 / 887 req/s | 8.28 / 8.50 ms | 24.3 / 24.8 MB |
| 500 KiB | Python reference | 2.22 / 1.72 ms | 675 / 765 req/s | 10.21 / 12.90 ms | 29.1 MB |
| 1 MiB | CamoAI | 10.08 / 3.75 ms | 389 / 425 req/s | 32.00 / 17.56 ms | 55.3 / 59.7 MB |
| 1 MiB | CamoAI pass-through | 3.12 / 3.02 ms | 487 / 485 req/s | 15.41 / 16.22 ms | 28.9 / 31.0 MB |
| 1 MiB | Python reference | 3.38 / 3.17 ms | 466 / 465 req/s | 20.26 / 16.19 ms | 33.6 / 33.8 MB |

Open-loop 1 and 2 QPS results (median p50 and p95 cold / warm; achieved request
rate about 1.11 and 2.22 req/s; CamoAI and CamoAI pass-through had 0 failed
requests in all runs):

| Prompt size | System | 1 QPS p50 | 1 QPS p95 | 2 QPS p50 | 2 QPS p95 |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 1.68 / 2.11 ms | 3.29 / 3.10 ms | 1.75 / 2.03 ms | 3.41 / 2.93 ms |
| 1 KiB | CamoAI pass-through | 1.69 / 1.11 ms | 2.96 / 1.47 ms | 1.09 / 1.10 ms | 1.39 / 2.44 ms |
| 1 KiB | Python reference | 2.73 / 2.22 ms | 5.17 / 4.17 ms | 2.29 / 2.02 ms | 4.65 / 4.86 ms |
| 50 KiB | CamoAI | 2.35 / 2.32 ms | 4.65 / 4.02 ms | 2.79 / 2.68 ms | 4.25 / 4.54 ms |
| 50 KiB | CamoAI pass-through | 1.29 / 1.38 ms | 2.39 / 2.93 ms | 1.52 / 1.68 ms | 3.15 / 3.77 ms |
| 50 KiB | Python reference | 2.37 / 1.99 ms | 3.76 / 5.08 ms | 2.62 / 2.31 ms | 4.10 / 3.58 ms |
| 100 KiB | CamoAI | 2.48 / 2.55 ms | 4.40 / 4.71 ms | 2.88 / 2.54 ms | 4.18 / 4.25 ms |
| 100 KiB | CamoAI pass-through | 1.52 / 1.40 ms | 2.01 / 3.17 ms | 1.34 / 2.07 ms | 3.81 / 3.55 ms |
| 100 KiB | Python reference | 2.62 / 2.33 ms | 4.82 / 3.91 ms | 2.51 / 2.33 ms | 4.71 / 4.24 ms |
| 500 KiB | CamoAI | 5.65 / 5.72 ms | 9.26 / 11.97 ms | 6.12 / 5.77 ms | 8.23 / 7.67 ms |
| 500 KiB | CamoAI pass-through | 2.28 / 2.41 ms | 3.72 / 5.26 ms | 2.61 / 3.35 ms | 4.58 / 6.13 ms |
| 500 KiB | Python reference | 3.32 / 3.29 ms | 8.61 / 6.77 ms | 3.02 / 3.42 ms | 7.24 / 7.42 ms |
| 1 MiB | CamoAI | 8.35 / 8.99 ms | 12.64 / 11.82 ms | 6.67 / 9.37 ms | 10.90 / 12.63 ms |
| 1 MiB | CamoAI pass-through | 4.41 / 4.26 ms | 7.67 / 9.40 ms | 4.75 / 3.60 ms | 8.12 / 7.88 ms |
| 1 MiB | Python reference | 4.73 / 5.40 ms | 9.34 / 8.70 ms | 6.04 / 5.77 ms | 10.14 / 8.84 ms |

Values are hardware- and config-specific, and run-to-run variation is visible
with 10 requests per combination; the tables report medians of three sequential
runs. The benchmark raises CamoAI's `max_request_bytes` to leave headroom above
the largest payload envelope. The warm repeated-payload cache is most visible
in detector latency and single-stream p50: in closed-loop runs CamoAI's warm
best p50 was 0.53 ms versus 0.75 ms cold (median), and on 1 MiB it was 3.75 ms
versus 10.08 ms. Max throughput at high concurrency is dominated by HTTP and
process overhead. At the 1–2 QPS single-workstation rates, CamoAI's scanning
cost is most visible on long prompts: 1 MiB p50 is about 6.7–8.4 ms cold
(9.0–9.4 ms warm) versus 4.7–6.0 ms for the Python reference, while CamoAI
pass-through is about 3.6–4.8 ms. Both pass-through baselines forward the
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
