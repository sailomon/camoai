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
| CamoAI | 0 / 5 | 0.70 / 0.63 ms | 3,628 / 3,403 req/s | 54.4 / 30.2 ms | 88.0 MB |
| CamoAI pass-through | 5 / 5 | 0.60 / 0.58 ms | 3,003 / 3,269 req/s | 16.9 / 16.6 ms | 36.7 MB |
| Python reference | 5 / 5 | 0.89 / 0.81 ms | 2,199 / 1,878 req/s | 32.2 / 32.3 ms | 37.2 MB |

Per-size closed-loop results (best p50 over concurrency, max throughput and
p99, max sampled RSS; 0 failed requests for all systems):

| Prompt size | System | p50 cold / warm | Throughput cold / warm | Max p99 cold / warm | Max sampled RSS |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.70 / 0.63 ms | 3,628 / 3,403 req/s | 2.34 / 2.15 ms | 24.6 MB |
| 1 KiB | CamoAI pass-through | 0.60 / 0.58 ms | 3,003 / 3,269 req/s | 2.54 / 2.58 ms | 21.5 MB |
| 1 KiB | Python reference | 0.98 / 0.81 ms | 2,199 / 1,878 req/s | 3.34 / 31.26 ms | 25.0 MB |
| 50 KiB | CamoAI | 1.85 / 1.16 ms | 1,807 / 1,924 req/s | 4.89 / 4.27 ms | 27.2 MB |
| 50 KiB | CamoAI pass-through | 0.64 / 0.59 ms | 2,483 / 2,055 req/s | 2.99 / 4.19 ms | 21.7 MB |
| 50 KiB | Python reference | 1.00 / 0.97 ms | 1,573 / 1,775 req/s | 32.21 / 32.27 ms | 25.2 MB |
| 100 KiB | CamoAI | 2.18 / 1.17 ms | 1,959 / 1,768 req/s | 4.63 / 4.33 ms | 29.0 MB |
| 100 KiB | CamoAI pass-through | 1.14 / 0.76 ms | 1,838 / 2,126 req/s | 3.84 / 3.52 ms | 22.3 MB |
| 100 KiB | Python reference | 0.89 / 0.98 ms | 1,935 / 1,800 req/s | 3.78 / 31.55 ms | 25.9 MB |
| 500 KiB | CamoAI | 7.83 / 4.14 ms | 673 / 657 req/s | 20.79 / 14.77 ms | 52.2 MB |
| 500 KiB | CamoAI pass-through | 1.92 / 2.11 ms | 1,017 / 943 req/s | 9.03 / 10.08 ms | 27.9 MB |
| 500 KiB | Python reference | 1.96 / 1.48 ms | 822 / 795 req/s | 10.81 / 11.79 ms | 30.1 MB |
| 1 MiB | CamoAI | 12.68 / 7.84 ms | 375 / 323 req/s | 54.45 / 29.02 ms | 87.8 MB |
| 1 MiB | CamoAI pass-through | 3.13 / 3.00 ms | 552 / 572 req/s | 16.91 / 16.60 ms | 36.7 MB |
| 1 MiB | Python reference | 2.51 / 2.46 ms | 486 / 504 req/s | 19.07 / 18.95 ms | 37.2 MB |

Open-loop 1 and 2 QPS results (p50 and p95 cold / warm; achieved request rate
about 1.11 and 2.22 req/s, 0 failed requests):

| Prompt size | System | 1 QPS p50 | 1 QPS p95 | 2 QPS p50 | 2 QPS p95 |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.98 / 2.72 ms | 2.07 / 4.03 ms | 2.06 / 2.58 ms | 4.30 / 19.20 ms |
| 1 KiB | CamoAI pass-through | 1.09 / 1.22 ms | 1.42 / 2.21 ms | 1.53 / 1.54 ms | 2.52 / 4.98 ms |
| 1 KiB | Python reference | 2.56 / 3.05 ms | 3.16 / 5.37 ms | 3.18 / 3.21 ms | 4.96 / 5.52 ms |
| 50 KiB | CamoAI | 3.05 / 1.24 ms | 10.31 / 11.90 ms | 1.84 / 1.33 ms | 4.65 / 3.69 ms |
| 50 KiB | CamoAI pass-through | 2.23 / 2.04 ms | 2.73 / 3.70 ms | 2.07 / 2.42 ms | 3.56 / 3.41 ms |
| 50 KiB | Python reference | 3.46 / 2.92 ms | 5.84 / 5.34 ms | 2.36 / 3.21 ms | 5.52 / 4.32 ms |
| 100 KiB | CamoAI | 1.63 / 1.96 ms | 3.54 / 19.33 ms | 3.02 / 4.19 ms | 6.11 / 6.93 ms |
| 100 KiB | CamoAI pass-through | 3.01 / 2.27 ms | 3.53 / 3.57 ms | 2.34 / 1.77 ms | 3.99 / 3.34 ms |
| 100 KiB | Python reference | 2.76 / 3.02 ms | 10.66 / 5.72 ms | 3.56 / 3.71 ms | 5.82 / 5.12 ms |
| 500 KiB | CamoAI | 10.86 / 7.48 ms | 15.14 / 13.07 ms | 6.40 / 6.35 ms | 9.66 / 13.82 ms |
| 500 KiB | CamoAI pass-through | 2.98 / 2.64 ms | 6.70 / 6.55 ms | 2.68 / 3.80 ms | 4.91 / 5.57 ms |
| 500 KiB | Python reference | 4.18 / 4.44 ms | 5.59 / 8.36 ms | 4.26 / 4.32 ms | 6.43 / 7.60 ms |
| 1 MiB | CamoAI | 20.73 / 16.56 ms | 27.30 / 30.16 ms | 15.41 / 9.39 ms | 25.95 / 20.47 ms |
| 1 MiB | CamoAI pass-through | 6.46 / 5.05 ms | 8.60 / 6.75 ms | 5.74 / 4.93 ms | 7.58 / 7.24 ms |
| 1 MiB | Python reference | 5.64 / 6.85 ms | 7.94 / 9.21 ms | 6.09 / 6.92 ms | 9.96 / 14.31 ms |

Values are hardware- and config-specific, and run-to-run variation is visible
with 10 requests per combination. The benchmark raises CamoAI's
`max_request_bytes` to leave headroom above the largest payload envelope. The
warm repeated-payload cache is most visible in detector latency and
single-stream p50; max throughput at high concurrency is dominated by HTTP and
process overhead. At the 1–2 QPS single-workstation rates, CamoAI's scanning
cost is most visible on long prompts: 1 MiB p50 is about 15–21 ms cold
(9–17 ms warm) versus 5.6–6.9 ms for the Python reference, while CamoAI
pass-through is about 5–6.5 ms. Both pass-through baselines forward the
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
