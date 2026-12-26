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

`scripts/compare_proxies.py` starts CamoAI and a local pass-through reference
proxy in front of one shared local recording upstream. It fixes payload sizes
(`1024`, `51200`, `102400`, `512000`, `1048576` bytes by default — 1 KiB to
1 MiB, spanning realistic agent prompts), concurrency levels (`1`, `4`, `16`),
records both cold unique-payload and warm repeated-payload detection-cache
runs, and reports throughput (successful requests only), p50/p95/p99 latency
(successful requests only), process CPU and RSS sampled before/after each
combination (`max_sampled_rss_mb`, not a continuous peak) plus protection
quality (outbound gold leaks, preserved controls and request structure)
together. Each size/concurrency/cache combination uses 10 requests by default
(`--requests`); results are reported per size as well as aggregated.

```sh
python3 scripts/compare_proxies.py --binary build/camoai \
  --output build/proxy_comparison.json
```

Measured on an Apple MacBook M3 Pro with the default sizes, concurrency levels
and 10 requests per combination. Cold runs use a unique payload per request;
warm runs repeat an identical payload so CamoAI's detection cache can hit.

| System | Outbound leaks (all sizes) | Best p50 (cold / warm) | Max throughput (cold / warm) | Max p99 (cold / warm) | Max sampled RSS |
|---|---:|---:|---:|---:|---:|
| CamoAI | 0 / 5 | 0.71 / 0.57 ms | 3,432 / 3,472 req/s | 74.0 / 76.4 ms | 81.3 MB |
| Pass-through reference | 5 / 5 | 0.52 / 0.56 ms | 2,638 / 2,639 req/s | 32.3 / 33.4 ms | 34.6 MB |

Per-size results (best p50 over concurrency, max throughput and p99, max
sampled RSS; 0 failed requests):

| Prompt size | System | p50 cold / warm | Throughput cold / warm | Max p99 cold / warm | Max sampled RSS |
|---|---|---:|---:|---:|---:|
| 1 KiB | CamoAI | 0.71 / 0.57 ms | 3,432 / 3,472 req/s | 2.29 / 2.59 ms | 24.5 MB |
| 1 KiB | Pass-through | 0.52 / 0.56 ms | 2,638 / 2,639 req/s | 2.75 / 3.01 ms | 24.3 MB |
| 50 KiB | CamoAI | 1.49 / 1.10 ms | 1,945 / 1,968 req/s | 5.07 / 4.46 ms | 26.7 MB |
| 50 KiB | Pass-through | 0.90 / 0.60 ms | 2,108 / 2,215 req/s | 3.77 / 3.43 ms | 24.6 MB |
| 100 KiB | CamoAI | 2.92 / 1.57 ms | 1,151 / 1,242 req/s | 8.15 / 9.60 ms | 29.0 MB |
| 100 KiB | Pass-through | 0.93 / 0.94 ms | 1,907 / 1,785 req/s | 32.25 / 33.40 ms | 25.3 MB |
| 500 KiB | CamoAI | 10.28 / 5.11 ms | 354 / 355 req/s | 37.42 / 36.09 ms | 51.9 MB |
| 500 KiB | Pass-through | 1.76 / 1.42 ms | 696 / 789 req/s | 13.86 / 12.08 ms | 29.4 MB |
| 1 MiB | CamoAI | 20.11 / 9.54 ms | 185 / 178 req/s | 73.95 / 76.37 ms | 81.3 MB |
| 1 MiB | Pass-through | 3.06 / 2.70 ms | 425 / 405 req/s | 22.68 / 24.87 ms | 34.6 MB |

Values are hardware- and config-specific. The benchmark raises CamoAI's
`max_request_bytes` to leave headroom above the largest payload envelope. The
warm repeated-payload cache is most visible in detector latency and
single-stream p50; max throughput at high concurrency is dominated by HTTP and
process overhead and varies between runs. The pass-through reference forwards
the synthetic gold values unchanged, while CamoAI protected every value and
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
