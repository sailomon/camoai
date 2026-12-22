# Multimodal, proxy comparison and agent replay benchmarks

[Documentation](README.md) · [Privacy policy](privacy.md) · [Coding agents](coding-agents.md) · [Benchmark integration](benchmark.md)

This note records the multimodal, proxy-comparison and agent-replay follow-up to the pinned benchmark integration.
All fixtures are synthetic, reports contain only aggregate counts, ratios,
latency percentiles and offsets, and no request text or raw PII is retained.
Detection-quality measurements live in
[detection quality](detection-quality.md).

## Multimodal requests

`privacy.media` defines how uninspectable media parts are handled after sibling
text parts have been inspected and masked:

- `reject` (default): scan all text parts, then return HTTP 400
  `invalid_request` for the unsupported media. A policy block or protected
  field in sibling text produces HTTP 403 first, so a block can never be hidden
  behind media.
- `strip`: inspect and mask sibling text, remove media parts from Chat
  Completions (`image_url`, `image`, `input_image`, `input_file`,
  `input_audio`, ...), Responses/Messages input blocks, Gemini `inlineData`/
  `fileData` parts and MCP binary content, and forward the text-only request.
  A request containing only media is rejected as unsupported rather than sent
  empty.

`scripts/benchmark_multimodal.py` runs eight mixed and media-only cases through
the real proxy in reject, strip and block configurations:

| Cases | Successful masking | Policy blocks | Unsupported | Failed closed | Leaks | Media forwarded in strip mode |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 2 | 1 | 5 | 0 | 0 | 0 |

The script reports `blocked`, `unsupported` and `successful_masking` separately
and fails if an unsupported/blocked request reaches the upstream provider.

## Compare proxies on identical hardware

`scripts/compare_proxies.py` starts CamoAI and a local pass-through reference
proxy in front of one shared local recording upstream. It fixes payload sizes
(`512`, `2048`, `8192` bytes by default), concurrency levels (`1`, `4`, `16`),
records both cold unique-payload and warm repeated-payload detection-cache
runs, and reports throughput (successful requests only), p50/p95/p99 latency
(successful requests only), process CPU and RSS sampled before/after each
combination (`max_sampled_rss_mb`, not a continuous peak) plus protection
quality (outbound gold leaks, preserved controls and request structure)
together.

```sh
python3 scripts/compare_proxies.py --binary build/camoai \
  --output build/proxy_comparison.json
```

Measured on an Apple MacBook M3 Pro with the default sizes, concurrency levels
and 20 requests per combination:

| System | Outbound leaks (all sizes) | Max throughput (req/s) | Max p99 (ms) | Max sampled RSS (MB) |
|---|---:|---:|---:|---:|
| CamoAI | 0 / 5 | 4,326 | 3.7 | 13.8 |
| Pass-through reference | 5 / 5 | 3,078 | 92.6 | 24.0 |

Values are hardware- and config-specific; the pass-through reference forwards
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
