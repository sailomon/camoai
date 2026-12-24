# Privacy Discovery Mode and agent policies

[Configuration index](README.md) · [Management API](operations.md) · [Active rules](privacy.md) · [Local secrets](offline.md)

## Start with a local policy

Save this as `policy.json`. Set `CAMOAI_ADMIN_KEY` to a private management token and run `camoai config validate --config policy.json` before starting `CAMOAI_CONFIG=policy.json camoai`. Replace the MCP URL with your own trusted endpoint.

```json
{
  "management": {"enabled": true, "api_key_env": "CAMOAI_ADMIN_KEY"},
  "discovery": {
    "enabled": true,
    "mode": "observe",
    "sampling_rate": 1.0,
    "detectors": ["personal_names", "national_ids", "bank_accounts", "internal_ips", "email", "unknown_credentials", "entropy"],
    "min_length": 24,
    "min_bits": 4.0,
    "candidate_patterns": {"ticket": "CASE-[0-9]{6}"},
    "max_queue_size": 64,
    "max_findings": 10000,
    "retention_seconds": 86400,
    "store_raw_values": false
  },
  "project_rules": {
    "payments": {"account": {"regex": "ACCT-[0-9]{8}", "action": "block"}}
  },
  "mcp_servers": {"files": {"base_url": "http://127.0.0.1:9000/mcp"}},
  "encoded": {"enabled": true, "max_depth": 3, "max_decoded_bytes": 1048576}
}
```

All four features are opt-in. The discovery switch only enables observation. The separate `project_rules` and `encoded` settings enforce policy.

## Review suspected exposures

After a POST finishes, CamoAI samples the masked outbound body for asynchronous inspection. Requests blocked before upload never enter the queue. A small background pool (`discovery.workers`, up to two threads by default) examines JSON string values, skips CamoAI pseudonyms and tests extra RE2 expressions on the remaining text; results are committed in submission order. Set `detectors` to `[]` for candidate-only evaluation. Use up to 16 candidate patterns, each up to 2048 bytes. Choose non-sensitive names. Candidate matches do not activate rules.

These are heuristic matches without calibrated confidence scores. For example, names use pairs of capitalized ASCII words, national IDs use 11-digit or US SSN shapes, and bank accounts use compact IBAN-like shapes. These rules do not validate checksums. `unknown_credentials` looks for labeled assignments. `min_bits` and `min_length` apply to entropy. Discovery cannot prove that a value is personal data or identify which disabled setting was responsible. `no_active_match` means the candidate still matched after enforcement.

```sh
admin() {
  curl -fsS -H "Authorization: Bearer $CAMOAI_ADMIN_KEY" "$@"
}
base=http://127.0.0.1:8080/discovery
admin "$base"
admin "$base/findings?limit=20&after=0&project=payments&category=internal_ips"
admin -N "$base/stream"
admin "$base/recommendations"
```

Use the returned cursor as `after` for the next page. `has_more` reports whether another matching page remains. Limits range from 1 to 500. SSE replays retained findings and polls for updates. Repeated matches may be combined. `GET /discovery/findings/{id}` retrieves one entry. `POST /discovery/findings/{id}/dismiss` hides a finding from lists and recommendations until eviction. `DELETE /discovery/findings` clears history and pending jobs while preserving aggregate counters. Reconnect SSE after configuration reload.

`forwarded` means curl reported the full request body uploaded, even if the server rejected it. `partial`, `failed` and `unknown` record incomplete or unmeasured attempts. A partial upload does not prove which fields were sent. Recommendations count retained, undismissed matches from full uploads. Counts may overlap. The sample size covers the current observer lifetime. Review suggestions before merging them into the active configuration. Custom candidates reference the original pattern by name.

The queue temporarily holds masked payloads that can still contain sensitive text. It has a 16 MiB aggregate limit. A full queue drops observation jobs without changing forwarding. History holds metadata and scoped HMAC-derived identifiers in RAM. IDs vary by provider, application, project, source, recognized tool, detector, transmission outcome and observer key. Only known tool names are recorded. Restart or reload resets history, counters and the random key. The local `/metrics` endpoint exposes aggregate `camoai_discovery_*` counters and gauges, including sampled scans, drops, failures, truncated scans and queue depth. Scans over 2048 matches or JSON nested deeper than 64 levels are truncated and counted in `truncated_requests_total` without failing the request. Custom patterns share the `candidate` label. Compare completed scans to eligible uploads before interpreting counts.

## Project selection

Prefix an existing route with `/projects/payments`, for example `/projects/payments/v1/chat/completions` or `/projects/payments/apps/ide/mcp/files` when `ide` is configured. Unknown projects return 404. Selection is explicit and optional. A client can omit the prefix, so keep mandatory rules global. CamoAI never loads policy from an untrusted checkout. Global, provider, application and project rules accumulate. Blocking wins over redaction, which wins over reversible masking. Scoped scans bypass the global regex cache and project selection separates stable pseudonyms.

## MCP tool traffic

Point the client at `http://127.0.0.1:8080/mcp/files`. Each `mcp_servers` entry uses the [provider settings](providers.md) with a complete HTTP endpoint. Use `mcp_files` as the provider rule scope. The proxy uses configured credentials only. It supports stateless HTTP POST with JSON-RPC 2.0 `initialize`, `notifications/initialized`, `ping`, `tools/list` and `tools/call`. JSON responses must match the request ID. The proxy masks string values in parameters and results, including errors, and runs the tool guard on results. It does not restore secrets into tool results. Masking paths or arguments can affect tool behavior.

The transport excludes stdio, session-based servers, SSE responses, batches and binary results. Direct calls to the original tool server bypass CamoAI.

## Encoded and fragmented content

The optional guard checks the masked request and MCP result before delivery. It decodes percent escapes, printable Base64 and Base64URL tokens of at least eight characters, JSON strings and adjacent text blocks. A secret detected in a derived view blocks the entire operation. `camoai scan` applies the same guard to its preview. Depth is limited to 1–6 layers and the cumulative decoded byte budget to 1–16777216 per masking context. Exceeding the byte budget or 8192 derived candidates blocks the operation. Deeper layers beyond `max_depth`, arbitrary binary data and fragments split across requests are outside this check.
