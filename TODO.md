# CamoAI TODO

[Project overview](README.md) · [Configuration guides](docs/README.md)

Open work is ordered by priority. Items marked **Decision** need a choice before implementation.

## P0 — Protect secrets and prepare for release

- [ ] Control restoration separately for assistant text and tool arguments. Allow per-tool and per-field rules. Test `Read`, `Write`, `Bash` and `exec_command` with split JSON and streamed arguments. See [agent workflows](docs/coding-agents.md).
- [ ] Discover secrets from explicitly selected project files (`.env`, YAML and application settings) and environment variables. Support minimum value lengths, file changes and removal of stale values. Keep raw values out of logs.
- [ ] Add offline `camoai scan --file` and `--stdin` with a masked preview, rule explanations, JSON output and CI exit codes. Verify that scans make no network requests.
- [ ] Add `camoai config validate` to check a configuration without starting the listener or contacting a provider.
- [ ] Detect unfamiliar high-entropy credentials. Test false positives on hashes, lockfiles, generated code and public identifiers.
- [ ] Publish a reproducible detection benchmark with labeled synthetic prompts, code, tool calls and outputs. Report precision, recall, leaks, incorrect restorations and latency by detector.
- [ ] **Decision** — Select a license before publication. Review ownership, dependencies and model redistribution terms. Evaluate `AGPL-3.0-only` with an optional commercial license and record the selected terms in `LICENSE` and `NOTICE`.
- [ ] Define contribution and disclosure procedures in `CONTRIBUTING.md` and `SECURITY.md`. Decide whether commercial relicensing requires a contributor agreement before accepting external patches.

## P1 — Extend agent protection and compatibility

- [ ] Proxy MCP tool calls and results. Enforce [privacy policies](docs/privacy.md) on both directions and test direct tool traffic that bypasses inference endpoints.
- [ ] Add repository-specific policies with explicit project selection, deterministic precedence and tests that global restrictions cannot be weakened.
- [ ] Detect encoded and fragmented secrets across Base64, URL encoding, nested JSON and adjacent text blocks. Bound decoding depth and expansion.
- [ ] Extend the [tool result guard](docs/privacy.md#tool-result-guard) to detect indirect, multilingual, obfuscated and fragmented prompt injection. Measure false positives on legitimate documentation.
- [ ] Add an observation mode for proposed rules. Compare proposed and enforced decisions while keeping the active policy in force.
- [ ] Add local notifications for blocked requests and detector failures with rate limits and no sensitive payloads.
- [ ] Investigate native Cursor routing through a supported local integration. Verify the actual network path before claiming coverage. See [Cursor limitation](docs/coding-agents.md#cursor-limitation).
- [ ] Verify Claude Desktop gateway mode and run opt-in tests against live provider APIs using synthetic data. Cover model discovery, tool calls, errors and multi-turn sessions.
- [ ] Extend real CLI tests for Gemini CLI, Cline, Aider and OpenCode beyond text streaming to tool calls, tool results and policy blocks.
- [ ] Extend the [Codex WebSocket bridge](docs/coding-agents.md#codex-websocket-bridge) with cancellation, multiplexed stream IDs and isolated continuation state. Evaluate native upstream WebSockets and binary frame support.
- [ ] Add safe asynchronous job retrieval with scoped restoration, expiration and cleanup of request mappings.
- [ ] **Decision** — Evaluate provider-supported subscription authentication flows and credential isolation before adding any credential forwarding.
- [ ] Add `camoai doctor` for local diagnostics and `camoai benchmark` for repeatable performance checks. Validate on native Linux x86_64 hardware in addition to emulation.

## P2 — Broaden coverage and improve operations

- [ ] Add syntax-aware source anonymization for internal symbols, namespaces and APIs. Preserve references across files and restore generated patches consistently.
- [ ] Scan documents, binary attachments and images using local extraction and OCR. Define rejection behavior for unsupported or unreadable inputs.
- [ ] Build a local authenticated dashboard for [metrics, audit decisions and live logs](docs/operations.md).
- [ ] Add optional asynchronous structured log output to the console and rotating files. Configure queue limits, file size, retention and dropped-event reporting. Preserve metadata-only logging.
- [ ] **Decision** — Define trademark and logo usage in `TRADEMARK.md`. If dual licensing is selected, prepare commercial terms, support options and an SLA.
