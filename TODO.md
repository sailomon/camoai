# CamoAI TODO

[Project overview](README.md) · [Configuration guides](docs/README.md) · [Completed work](#completed)

Open work is ordered by priority. Use the IDs below to select tasks. **Decision** marks a choice that needs owner input.

## P0 — Prepare for release

- [ ] **P0.7 · License decision** — Review ownership, dependencies and model redistribution terms. Evaluate `AGPL-3.0-only` with an optional commercial license. Record the selected terms in `LICENSE` and `NOTICE` before publication.
- [ ] **P0.8 · Contributions and disclosure** — Write `CONTRIBUTING.md` and `SECURITY.md`. Decide whether commercial relicensing requires a contributor agreement before accepting external patches.

## P1 — Extend agent protection and compatibility

- [ ] **P1.8 · Desktop verification** — Confirm the network path from a managed Claude Desktop test profile to a local mock gateway. The synthetic HTTP probe is ready. Live calls are opt-in only.
- [ ] **P1.13 · Native performance validation** — Run the [manual workflow](.github/workflows/linux-x86_64.yml) on an x64 runner. QEMU results are functional checks only.

## P2 — Broaden coverage and improve operations

- [ ] **P2.1 · Source anonymization** — Use syntax-aware detection for internal symbols, namespaces and APIs. Preserve cross-file references and restore generated patches consistently.
- [ ] **P2.2 · Documents and OCR** — Scan documents, binary attachments and images locally. Define rejection behavior for unsupported or unreadable inputs.
- [ ] **P2.3 · Local dashboard** — Authenticate access to [metrics, audit decisions and live logs](docs/operations.md). Add a [Discovery](docs/discovery.md) review panel for suspected exposures, false positives and recommendations.
- [ ] **P2.4 · Structured logging** — Add optional asynchronous console and rotating file output. Configure queue limits, file size, retention and dropped-event reporting. Preserve metadata-only logging.
- [ ] **P2.5 · Trademark decision** — Define trademark and logo usage in `TRADEMARK.md`. If dual licensing is selected, prepare commercial terms, support options and an SLA.

## Completed

See [runtime controls and verification](docs/runtime.md) and [coding agents](docs/coding-agents.md).

- [x] P1.5 — Detect multilingual and fragmented prompt injection in tool output. The synthetic suite caught 8/8 attacks and allowed 8/8 benign samples.
- [x] P1.6 — Add rate-limited local notifications for policy events and detector failures.
- [x] P1.7 — Add a local Cursor prompt hook. The CLI endpoint probe encountered a proprietary authentication exchange. Full backend routing remains unverified.
- [x] P1.8 — Exercise the opt-in Messages gateway scenario locally with synthetic tool calls, follow-up messages and error handling. No live provider calls were made.
- [x] P1.9 — Test Gemini CLI, Cline, OpenCode and Aider against a local provider. Aider uses file context via `--read`.
- [x] P1.10 — Support concurrent Responses WebSocket streams and cancellation with isolated history. Upstream transport uses HTTP/SSE.
- [x] P1.11 — Add optional in-memory background Responses jobs with scoped tickets and expiry.
- [x] P1.12 — Evaluate subscription authentication and document credential boundaries. Client subscription credentials stay with the client.
- [x] P1.13 — Add offline diagnostics, a synthetic benchmark and a manual Linux workflow. Cross-compile with Clang and link on Ubuntu 24.04 x86_64 under QEMU. All 13 VM test suites passed, including integration.

See [offline checks and local detection](docs/offline.md), [agent workflows](docs/coding-agents.md) and [Privacy Discovery Mode and agent policies](docs/discovery.md).

- [x] **P0.1** Separate restoration controls for text, tool arguments, tools and fields, including streamed JSON.
- [x] **P0.2** Secret discovery from selected files and environment variables with length thresholds and refresh.
- [x] **P0.3** Offline `camoai scan` with file and stdin input, masked preview, rule counts, JSON and CI exit codes.
- [x] **P0.4** Offline `camoai config validate`.
- [x] **P0.5** Optional entropy detection with false-positive regression cases.
- [x] **P0.6** [Synthetic detection benchmark](tests/detection.cpp) reporting precision, recall, leaks, incorrect restorations and latency by detector.
- [x] **P1.1a** Optional asynchronous observation of masked outbound data with sampling, bounded queues and separate upload outcomes.
- [x] **P1.1b** Expiring metadata in RAM with scoped keyed identifiers and deduplication.
- [x] **P1.1c** Prometheus discovery metrics with bounded categories, sampling, drops and failures.
- [x] **P1.1d** Authenticated findings, filters, pagination, SSE, dismissal and clearing history.
- [x] **P1.1e** Candidate regex simulation and recommendations without automatic activation.
- [x] **P1.2** Stateless HTTP MCP proxy for JSON tool calls and results with bidirectional policy checks.
- [x] **P1.3** Explicit project selection with additive rules and isolated stable pseudonyms.
- [x] **P1.4** Optional blocking of secrets in Base64, URL encoding, nested JSON and adjacent text blocks, with bounded decoding.
