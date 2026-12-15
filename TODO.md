# CamoAI TODO

[Project overview](README.md) · [Configuration guides](docs/README.md) · [Completed work](#completed)

Open work is ordered by priority. Use the IDs below to select tasks. **Decision** marks a choice that needs owner input.

## Architecture roadmap — execution order

Follow A01–A11 in order, even when priorities differ. Keep existing API behavior covered by regression tests and record deliberate changes in the [guides](docs/README.md).

- [x] **A01 · P0 · Unified errors** — Centralize stable internal codes, HTTP status and safe messages for validation, authentication, policy, limits, detector, overload and upstream failures. Align audit, logs and metrics. Distinguish invalid requests from protected keys, signed content, opaque values and encoded secrets.
- [x] **A02 · P1 · Provider contracts** — Add synthetic request, response and streaming fixtures for Chat Completions, Responses, Messages, Gemini, Codex, Claude Code and MCP. Verify actual outbound payloads and restoration.
- [x] **A03 · P0 · Properties and fuzzing** — Run deterministic Boost.Test properties and opt-in libFuzzer with ASan/UBSan for JSON, encoded keys, masking, irreversible redaction, ordering, arbitrary SSE boundaries, budget release and blocked requests never reaching the provider.
- [x] **A04 · P0 · Shared JSON policy** — Classify text, tools, results, protocol identifiers, keys, signed and opaque data. Apply consistent detector and encoding checks, with `privacy.unknown_fields` supporting `inspect` by default and optional `reject`.
- [x] **A05 · P0 · Protocol adapters** — Isolate request validation, field classification and response restoration per API. Share policy decisions across HTTP, WebSocket, MCP and offline paths.
- [x] **A06 · P0 · Streaming** — Separate SSE framing, per-API decoders, fragment restoration and a shared RAII byte budget. Verify long streams, interleaving, cancellation and error cleanup.
- [x] **A07 · P1 · Server boundaries** — Extract listener, client, typed routing and authorization, handlers, compression, upstream transport, lifecycle and management/discovery/WebSocket routes. Document concurrency and handoff ownership.
- [x] **A08 · P1 · Configuration** — Separate parsing, typed settings, cross-section validation and runtime initialization. Aggregate errors and classify restart-only settings. Preserve atomic reload and offline parity.
- [x] **A09 · P1 · JSON Schema** — Publish a versioned schema, validate examples, generate parameter documentation and test consistency with runtime validation.
- [x] **A10 · P2 · Secret source cache** — Benchmark file and environment reads. Add configurable rotation-aware refresh, safe failure handling, immediate refresh mode and tests for replacement, deletion and stale data.
- [ ] **A11 · P2 · Asynchronous transport** — Measure long-lived streams. Separate CPU and I/O using Asio coroutines and curl multi, implement backpressure, cancellation and distinct connection/request limits. Verify worker reservations, reload and shutdown under load.

## P0 — Prepare for release

- [ ] **P0.7 · License decision** — Review ownership, dependencies and model redistribution terms. Evaluate `AGPL-3.0-only` with an optional commercial license. Record the selected terms in `LICENSE` and `NOTICE` before publication.
- [ ] **P0.8 · Contributions and disclosure** — Write `CONTRIBUTING.md` and `SECURITY.md`. Decide whether commercial relicensing requires a contributor agreement before accepting external patches.

## P1 — Extend agent protection and compatibility

- [ ] **P1.8 · Desktop verification** — Confirm the network path from a managed Claude Desktop test profile to a local mock gateway. The synthetic HTTP probe is ready. Live calls are opt-in only.
- [ ] **P1.13 · Native performance validation** — Run the [manual workflow](.github/workflows/linux-x86_64.yml) on an x64 runner. QEMU results are functional checks only.

## P2 — Broaden coverage and improve operations

- [ ] **P2.2 · Documents and OCR** — Scan documents, binary attachments and images locally. Define rejection behavior for unsupported or unreadable inputs.
- [ ] **P2.5 · Trademark decision** — Define trademark and logo usage in `TRADEMARK.md`. If dual licensing is selected, prepare commercial terms, support options and an SLA.

## Completed

- [x] P2.1 — [C++ source anonymization](docs/privacy.md#source-anonymization) with lexical declaration indexing, explicit symbols, cross-file references and patch restoration.
- [x] P2.3 — [Local dashboard](docs/operations.md#local-dashboard-and-json-logs) with authenticated metrics, audit, live logs and Discovery review.
- [x] P2.4 — [Asynchronous metadata logging](docs/operations.md#local-dashboard-and-json-logs) with bounded queuing, rotation, retention and loss counters.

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
