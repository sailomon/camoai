# CamoAI TODO

[Project overview](README.md) · [Configuration guides](docs/README.md) · [Completed work](#completed)

Open work is ordered by priority. Use the IDs below to select tasks. **Decision** marks a choice that needs owner input.

## P0 — Prepare for release

- [ ] **P0.7 · License decision** — Review ownership, dependencies and model redistribution terms. Evaluate `AGPL-3.0-only` with an optional commercial license. Record the selected terms in `LICENSE` and `NOTICE` before publication.
- [ ] **P0.8 · Contributions and disclosure** — Write `CONTRIBUTING.md` and `SECURITY.md`. Decide whether commercial relicensing requires a contributor agreement before accepting external patches.

## P1 — Extend agent protection and compatibility

### P1.1 — Privacy Discovery Mode

Identify suspected PII and credentials that active rules leave visible. A finding is a suspicion, even when forwarding is confirmed. Discovery must never change the request or the enforced policy.

- [ ] **P1.1a · Observation** — Add opt-in local detectors for personal names, national IDs, bank accounts, internal IPs and unfamiliar credentials. Inspect the outbound payload after masking, excluding generated pseudonyms. Configure detectors, thresholds, sampling and a bounded asynchronous queue. Track forwarding outcomes separately from detection. Test blocked, failed and partially transmitted requests.
- [ ] **P1.1b · Private history** — Record category, detector, confidence when available, policy reason, provider, application, source, tool, timestamps and occurrence count. Deduplicate with keyed HMAC. Default to bounded RAM storage with expiry. Exclude raw values and payloads from records and logs. Test rotation, expiry and isolation across scopes.
- [ ] **P1.1c · Metrics** — Count scanned requests, requests with findings, occurrences, unique findings, dropped jobs, detector failures and queue depth. Limit Prometheus labels to bounded categories. Never expose values, fingerprints or request IDs in labels. Report sampling and coverage alongside results.
- [ ] **P1.1d · Review API** — Protect `/discovery`, `/discovery/findings`, `/discovery/findings/{id}` and `/discovery/stream` with [management authentication](docs/operations.md). Support filtering, pagination, SSE, dismissal of false positives and clearing history. Test unauthorized access and sensitive data exclusion.
- [ ] **P1.1e · Recommendations and rule simulation** — Expose `/discovery/recommendations` with suggested configuration changes. Compare candidate rules against active decisions on new traffic. Report estimated additional masking and sample size. Never activate suggestions automatically.

### Other P1 tasks

- [ ] **P1.2 · MCP proxy** — Apply [privacy policies](docs/privacy.md) to tool calls and results in both directions. Test direct tool traffic that bypasses inference endpoints.
- [ ] **P1.3 · Repository policies** — Require explicit project selection and deterministic precedence. Test that local rules cannot weaken global restrictions.
- [ ] **P1.4 · Encoded and fragmented secrets** — Cover Base64, URL encoding, nested JSON and adjacent text blocks. Bound decoding depth and expansion.
- [ ] **P1.5 · Prompt injection** — Extend the [tool result guard](docs/privacy.md#tool-result-guard) to indirect, multilingual, obfuscated and fragmented attacks. Measure false positives on legitimate documentation.
- [ ] **P1.6 · Local notifications** — Report blocked requests and detector failures with rate limits and no sensitive payloads.
- [ ] **P1.7 · Cursor** — Investigate supported local routing. Verify the actual network path before claiming coverage. See [Cursor limitation](docs/coding-agents.md#cursor-limitation).
- [ ] **P1.8 · Claude Desktop and live APIs** — Verify gateway mode and run opt-in provider tests with synthetic data. Cover model discovery, tools, errors and multi-turn sessions.
- [ ] **P1.9 · CLI compatibility** — Extend Gemini CLI, Cline, Aider and OpenCode tests to tool calls, results and policy blocks.
- [ ] **P1.10 · Codex WebSockets** — Add cancellation, multiplexed stream IDs and isolated continuation state to the [bridge](docs/coding-agents.md#codex-websocket-bridge). Evaluate native upstream WebSockets and binary frames.
- [ ] **P1.11 · Asynchronous jobs** — Retrieve results with scoped restoration, expiration and cleanup of request mappings.
- [ ] **P1.12 · Authentication decision** — Evaluate provider-supported subscription flows and credential isolation before adding credential forwarding.
- [ ] **P1.13 · Diagnostics and performance** — Add `camoai doctor` and `camoai benchmark`. Validate on native Linux x86_64 hardware in addition to emulation.

## P2 — Broaden coverage and improve operations

- [ ] **P2.1 · Source anonymization** — Use syntax-aware detection for internal symbols, namespaces and APIs. Preserve cross-file references and restore generated patches consistently.
- [ ] **P2.2 · Documents and OCR** — Scan documents, binary attachments and images locally. Define rejection behavior for unsupported or unreadable inputs.
- [ ] **P2.3 · Local dashboard** — Authenticate access to [metrics, audit decisions and live logs](docs/operations.md). Add a P1.1 review panel for suspected exposures, false positives and recommendations.
- [ ] **P2.4 · Structured logging** — Add optional asynchronous console and rotating file output. Configure queue limits, file size, retention and dropped-event reporting. Preserve metadata-only logging.
- [ ] **P2.5 · Trademark decision** — Define trademark and logo usage in `TRADEMARK.md`. If dual licensing is selected, prepare commercial terms, support options and an SLA.

## Completed

See [offline checks and local detection](docs/offline.md) and [agent workflows](docs/coding-agents.md).

- [x] **P0.1** Separate restoration controls for text, tool arguments, tools and fields, including streamed JSON.
- [x] **P0.2** Secret discovery from selected files and environment variables with length thresholds and refresh.
- [x] **P0.3** Offline `camoai scan` with file and stdin input, masked preview, rule counts, JSON and CI exit codes.
- [x] **P0.4** Offline `camoai config validate`.
- [x] **P0.5** Optional entropy detection with false-positive regression cases.
- [x] **P0.6** [Synthetic detection benchmark](tests/detection.cpp) reporting precision, recall, leaks, incorrect restorations and latency by detector.
