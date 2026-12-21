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
- [x] **A11 · P2 · Asynchronous transport** — Measure long-lived streams. Separate CPU and I/O using Asio coroutines and curl multi, implement backpressure, cancellation and distinct connection/request limits. Verify worker reservations, reload and shutdown under load.

## Product direction

**CamoAI — Local privacy firewall for AI coding agents.** Focus on protecting secrets, source code and infrastructure while preserving working tool calls. Prioritize format-preserving pseudonyms, semantic source protection and the existing [per-tool restoration controls](docs/coding-agents.md). Test these together on multi-file agent workflows.

## P0 — Protect agent workflows and prepare for release

### Privacy benchmark follow-up (B01–B08, in order)

Local baseline at `03f3cf2` against [privaite-bench](https://github.com/crp4222/privaite-bench/tree/4d43921be09fc5870e6ad6276d6411d31ef122bb). The BERT masking profile fully protected 36.52% of direct identifiers (macro average), with 67.02% precision and 37.3% protection in tool arguments. Proposed first and stretch targets are 70% then 90% direct protection, 80% then 90% precision and 80% then 95% tool argument protection. Require zero synthetic credential leaks and 100% valid JSON with preserved structure for forwarded requests.

- [x] **B01 · Detect credentials by context** — Recognize passwords, tokens and secrets by configurable field names in logs, assignments and tool output. Cover all five missed `smtp_secret` occurrences in the full synthetic log and the single occurrence in its excerpt. Check the actual outbound payload and include benign lookalikes.
- [x] **B02 · Deterministic PII detection** — Validate international phone numbers, IPv4, IPv6, payment cards, IBAN and national IDs. Reuse P1.21 for country rules. Test invalid checksums, version strings and unrelated numeric values without NER.
- [x] **B03 · Evaluate specialized PII models** — Compare PrivAiTe MiniLM, NVIDIA GLiNER-PII, GLiNER Multi PII and OpenAI Privacy Filter with generic BERT. Review licenses, tokenizer compatibility and local execution requirements before selecting a model. Report per-category quality, latency and memory.
- [x] **B04 · Support multiple local model architectures** — Configure model paths, tokenizers, ONNX inputs and outputs, label mappings, thresholds and actions per model. Validate compatibility at startup and test overlapping predictions and Unicode offsets.
- [x] **B05 · Integrate privaite-bench into P0.13** — Maintain a pinned local HTTP adapter and reproducible scoring for text, structured inputs and agent secrets. Run synthetic regressions in CI and the full corpus on demand. Separate blocked and unsupported cases from successful masking. Retain aggregate results without raw PII.
- [x] **B06 · Measure multilingual PII coverage** — Extend P1.20 with labeled Polish, English and mixed-language samples. Track missed entities and false positives by language and category, including diacritics and inflected names.
- [x] **B07 · Detect PII using JSON context** — Use configurable field paths and aliases for record IDs, dates of birth and addresses in nested JSON, serialized tool arguments and results. Preserve protocol IDs, types and structure. Test unrelated dates and IDs.
- [x] **B08 · Redact credentials irreversibly by default** — Keep detected credentials out of restoration maps. Test `presented_key`, database URI passwords and SMTP secrets through JSON, SSE and tool calls. Document migration and explicit overrides for existing policies.

### Next benchmark priorities (B09–B14)

- [x] **B09 · Run a specialist PII model** — Use B04 to run a compatible local model selected in B03. Compare it with BERT on the same pinned text and structured inputs. Publish model settings, per-category protection, precision, latency and memory.
- [x] **B10 · JSON field context** — Implemented in B07 (`20e1236`). At `ae9fec1`, all 2,544 structured requests retained their previous leak outcomes across both profiles. Keep targeted field tests alongside the public benchmark.
- [x] **B11 · Expand secret detection** — Review missed SECRET labels (6 of 97 protected at `2455ef1`). Add synthetic fixtures for missed formats and benign lookalikes. Measure category coverage and false positives separately from the SMTP replay.
- [x] **B12 · Irreversible credential redaction** — Implemented in B08 (`ae9fec1`). In three replays per profile, the provider received no original key, SMTP secret or database password, and echo responses restored none.
- [x] **B13 · Recognize postal addresses and dates of birth in prose** — Cover Polish and English free text without JSON field hints. Test multiline addresses, ambiguous date formats and unrelated dates. Report precision and coverage separately for both categories.
- [x] **B14 · Optimize detector performance** — Profile individual detectors and the full proxy on fixed inputs. Repeat cold and warm runs on the same machine, compare p50, p95, p99 and throughput, and check for changes in protection and precision.

### Detection quality and benchmark accuracy (B15–B21)

At `44eaa9d`, MiniLM protected 87.57% of direct identifiers versus 90.57% for the [reference leader](https://github.com/crp4222/privaite-bench/blob/4d43921be09fc5870e6ad6276d6411d31ef122bb/RESULTS.md). Start with B15–B19 and B21. Validate improvements on independent data as well as the pinned benchmark.

- [x] **B15 · Fix address false positives** — Keep “In 2020 the Supreme Court issued a ruling” intact while masking “12 Elm Court, London”. Test other ambiguous street suffixes and measure precision on legal prose and recall on real addresses.
- [x] **B16 · Verify MiniLM parity** — Compare Unicode normalization, token IDs, offsets, window boundaries and ONNX predictions with the reference implementation using identical weights. Identify the first divergence for missed names in MAPA and Finnish Gretel.
- [x] **B17 · Recover complete entities** — Reconcile BIO tags, subwords and overlapping windows for compound names and partially masked entities. Test adjacent people, punctuation and unrelated words to prevent overmasking.
- [x] **B18 · Calibrate confidence by category** — Tune thresholds on an independent validation set. Freeze them before evaluation and report per-category precision, recall and false positives on held-out data.
- [x] **B19 · Add privacy profiles** — Define `balanced`, `strict` and `maximum` policies for direct and indirect identifiers, including DATE, AGE, DEMOGRAPHIC and OTHER. Document override precedence and compare character recall, precision and F2.
- [x] **B20 · Expand record ID detection** — Recognize customer, invoice, patient, case and record numbers in prose and structured inputs. Preserve unrelated numbers and protocol identifiers. Measure improvements over the 71.88% MiniLM baseline.
- [x] **B21 · Validate benchmark span reconstruction** — Compare adapter output with known offsets for irreversible redactions, repeated delimiters, adjacent masks and Unicode. Flag ambiguous mappings and quantify their effect on the [benchmark](docs/benchmark.md).

### Agent workflows and release tasks

- [ ] **P0.7 · License decision** — Review ownership, dependencies and model redistribution terms. Evaluate `AGPL-3.0-only` with an optional commercial license. Record the selected terms in `LICENSE` and `NOTICE` before publication.
- [ ] **P0.8 · Contributions and disclosure** — Write `CONTRIBUTING.md` and `SECURITY.md`. Decide whether commercial relicensing requires a contributor agreement before accepting external patches.

- [ ] **P0.9 · Format-preserving pseudonyms** — Add an opt-in replacement strategy that preserves syntax, separators and relevant length constraints. Test collisions, isolation across projects, stable mappings and exact restoration in JSON, SSE and tool arguments.
- [ ] **P0.10 · Realistic replacements** — Generate consistent fictional names for people and companies, domains, IP addresses and file paths. Use reserved network examples and prevent synthetic values from redirecting tool actions to real targets.
- [ ] **P0.11 · Agent setup** — Automate configuration for Codex, Claude Code and Cursor. Preview changes, preserve unrelated settings, support rollback and distinguish hook coverage from verified proxy routing.
- [ ] **P0.12 · `camoai doctor`** — Check configuration, credentials by presence, listener health and actual client routing using a synthetic local probe. Report bypasses, unsupported clients and actionable fixes without exposing secrets.
- [ ] **P0.13 · Public comparative benchmark** — Extend P0.6 with a reproducible shared corpus and pinned competitors including Shadow, Cover, PrivAiTe and token-proxy. Review [privaite-bench](https://github.com/crp4222/privaite-bench) for comparable cases. Publish precision, recall, leaks, restoration errors, tool-call correctness, throughput, memory and latency percentiles. Separate detector-only and end-to-end runs, cold and warm caches, RE2 and NER.
- [ ] **P0.14 · Local client authentication** — Authenticate applications using the inference proxy independently of management and provider credentials. Scope access by application, support rotation and revocation, and test unauthorized HTTP and WebSocket requests.
- [ ] **P0.15 · Distribution** — Prepare release packages and dependency notices alongside P0.7. Publish signed macOS and Linux binaries for ARM64 and x86_64, checksums, verification instructions and a Homebrew formula. Test clean installation and upgrades.

## P1 — Extend agent protection and compatibility

### Detection and agent benchmarks (B22–B31)

- [x] **B22 · Protect repeated mentions** — Reuse high-confidence entity matches within one request when context supports the match. Test ambiguous names, repeated tool results and isolation across requests. Implemented request-local NER entity memory with `privacy.repeated_mentions`; see [detection quality](docs/detection-quality.md#b22--protect-repeated-mentions).
- [x] **B23 · Combine detector evidence** — Resolve overlaps between regexes, NER, validators and context rules deterministically. Preserve blocking and irreversible redaction decisions. Compare combined results with each detector alone. Implemented `resolve_detections` and `scripts/compare_detector_evidence.py`; see [detection quality](docs/detection-quality.md#b23--combined-detector-evidence).
- [x] **B24 · Recheck uncertain spans** — Run a bounded second pass on low-confidence fragments with surrounding context. Define timeout behavior and measure additional detections, false positives and tail latency. Implemented `ner.recheck` with bounded fragments and deadline behavior; see [detection quality](docs/detection-quality.md#b24--recheck-uncertain-spans).
- [x] **B25 · Improve multilingual coverage** — Extend B06 with inflected names, diacritics, mixed-language inputs and local address and ID formats. Report results by language, starting with Polish and Finnish. Added Finnish HETU/address detection, extended fixtures and `scripts/measure_multilingual_coverage.py`; see [multilingual coverage](docs/multilingual.md).
- [x] **B26 · Protect multimodal requests** — Inspect text parts alongside images and define safe handling of uninspectable media. Test mixed inputs and report unsupported requests, policy blocks and successful masking separately. Added `privacy.media` (`reject`/`strip`) and `scripts/benchmark_multimodal.py`; see [agent benchmarks](docs/agent-benchmarks.md#b26--multimodal-requests).
- [x] **B27 · Compare proxies on identical hardware** — Extend P0.13 with a shared local upstream, fixed payload sizes, concurrency levels and cold and warm caches. Measure throughput, p50/p95/p99 latency, CPU, memory and protection quality together. Added `scripts/compare_proxies.py`; see [agent benchmarks](docs/agent-benchmarks.md#b27--compare-proxies-on-identical-hardware).
- [x] **B28 · Build an independent coding-agent benchmark** — Replay synthetic Codex, Claude Code, Cursor and MCP workflows against a local provider. Check outbound leaks, tool-call validity, streaming restoration and irreversible redaction. Distinguish replay results from verified client runs. Added `scripts/benchmark_agents.py` with replay-only labeling; see [agent benchmarks](docs/agent-benchmarks.md#b28--independent-coding-agent-benchmark).
- [x] **B29 · [Analyze prediction differences](docs/prediction-diff.md)** — Automatically report labeled spans that a competing system fully protects and CamoAI misses or masks partially. Group by corpus, language, entity type and likely cause. Use case IDs and offsets without retaining raw PII.
- [x] **B30 · [Build an independent evaluation corpus](tests/independent/README.md)** — Collect and label multilingual examples outside privaite-bench and the known MiniLM training sources. Document provenance, check for overlap and reserve a held-out set for measuring generalization after tuning.
- [x] **[B31 · Measure exact masking spans](docs/exact-spans.md)** — Add a test-only interface that returns original byte offsets for masks and irreversible redactions. Convert offsets to benchmark character indices and compare them with B21 reconstruction on Unicode, adjacent replacements and repeated delimiters.

### Detection research and evaluation (B32–B39)

- [x] **B32 · Compare MiniLM predictions token by token** — Extend B16 using identical model weights and inputs. Identify the first difference in token IDs, window scores, labels or merged spans against the reference runtime.
- [x] **B33 · Recognize inflected names** — Cover surnames and proper names in Polish and Finnish. Test grammatical cases, diacritics and ambiguous common words.
- [x] **B34 · Detect European addresses in context** — Handle local street order, apartment numbers and postal codes, starting with Finland and Poland. Include legal prose and unrelated numbers as negative controls.
- [x] **B35 · Adapt confidence thresholds to context** — Compare context-sensitive thresholds with B18 on held-out data. Measure recall gains and precision losses by language and category. Implemented `ner.continuation_margin` and `scripts/measure_context_thresholds.py`; see [detection quality](docs/detection-quality.md#b35--context-sensitive-thresholds).
- [x] **B36 · Infer record IDs from repeated document structure** — Use recurring labels, columns and field layouts to recognize identifiers. Preserve unrelated numbers and protocol IDs.
- [ ] **B37 · Catch quality regressions in CI** — Compare versioned baselines by profile and category. Report new leaks and false positives by case ID and document how to review baseline changes.
- [ ] **B38 · Run repeatable cross-proxy performance comparisons** — Use B27 to benchmark pinned competitors on the same host. Publish configurations, repeated measurements, variability and protection quality alongside latency and throughput.
- [ ] **B39 · Train a CamoAI PII model for coding agents** — Build a licensed training set covering source code, logs, infrastructure configuration and tool results. Export a local ONNX model and evaluate against MiniLM on independent B30 data.

### Detection improvements after B36 (B40–B46)

- [x] **[B40 · Expand partial entity boundaries](docs/entity-boundaries.md)** — Extend trusted person and address detections using category-specific context. Cover compound surnames, hyphens, apostrophes, initials and particles. Avoid absorbing unrelated neighbors. Test exact offsets and restoration.
- [x] **[B41 · Normalize detector inputs](docs/unicode-detection.md)** — Add a bounded shared Unicode detection view with NFC/NFKC, unusual separators, zero-width characters, dashes, non-ASCII digits and split identifiers. Preserve original matches, byte offsets and exact restoration. Test expansion and contraction.
- [x] **B42 · Detect financial and government IDs in context** — Combine local labels with country formats, checksums where applicable and negative controls for passport, tax, account and customer identifiers. Preserve unrelated numbers and protocol fields.
- [x] **B43 · Propagate entities within a document** — Extend B22 to protect earlier and later mentions in the same text using high-confidence full names. Avoid ambiguous surnames and weak matches. Preserve policy actions and request isolation.
- [x] **[B44 · Measure detector contributions](docs/detector-ablation.md)** — Run a fixed local benchmark with each detector family disabled in turn, including regex, model, context, repeated mentions, inflection and recheck. Report changes in recall, precision and latency without retaining raw inputs.
- [x] **B45 · Recover European address coverage** — The default profile lost six direct address spans in OpenPII at `1a0d810`. Cover German, Spanish and Italian street and postal formats with independent examples. Retain the B34 legal and numeric controls.
- [x] **B46 · [Measure partial and missed names by language](docs/person-diff.md)** — Extend B29 with a reproducible report for the remaining Gretel Finance and MAPA name gaps. Distinguish prefix, suffix, internal and complete misses, quantify changes against a previous run and add multilingual regression cases without storing corpus text.
- [ ] **B47 · Improve full PERSON recognition across languages** — Measure complete, partial and missed PERSON spans plus false positives on independent positive and negative examples. Tune only on development data and validate separately on held-out Spanish, English, French, Dutch, German, Portuguese, Italian and Polish. Diagnose omissions and improve full-entity recovery while protecting precision; avoid benchmark-specific fitting and global threshold reductions. Report per-language before and after results.
- [x] **[B48 · P0 · Document-level entity evidence aggregation](docs/person-evidence.md)** — Combine weak PERSON scores with confirmed mentions in either direction within one document. Respect conflicting labels, policy actions and request isolation. Measure coverage and false positives on repeated names.

### Agent protection and compatibility tasks

- [ ] **P1.8 · Desktop verification** — Confirm the network path from a managed Claude Desktop test profile to a local mock gateway. The synthetic HTTP probe is ready. Live calls are opt-in only.
- [ ] **P1.13 · Native performance validation** — Run the [manual workflow](.github/workflows/linux-x86_64.yml) on an x64 runner. QEMU results are functional checks only.

- [ ] **P1.14 · Syntax-aware source anonymization** — Extend the [lexical C++ index](docs/privacy.md#source-anonymization) with Tree-sitter parsing and scope-aware rules. Distinguish declarations, references, literals and comments. Define fallback behavior for partial code and parse errors.
- [ ] **P1.15 · Language detection** — Select grammars from paths, extensions, fenced code and content. Handle mixed-language prompts, ambiguous snippets and unsupported files explicitly.
- [ ] **P1.16 · Repository-wide symbol identity** — Extend cross-file matching to aliases, imports, scopes, overloads and shadowed names. Preserve consistent replacements across requests and verify restored multi-file patches by building the result.
- [ ] **P1.17 · Repository policy generation** — Generate a reviewable policy from a local repository, including internal identifiers, paths and infrastructure patterns. Respect exclusions and keep raw secrets out of generated files.
- [ ] **P1.18 · Policy simulation** — Extend [Discovery](docs/discovery.md) beyond individual candidate regexes. Preview complete policy changes on approved local samples before activation, including block, mask, redact and restoration decisions.
- [ ] **P1.19 · Configuration comparison** — Run two configurations on the same reviewed corpus. Report changed decisions, new leaks, false positives, missed detections, restoration differences and latency regressions in human-readable and CI formats.
- [x] **P1.20 · Multilingual NER** — Support and document local multilingual model and tokenizer options. Measure quality per language, including Polish, against the existing English baseline. Include setup, resource usage and model license details.
- [x] **P1.21 · National identifiers** — Add configurable PESEL, NIP, REGON, IBAN and other country-specific detectors with format and checksum validation, synthetic examples and near-miss tests.

## P2 — Broaden coverage and improve operations

- [ ] **P2.2 · Documents and OCR** — Scan PDF, Office documents, binary attachments and images locally with text extraction and OCR. Define rejection behavior for unsupported or unreadable inputs.
- [ ] **P2.5 · Trademark decision** — Define trademark and logo usage in `TRADEMARK.md`. If dual licensing is selected, prepare commercial terms, support options and an SLA.

- [ ] **P2.6 · Browser integrations** — Protect supported browser chat workflows with explicit per-site controls, visible protection status and local routing checks. Document unsupported traffic and attachment limits.
- [ ] **P2.7 · Encrypted pseudonym vault** — Offer opt-in persistence across restarts with encrypted local storage, project isolation, key rotation, expiry and deletion. Keep in-memory storage as the default.
- [ ] **P2.8 · Central policy distribution** — Distribute authenticated, versioned policies to local installations. Validate before atomic activation and support rollback, offline operation and reporting of the active version.
- [ ] **P2.9 · SIEM integration** — Export structured audit and security events with bounded queues, retries and delivery counters. Test that prompts, secrets and reversal maps never appear in exports.
- [ ] **P2.10 · Usage and cost controls** — Track input and output tokens for streamed and buffered responses. Estimate costs from configurable prices and support budgets, alerts and token limits per application or project.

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
