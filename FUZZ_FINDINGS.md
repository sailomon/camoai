# CamoAI Fuzz Testing Findings

Date: 2026-12-27
Scope: every file under `src/` (121 files), plus `scripts/` (35), `examples/` (9) and `schema/` (1) — 166 tracked files total (repository total: 307 tracked files).
Constraints respected: **no changes to `src/` or existing tests**, harnesses/build/artifacts kept in the scratch directory:
`/private/var/folders/8c/zmsv724517163366ns5p_4lm0000gn/T/opencode` (`$S`).

## Summary

- **1 UB finding in an internal validator**: signed integer overflow in `parse_digits` (`src/masking/validators.cpp:586`), triggered directly by `validate_date_of_birth` (`src/masking/validators_text.cpp:81`) from the harness. **Not demonstrated reachable from production input**: all production callers are length-bounded (the built-in DOB regex allows at most 4 digits per part; the fast scanner caps digit runs at 2/4; other callers check length or slice fixed widths). Treat as validator-hardening UB, not a confirmed product-reachable bug.
- **3 candidate crashes triaged as harness bugs, not product bugs**: `fuzz_management` dangling `string_view` in the harness, `fuzz_structured` checking `value_start` against the wrong buffer, and `fuzz_literal_matcher` aborting on its own 20,000-match test cap (max possible matches at 4096-byte input × 8 patterns is 32,768).
- **0 new crashes/findings** across the remaining libFuzzer campaigns (`masking`, `api` protocol/streaming, `detection`, `core`, `http` transport/routing, `ops/management`, `ner` tokenizer/record-id/structured recovery, `cache`, `discovery`, `observation`, `compression`, validators beyond the known suppressed overflow, config JSON, media parser) after fixing the harness issues.
- Static checks: `dashboard.js` passes `node --check`; all 9 example JSON files validate against `schema/config.schema.json`; all 31 Python scripts pass `py_compile`.

## Build / Sanitizer Setup

- Toolchain: Homebrew LLVM `/opt/homebrew/opt/llvm/bin/clang++`, Ninja, existing `CAMOAI_FUZZING=ON` build.
- Scratch build dir: `$S/fuzz/build`, RelWithDebInfo + ASan + UBSan + libFuzzer, LTO off.
- Third-party sanitizer noise filtered with `-fsanitize-ignorelist=$S/fuzz/ubsan-ignore.txt` (absl/hwy/re2/json headers) and `-DNDEBUG_SANITIZER` (works around ABSL swisstable iterator-generation abort in baseline fuzzers).
- Runtime env for campaigns:
  - `ASAN_OPTIONS=abort_on_error=1:detect_leaks=0`
  - `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:suppressions=$S/fuzz/ubsan-suppress.txt`
  - The suppression file only suppresses the already-reported `parse_digits` overflow so campaigns could continue past that known finding.
- Harness build scripts:
  - `$S/fuzz/harness/build_harness.sh <name>` for core-linked harnesses.
  - `$S/fuzz/harness/build_harness_camoai.sh <name>` for harnesses needing objects from the `camoai` executable (`management`, `http/transport`, `routing`).
  - `fuzz_ner_tokenizer` additionally compiles `src/ner/tokenizer.cpp` and `src/ner/unigram_tokenizer.cpp` with `-DCAMOAI_WITH_ONNX` because the scratch build did not export ONNX NER symbols.

## Findings

### Finding 1 — Signed integer overflow in `parse_digits` (UB)

- **Location**: `src/masking/validators.cpp:586` (`parse_digits`), called from `src/masking/validators_text.cpp:81` (`validate_date_of_birth`) and several other validator paths.
- **Type**: Undefined behavior — signed `int` overflow (`result * 10 + digit` on an unbounded digit run).
- **Sanitizer report**:
  `validators.cpp:586:42: runtime error: signed integer overflow: 333333303 * 10 cannot be represented in type 'int'`
- **Triggering input (harness-level)**: the harness calls `validate_date_of_birth` directly on arbitrary text; an all-digit field that parses beyond `INT_MAX` (e.g. a 10+ digit overflowing component) overflows. **Production reachability is not demonstrated**: the built-in `date_of_birth_expression()` (`src/masking/validators_text.cpp:200-215`) bounds each part to 1/2/4 digits, `fast_scanner_date_of_birth` (`src/masking/scanners/date_of_birth.cpp:16`; digit bounds in `parse_date` lines 103-159) bounds digit runs to 2/4, and the remaining `parse_digits` callers are length-bounded (`validators_text.cpp:49,145,159`, `validators.cpp:949-953`). Two distinct fuzzer artifacts were produced:
  - 33-byte artifact: `$S/fuzz/artifacts/fuzz_validators-crash-b183d99ca1d1771dfbbdf47879d0498a37373c21`
    Bytes: `3333333033000000005/00000005/5433`
  - 204-byte artifact: `$S/fuzz/artifacts/fuzz_validators-crash-c519564ed66d87dc5d1aa4d5068a353eb9ae2d47`
- **Reproduction** (harness source `$S/fuzz/harness/fuzz_validators.cpp`, binary `$S/fuzz/build/fuzz_validators`):
  ```sh
  S=/private/var/folders/8c/zmsv724517163366ns5p_4lm0000gn/T/opencode
  export ASAN_OPTIONS=abort_on_error=1:detect_leaks=0
  export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
  "$S/fuzz/build/fuzz_validators" -runs=1 \
    "$S/fuzz/artifacts/fuzz_validators-crash-b183d99ca1d1771dfbbdf47879d0498a37373c21"
  # exit 77, runtime error at validators.cpp:586 (parse_digits)
  ```
- **Impact**: Signed overflow is UB; the compiler is free to optimize or assume it cannot happen, so code must not rely on wraparound. Under UBSan the process aborts. No production caller was found that passes an unbounded digit field. Not directly memory corruption.
- **Suggested fix direction (not applied per task constraints)**: reject or cap digit-string length before parsing (e.g. parts longer than 4 digits in the date path), or parse with a bounded overflow-checked helper (`std::from_chars` / range check), and add a regression test feeding an overflowing digit run (e.g. a 10+ digit part).

## Triaged Candidates (Not Product Bugs)

1. **`fuzz_management` ASan stack-use-after-scope**
   - Log: `$S/fuzz/logs/run2_fuzz_management.log`.
   - Cause: the harness stored `event.error_code` (`std::string_view`) from a temporary `std::string`; `Management::record` then read the dangling view.
   - Fix: harness now owns the `std::string` for the full call. Re-run: 541,341 + 247,341 runs clean; no product bug.

2. **`fuzz_structured` `BAD CANDIDATE 6 12 14 12`**
   - Log: `$S/fuzz/logs/run2_fuzz_structured.log`, artifact `$S/fuzz/artifacts/fuzz_structured-*`.
   - Cause: harness invariant compared `value_start` (an offset into the original text) with `context.size()` (window length). `focus_start/focus_end` index the context; `value_start` indexes the original text.
   - Fix: harness now checks `value_start <= input.size()`. Re-run: 1,617,115 + 1,152,369 runs clean; no product bug.

3. **`fuzz_literal_matcher` deadly signal at final wave**
   - Artifact: `$S/fuzz/artifacts/fuzz_literal_matcher-crash-ef7abf5a930d7bdcb0c3cfcae765fc5076b81d29` (3,370 bytes: 7 short patterns of 1–5 bytes over ~3,340 bytes of `0xff`).
   - Cause: harness called `std::abort()` at `got.size() > 20000`; this valid input legitimately produces >20,000 overlapping matches (up to 32,768 at the 4096-byte limit). Not a product bug.
   - Fix: raised harness cap to 200,000; artifact now exits 0; 60 s recheck completed 135,404 runs clean.

4. Earlier harness assertion mismatches (`mask_text` default redaction not reversible, `has_digit_run` npos/size expectations) were corrected in harnesses; product code was not modified.

## Campaign Results

### Harnesses and Targets

| Harness | Source files exercised |
|---|---|
| `camo_fuzz_masking` (repo `tests/fuzz_masking.cpp`) | `api/protocol.cpp+hpp`, `api/native.cpp`, `api/mcp.hpp`, `masking/masking.cpp`, `masking/encoded.cpp` |
| `camo_fuzz_stream` (repo `tests/fuzz_stream.cpp`) | `api/protocol.cpp`, `api/streaming.cpp+hpp` (SSE framing / `SseResponse`), `api/native.cpp` |
| `fuzz_mask_text` | `masking/masking.cpp`, `builtin_patterns.cpp`, `pattern_scanners.cpp`, `repeated_mentions.cpp`, `restore.cpp`, `tokens.cpp`, `encoded.cpp`, `guard_index.cpp`, `masking/scanners/*.cpp`, `validators.cpp`, `validators_text.cpp` (built-in pattern validators via `default_patterns()`; bounded spans), `byte_kernels.cpp` |
| `fuzz_validators` | `validators.cpp`, `validators_text.cpp`, `byte_kernels.cpp+hpp`, `masking/internal.hpp`, `bic_wordlist.inc` |
| `fuzz_config_json` | `masking/pattern_config.cpp`, `credentials.cpp`, `json_context.cpp`, `media.cpp`, `masking.hpp` config loading; `detection/source_symbols.hpp` via custom `"source"` rules (`builtin_patterns.cpp:309`, seeded input) |
| `fuzz_media` | `masking/media.cpp+hpp`, `media_binary.cpp`, `media_codec.cpp`, `media_internal.hpp` |
| `fuzz_compression` | `api/compression.cpp+hpp` |
| `fuzz_core_misc` | `core/credential_fingerprint.hpp`, `core/json_filter.hpp`, `core/json_policy.hpp`, `core/pseudonyms.cpp+hpp`, `core/query.hpp` |
| `fuzz_literal_matcher` | `detection/literal_matcher.hpp` (Aho-Corasick differential vs naive `find`) |
| `fuzz_credential_scanner` | `detection/credential_matcher.hpp` |
| `fuzz_cache` | `detection/detection_cache.cpp+hpp` |
| `fuzz_discovery` | `detection/discovery.cpp+hpp` |
| `fuzz_observation` | `detection/observation.cpp+hpp` |
| `fuzz_record_ids` | `ner/record_id_recovery.cpp+hpp` |
| `fuzz_structured` | `ner/structured_recovery.hpp` |
| `fuzz_ner_tokenizer` | `ner/tokenizer.cpp`, `ner/unigram_tokenizer.cpp`, `ner/detail.hpp` (WordPiece/Unigram, normalizer, UTF-8/base64 helpers) |
| `fuzz_app_config` | `app/config_parse.cpp+hpp` |
| `fuzz_routing` | `http/routing.cpp+hpp` |
| `fuzz_http_transport` | `http/transport.cpp+hpp` (`forward_headers`, `build_forward_headers`, `interrupted_stream_frame`) |
| `fuzz_management` | `ops/management.cpp+hpp` |

### Run Logs (scratch)

Long (240 s) campaign logs: `$S/fuzz/logs/long_<harness>.log` and earlier smoke/run logs `$S/fuzz/logs/run*_*.log`.
Final-wave logs (300 s per harness, executed in two batches): `$S/fuzz/logs/final_<harness>.log` and summary `$S/fuzz/logs/final_wave_status.log`.

Initial long-campaign results (before the final wave):

| Harness | Runs (approx.) | Exit | Findings |
|---|---:|---:|---|
| `fuzz_mask_text` | 880,224 | 0 | none |
| `fuzz_validators` | 1,959,752 | 0 (with known-overflow suppression) | Finding 1 only |
| `fuzz_config_json` | 777,086 | 0 | none |
| `fuzz_compression` | 4,312,073 | 0 | none |
| `fuzz_record_ids` | 2,252,933 | 0 | none |
| `fuzz_observation` | 83,029 | 0 | none |
| `fuzz_routing` | 1,130,426 | 0 | none |
| `fuzz_app_config` | 1,337,302 | 0 | none |
| `fuzz_management` | 541,341 | 0 | none (harness fixed) |
| `fuzz_structured` | 1,617,115 | 0 | none (harness fixed) |
| `fuzz_discovery` | 68,140 | 0 | none |
| `fuzz_cache` | 4,008,989 | 0 | none |
| `fuzz_literal_matcher` | 560,380 | 0 | none |
| `fuzz_credential_scanner` | 130,124 | 0 | none |
| `fuzz_core_misc` | 3,151,187 | 0 | none |
| `fuzz_ner_tokenizer` | 696,546 | 0 | none |
| `fuzz_media` | 1,360,513 | 0 | none |
| `fuzz_http_transport` | 35,976 (30 s smoke) | 0 | none |
| `camo_fuzz_masking` | 2,326,786 | 0 | none |
| `camo_fuzz_stream` | 2,288,865 | 0 | none |

Final wave (300 s per harness, 20 harnesses; log `$S/fuzz/logs/final_wave_status.log`): `fuzz_literal_matcher` hit the harness match-cap abort above (triaged and fixed in harness; recheck 135,404 runs clean). Every other harness completed with exit 0 and no new findings. Additional runs: `fuzz_mask_text` 971,863; `fuzz_validators` 2,759,393; `fuzz_config_json` 206,775; `fuzz_compression` 8,016,501; `fuzz_record_ids` 3,890,831; `fuzz_observation` 90,883; `fuzz_routing` 1,571,351; `fuzz_app_config` 2,382,320; `fuzz_management` 992,866; `fuzz_structured` 912,853; `fuzz_discovery` 117,177; `fuzz_cache` 6,833,069; `fuzz_credential_scanner` 233,415; `fuzz_core_misc` 4,824,395; `fuzz_ner_tokenizer` 506,577; `fuzz_media` 861,536; `fuzz_http_transport` 310,381; `camo_fuzz_masking` 2,279,930; `camo_fuzz_stream` 2,299,903.

### Static Checks (dashboard / scripts / examples / schema)

- `node --check src/ops/dashboard/dashboard.js` → exit 0 (Node v26.15.1).
- Manual DOM/XSS audit of `src/ops/dashboard/dashboard.js`: all data-derived text uses `textContent`/DOM `value`/`setAttribute`; the only `innerHTML` assignments are constants from `PROVIDER_ICONS` and `PAGER_ICONS` selected by a fixed matcher. No data-to-`innerHTML` sink found. `index.html` has no inline event handlers or unsafe script interpolation.
- `schema/config.schema.json` parses; all 9 `examples/*.json` parse and validate with `jsonschema 4.26.0`.
- All 31 `scripts/*.py` pass `python3 -m py_compile`; grep for `subprocess` shows list-argument invocations (no `shell=True` in scripts); no `eval`/`exec`/`pickle.load`/`yaml.load` usage found. Scripts were not runtime-fuzzed because they launch proxy/benchmark subprocesses and require external model/agent fixtures.

## Coverage Table (all 121 `src/` files)

Mode legend: **LF** = libFuzzer harness (sanitized), **diff** = differential/property-checked harness, **static** = static review / auxiliary checks only.

| File | Mode | Harness / notes |
|---|---|---|
| `src/api/adapters.cpp` | static | Provider request adaptation; requires live provider plumbing, not isolated |
| `src/api/adapters.hpp` | static | Header/interfaces |
| `src/api/compression.cpp` | LF + diff | `fuzz_compression` (round-trip/invariants, ASan/UBSan) |
| `src/api/compression.hpp` | LF | `fuzz_compression` |
| `src/api/gateway.hpp` | static | Gateway helper templates |
| `src/api/jobs.hpp` | static | Async job orchestration |
| `src/api/mcp.hpp` | LF | `camo_fuzz_masking` (`prepare_mcp`) |
| `src/api/native.cpp` | LF | `camo_fuzz_masking`, `camo_fuzz_stream` (`mask_native`, `restore_native`, `SseResponse` helpers) |
| `src/api/protocol.cpp` | LF | `camo_fuzz_masking`, `camo_fuzz_stream` (`mask_request`, `SseResponse::feed`) |
| `src/api/protocol.hpp` | LF | `camo_fuzz_masking`, `camo_fuzz_stream` (`SseResponse`) |
| `src/api/responses_socket.cpp` | static | WebSocket/Beast handler requires network event loop |
| `src/api/responses_socket.hpp` | static | Header |
| `src/api/streaming.cpp` | LF | `camo_fuzz_stream` (via `SseFramer`/`ByteBudget` used by `SseResponse`) |
| `src/api/streaming.hpp` | LF | `camo_fuzz_stream` |
| `src/app/config.cpp` | static | Env/file orchestration; parse units covered by `fuzz_app_config` |
| `src/app/config.hpp` | LF | Types used by config/routing harnesses |
| `src/app/config_parse.cpp` | LF | `fuzz_app_config` |
| `src/app/config_parse.hpp` | LF | `fuzz_app_config` |
| `src/app/init.hpp` | static | Startup wiring |
| `src/app/main.cpp` | static | CLI entrypoint |
| `src/app/offline.hpp` | static | Offline helper path |
| `src/app/server.cpp` | static | Network server loop (Asio/Beast) |
| `src/app/server.hpp` | static | Header |
| `src/core/async_log.hpp` | static | Async logging helper |
| `src/core/constants.hpp` | static | Constants |
| `src/core/credential_fingerprint.hpp` | LF + diff | `fuzz_core_misc` (determinism checks) |
| `src/core/errors.hpp` | static | Error helpers used by routing/transport harnesses |
| `src/core/json_filter.hpp` | LF | `fuzz_core_misc` |
| `src/core/json_policy.hpp` | LF | `fuzz_core_misc` |
| `src/core/notifications.hpp` | static | Notification helper |
| `src/core/pseudonyms.cpp` | LF + diff | `fuzz_core_misc` |
| `src/core/pseudonyms.hpp` | LF | `fuzz_core_misc` |
| `src/core/query.hpp` | LF | `fuzz_core_misc` |
| `src/detection/credential_matcher.hpp` | LF | `fuzz_credential_scanner` (offset/range invariants + determinism) |
| `src/detection/detection_cache.cpp` | LF | `fuzz_cache` |
| `src/detection/detection_cache.hpp` | LF | `fuzz_cache` |
| `src/detection/discovery.cpp` | LF | `fuzz_discovery` (inline + YAML file scanning) |
| `src/detection/discovery.hpp` | LF | `fuzz_discovery` |
| `src/detection/literal_matcher.hpp` | LF + diff | `fuzz_literal_matcher` (vs naive `std::string_view::find`, dense/sparse; match-cap harness bug fixed) |
| `src/detection/observation.cpp` | LF | `fuzz_observation` |
| `src/detection/observation.hpp` | LF | `fuzz_observation` |
| `src/detection/source_symbols.hpp` | LF | `fuzz_config_json` (custom `"source"` rule path via `extra_patterns`/`load_patterns` → `builtin_patterns.cpp:309`; seeded input) |
| `src/detection/work_sharing.cpp` | static | Worker-pool concurrency |
| `src/detection/work_sharing.hpp` | static | Header |
| `src/http/async_transport.cpp` | static | Asio coroutine upstream transport |
| `src/http/async_transport.hpp` | static | Header |
| `src/http/client.hpp` | static | Connection state |
| `src/http/handler.cpp` | static | Beast request handler/body parsing; needs full HTTP client/server harness |
| `src/http/handler.hpp` | static | Header |
| `src/http/routes.cpp` | static | Management/discovery route handlers need `Client`/Beast request objects |
| `src/http/routes.hpp` | static | Header |
| `src/http/routing.cpp` | LF | `fuzz_routing` |
| `src/http/routing.hpp` | LF | `fuzz_routing` |
| `src/http/transport.cpp` | LF | `fuzz_http_transport` (`forward_headers`, `build_forward_headers`, `interrupted_stream_frame`; network forward requires Client) |
| `src/http/transport.hpp` | LF | `fuzz_http_transport` |
| `src/http/upload_observation.hpp` | static | Upload observation struct/helpers |
| `src/masking/bic_wordlist.inc` | LF | `fuzz_validators` (BIC validation) |
| `src/masking/builtin_patterns.cpp` | LF | `fuzz_mask_text`, `fuzz_config_json` |
| `src/masking/byte_kernels.cpp` | LF | `fuzz_validators`, `fuzz_mask_text` |
| `src/masking/byte_kernels.hpp` | LF | `fuzz_validators` |
| `src/masking/credentials.cpp` | LF | `fuzz_config_json`, `fuzz_mask_text` |
| `src/masking/encoded.cpp` | LF | `fuzz_mask_text`, `camo_fuzz_masking` |
| `src/masking/guard_index.cpp` | LF | `fuzz_mask_text`, `fuzz_config_json` |
| `src/masking/internal.hpp` | LF | `fuzz_validators`, `fuzz_mask_text` |
| `src/masking/json_context.cpp` | LF | `fuzz_config_json`, `fuzz_mask_text` |
| `src/masking/masking.cpp` | LF + diff | `fuzz_mask_text` (mask/restore round-trip, streaming fragment restore), `camo_fuzz_masking`, `camo_fuzz_stream` |
| `src/masking/masking.hpp` | LF | all masking/api harnesses |
| `src/masking/media.cpp` | LF | `fuzz_media`, `fuzz_config_json` |
| `src/masking/media.hpp` | LF | `fuzz_media` |
| `src/masking/media_binary.cpp` | LF | `fuzz_media` (PDF/ZIP magic payloads via data URLs) |
| `src/masking/media_codec.cpp` | LF | `fuzz_media` (base64/percent/UTF-8/media sniffing) |
| `src/masking/media_internal.hpp` | LF | `fuzz_media` |
| `src/masking/media_ocr.cpp` | static | OCR subprocess execution; disabled in harness (`ocr_command` empty) |
| `src/masking/pattern_config.cpp` | LF | `fuzz_config_json` |
| `src/masking/pattern_scanners.cpp` | LF | `fuzz_mask_text` |
| `src/masking/repeated_mentions.cpp` | LF | `fuzz_mask_text` |
| `src/masking/restore.cpp` | LF + diff | `fuzz_mask_text` (full restore vs chunked `restore_fragment`) |
| `src/masking/scanners/bearer.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/date_of_birth.cpp` | LF | `fuzz_mask_text` (digit runs bounded to 2/4; does not reach Finding 1) |
| `src/masking/scanners/email.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/iban.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/ipv4.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/nip.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/payment_card.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/payment_code.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/pesel.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/phone.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/regon.cpp` | LF | `fuzz_mask_text` |
| `src/masking/scanners/ssn.cpp` | LF | `fuzz_mask_text` |
| `src/masking/tokens.cpp` | LF | `fuzz_mask_text` |
| `src/masking/unicode_view.hpp` | LF | `fuzz_mask_text` |
| `src/masking/validators.cpp` | LF | `fuzz_validators` — **Finding 1 (signed overflow)**; `fuzz_mask_text` exercises built-in validators via `default_patterns()` (`builtin_patterns.cpp:97-128`, bounded spans) |
| `src/masking/validators_text.cpp` | LF | `fuzz_validators` — **Finding 1 caller (harness-direct only; production regex bounds parts to 4 digits)**; `fuzz_mask_text` exercises built-in `date_of_birth`, `postal_address` and `record_id` validators |
| `src/ner/bert_detect.cpp` | static | ONNX model inference pipeline; subcomponents (`structured_recovery`, `record_id_recovery`) fuzzed separately |
| `src/ner/bert_detector.cpp` | static | Requires ONNX/CoreML model + runtime |
| `src/ner/bert_detector.hpp` | static | Header |
| `src/ner/bert_evidence.cpp` | static | Model evidence pipeline |
| `src/ner/bert_inference.cpp` | static | ONNX runtime inference |
| `src/ner/bert_recheck.cpp` | static | Model recheck logic |
| `src/ner/bert_text.cpp` | static | Text prep tied to model pipeline |
| `src/ner/coreml_model.hpp` | static | Apple CoreML integration |
| `src/ner/coreml_model.mm` | static | Objective-C++ CoreML model wrapper |
| `src/ner/detail.hpp` | LF | `fuzz_ner_tokenizer` |
| `src/ner/entity_boundaries.hpp` | static | Boundary helpers used in model pipeline |
| `src/ner/model_loader.cpp` | static | Model file loader; no model fixture/fuzzer |
| `src/ner/ner.cpp` | static | `load_ner` / ONNX runtime; tokenizer pieces fuzzed via `fuzz_ner_tokenizer` |
| `src/ner/ner.hpp` | static | Header |
| `src/ner/ner_context.hpp` | static | Context helpers |
| `src/ner/person_evidence.hpp` | static | Evidence helpers |
| `src/ner/record_id_recovery.cpp` | LF | `fuzz_record_ids` |
| `src/ner/record_id_recovery.hpp` | LF | `fuzz_record_ids` |
| `src/ner/structured_recovery.hpp` | LF | `fuzz_structured` |
| `src/ner/tokenizer.cpp` | LF | `fuzz_ner_tokenizer` (WordPiece, normalization, UTF-8/base64 helpers) |
| `src/ner/unigram_tokenizer.cpp` | LF | `fuzz_ner_tokenizer` (Unigram tokenizer, metaspace/added tokens) |
| `src/ner/window_cache.cpp` | static | LRU window cache tied to ONNX detail |
| `src/ops/dashboard/dashboard.css` | static | Styling only |
| `src/ops/dashboard/dashboard.js` | static | `node --check` + manual DOM/XSS sink audit; no runtime DOM fuzzer |
| `src/ops/dashboard/index.html` | static | Manual audit: no inline handlers/unsafe interpolation |
| `src/ops/diagnostics.hpp` | static | Diagnostics formatting/helpers |
| `src/ops/management.cpp` | LF | `fuzz_management` |
| `src/ops/management.hpp` | LF | `fuzz_management` |

## Artifacts and Scratch Layout

- Harness sources: `$S/fuzz/harness/fuzz_*.cpp`
- Built binaries: `$S/fuzz/build/fuzz_*`, `$S/fuzz/build/camo_fuzz_*`
- Crash/repro artifacts: `$S/fuzz/artifacts/`
  - `fuzz_validators-crash-b183d99ca1d1771dfbbdf47879d0498a37373c21` (Finding 1, 33 bytes)
  - `fuzz_validators-crash-c519564ed66d87dc5d1aa4d5068a353eb9ae2d47` (Finding 1, 204 bytes)
  - `fuzz_management-*`, `fuzz_structured-*`, and `fuzz_literal_matcher-crash-ef7abf5a930d7bdcb0c3cfcae765fc5076b81d29` (triaged harness bugs, fixed)
- Logs: `$S/fuzz/logs/`
- Suppression file used to let campaigns continue past Finding 1: `$S/fuzz/ubsan-suppress.txt`

## Limitations

- Network-facing HTTP handlers (`src/http/handler.cpp`, `routes.cpp`, `async_transport.cpp`, `src/app/server.cpp`) were reviewed statically only; they require Boost.Beast/Asio loopback fixtures.
- ONNX/CoreML model inference code was not executed (no model runtime fixtures in scratch); tokenizer/normalizer and deterministic recovery helpers were fuzzed directly.
- OCR binary invocation and media binary decoders were fuzzed only through in-process data payloads; external OCR command execution was not enabled.
- Dashboard JS was syntax-checked and statically audited; no browser/DOM runtime fuzzing was performed.
- Python scripts were syntax-checked and statically scanned, not fuzzed at runtime.

## Second Series (2026-12-27, ~1000s per campaign)

Built from current `main` (`0f1c930`); harnesses/logs/artifacts remain in `$S/fuzz/`.
No changes to `src/` or existing tests.

### Phase A — HTTP/API ingress (all clean, exit=0, no artifacts)

| Harness | Targets | Execs | Cov |
|---|---|---:|---:|
| `fuzz_http_request` | raw Beast request-line/header/body parser | 22,268,351 | 807 |
| `fuzz_http_handler` | `http/handler.cpp`, routes, request dispatch | 1,680,732 | 11,241 |
| `fuzz_http_upstream` | upstream adapter/gateway/transport edge cases | 1,071,925 | 11,418 |
| `fuzz_adapters` | API adapters, SSE/WebSocket framing | 2,193,801 | 20,037 |

### Phase B — NER/model parsing (all clean, exit=0, no artifacts)

| Harness | Targets | Execs | Cov |
|---|---|---:|---:|
| `fuzz_ner_helpers` | model_loader, entity/context/evidence helpers (ONNX paths compiled with stub ORT header) | 7,271,790 | 7,354 |
| `fuzz_bert_text` | BERT text helpers | 25,999,018 | 160 |
| `fuzz_window_cache` | LRU window cache | 11,851,079 | 498 |

### Phase C — Masking/media depth (all clean, exit=0, no artifacts)

| Harness | Execs | Cov | Notes |
|---|---:|---:|---|
| `fuzz_custom_rules` | 7,343 | 14,702 | custom regex/source rule execution |
| `fuzz_ocr` | 56,044 | 465 | fake OCR binary; empty-argv SEGV triaged harness-only (binary invoked with argv[0] normally) |
| `fuzz_media` | 1,286,293 | 15,619 | deeper PDF/ZIP/data-URL payloads |

### Phase D — Concurrency, config, UI, scripts, LSan

- **TSAN `tsan_stress`**: 1000s, 364,855,604 batches, 921,689 expected caught task exceptions, exit=0, no `ThreadSanitizer` warnings (`WorkSharing`, `Jobs`, `DetectionCache`, `Observation`, `AsyncLog`, `Notifications`).
- **TSAN `tsan_log_stress`**: 600s, 58,538,833 submits, exit=0, no races (AsyncLog rotation/failure/churn + concurrent `close()`, Notifications limiter).
- **`fuzz_config_env`**: 33,367 execs, cov 11,530, exit=0, no findings (`config_from_env` env matrix).
- **Dashboard DOM fuzzing** (`fuzz_dashboard.cjs`, headless stub DOM): 500,000 iterations, 0 unsafe `innerHTML`; 53,192 exceptions all from direct helper calls with deliberately malformed args (not render paths); `buildCharts`/`facetList`/`eventDate`/`renderCards` throw on non-iterable/null inputs passed directly, no crash/XSS.
- **Schema/runtime differential** (`fuzz_schema_diff.py`, 500 iterations): 40 both_valid, 441 both_invalid, 13 env_skip (NER runtime absent), 0 runtime_only, 0 crashes; 6 `schema_ok_runtime_reject` mismatches (see below).
- **CLI malformed JSON matrix** (`config validate --config`): 18 cases (empty, truncated, array/scalar/null, NUL, dup keys, NaN, deep nesting, invalid UTF-8, huge string) — all returned exit 2 + `{"error":"Invalid arguments, configuration or input"}`, no crash.
- **`scripts/config_schema.py` CLI matrix**: 10 cases; only `check /nonexistent/camoai` produced a Python Traceback (exit 1) — cosmetic, no crash of valid paths.
- **LSan pass** (25s each, 12 harnesses): 11 clean; `fuzz_http_handler` reported a single 1128-byte leak in CoreFoundation `_CFPrefsSearchListSource`/`NSDictionary` with no project frames — triaged as macOS system prefs init leak. libFuzzer's internal `fuzz::StartRssThread`/`FuzzerDriver` leaks suppressed via `$S/fuzz/lsan-suppress.txt` (`LSAN_OPTIONS=suppressions=...`).

#### Schema vs runtime validation mismatches (not crashes)

`config validate` rejects configs that pass `schema/config.schema.json` (all exit 2, structured error):

| Error | Cause / sample |
|---|---|
| `management: Missing or invalid management key` | schema allows `management.enabled` without `api_key_env`/key |
| `Unknown gateway project scope: demo` | schema does not enumerate valid project scopes |
| `Unknown CAMOAI_CONFIG field: default_provider` | schema allows provider/gateway keys unknown to runtime config loader |
| `Unknown CAMOAI_CONFIG field: messages` | schema allows unknown top-level block keys |
| `Unknown allowlisted custom rule` | schema does not cross-check list of allowed rules |

These are schema-vs-runtime validation gaps, not memory-safety bugs; recorded here for triage.

## Resolution notes (committed)

- **Finding 1 (signed overflow in `parse_digits`)**: fixed with checked digit parsing and `INT_MAX` bounds in `src/masking/validators.cpp`; regression coverage added in `tests/core_masking.cpp`.
- **Finding 2 (schema/runtime mismatches)**: schema `dependentRequired` now requires `providers` for `default_provider`/`fallback_provider`/`responses`/`messages`/`gemini` and requires `default_provider` for configured providers; `collect_issues` and `semantic_errors` now reject unconfigured provider aliases, unknown gateway project/application scopes, and allowlisted custom rules missing from `patterns`. Mismatch 0 (`management.enabled=true` with an unset env var) remains environment-dependent because schema validation cannot know whether the referenced env var is set. Regression tests added in `scripts/config_schema.py`, `tests/config_validation.cmake`, and the schema CLI group tests.
- **Finding 3 (LSan CoreFoundation leak)**: not product-fixable; the 1128-byte stack contains only CoreFoundation/`CFPrefsSearchListSource`/`NSDictionary` system frames and no project frames. Triage notes and suppression examples are in `docs/sanitizers.md`; the local scratch suppression file also suppresses `__CFTSDGetTable` and `_CFPrefsSearchListSource`.
- **Finding 4 (`config_schema.py check /nonexistent/camoai` Traceback)**: now checks binary availability up front and exits 2 with a clear stderr message; `runtime_validate` wraps `OSError` in a clear error, and `check` converts runtime execution failures into the same clean exit 2. Regression tests added in `tests/test_config_schema.py` and registered as `config_schema_cli`.
