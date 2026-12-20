# Exact masking spans

## Score actual proxy decisions in privaite-bench

```sh
cmake --build build --target camo_exact_proxy
ctest --test-dir build -R exact_proxy_spans --output-on-failure
export CAMOAI_BENCH_EXACT_PROXY="$PWD/build/camo_exact_proxy"
export CAMOAI_BENCH_CONFIG=/absolute/path/to/profile.json
PYTHONPATH=scripts python3 - <<'PY'
from camoai_pbench import System
system = System()
try:
    print(system.detect('Rue Bleue, Apt 5, Paris', 'fr'))
finally:
    system.teardown()
PY
```

Set these variables before starting the benchmark worker. Reinstall the adapter if using a copied version. `CAMOAI_BENCH_EXACT_PROXY` selects the instrumented executable even when a regular binary was specified. The HTTP proxy itself records decisions, so the benchmark uses one detector and one profile. Explicit `System(config=...)` takes precedence. Otherwise exact mode accepts either `CAMOAI_BENCH_CONFIG` or `CAMOAI_CONFIG` and rejects conflicting paths. Use absolute model paths in JSON profiles because the adapter writes a temporary configuration with mock provider settings.

Use one request at a time per adapter. `detect` requires one masking pass and checks the lengths, unchanged gaps, replacement types and suffix against the forwarded message. Missing or inconsistent records and multiple passes raise errors. The test binary writes only byte lengths, offsets and redaction flags to a private temporary file. `payload` still returns forwarded messages. `info()['span_source']` identifies exact (`proxy`) or default (`reconstructed`) scoring. Unset `CAMOAI_BENCH_EXACT_PROXY` for normal runs and latency measurements.

## Compare plain-text decisions with benchmark reconstruction

Build the test helper with `BUILD_TESTING=ON`. Use an ONNX-enabled build for NER profiles.

```sh
cmake --build build --target camo_exact_spans
ctest --test-dir build -R exact_spans --output-on-failure
CAMOAI_CONFIG=profile.json python3 scripts/exact_spans.py build/camo_exact_spans < strings.jsonl
```

Supply one JSON string per line, including JSON escapes for embedded line breaks. Each string starts a fresh plain-text masking request. The helper loads the configured detection policy once, or uses default patterns when `CAMOAI_CONFIG` is unset. Provider routing and JSON field policies are outside this measurement. A blocked request or invalid configuration terminates the run.

Run `build/camo_exact_spans` directly on the same input for zero-based, half-open UTF-8 byte ranges `[start, end, action]`. Actions are `mask` and `redact`. The test build captures resolved decisions after successful substitution. Neither executable output nor comparison reports include input strings or mapping values.

The Python command emits one JSON object per line. `spans` contains the exact triples in Unicode code points. For benchmark reconstruction it substitutes canonical mask tokens and `[REDACTED]` at those boundaries and reports `reconstructed` ranges, `ambiguous`, `fallback` and `character_delta` (the number of characters covered by only one method). Use `spans` for scoring. Adjacent decisions can merge during reconstruction with zero coverage change. In the repeated delimiter regression, benchmark reconstruction selects an earlier separator and changes coverage by six characters.
