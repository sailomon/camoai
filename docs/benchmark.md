# privaite-bench integration

[Documentation](README.md) · [Privacy](privacy.md) · [Model evaluation](model-evaluation.md)

CamoAI keeps a pinned local HTTP adapter for
[privaite-bench](https://github.com/crp4222/privaite-bench) at commit
`4d43921be09fc5870e6ad6276d6411d31ef122bb`. The adapter lives in
[`scripts/camoai_pbench.py`](../scripts/camoai_pbench.py) and drives the real
CamoAI executable in front of an in-process fake provider that records every
forwarded request body. It exposes the `pbench` `System` protocol (`setup`,
`detect`, `payload`, `teardown`) using only the Python standard library.

## Synthetic regressions in CI

`ctest` runs `privaite_bench_synthetic` when Python 3 is available:

```sh
python3 scripts/privaite_bench.py synthetic --binary build/camoai \
  --output build/privaite_bench_synthetic.json
```

The synthetic suite covers plain text, structured requests (system prompt, tool
arguments, tool result) and agent secret log excerpts (`presented_key`,
`smtp_secret`, database URI password). It checks that every successful response
forwards no gold values, keeps tool-call arguments parseable JSON, preserves
request structure and benign controls, and separates:

- HTTP 403 policy blocks, counted as `blocked` (not as successful masking);
- unsupported requests such as unreadable media-only payloads, counted as
  `unsupported` (the adapter maps HTTP 400/415 failures closed with an
  `unsupported` reason);
- successful masking of all other cases.

Only aggregate counts and case identifiers are written to the report; no request
text, prompts, or raw PII is retained.

## Full corpus on demand

Clone privaite-bench at the pinned commit and install the adapter/registry entry:

```sh
git clone https://github.com/crp4222/privaite-bench.git /tmp/privaite-bench
git -C /tmp/privaite-bench checkout 4d43921be09fc5870e6ad6276d6411d31ef122bb
python3 scripts/privaite_bench.py install --pbench-dir /tmp/privaite-bench
```

Build its pinned harness environment (see the benchmark's `README.md`) and run
the local adapter. Set `CAMOAI_BENCH_CONFIG` to a private configuration file to
enable NER or custom actions; `providers`, `default_provider` and
`fallback_provider` are replaced with the local recording provider automatically.

```sh
CAMOAI_BENCH_BINARY="$PWD/build/camoai" \
CAMOAI_BENCH_CONFIG="$PWD/camoai.local.json" \
python3 scripts/privaite_bench.py full --pbench-dir /tmp/privaite-bench -- \
  --suite all
```

Use `--suite text`, `--suite structured`, `--limit N` or `--systems camoai` as
needed by `pbench.run`; `pbench.report` builds aggregate reports from
`results/runs/camoai/`, which contain offsets and booleans only, never corpus
text. The adapter's `payload` method returns `{"blocked": ...}` for policy
refusals and `{"failed_closed": ...}` for unsupported/failed requests so the
benchmark scores those cases separately from successful masking. An unpinned
checkout is refused unless `--allow-unpinned` is passed explicitly for local
experiments.

## Span reconstruction validation

`scripts/camoai_pbench.py` returns detailed alignment metadata through
`_align_masked_spans_detailed` and stores it in `System.last_span_report`.
Tokens are matched with exact CamoAI token shapes so adjacent tokens separated
by alphanumeric text cannot collapse into one token, and the number of valid
literal alignments is counted (capped at two). Ambiguous mappings and fallback
character-diff alignments are flagged for separate benchmark accounting.
`scripts/validate_span_reconstruction.py` checks known offsets for irreversible
`[REDACTED]` spans, repeated delimiters, adjacent masks with and without
punctuation, Unicode strings and a deliberately ambiguous repeated-delimiter
case. On the pinned fixture (6 cases) it reports 0 offset mismatches, 1 expected
ambiguous case, 0 fallback cases and 0 character-coverage delta. See
[detection quality](detection-quality.md) for all detection-quality results.
