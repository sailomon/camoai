# Detector contributions

Use the [local MiniLM setup](specialist-model.md) with tests and ONNX Runtime enabled. From the project root run

```sh
cmake --build build --target camo_exact_spans
python3 tests/test_ablation.py
python3 scripts/benchmark_ablation.py --repeats 10
```

The script starts a fresh test process per variant using the [example profile](../examples/camoai.ner.example.json), with cache disabled, repeated mentions enabled and recheck margin 0.3. It streams 13 fixed synthetic requests through pipes. Fragments in one request share masking state. The [fixtures](../scripts/benchmark_ablation.py) include English, Polish and Finnish names, filenames, credentials, IDs and negative controls. The report contains aggregates only. Only configuration goes to temporary disk.

Each bracketed character in the fixtures counts toward recall, including spaces within full names. Precision counts the fraction of all masked or redacted characters inside these labels. Both use pooled Unicode code points converted from exact byte spans. One warm-up pass precedes ten measured passes. Timing spans the write through the final reply for each request, including pipe and JSON overhead. Startup, scoring and HTTP are excluded. The script checks per-fragment counts across passes.

## Local run

These results were measured on the earlier `privaite-pii-minilm` `model_int8.onnx` checkpoint (SHA-256 `35cb6a950f5b278e7e1b351a7a8b2c5abd568748b85cfdf86765bff4b5a81fe8`), not on the current CamoAI PII model pinned in [`scripts/camoai_assets.json`](../scripts/camoai_assets.json) (SHA-256 `23e3d512a5552dba75d55d89083477f4cf4a7d76303a9f9623e28b4153571fa9`). The example profile above now points to the current checkpoint, so the table has not been re-measured against it.

Release build on macOS arm64, ONNX Runtime 1.22.0, four inference threads. Deltas are disabled minus all, in percentage points and milliseconds. JSON also includes mean latency.

| Disabled | Precision | Recall | Median ms | Δ precision | Δ recall | Δ median ms |
|---|---:|---:|---:|---:|---:|---:|
| None | 89.52% | 97.41% | 1.146 | — | — | — |
| Regex | 93.53% | 97.41% | 1.139 | +4.01 | 0 | −0.007 |
| Model | 87.67% | 33.16% | 0.017 | −1.85 | −64.25 | −1.129 |
| Repeated mentions | 88.48% | 87.56% | 1.138 | −1.04 | −9.84 | −0.008 |
| Inflection | 88.94% | 91.71% | 1.157 | −0.58 | −5.70 | +0.011 |
| Recheck | 89.52% | 97.41% | 1.021 | 0 | 0 | −0.125 |

## Scope and dependencies

- Regex removes the built-in regex pattern bank, including associated validators and fast scanners. These are plain text probes. JSON path rules and thresholds are outside this comparison.
- Model removes `ner` from the generated config. This also removes the seeds for request memory and all recheck opportunities. Recheck alone sets `recheck.enabled` to false.
- Repeated mentions turns off `privacy.repeated_mentions`, including dependent inflection matching. Inflection alone skips `visit_inflections` in the test build, keeping literal matching active.

MiniLM recovered the labeled characters lost by removing the built-in regex rules here. Recheck added latency with unchanged aggregate quality. The probes were chosen to exercise specific rules, including inflected filenames. Overlap makes deltas non-additive. Small timing differences may be noise. Use a held-out evaluation before changing defaults.
