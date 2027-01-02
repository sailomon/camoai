# Local NER window benchmark

[Documentation](README.md) · [Model evaluation](model-evaluation.md) · [Specialist model comparison](specialist-model.md)

This note records the ONNX-only comparison of local NER window sizes
(`ner.max_tokens`) for **CamoAI PII MiniLM int8**, so the same sweep does not need
to be repeated. No Core ML/ANE backend was used. Measurements were taken on
2026-12-24 on an Apple M3 Pro (12 logical CPUs, macOS arm64) with CPU-only ONNX
Runtime, threshold `0.5`, built-in detectors disabled and the detection cache
disabled. Quality and end-to-end runs used 4 intra-op threads; core latency was
also measured with 1 and 8 threads.

Model files: `build-assets/camoai/model_int8.onnx`
(`sha256 23e3d512a5552dba75d55d89083477f4cf4a7d76303a9f9623e28b4153571fa9`),
`tokenizer.json` and `config.json` (`max_position_embeddings: 512`). Inputs were
2/8/32 KiB prose assembled from repository documentation and, when available,
pinned `privaite-bench` prose. Only aggregate counts, timings and hashes were
recorded; no corpus or PII text is stored here. The legacy 2 KiB prose hash was
`d352fe85f8302d967eed353e02c75506a6c1a19036b684018a87d11789802133`, 8 KiB
`1f94dcd26c95722442d5c0e06224942cf1e2d4df76edbbf8d040f642dc7c8017`, and 32 KiB
`d08584c17b8d55b9d0c841660592d0e8fbcacb35a2696c8da09d06922b88a8`.

## Window geometry

`overlap` and `stride` are not configuration options; only `max_tokens` in
`8..512` is accepted. The current derived geometry is:

```text
capacity = window - 2
overlap  = min(window / 4, capacity / 2)
stride   = capacity - overlap
```

| `max_tokens` | capacity | overlap | stride | Windows 2 KiB | Windows 8 KiB | Windows 32 KiB |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 254 | 64 | 190 | 4 | 14 | 60 |
| 192 | 190 | 48 | 142 | 5 | 18 | 81 |
| 128 | 126 | 32 | 94 | 7 | 27 | 122 |
| 512 | 510 | 128 | 382 | 2 | 7 | 30 |

Token counts for the measured inputs were 665 (2 KiB), 2,558 (8 KiB) and
11,423 (32 KiB). Window counts follow
`pieces <= capacity ? 1 : 1 + (pieces - capacity + stride - 1) / stride`.

## Quality

### Verified samples and short fixtures

All four window sizes produced identical results on verified samples and on the
short document fixtures. On `multilingual_ner_samples`: precision 1.0000,
recall 0.8846, F1 0.9388 (23 TP, 0 FP, 3 FN; support 29). On
`ner_calibration_heldout`: precision 1.0000, recall 0.9091, F1 0.9524 (30 TP,
0 FP, 3 FN; support 55).

| Short fixture | Gold spans | Protected | Recall | Precision | Ambiguous |
|---|---:|---:|---:|---:|---:|
| `independent_dev` | 16 | 15 | 93.75% | 79.85% | 0 |
| `independent_heldout` | 24 | 24 | 100.00% | 90.66% | 0 |
| `specialist_ner_comparison` | 26 | 18 | 69.23% | 99.75% | 2 |

Smaller windows therefore provide no quality gain on short text.

### Long synthetic documents

Documents were assembled by repeating fixture content to 2/8/32 KiB. They test
cross-window stitching and boundary behavior, not a new public corpus
distribution. Values are `recall (protected/gold) / precision`.

| Fixture | 256 | 192 | 128 | 512 |
|---|---:|---:|---:|---:|
| `independent_long_2k` (37 gold) | 97.30% (36/37) / 86.92% | 97.30% (36/37) / 83.77% | 97.30% (36/37) / 84.04% | 62.16% (23/37) / 88.11% |
| `independent_long_8k` (145 gold) | 97.24% (141/145) / 88.46% | 97.24% (141/145) / 87.94% | 97.24% (141/145) / 85.64% | 57.24% (83/145) / 89.00% |
| `independent_long_32k` (582 gold) | 98.28% (572/582) / 89.11% | 97.77% (569/582) / 88.24% | 99.31% (578/582) / 87.03% | 63.40% (369/582) / 88.87% |
| `specialist_long_2k` (72 gold) | 79.17% (57/72) / 99.65% | 72.22% (52/72) / 99.73% | 75.00% (54/72) / 99.73% | 75.00% (54/72) / 99.49% |
| `specialist_long_8k` (274 gold) | 83.58% (229/274) / 99.73% | 81.02% (222/274) / 99.75% | 81.02% (222/274) / 99.77% | 80.66% (221/274) / 99.48% |
| `specialist_long_32k` (1080 gold) | 83.89% (906/1080) / 99.71% | 81.76% (883/1080) / 99.72% | 78.15% (844/1080) / 99.75% | 81.20% (877/1080) / 99.28% |

`192` had one ambiguous alignment on `specialist_long_2k`; `512` had one on
`specialist_long_2k` and one on `specialist_long_32k`. `256` gives the best
recall on `specialist_long` at every length: on 32 KiB it is +5.74 percentage
points over `128` and +2.13 points over `192`. `128` has a small recall advantage
on `independent_long_32k` (+1.03 points over `256`) but lower precision (-2.08
points). `512` loses substantially on `independent_long` recall and is slower.

## Core latency (sequential cold windows)

The C++ helper `camo_ner_window_bench` tokenizes the input and runs ONNX
inference sequentially over all windows without reusing the detector window
cache. Values are milliseconds. Tokenizer p50 was about 1.6 ms for 2 KiB,
3.5-4.2 ms for 8 KiB and 9.1-11.7 ms for 32 KiB.

### 2 KiB

| Window | Windows | Model p50 t4 | Core p50 t1 | Core p50 t4 | Core p50 t8 | Core p95/p99 t4 |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 4 | 52.1 | 192.7 | 53.7 | 157.7 | 57.5 / 68.6 |
| 192 | 5 | 52.5 | 180.3 | 54.1 | 142.7 | 54.5 / 57.7 |
| 128 | 7 | 51.5 | 169.4 | 53.1 | 142.6 | 54.0 / 55.4 |
| 512 | 2 | 58.8 | - | 60.8 | - | - |

### 8 KiB

| Window | Windows | Model p50 t4 | Core p50 t1 | Core p50 t4 | Core p50 t8 | Core p95/p99 t4 |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 14 | 206.2 | 766.7 | 209.9 | 629.4 | 219.9 / 225.5 |
| 192 | 18 | 207.2 | 709.7 | 211.0 | 539.7 | 215.1 / 220.5 |
| 128 | 27 | 203.8 | 664.4 | 207.5 | 548.1 | 214.7 / 221.9 |
| 512 | 7 | 261.4 | - | 265.8 | - | - |

### 32 KiB

| Window | Windows | Model p50 t4 | Core p50 t1 | Core p50 t4 | Core p50 t8 | Core p95/p99 t4 |
|---:|---:|---:|---:|---:|---:|---:|
| 256 | 60 | 921.4 | 3450.3 | 932.6 | 2579.6 | 940.1 / 940.7 |
| 192 | 81 | 935.6 | 3205.3 | 946.7 | 2440.4 | 977.9 / 1003.3 |
| 128 | 122 | 921.8 | 3002.6 | 932.8 | 2469.2 | 939.7 / 939.8 |
| 512 | 30 | 1197.0 | - | 1205.7 | - | - |

With the recommended 4 threads, core p50 is effectively tied across
128/192/256 (about 54 ms, 210 ms and 935 ms). Eight threads is substantially
slower than four on this machine; one thread favors smaller windows slightly on
32 KiB, and `512` is 13-29% slower than `256` depending on input size. Setup and
model loading take roughly 0.2-0.6 s and are excluded from these core numbers.

## End-to-end masking latency

`camoai benchmark --file ...` measures full mask/inspect/restore through the real
detector with 100 iterations per input and `intra_op_threads=4` (100 repetitions,
warm process). These values are useful for repeated-input proxy behavior, not as
a cold-model comparison: repeated text hits the detector's `WindowCache` for
aligned windows, while unaligned windows recompute ONNX. The real detector also
parallelizes windows with `WorkSharing`.

| Size | Window | p50 ms | p95 ms | p99 ms | Throughput/s |
|---:|---:|---:|---:|---:|---:|
| 2 KiB | 256 | 32.575 | 33.088 | 35.155 | 30.622 |
| 2 KiB | 192 | 13.383 | 13.445 | 14.690 | 74.575 |
| 2 KiB | 128 | 18.260 | 19.091 | 20.203 | 54.491 |
| 8 KiB | 256 | 56.386 | 57.815 | 58.877 | 17.666 |
| 8 KiB | 192 | 74.433 | 76.197 | 80.012 | 13.379 |
| 8 KiB | 128 | 89.732 | 94.846 | 118.174 | 10.988 |
| 32 KiB | 256 | 340.327 | 349.060 | 353.992 | 2.927 |
| 32 KiB | 192 | 450.051 | 459.087 | 486.096 | 2.214 |
| 32 KiB | 128 | 489.899 | 500.361 | 512.035 | 2.035 |

Warm end-to-end ordering depends on window boundary alignment and cache hits
(for example, 192 is fastest on 2 KiB, while 256 is fastest on 8/32 KiB). Earlier
short runs showed transient CPU contention; the table above is the clean
100-iteration rerun.

## Decision

- Keep the default `max_tokens: 256` and `intra_op_threads: 4` for CamoAI PII MiniLM.
  Short-text quality is identical across 128/192/256, while 256 has the best
  long-document `specialist_long` recall and tie-level cold core latency at 4
  threads.
- Do not switch to `512`: it is allowed by the schema and model position limit,
  but it is slower and has much lower `independent_long` recall.
- Keep overlap/stride as derived internals unless a future tuning need justifies
  exposing and testing them explicitly.
- `privaite-bench` public corpora were not available locally for this sweep, so
  the long-document quality table is synthetic fixture concatenation. If public
  corpus quality must be re-scored, run the pinned benchmark separately; do not
  treat these numbers as a replacement for it.

## Reproduce

Build the helper (`--target camo_ner_window_bench`) and run:

```sh
python3 scripts/benchmark_ner_windows.py \
  --binary build/camoai --helper build/camo_ner_window_bench \
  --model-dir build-assets/camoai \
  --sizes 2048,8192,32768 \
  --e2e-iterations-2k 100 --e2e-iterations-8k 100 --e2e-iterations-32k 100 \
  --output build/ner-window-benchmark.json
```

Add `--privaite-bench-dir /path/to/privaite-bench` when the pinned prose sources
are available. Use `--skip-quality` or `--skip-latency` to run only one part,
and `--windows 512 --skip-latency` to reproduce the 512 quality check. The
report contains only aggregate metrics, timings and hashes.
