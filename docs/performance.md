# Detector performance profile

[Documentation](README.md) · [Privacy policy](privacy.md) · [Specialist model comparison](specialist-model.md)

This profile covers every built-in detector and the full local HTTP proxy on the fixed
synthetic input [`tests/fixtures/performance_input.txt`](../tests/fixtures/performance_input.txt)
(1,460 UTF-8 bytes containing every supported PII/credential/date/address
category). Measurements were taken on the same Apple MacBook M3 Pro, CPU only,
with the detection cache disabled, 3 warm repetitions of 300 iterations per
detector, 3 warm repetitions of 100 keep-alive HTTP requests for the full proxy,
and 2 cold process runs. The baseline is commit `52a91ca` before the performance
optimizations.

## Reproduce

```sh
python3 scripts/profile_detection.py --binary build/camoai \
  --input tests/fixtures/performance_input.txt \
  --iterations 300 --repeats 3 --cold-runs 2 --requests 100 \
  --output build/performance.json
```

`camoai benchmark` now accepts `--file PATH` for a fixed input, and reports
`total_us` and `throughput_per_s` alongside p50/p95/p99 microseconds.
`scripts/profile_detection.py` also runs the real proxy in front of the local
recording provider and reports cold startup/first-request and warm HTTP
percentiles. An aggregate-only JSON report is written; no input text is copied
into the report.

## Optimizations

- Default credential and JSON-context policies are now shared immutable
  instances instead of being rebuilt with their full field sets for every
  `Masking` request context. This removes per-request allocations and map/set
  construction shared by every detector.
- The IPv6 candidate regex now requires a colon and a hex/literal boundary
  before validation, avoiding broad scans of ordinary hex-like words while
  keeping the same `inet_pton` acceptance rules.
- The benchmark CLI accepts fixed files and reports throughput; the profiling
  script measures individual detectors, cold process starts and warm keep-alive
  proxy traffic on the same machine.

## Individual detectors (warm, cache disabled)

| Detector | Baseline p50 (µs) | Optimized p50 (µs) | p95 (µs) | p99 (µs) | Throughput (req/s) |
|---|---:|---:|---:|---:|---:|
| `private_key` | 5.8 | 0.3 | 0.3 | 0.6 | 3,201,537 |
| `email` | 10.5 | 4.9 | 6.3 | 7.0 | 194,049 |
| `openai` | 8.4 | 3.0 | 3.7 | 4.0 | 322,955 |
| `aws` | 8.4 | 3.0 | 3.0 | 3.8 | 336,795 |
| `github` | 8.4 | 3.0 | 3.0 | 3.2 | 338,251 |
| `gitlab` | 8.4 | 3.0 | 3.8 | 4.0 | 318,979 |
| `azure` | 8.4 | 3.0 | 3.8 | 3.9 | 327,986 |
| `google` | 8.6 | 3.1 | 4.0 | 4.1 | 306,915 |
| `stripe` | 8.4 | 3.0 | 3.8 | 4.0 | 330,622 |
| `connection_string` | 8.7 | 3.3 | 3.4 | 4.1 | 302,573 |
| `api_key` | 8.8 | 3.4 | 3.5 | 4.5 | 289,937 |
| `cookie_header` | 9.0 | 3.6 | 4.6 | 4.9 | 262,143 |
| `github_pat` | 8.7 | 2.9 | 3.7 | 3.8 | 335,213 |
| `slack` | 8.4 | 2.9 | 3.0 | 3.8 | 338,599 |
| `jwt` | 8.4 | 3.0 | 3.1 | 3.7 | 317,349 |
| `phone` | 9.7 | 4.1 | 5.2 | 6.8 | 236,959 |
| `ipv4` | 9.4 | 3.8 | 4.8 | 5.1 | 255,328 |
| `ipv6` | 14.5 | 3.8 | 4.9 | 5.1 | 251,280 |
| `payment_card` | 9.2 | 3.8 | 4.9 | 5.2 | 250,676 |
| `iban` | 9.4 | 4.0 | 4.2 | 5.2 | 249,837 |
| `pesel` | 9.2 | 3.8 | 4.8 | 5.0 | 257,015 |
| `nip` | 9.5 | 3.9 | 4.9 | 5.2 | 249,818 |
| `regon` | 9.2 | 3.7 | 4.2 | 4.9 | 263,378 |
| `ssn` | 8.5 | 3.0 | 3.8 | 5.2 | 316,848 |
| `bearer` | 8.8 | 3.4 | 4.4 | 5.7 | 275,313 |
| `prose_secret` | 9.0 | 3.5 | 4.2 | 5.5 | 279,200 |
| `payment_code` | 9.2 | 3.9 | 4.9 | 5.2 | 250,547 |
| `postal_address` | 11.0 | 5.5 | 7.0 | 8.0 | 177,400 |
| `date_of_birth` | 14.1 | 8.5 | 10.3 | 10.8 | 115,721 |
| `credential` | 20.9 | 15.4 | 17.8 | 20.0 | 63,691 |

The table records the original 30-detector baseline; `finnish_id`
and `record_id` were added to the built-ins afterwards and are measured
by the same profiling command when included (the script's `BUILTINS` list
covers all 32 detectors).

The remaining slowest detectors are dominated by their intentionally broad
context/phrase alternatives (`credential` credential-field expressions,
`date_of_birth`, `postal_address`); still, all per-detector p50s are below 16 µs
on the fixed 1.46 KB input. Cold process p50 (including process start and config
load) ranged roughly 13–21 ms for individual detector profiles.

## Detection cache (warm, cache enabled)

With the default detection cache enabled and the same repeated fixed input, all
32 built-in detectors had a p50 of 2.0 µs or less on the Apple MacBook M3 Pro.
The slowest cache-hit p50 values were `postal_address` (2.000 µs), `email`
(1.833 µs), `date_of_birth` (1.750 µs), `phone` (1.542 µs), `nip` (1.417 µs),
`ipv4` (1.375 µs), `payment_card` (1.375 µs) and `iban` (1.375 µs); the rest
were 1.334 µs or faster. The cache only stores matched spans for repeated
identical fragments within one process, not prompt text or pseudonyms.

## Full HTTP proxy (cache disabled, keep-alive warm runs)

| Metric | Baseline (`52a91ca`) | Optimized |
|---|---:|---:|
| Cold startup p50 | 64.1 ms | 62.7 ms |
| Cold first request p50 | 5.0 ms | 4.8 ms |
| Warm p50 | 0.440 ms | 0.426 ms |
| Warm p95 | 0.589 ms | 0.648 ms |
| Warm p99 | 0.733 ms | 0.731 ms |
| Warm throughput | 2,277 req/s | 2,366 req/s |

The full proxy measurement includes HTTP parsing, JSON request/response
handling, the local recording provider and the complete default detector set, so
its small end-to-end delta reflects the much larger per-detector gains being a
subset of request time.

## Protection and precision check

The optimization changes only storage/regex prefiltering, not detector policy or
validation:
- `secret_formats_synthetic`: 21/21 positive formats protected, 0/8 benign
  false positives.
- `prose_pii_synthetic` (23-case fixture): date of birth 6/6 protected
  (100% precision), postal address 7/7 protected (100% precision), 0 false
  positives and 0 unrelated leaks.
- Full CTest suite (including `core`, `detection`, `properties`, `integration`,
  `ner`, benchmark and Python regression tests) passes after the optimization.
