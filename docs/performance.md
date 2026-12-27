# Detector performance profile

[Documentation](README.md) · [Privacy policy](privacy.md) · [Specialist model comparison](specialist-model.md)

This profile covers every built-in detector (44 categories; optional NER models are separate and not included) and the full local HTTP proxy on
the fixed synthetic input [`tests/fixtures/performance_input.txt`](../tests/fixtures/performance_input.txt)
(1,924 UTF-8 bytes containing every supported PII/credential/date/address category,
including MAC address, BIC/SWIFT, VIN, IMEI, ICCID, filesystem paths and crypto wallets).
Measurements were taken on the same Apple MacBook M3 Pro, CPU only,
with the detection cache disabled, 3 warm repetitions of 300 iterations per
detector, 3 warm repetitions of 100 keep-alive HTTP requests for the full proxy,
and 2 cold process runs. The earlier 30-detector, 1,460-byte baseline is
historical; the numbers below were recorded on the current tree with the expanded
fixture.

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

| Detector | p50 (µs) | p95 (µs) | p99 (µs) | Throughput (req/s) |
|---|---:|---:|---:|---:|
| `private_key` | 76.250 | 84.250 | 89.833 | 13,032 |
| `email` | 79.375 | 88.458 | 93.292 | 12,408 |
| `openai` | 77.458 | 85.958 | 90.750 | 12,670 |
| `aws` | 75.667 | 83.917 | 87.792 | 13,063 |
| `github` | 83.208 | 92.833 | 100.792 | 11,910 |
| `gitlab` | 77.542 | 86.250 | 92.083 | 12,741 |
| `azure` | 77.750 | 87.792 | 92.458 | 12,519 |
| `google` | 83.250 | 93.750 | 99.750 | 11,695 |
| `stripe` | 81.500 | 94.000 | 108.042 | 12,054 |
| `connection_string` | 87.583 | 98.042 | 109.125 | 11,164 |
| `api_key` | 87.625 | 94.500 | 99.000 | 11,367 |
| `cookie_header` | 87.167 | 95.166 | 103.375 | 11,356 |
| `github_pat` | 76.667 | 79.542 | 86.959 | 12,949 |
| `slack` | 76.334 | 81.000 | 89.041 | 12,999 |
| `jwt` | 80.000 | 90.459 | 98.875 | 12,263 |
| `phone` | 74.625 | 83.417 | 95.625 | 13,150 |
| `ipv4` | 76.916 | 84.417 | 91.958 | 12,815 |
| `ipv6` | 81.250 | 89.083 | 96.041 | 12,106 |
| `mac_address` | 86.917 | 94.542 | 102.125 | 11,350 |
| `payment_card` | 78.792 | 88.375 | 98.417 | 12,408 |
| `iban` | 79.417 | 88.000 | 93.917 | 12,373 |
| `bic_swift` | 87.708 | 97.000 | 110.958 | 11,214 |
| `vin` | 81.333 | 92.500 | 95.000 | 11,976 |
| `imei` | 80.709 | 88.750 | 94.834 | 12,216 |
| `iccid` | 82.041 | 92.458 | 99.125 | 12,017 |
| `passport` | 76.458 | 85.541 | 93.958 | 12,774 |
| `tax_id` | 76.250 | 83.833 | 92.833 | 12,884 |
| `account_number` | 77.333 | 86.667 | 91.875 | 12,669 |
| `ein` | 76.500 | 87.667 | 89.709 | 12,671 |
| `customer_id` | 76.792 | 87.375 | 92.750 | 12,724 |
| `pesel` | 75.334 | 84.500 | 91.375 | 13,040 |
| `nip` | 74.708 | 83.625 | 87.625 | 13,151 |
| `regon` | 75.208 | 86.375 | 94.042 | 13,106 |
| `ssn` | 76.750 | 84.458 | 89.583 | 13,008 |
| `finnish_id` | 77.667 | 87.500 | 91.958 | 12,628 |
| `bearer` | 78.458 | 89.792 | 94.334 | 12,505 |
| `prose_secret` | 84.416 | 95.208 | 99.625 | 11,544 |
| `payment_code` | 84.250 | 93.458 | 99.916 | 11,687 |
| `postal_address` | 88.833 | 98.916 | 104.667 | 11,081 |
| `date_of_birth` | 83.625 | 93.625 | 97.458 | 11,736 |
| `record_id` | 102.542 | 115.542 | 121.625 | 9,642 |
| `credential` | 80.500 | 90.208 | 94.792 | 12,193 |
| `filesystem_path` | 113.750 | 124.209 | 129.000 | 8,757 |
| `crypto_wallet` | 90.583 | 103.416 | 110.458 | 10,795 |

All 44 built-in detectors are in the profiler's `BUILTINS` list. Each measurement
constructs a fresh `Masking` context per iteration for a fixed 1.92 KB input,
so the p50 floor is dominated by shared per-request setup rather than the
individual scanner. The slowest detectors are `filesystem_path`, `record_id`,
`crypto_wallet` and `postal_address`, whose broader pattern/prefilter work
scans the full input; all per-detector p50s are below 115 µs.

Cold process p50 (including process start and config load) ranged from 46.0 ms
to 67.0 ms across detectors (median 51.4 ms).

## Detection cache (warm, cache enabled)

With the default detection cache enabled and the same repeated fixed input, all
44 built-in detectors had a p50 of 2.4 µs or less on the Apple MacBook M3 Pro.
The slowest cache-hit p50 values were `postal_address` (2.333 µs),
`crypto_wallet` (2.333 µs), `email` (2.125 µs), `date_of_birth` (2.042 µs),
`payment_card` (1.875 µs), `phone` (1.834 µs), `regon` (1.750 µs),
`filesystem_path` (1.750 µs) and `bic_swift` (1.708 µs); the rest were
1.708 µs or faster. The cache only stores matched spans for repeated identical
fragments within one process, not prompt text or pseudonyms.

## Full HTTP proxy (cache disabled, keep-alive warm runs)

| Metric | Current measurement |
|---|---:|
| Cold startup p50 | 71.6 ms |
| Cold first request p50 | 15.5 ms |
| Warm p50 | 1.015 ms |
| Warm p95 | 1.396 ms |
| Warm p99 | 1.664 ms |
| Warm throughput | 951 req/s |

The full proxy measurement includes HTTP parsing, JSON request/response
handling, the local recording provider and the complete default detector set, so
its end-to-end time reflects the full request path rather than a single detector.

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
