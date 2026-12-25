# Detector performance profile

[Documentation](README.md) · [Privacy policy](privacy.md) · [Specialist model comparison](specialist-model.md)

This profile covers every built-in detector (44 categories) and the full local HTTP proxy on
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
| `private_key` | 77.125 | 79.625 | 87.458 | 12,927 |
| `email` | 77.125 | 84.417 | 90.500 | 12,774 |
| `openai` | 77.583 | 82.666 | 85.500 | 12,702 |
| `aws` | 75.917 | 85.959 | 95.666 | 12,852 |
| `github` | 82.417 | 89.083 | 96.042 | 11,973 |
| `gitlab` | 75.875 | 85.916 | 90.083 | 12,953 |
| `azure` | 78.500 | 86.209 | 101.708 | 12,612 |
| `google` | 83.917 | 87.042 | 91.875 | 11,851 |
| `stripe` | 76.417 | 79.542 | 82.334 | 13,019 |
| `connection_string` | 84.791 | 91.875 | 106.875 | 11,598 |
| `api_key` | 84.833 | 87.708 | 89.167 | 11,746 |
| `cookie_header` | 84.125 | 87.292 | 88.542 | 11,831 |
| `github_pat` | 75.333 | 83.666 | 85.000 | 13,138 |
| `slack` | 74.875 | 78.875 | 87.625 | 13,183 |
| `jwt` | 77.209 | 80.250 | 82.083 | 12,890 |
| `phone` | 75.666 | 78.583 | 80.000 | 13,177 |
| `ipv4` | 75.875 | 79.000 | 87.833 | 13,040 |
| `ipv6` | 79.583 | 82.875 | 84.292 | 12,528 |
| `mac_address` | 81.834 | 110.083 | 115.083 | 11,838 |
| `payment_card` | 78.042 | 82.083 | 90.791 | 12,646 |
| `iban` | 78.041 | 80.959 | 83.416 | 12,768 |
| `bic_swift` | 84.291 | 87.709 | 90.084 | 11,776 |
| `vin` | 80.584 | 86.542 | 94.708 | 12,168 |
| `imei` | 79.208 | 82.916 | 89.667 | 12,505 |
| `iccid` | 79.833 | 83.084 | 85.542 | 12,429 |
| `passport` | 76.458 | 79.125 | 80.459 | 13,004 |
| `tax_id` | 75.000 | 77.584 | 79.375 | 13,287 |
| `account_number` | 75.833 | 83.084 | 88.291 | 13,054 |
| `ein` | 76.583 | 79.125 | 83.625 | 13,022 |
| `customer_id` | 73.709 | 76.750 | 78.667 | 13,484 |
| `pesel` | 75.250 | 79.417 | 86.167 | 13,046 |
| `nip` | 76.542 | 80.333 | 85.083 | 12,924 |
| `regon` | 74.292 | 76.875 | 78.625 | 13,392 |
| `ssn` | 75.458 | 78.500 | 83.209 | 13,177 |
| `finnish_id` | 76.584 | 79.583 | 81.167 | 12,999 |
| `bearer` | 78.375 | 81.459 | 84.375 | 12,685 |
| `prose_secret` | 84.417 | 87.916 | 89.334 | 11,796 |
| `payment_code` | 84.083 | 113.583 | 141.208 | 10,799 |
| `postal_address` | 86.125 | 89.584 | 92.291 | 11,555 |
| `date_of_birth` | 82.000 | 85.750 | 91.625 | 12,124 |
| `record_id` | 101.125 | 113.375 | 120.875 | 9,683 |
| `credential` | 80.375 | 85.667 | 94.208 | 12,289 |
| `filesystem_path` | 107.417 | 111.250 | 116.334 | 9,264 |
| `crypto_wallet` | 87.917 | 91.875 | 99.792 | 11,246 |

All 44 built-in detectors are in the profiler's `BUILTINS` list. Each measurement
constructs a fresh `Masking` context per iteration for a fixed 1.92 KB input,
so the p50 floor is dominated by shared per-request setup rather than the
individual scanner. The slowest detectors are `filesystem_path`, `record_id`,
`crypto_wallet` and `postal_address`, whose broader pattern/prefilter work
scans the full input; all per-detector p50s are below 110 µs.

Cold process p50 (including process start and config load) ranged from 43.8 ms
to 67.3 ms across detectors (median 49.9 ms).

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
| Cold startup p50 | 101.2 ms |
| Cold first request p50 | 15.2 ms |
| Warm p50 | 0.923 ms |
| Warm p95 | 1.017 ms |
| Warm p99 | 2.266 ms |
| Warm throughput | 1,089 req/s |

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
