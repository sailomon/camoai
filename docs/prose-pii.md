# Prose dates of birth

[Documentation](README.md) · [Privacy policy](privacy.md) · [Secret coverage](secret-detection.md)

## Dates of birth

This coverage adds deterministic prose recognition without JSON field hints for
free-text numeric dates of birth in Polish, English and mixed-language text.
The pinned synthetic fixture
[`tests/fixtures/prose_pii.json`](../tests/fixtures/prose_pii.json) contains 11
cases: ISO and day/month/year numeric date formats, invalid calendar dates,
future dates, ambiguous formats and version/ID lookalikes.

## Built-in detectors

- `date_of_birth` recognizes numeric ISO and day/month/year date formats
  (including ambiguous `03/04/1985` where either interpretation can be valid),
  without requiring a label. Month names, ordinal suffixes and trailing `r.`
  suffixes are not recognized. Only the date value is masked. Invalid calendar
  dates (for example `31/02/1990`), future dates and version or numeric-ID
  lookalikes (`v1.2.3`, `1234-56-789`) stay untouched; any valid historical
  calendar date is treated as a date of birth.

It supports `disabled`, `builtin_actions` and `allowlist.builtin` like other
built-ins and defaults to reversible `mask` as a PII detector. Because any
historical calendar date matches without a label, `date_of_birth` is disabled
by default; enable it explicitly with `"enabled": ["date_of_birth"]`.

## Measured coverage and precision

Run the separate aggregate-only measurement (also executed by CTest):

```sh
python3 scripts/measure_prose_pii.py --binary build/camoai \
  --output build/prose-pii.json
```

| Category | Positive gold spans | Protected | Coverage | Masked chars | In-gold chars | Precision | Benign false positives | Unrelated leaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Date of birth | 6 | 6 | 100% | 60 | 60 | 100% | 0/5 negative cases | 0 |

Measured on the pinned fixture with `date_of_birth` explicitly enabled:
coverage protects all positive spans including ambiguous date formats, with no
false positives on unrelated dates, versions or numbers.