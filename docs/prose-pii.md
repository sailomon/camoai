# Prose postal addresses and dates of birth

[Documentation](README.md) · [Privacy policy](privacy.md) · [Secret coverage](secret-detection.md)

## Postal addresses and dates of birth

This coverage adds deterministic prose recognition without JSON field hints for free-text
postal addresses and numeric dates of birth in Polish, English and mixed-language text.
The pinned synthetic fixture
[`tests/fixtures/prose_pii.json`](../tests/fixtures/prose_pii.json) contains 23
cases: single-line and multiline English/Polish postal addresses, ISO and
day/month/year numeric date formats, invalid calendar dates, legal-prose controls
(`2020 the Supreme Court`), ambiguous street suffixes and version/ID lookalikes.

## European address examples

`postal_address` masks `ul. Zielona 12 m. 4, 00-001 Warszawa` and
`Żurawia 15/7, 00-515 Warszawa` as complete addresses, as well as European
addresses such as `Musterstraße 123, 12345 Berlin` and
`Via Roma 123, 00100 Roma`. A line break can replace the comma before the
postal code. The optional country prefixes are `PL-`, `DE-`, `ES-` and
`IT-`.

These rules expect a capitalized locality and a postal code. Unusual street
names and lowercase addresses may be missed. The detector checks the format
only and does not verify that a postal code belongs to a locality.

## Built-in detectors

- `postal_address` recognizes English street addresses with designators
  (`Street`, `Avenue`, `Road`, `Boulevard`, `Lane`, `Drive`, `Court`, `Way`,
  `Place`, `Square`, `Terrace`, `Crescent`, `Circle`, `Parkway`) and optional
  unit/city/state/ZIP across commas or line breaks, plus Polish addresses with
  optional `ul.`/`al.`/`plac`/`os.` prefix, street number, optional unit and
  `dd-ddd City` postal code. The span covers the address including newline
  separators; trailing sentence punctuation is not masked.
- `date_of_birth` recognizes numeric ISO and day/month/year date formats
  (including ambiguous `03/04/1985` where either interpretation can be valid),
  without requiring a label. Month names, ordinal suffixes and trailing `r.`
  suffixes are not recognized. Only the date value is masked. Invalid calendar
  dates (for example `31/02/1990`), future dates and version or numeric-ID
  lookalikes (`v1.2.3`, `1234-56-789`) stay untouched; any valid historical
  calendar date is treated as a date of birth.

Both support `disabled`, `builtin_actions` and `allowlist.builtin` like other
built-ins and default to reversible `mask` as PII detectors.

## Measured coverage and precision

Run the separate aggregate-only measurement (also executed by CTest):

```sh
python3 scripts/measure_prose_pii.py --binary build/camoai \
  --output build/prose-pii.json
```

| Category | Positive gold spans | Protected | Coverage | Masked chars | In-gold chars | Precision | Benign false positives | Unrelated leaks |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Date of birth | 6 | 6 | 100% | 64 | 64 | 100% | 0/4 negative cases | 0 |
| Postal address | 7 | 7 | 100% | 219 | 219 | 100% | 0/6 negative cases | 0 |

Measured on the pinned fixture with the default policy: both categories protect
all positive spans including multiline addresses and ambiguous date formats,
with no false positives on unrelated dates, versions, numbers or address-like
prose.
