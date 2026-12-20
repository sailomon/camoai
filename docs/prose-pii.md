# Prose postal addresses and dates of birth

[Documentation](README.md) · [Privacy policy](privacy.md) · [Secret coverage](secret-detection.md)

## Repeated record identifiers

The built-in `record_id` detector recognizes two values (ignoring empty cells) under a
record header such as `customer_id` or `Record ID`. It also recognizes a
repeated field such as `Patient: KX-101` in the same position on adjacent
lines. Only the values are masked. Other columns such as `qty`, `year`,
`request_id`, `tool_call_id` and `SKU` do not establish record context.

Use consistent comma, semicolon, tab or pipe separators. Markdown alignment
rows are allowed. The layout scanner skips quoted lines, escaped pipes, lines
over 8,192 bytes and rows over 64 cells. A blank line ends the layout.
Existing prose rules still apply independently to explicit labels.

## Postal addresses and dates of birth

This coverage adds deterministic prose recognition without JSON field hints for free-text
postal addresses and dates of birth in Polish, English and mixed-language text.
The pinned synthetic fixture
[`tests/fixtures/prose_pii.json`](../tests/fixtures/prose_pii.json) contains 23
cases: single-line and multiline English/Polish postal addresses, ambiguous and
named-month date formats, invalid calendar dates, legal-prose controls
(`2020 the Supreme Court`), ambiguous street suffixes, suffix-boundary controls
(`dobis`, `bornwas`) and unrelated date/number lookalikes.

## European address examples

`postal_address` masks `ul. Zielona 12 m. 4, 00-001 Warszawa` and
`Żurawia 15/7, 00-515 Warszawa` as complete addresses. Finnish addresses
such as `Hämeentie 12 B 34, 00530 Helsinki` can include a staircase letter
and apartment number. A line break can replace the comma before the postal
code. The optional country prefixes are `PL-` and `FI-` respectively.

These rules expect a capitalized locality and a postal code. Finnish streets
use common endings such as `katu`, `tie` and `kuja`. Unusual street names
and lowercase addresses may be missed. The detector checks the format only
and does not verify that a postal code belongs to a locality.

## Built-in detectors

- `postal_address` recognizes English street addresses with designators
  (`Street`, `Avenue`, `Road`, `Boulevard`, `Lane`, `Drive`, `Court`, `Way`,
  `Place`, `Square`, `Terrace`, `Crescent`, `Circle`, `Parkway`) and optional
  unit/city/state/ZIP across commas or line breaks, plus Polish addresses with
  optional `ul.`/`al.`/`plac`/`os.` prefix, street number, optional unit and
  `dd-ddd City` postal code. The span covers the address including newline
  separators; trailing sentence punctuation is not masked.
- `date_of_birth` recognizes explicit DOB context in English and Polish
  (`date of birth`, `DOB`, `birth date`, `born`, `born on`, `birthday`, `data
  urodzenia`, `urodzony/a`, `urodził/a się`, `ur.`) followed by ISO,
  day/month/year numeric (including ambiguous `03/04/1985` where either
  interpretation can be valid), month-name or Polish genitive-month dates. The
  context label stays intact; only the date value is masked. Invalid calendar
  dates (for example `31/02/1990`), future dates and unrelated dates without DOB
  context (`Meeting on 2024-05-06`, `v1.2.3`) stay untouched.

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
