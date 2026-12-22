# Multilingual PII coverage

[Documentation](README.md) · [Privacy](privacy.md) · [Model evaluation](model-evaluation.md)

The local NER quality metrics now accept an optional `language` label on each
reviewed sample. The fixture
[`tests/fixtures/multilingual_ner_samples.json`](../tests/fixtures/multilingual_ner_samples.json)
contains 29 labeled Polish, Finnish, English and mixed-language samples,
including diacritics (`Łodzi`, `Gdańsku`, `Zofię`, `Mäkinen`, `Åbo`) and
inflected names/places (`Warszawie`, `Krakowie`, `Krakowa`, `Kowalska`,
`Anny`, `Anną`, `Tampereella`, `Nokialla`), plus benign negative samples.

## Metrics

`camoai /metrics` emits the existing aggregate `camoai_ner_verified_*` lines and
grouped lines keyed by language and category:

```
camoai_ner_verified_samples{language="pl",category="LOC"} 5
camoai_ner_verified_false_negatives{language="pl",category="LOC"} 4
camoai_ner_verified_false_positive_ratio{language="pl",category="LOC"} 0.000000
camoai_ner_verified_false_negative_ratio{language="pl",category="LOC"} 1.000000
```

Samples without `language` are grouped under `language="unspecified"`. Metrics
contain counts and ratios only; sample text and entity words are never exposed.
Invalid language labels (empty, too long, non-alphanumeric or non-string) reject
the configuration at startup.

## Measured results

Measured against the committed fixture with
[`scripts/measure_multilingual_ner.py`](../scripts/measure_multilingual_ner.py)
(aggregate output only):

```sh
python3 scripts/measure_multilingual_ner.py --binary build/camoai \
  --config local-ner.json --output aggregate.json
```

| Model | Language | PER/PERSON positive | ORG/ORGANIZATION positive | LOC/LOCATION positive | Negative controls TN | Missed entities | False positives |
|---|---|---:|---:|---:|---:|---:|---:|
| Generic `bert-base-NER` quantized (threshold 0.8) | en | 1/1 | 1/1 | 2/2 | 1/1 | 0 | 0 |
| Generic `bert-base-NER` quantized | pl | 1/3 | — | 0/5 | 1/1 | 7 | 0 |
| Generic `bert-base-NER` quantized | fi | 2/2 | — | 0/3 | 1/1 | 3 | 0 |
| Generic `bert-base-NER` quantized | mixed | 2/4 | 2/2 | 0/3 | — | 5 | 0 |
| PrivAiTe MiniLM int8 ONNX (example config thresholds) | en | 1/1 | 1/1 | 2/2 | 1/1 | 0 | 0 |
| PrivAiTe MiniLM int8 ONNX | pl | 3/3 | — | 4/5 | 1/1 | 1 | 0 |
| PrivAiTe MiniLM int8 ONNX | fi | 2/2 | — | 2/3 | 1/1 | 1 | 0 |
| PrivAiTe MiniLM int8 ONNX | mixed | 4/4 | 1/2 | 3/3 | — | 1 | 0 |

Overall on the 29-sample fixture (26 positives, 3 negative controls): generic
BERT detected 11/26 positive labels and missed 15 (mostly Polish/Finnish
inflected locations and mixed-language names/locations); PrivAiTe MiniLM
detected 23/26 and missed 3 (one Polish location, one Finnish location and one
mixed-language organization). Both kept the negative controls (Polish
`dzień`, English `live`, Finnish `tavallisessa`) as true negatives in this
sample set. The generic BERT model's Polish/Finnish misses are expected from
its English-only CoNLL training; the XLM-R tokenizer and multilingual training
of PrivAiTe are what the `tokenizer.json` + Unigram multi-model path unlocks. The
PrivAiTe run used the per-category thresholds from
`examples/camoai.ner.privaite.example.json` with the category names mapped to
`PERSON`/`ORGANIZATION`/`LOCATION`.

## Reproducing with local models

The fixture uses CoNLL category names (`PER`, `ORG`, `LOC`) so it can be injected
into a generic BERT NER policy directly. For a multilingual model whose labels
use different category names (for example PrivAiTe's `PERSON`, `ORGANIZATION`,
`LOCATION`), map those names in a local copy of the fixture or configuration as
shown by the measured table. The fixture is synthetic test data; no real PII was
used.

## Multilingual local address and ID formats

This coverage extends the multilingual samples with Finnish inflected names, diacritics
(`Mäkinen`, `Åbo`, `Tampereella`, `Nokialla`) and more Polish inflected forms
(`Anną`, `Łódź`), and adds deterministic local formats covered by
[`tests/fixtures/multilingual_local_pii.json`](../tests/fixtures/multilingual_local_pii.json)
(13 synthetic cases):

- Polish `pesel`, `nip` (formatted and plain), `regon` and diacritic/multiline
  `postal_address` spans.
- Finnish `finnish_id` (`DDMMYY` + century marker `+`, `-`, `A`-`F`, `U`-`Y`,
  individual number `002`-`899`, date validity and the official modulo-31
  checksum table) including invalid checksum/near-miss controls.
- Finnish `postal_address` (`Street 12 A, 33100 City`) with non-ASCII city
  initials (`Äänekoski`), plus English and unrelated numeric controls.

The aggregate-only measurement (CTest `multilingual_local_pii`) is:

```sh
python3 scripts/measure_multilingual_coverage.py --binary build/camoai \
  --output build/multilingual-local.json
```

| Language | Category | Cases | Coverage | Precision | False positives | Unrelated leaks |
|---|---|---:|---:|---:|---:|---:|
| pl | postal_address | 2 | 1.000 | 1.000 | 0 | 0 |
| pl | pesel | 1 | 1.000 | 1.000 | 0 | 0 |
| pl | nip | 1 | 1.000 | 1.000 | 0 | 0 |
| pl | regon | 1 | 1.000 | 1.000 | 0 | 0 |
| fi | finnish_id | 4 | 1.000 | 1.000 | 0 | 0 |
| fi | postal_address | 2 | 1.000 | 1.000 | 0 | 0 |
| mixed | identifiers | 1 | 1.000 | 1.000 | 0 | 0 |
| en | finnish_id (control) | 1 | — | 1.000 | 0 | 0 |

The command fails on missing gold protection, precision below 1, false
positives or unrelated leaks, and never emits fixture text or raw PII.
