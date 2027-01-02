# Specialist PII model comparison

[Documentation](README.md) · [Model evaluation](model-evaluation.md) · [Multilingual coverage](multilingual.md)

This comparison runs the specialist selected in [model evaluation](model-evaluation.md), **CamoAI PII MiniLM
int8 ONNX / Core ML**, through the multi-model/tokenizer path and compares it with the
generic **bert-base-NER** profile on the same pinned text documents and
structured request carriers.

## Model settings

Both profiles use the real CamoAI HTTP proxy, disable the detection cache and
run with 4 ONNX intra-op threads on the same machine (Apple ARM64 laptop, CPU
only). The comparison fixture is
[`tests/fixtures/specialist_ner_comparison.json`](../tests/fixtures/specialist_ner_comparison.json).

| Setting | Generic BERT | Specialist CamoAI PII MiniLM |
|---|---|---|
| Model | `build-assets/bert/model_quantized.onnx` (109 MB) | `build-assets/camoai/pii_ane_256.mlpackage` (Core ML) with `build-assets/camoai/model_int8.onnx` fallback (118 MB, revision `b0797cc0f300edc9c99d95450e01443d3203fb2b`) |
| Tokenizer | WordPiece `build-assets/bert/vocab.txt` | XLM-R Unigram `build-assets/camoai/tokenizer.json` (`build-assets/camoai/config.json`) |
| Architecture | `bert` (BIO, 4 labels) | `xlm-roberta` (BIO, 15 categories, 31 labels) |
| Threshold / window | `0.8`, `max_tokens: 256` | `0.5`, `max_tokens: 256` |
| Actions | PER mask, ORG redact, LOC mask, MISC allow | PERSON/LOCATION/CONTACT/ADDRESS/GOV_ID/FINANCIAL/NETWORK_ID/RECORD_ID/DATE_OF_BIRTH mask; ORGANIZATION/SECRET redact; DATE/AGE/DEMOGRAPHIC/OTHER allow |
| Cache | disabled | disabled |

Fetch the pinned specialist files (SHA-256 verified, including the fixed-shape
Core ML package, int8 ONNX fallback and MIT notices) with:

```sh
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai --check
```

The pinned source revision, files, sizes and digests are recorded in
[`scripts/camoai_assets.json`](../scripts/camoai_assets.json). The
ready-to-use Apple Silicon configuration is
[`camoai.ner.example.json`](../examples/camoai.ner.example.json).

Core ML models must use the canonical `input_ids`, `attention_mask` (and
optional `token_type_ids`) inputs and `logits` output. With `backend: auto`,
only macOS 13+ ARM64 builds request `cpuAndNeuralEngine`; explicit
`backend: ane` on a host without Neural Engine support logs a warning and
records one backend switch. A `fallback_model` normally uses the same tensor
mapping, so custom ONNX tensor names require an ONNX-only primary configuration.

Reproduce the comparison (aggregate output only):

```sh
python3 scripts/compare_ner_models.py --binary build/camoai --repeats 3 \
  --output build/specialist-comparison.json
```

## Free-text results

Pinned text fixture: 4 English/Polish/mixed synthetic documents, 26 gold spans
(5 PER, 3 ORG, 4 LOC, 7 CONTACT, 4 ADDRESS, 3 DOB). Whitespace is ignored when
checking full protection; precision is masked characters inside gold spans
divided by all masked non-whitespace characters.

| Category | BERT protected | CamoAI PII protected |
|---|---:|---:|
| PER / PERSON | 4/5 (80%) | 3/5 (60%) |
| ORG / ORGANIZATION | 2/3 (67%) | 3/3 (100%) |
| LOC / LOCATION | 4/4 (100%) | 3/4 (75%) |
| CONTACT | 7/7 (100%) | 7/7 (100%) |
| ADDRESS | 0/4 (0%) | 2/4 (50%) |
| DATE_OF_BIRTH | 0/3 (0%) | 0/3 (0%) |
| **Precision** | **100.0%** | **99.7%** |
| **Raw HTTP latency p50 / p95** | **15.8 / 24.9 ms** | **6.5 / 8.0 ms** |
| **Cold startup** | **174 ms** | **289 ms** |
| **Max sampled RSS after warm-up** | **283.7 MiB** | **390.2 MiB** |

## Structured request carriers

Each of the 4 pinned documents is placed in five carriers shaped like agent
traffic: user message, system prompt, tool-call arguments, nested tool-call
arguments and tool result (20 requests per profile). All 20 requests were
successful, kept their structure, preserved valid tool JSON and were not
blocked or failed closed.

| Category | BERT protected | CamoAI PII protected |
|---|---:|---:|
| PER / PERSON | 20/25 (80%) | 15/25 (60%) |
| ORG / ORGANIZATION | 10/15 (67%) | 15/15 (100%) |
| LOC / LOCATION | 19/20 (95%) | 15/20 (75%) |
| CONTACT | 35/35 (100%) | 35/35 (100%) |
| ADDRESS | 0/20 (0%) | 11/20 (55%) |
| DATE_OF_BIRTH | 0/15 (0%) | 0/15 (0%) |
| Overall protected spans | 64.6% | 70.0% |
| Raw HTTP structured p50 / p95 | 47.5 / 66.0 ms | 17.7 / 22.7 ms |

Latency is measured on the raw proxy HTTP request (excluding client-side span
alignment and response parsing). RSS is sampled after warm-up and at the end of
the run (`max_sampled_rss_mib`), not a continuous peak. On this small mixed
fixture the specialist has better organization and address
coverage, lower proxy latency (roughly 2.4× faster text p50) and higher overall
structured protection, while the generic BERT profile has slightly better
recall on some names/locations and lower memory. Neither model reliably catches
prose dates of birth, which motivates the deterministic prose coverage work in
prose coverage. The specialist's larger-picture quality advantage (93.6% direct protection
vs 80.2% for the best GLiNER candidate), and far above generic BERT's limited
four-class English taxonomy) is documented in [model evaluation](model-evaluation.md).
