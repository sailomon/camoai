# Local PII model evaluation

[Documentation](README.md) · [Privacy](privacy.md)

This note evaluates specialized local PII models against the generic BERT baseline
before selecting local NER models for CamoAI. The specialized quality, latency
and multilingual figures come from [privaite-bench](https://github.com/crp4222/privaite-bench)
pinned at commit `4d43921be09fc5870e6ad6276d6411d31ef122bb` (its `results/summary.json`
and `RESULTS.md`, generated 2026-12-06), using public datasets and CPU-only runs.
No raw corpus text or PII is retained here; only aggregate metrics.

## Candidate models

| Model | Revision | License | Architecture / tokenizer | Published local files | Local runtime requirements |
|---|---|---|---|---|---|
| CamoAI PII MiniLM (`sailomon/camoai-pii-minilm`) | `b0797cc0f300edc9c99d95450e01443d3203fb2b` | MIT (base `microsoft/Multilingual-MiniLM-L12-H384` MIT; XLM-R tokenizer MIT via `FacebookAI/xlm-roberta-base`) | BERT token classification (15 entity types, BIO, 31 labels); XLM-R SentencePiece Unigram `tokenizer.json` (17.1 MB) | `onnx/model_int8.onnx` 118.1 MB, `model.safetensors` 470.1 MB, `coreml/pii_ane_256.mlpackage` 234.9 MB | ONNX Runtime CPU and Core ML on Apple Silicon; tokenizer must read `tokenizer.json`/Unigram rather than `vocab.txt`; multilingual (en/fr/de/es/it/pt/nl/sv/da/fi) |
| NVIDIA GLiNER-PII (`nvidia/gliner-PII`) | `bd23e8ef4425fd04e34c5204ab49ffaa706eae79` | NVIDIA Open Model License (commercial/non-commercial permitted; custom terms, redistribution notice) | DeBERTa-v3-large GLiNER span model (55+ categories); SentencePiece `spm.model` 2.5 MB + `tokenizer.json` 8.6 MB | PyTorch `pytorch_model.bin` 1.78 GB; no ONNX export published | Python/PyTorch + GLiNER library or custom ONNX export of span architecture; English only; large memory footprint |
| GLiNER Multi PII v1 (`urchade/gliner_multi_pii-v1`) | `1fcf13e85f4eef5394e1fcd406cf2ca9ea82351d` | Apache-2.0 | mDeBERTa-v3-base GLiNER span model; multilingual SentencePiece tokenizer (en/fr/de/es/pt/it) | PyTorch `pytorch_model.bin` 1.16 GB; tokenizer/config taken from base mDeBERTa; no ONNX export | Python/PyTorch + GLiNER or ONNX export; span encoder not a token-classification graph |
| OpenAI Privacy Filter (`openai/privacy-filter`) | `7ffa9a043d54d1be65afb281eddf0ffbe629385b` | Apache-2.0 | Custom bidirectional MoE `openai_privacy_filter` token classifier (1.5B total, 50M active; 8 categories, BIOES); BPE `tokenizer.json` 27.9 MB | `onnx/model_quantized.onnx` 0.16 MB + external data `onnx/model_quantized.onnx_data` 1.62 GB; fp16 variant | ONNX Runtime with external-data support and long-context/Viterbi calibration; high disk/RAM and custom tokenizer/decoder |
| Generic BERT baseline (`Xenova/bert-base-NER` quantized) | existing repository fixture (`build-assets/bert`) | MIT (`Xenova/bert-base-NER` ONNX conversion; base `dslim/bert-base-NER` MIT) | BERT WordPiece token classification (4 CoNLL types: PER, ORG, LOC, MISC, BIO labels) | `model_quantized.onnx` 109 MB + `vocab.txt` | Already supported by the current ONNX Runtime loader; English only; not part of privaite-bench |

All candidates are published on Hugging Face at the pinned revisions listed above.
CamoAI PII MiniLM is a fine-tune of `microsoft/Multilingual-MiniLM-L12-H384`
using the XLM-R tokenizer from `FacebookAI/xlm-roberta-base`; the generic BERT
fixture is an ONNX conversion of `dslim/bert-base-NER`.

## Quality on the pinned benchmark

Macro average over eight public corpora; higher is better. Direct identifiers
are counted only when every character is masked; precision is character-level on
the seven exhaustively labeled corpora.

| Model | Direct identifiers fully masked | Real-text direct identifiers | Character recall | Precision | F2 | Latency p50 | Latency p95 | ms / 1k chars |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CamoAI PII MiniLM v7 (model alone, ONNX) | **93.6%** | **93.6%** | 89.3% | **85.9%** | **87.7%** | **34 ms** | 240 ms | 45 ms |
| NVIDIA GLiNER-PII | 80.2% | 83.3% | 79.5% | 71.9% | 76.1% | 413 ms | 2701 ms | 621 ms |
| GLiNER Multi PII v1 | 78.0% | 79.0% | 77.8% | 63.7% | 72.1% | 185 ms | 1166 ms | 258 ms |
| OpenAI Privacy Filter (model alone) | 66.6% | 47.7% | 56.9% | 78.5% | 56.7% | 135 ms | 766 ms | 186 ms |

### Per-category quality (direct identifiers fully masked, all corpora pooled)

| Model | ADDRESS | CONTACT | DATE_OF_BIRTH | FINANCIAL | GOV_ID | NETWORK_ID | ORGANIZATION | PERSON | RECORD_ID | SECRET |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CamoAI PII MiniLM | 96% | 98% | 100% | 95% | 99% | 99% | 0% | 94% | 73% | 97% |
| NVIDIA GLiNER-PII | 66% | 97% | 99% | 81% | 87% | 78% | 100% | 77% | 69% | 76% |
| GLiNER Multi PII v1 | 84% | 94% | 98% | 61% | 74% | 59% | 100% | 88% | 41% | 71% |
| OpenAI Privacy Filter | 65% | 88% | 99% | 82% | 93% | 82% | 0% | 68% | 58% | 64% |

`ORGANIZATION` has only one labeled direct span in the pooled benchmark (`n=1`),
so its 0%/100% values are not statistically meaningful. `RECORD_ID` is the
weakest high-volume class for CamoAI PII MiniLM (73%) and is the target for the JSON
context rules.

### Generic BERT baseline

Generic `bert-base-NER` was not included in privaite-bench, so its numbers are
not directly comparable to the table above. A local probe with the existing
quantized model (`build-assets/bert`, threshold 0.85, 4 intra-op threads) on
three mixed English sentences took 0.15 s cold for model load plus inference,
with peak RSS about 280 MiB. It emitted only PER/ORG/LOC/MISC labels and is
English-only; the repository's integration samples show misses on inflected
Polish names and false positives on Polish words such as `dzień` (see
`tests/integration.cpp` and multilingual measurements). No character-level precision or
recall on the public benchmark is claimed for it.

## Memory and execution notes

- Measurements above were made CPU-only on the benchmark machine (Apple M1 Pro,
  8 intra-op threads); CamoAI's existing BERT probe used 4 intra-op threads.
- CamoAI PII MiniLM is 117M parameters, of which 96M are the multilingual
  embedding table. The fp32 weights are 470 MB and int8 ONNX is 118 MB; the
  Core ML package is 235 MB. Expect roughly 0.3–0.8 GB RSS depending on precision
  and runtime arena. It is a standard token classification graph with BIO labels
  and WordPiece-incompatible XLM-R Unigram tokenization.
- NVIDIA GLiNER-PII weights are 1.78 GB fp32 (DeBERTa-v3-large); allow ~2.5 GB
  RSS before activations and Python overhead. It needs a span-model runtime and
  English-only input; its custom license needs legal review for redistribution.
- GLiNER Multi PII v1 weights are 1.16 GB fp32 (mDeBERTa-v3-base); allow
  ~1.5–2 GB RSS with Python/GLiNER overhead, supports six European languages,
  and is Apache-2.0, but has lower precision and no ONNX artifact.
- OpenAI Privacy Filter's quantized ONNX requires 1.62 GB external data and
  ~2 GB RSS, a BPE tokenizer and a BIOES/Viterbi decode with long-context
  handling. Its 1.5B MoE architecture is much larger than the other candidates
  for lower direct-identifier coverage.
- The generic BERT quantized fixture is 109 MB on disk; measured cold peak RSS
  was about 280 MiB.

## Selection

Select **CamoAI PII MiniLM (int8 ONNX / Core ML)** as the primary specialized
local model: it has the highest direct-protection (93.6%) and precision (85.9%),
the best latency (34 ms p50), the smallest deployable model among the
specialized candidates (118 MB int8), a permissive MIT license, and a standard
token-classification graph. Its MIT model, base-model and XLM-R tokenizer terms
are compatible with Apache-2.0; redistributors should preserve the upstream
notices. The multi-model path therefore
needs to add configurable Unigram `tokenizer.json` support, configurable ONNX
input/output names and label mappings, and multiple model instances while
retaining the existing WordPiece BERT path. GLiNER models are not selected
because they add a span architecture and larger PyTorch dependencies; OpenAI
Privacy Filter is not selected because of its size and lower benchmark score.

The window-size comparison for the selected model (128/192/256/512, quality and
CPU latency on 2/8/32 KiB inputs) is recorded in
[NER window benchmark](ner-window-benchmark.md). It keeps `max_tokens: 256` as
the default.
