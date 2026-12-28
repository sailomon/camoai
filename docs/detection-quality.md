# Detection quality and benchmark accuracy

[Documentation](README.md) · [Model evaluation](model-evaluation.md) · [Benchmark integration](benchmark.md)

## B37 — Independent quality gates

Run `ctest --test-dir build -R independent_quality --output-on-failure` for the default rules profile. Existing CI uses these gates. The version 2 [baseline](../tests/fixtures/independent_quality.json) groups cases by effective NER mode (`rules` or `ner`) and split. Each ID is the first 16 hex digits of SHA-256 over the UTF-8 annotated TSV line without its newline. Reordering lines preserves IDs. Changed case sets require review.

Each entry records category, exact-match outcome and zero-based gold index (TP/FN) or half-open character range (FP). `covered` records a class FN where predictions still mask every character. `new_leaks` lists newly exposed gold spans (at least one character uncovered). `new_class_misses` lists lost exact matches, including fully masked spans with incorrect boundaries or labels. `new_false_positives` lists unmatched predictions. Review all three lists even if every category delta is zero. A new error fails the gate even when another error disappears.

Generate candidates from the repository root with a clean quality environment and the same binary and model assets as the reference run.

```sh
for split in dev heldout; do
  python3 tests/test_independent_quality.py --split "$split" --expect-ner off --candidate > "/tmp/rules-$split.json"
  python3 tests/test_independent_quality.py --split "$split" --expect-ner on \
    --config examples/camoai.ner.calibrated.example.json --candidate > "/tmp/ner-$split.json"
done
```

Candidate mode skips baseline comparison and never writes the fixture. Absolute thresholds still affect exit status. The calibrated NER reference currently fails FP and person thresholds on both splits. Run again without `--candidate` to inspect deltas. Check each changed ID locally against the annotations, document the reason and model revision in review, and replace only the approved profile/split object. Keep raw text out of logs and review comments. Inspect the fixture diff and rerun both splits. Bump `version` and update the reader together for format changes.

## Benchmark context

This note records the detection-quality follow-up to the pinned specialist-model
comparison. All fixtures are synthetic and aggregate reports retain only counts,
ratios, thresholds and span offsets; no fixture text or raw PII is emitted.

## Postal-address false positives

The English address expression is case-insensitive, so prose fragments such as
`In 2020 the Supreme Court issued a ruling` previously matched the `Court`
designator. `validate_postal_address` now rejects lowercase function words in
the street portion and legal court titles (`Supreme`, `District`, `Circuit`,
`Federal`, `Appeals`, ...), while retaining real addresses and the trailing
city locality (`12 Elm Court, London`). `tests/fixtures/prose_pii.json` now has
23 cases, including legal-prose, ambiguous-suffix and suffix-boundary controls.
`scripts/measure_prose_pii.py` reports 100% coverage and 100% precision for both
date of birth and postal address with zero false-positive cases.

## MiniLM tokenizer, offsets and window parity

The XLM-R Unigram path now applies the tokenizer's Precompiled Unicode
normalizer (including grapheme combining sequences and control-character
translation), maps normalized tokens back to original byte offsets with the
same contraction/expansion alignment as Hugging Face `tokenizers`, emits
standalone metaspace pieces with the first character's offsets, matches the
reference unknown-token penalty, and uses 254 content tokens with 64-token
window overlap (the reference geometry).

`python3 scripts/verify_ner_parity.py` compares the C++ tokenizer helper
(`camo_ner_tokens`) with `tokenizers` and evaluates proxy spans against a
Python `tokenizers` + `onnxruntime` reference pipeline on
`tests/fixtures/ner_parity.json` (Unicode normalization, combining marks,
ligatures, controls and a multi-window document). The local run reports
0 token mismatches, 0 offset mismatches and 0 prediction mismatches. On the
pinned local MAPA (190 documents) and Finnish Gretel (180 documents) corpora,
C++ token IDs and byte offsets matched the reference tokenizer on every
document. Before the fix the first MAPA divergence was Unicode normalization
of non-breaking hyphen characters (U+2011), which became `<unk>` instead of
U+2010, followed by zero-length standalone metaspace offsets; window boundaries
differed at 32 versus 64 overlap tokens. Cross-runtime int8 predictions can
still differ slightly when C++ and Python link different ONNX Runtime versions.

### Token-level MiniLM comparison

Use an ONNX-enabled testing build and install `tokenizers==0.23.3` plus the
Python `onnxruntime` version linked by C++. Run from the repository root.

```sh
cmake --build build --target camo_ner_tokens camoai
ctest --test-dir build -R ner_parity_comparison
python3 scripts/verify_ner_parity.py --output build/ner-parity.json
```

The helper alone compiles the detector trace. Keep its raw output private.
Both paths use `build-assets/privaite/model_int8.onnx` and the same fixtures.
The report gives the first affected fixture, then the earliest differing token
ID or byte offset, window position, winning label or softmax score (absolute
tolerance `1e-6`), merged detector span or proxy span. Indices start at zero.
Window starts and token indices are document-relative. Overlap tokens count
once per window. Mismatch counts refer to documents. Exit 0 means parity,
1 means divergence or ambiguous reconstruction, and 2 means setup or run error.

With ONNX Runtime 1.22.0 on both sides all 466 window predictions across
four fixtures matched, including merged and proxy spans. With Python 1.32.0
and C++ 1.22.0 the first score difference occurred at fixture 3, window start
0, token 0. Winning labels and spans still agreed.

## Complete entities

Window token predictions are now stitched by overlapping offsets before BIOES
decoding, so an entity crossing a window edge is decoded once, subword BIO and
BIOES continuations are reconciled, trailing combining marks are included, and
spans cut inside a word extend to that word's edges (bounded to 64 characters).
O second-person entities and adjacent spans remain separate at punctuation;
whole-word extension stops at punctuation, spaces and underscores, preventing
unrelated words from being masked. The parity fixture covers adjacent names,
punctuation, combining marks and a multi-window entity.

## Per-category threshold calibration

`scripts/calibrate_ner_thresholds.py` sweeps thresholds on the independent
synthetic validation fixture `tests/fixtures/ner_calibration_validation.json`,
freezes one threshold per category (maximal F1, median of a flat optimum
plateau) and then evaluates `tests/fixtures/ner_calibration_heldout.json`.
Frozen thresholds are recorded in
[`camoai.ner.calibrated.example.json`](../examples/camoai.ner.calibrated.example.json):

| Category | Frozen threshold | Held-out recall | Held-out precision | Held-out FP |
|---|---:|---:|---:|---:|
| ADDRESS | 0.50 | 1.000 | 1.000 | 0 |
| CONTACT | 0.45 | 1.000 | 1.000 | 0 |
| DATE_OF_BIRTH | 0.50 | 0.333 | 1.000 | 0 |
| FINANCIAL | 0.50 | 1.000 | 1.000 | 0 |
| GOV_ID | 0.50 | 0.667 | 1.000 | 0 |
| LOCATION | 0.50 | 1.000 | 1.000 | 0 |
| NETWORK_ID | 0.40 | 1.000 | 1.000 | 0 |
| ORGANIZATION | 0.50 | 1.000 | 1.000 | 0 |
| PERSON | 0.40 | 1.000 | 1.000 | 0 |
| RECORD_ID | 0.50 | 1.000 | 1.000 | 0 |
| SECRET | 0.50 | 1.000 | 1.000 | 0 |

The frozen thresholds match the baseline 0.5 held-out protection on every
category while keeping zero false positives; the fixture is synthetic and small,
so recalibrate on a private valid set before production rollout.

## Context-sensitive thresholds

`ner.continuation_margin` (and `ner.models.<name>.continuation_margin`) lowers
the confidence cutoff by a fixed margin in `[0, 1]` for an
`I-` or `E-` token that continues the same category as the immediately
preceding token. The relaxed cutoff never falls below half of the category
threshold, so a continuation token near zero confidence is still rejected. Only a token independently passing its own category threshold
with a `B-` or `I-` tag can anchor the following token; `allow` actions,
exceptions and empty tokens never anchor, and a rejected or intervening token
clears the anchor. Anchors are per token, do not chain across relaxed
continuations and reset at each inference window, so context adaptation never
crosses window boundaries. The default `0` keeps the calibrated behaviour unchanged.

`scripts/measure_context_thresholds.py` injects the calibration validation and
held-out fixtures into the calibrated configuration, sweeps
`continuation_margin` from `0` to `0.3` in `0.05` steps on validation, freezes
the best macro-F1 margin and evaluates it on held-out data. With the pinned
PrivAiTe model every margin tied on validation (30 true positives, 0 false
positives, 3 false negatives), so `0.0` was frozen; the held-out result stayed
identical to the calibrated baseline (30 true positives, 22 true negatives, 0 false positives,
3 false negatives) and every per-language/per-category recall and precision
delta across `en`, `pl` and `fr` and all 11 categories was zero. Continuation
tokens of this model score above the category thresholds, so the relaxed
cutoff only takes effect when thresholds are raised above the continuation
confidence band; the unit tests cover acceptance, category mismatch, the
anchor reset and the disabled (`0`) path.

## Privacy profiles

`privacy.profile` selects `balanced`, `strict` or `maximum` defaults for NER
category actions (and indirect identifiers are explicitly classified):

| Profile | Direct identifiers | Indirect identifiers | `default_action` |
|---|---|---|---|
| `balanced` | `PERSON`, `CONTACT`, `ADDRESS`, `GOV_ID`, `FINANCIAL`, `NETWORK_ID`, `RECORD_ID`, `DATE_OF_BIRTH` mask; `SECRET` redact | `DATE`, `AGE`, `DEMOGRAPHIC`, `LOCATION`, `ORGANIZATION`, `OTHER` allow | `allow` |
| `strict` | direct mask; `SECRET` redact | `DATE`, `AGE`, `DEMOGRAPHIC`, `LOCATION`, `ORGANIZATION` mask; `OTHER` allow | `mask` |
| `maximum` | direct mask; `SECRET` redact | all indirect including `OTHER` mask | `mask` |

Override precedence: explicit `ner.actions.<category>` wins over the profile's
category action, explicit `ner.default_action` wins over the profile's default
action, and profile defaults win over the built-in fallback. `disabled`,
`builtin_actions` and `allowlist` are unaffected. Profiles are applied per
named model under `ner.models`.

`python3 scripts/compare_privacy_profiles.py` runs the three policies on
`tests/fixtures/privacy_profiles.json`:

| Profile | Protected spans | Character recall | Character precision | F2 |
|---|---:|---:|---:|---:|
| `balanced` | 15/25 | 0.7500 | 0.9268 | 0.7798 |
| `strict` | 21/25 | 0.9309 | 0.9371 | 0.9321 |
| `maximum` | 21/25 | 0.9309 | 0.9371 | 0.9321 |

`strict` and `maximum` tie on this fixture because no `OTHER` span was detected
by the pinned model; their policies still differ for `OTHER`.

## Record-ID detection

The deterministic `record_id` built-in recognizes customer, invoice, patient,
case, record, policy, member and claim identifiers in prose after an explicit
label (`Customer reference CUST-48392`, `Invoice #INV-70031`, `Patient record
MRN-77831`, ...), requires at least one digit and inverts separators/format in
the same way as other PII built-ins. The default JSON field context adds
aliases for customer/invoice/case/patient/record/claim numbers and wildcard
paths such as `**.invoice.id`; generic `id`, `order_id`, `request_id` and
protocol call/tool identifiers remain untouched.

`python3 scripts/measure_record_ids.py` compares the enhanced policy with an
NER-only baseline on `tests/fixtures/record_ids.json`:

| Surface | Baseline protected | Enhanced protected | Notes |
|---|---:|---:|---|
| Prose | 7/9 (77.8%) | 9/9 (100%) | 14/14 unrelated snippets preserved, 0 false-positive cases |
| Structured tool arguments | 6/6 | 6/6 | 14/14 protocol IDs preserved, 7/7 safe fields preserved |

The prose baseline on this synthetic fixture is 77.8% (the pinned MiniLM
benchmark average for record IDs at `44eaa9d` was 71.88%); the enhanced policy
recovers the two missed prose formats without touching unrelated numbers or
protocol identifiers.

## Benchmark span reconstruction

`scripts/camoai_pbench.py` now uses token patterns that cannot swallow literal
alphanumeric text between adjacent tokens, counts valid literal alignments
(capped at two), and returns an aggregate report flagging ambiguous mappings
and fallback diffs. `System.detect` stores the report in `last_span_report`.
`scripts/validate_span_reconstruction.py` validates irreversible `[REDACTED]`
spans, repeated delimiters, adjacent masks with and without punctuation,
Unicode offsets and one deliberately ambiguous repeated-delimiter case:

| Cases | Offset mismatches | Ambiguous cases (expected) | Fallback cases | Character-coverage delta |
|---:|---:|---:|---:|---:|
| 6 | 0 | 1 (1) | 0 | 0 |

## Protect surnames within one text

With repeated mentions enabled, a detected `Jan Kowalski` can protect standalone `Kowalski` both before and after the full name. The surname inherits redaction and expires at the end of the text. Only two title-case words (at least three and five letters respectively, up to 128 bytes total) at confidence 0.90 or higher qualify. Matching is case-sensitive. Different detected full names sharing a surname and selected common words such as `Green` are excluded. This heuristic can still mistake a two-word organization for a person. Above 256 entity detections the surname pass skips the text to avoid deciding uniqueness from partial evidence.

## Protect repeated mentions

`Masking` now keeps request-local high-confidence entity memory. NER spans with
confidence at least `0.90` are remembered as exact, case-sensitive, whole-entity
surfaces and reused as reversible or irreversible detections across later
fields, messages, tool arguments and repeated tool results in the same request.
Matches are boundary-checked, bounded to 256 surfaces of at most 128 bytes, and
never stored across request contexts, so a new request starts empty. Ambiguous
common words stay intact when used in another case or inside a larger word
(`Mark` does not mask `mark` or `Markdown`). Set `privacy.repeated_mentions` to
`false` to disable reuse, including the inflection rules below.

### Polish case forms

A remembered title-case name can also match selected case forms in later fields.
For example, `Łukasz Wiśniewski` covers `Wiśniewskiemu`, and `Warszawa`
covers `Warszawie`. The matcher checks the last word of a one- or two-word name
against fixed endings for Polish `-ski`, `-ska`, `-cki`, `-cka`, `-ak`, `-czyk`,
plus specific forms of Warszawa. Spelling, capitalization and diacritics matter.
These rules assume a base form and can miss irregular names or match a homonym.
They inherit the original masking or redaction decision. Reversible masking
restores the observed spelling. Derived forms never seed additional matches.

## Combined detector evidence

All regex, deterministic validator, NER, context and repeated-mention spans are
resolved by `resolve_detections`: deterministic ordering by start, longest end,
blocking, redaction, confidence and source priority; overlapping spans merge to
the union so an overlapping masking/redaction decision can never weaken a block
or irreversible redaction. Adjacent non-overlapping spans remain separate.
`privacy.media`/context rules keep their explicit field precedence. The fixture
[`tests/fixtures/detector_evidence.json`](../tests/fixtures/detector_evidence.json)
compares the combined policy with each detector alone using
`scripts/compare_detector_evidence.py`:

| Policy | Gold coverage | Precision | Unrelated leaks | False positives | Irreversible cases |
|---|---:|---:|---:|---:|---:|
| Combined | 1.000 | 0.929 | 0 | 0 | 2/2 |
| Email alone | 0.250 | 0.810 | 0 | 0 | 0/2 |
| Credential alone | 0.125 | 1.000 | 0 | 0 | 1/2 |
| Connection-string alone | 0.125 | 1.000 | 0 | 0 | 1/2 |
| Phone/IPv4/date/address/record alone | 0.125 each | 1.000 | 0 | 0 | 0/2 |

## Recheck uncertain spans

`ner.recheck` configures a bounded second pass on tokens whose active category
probability falls in the `margin` band below its threshold (defaults:
`enabled=true`, `margin=0.1`, `max_fragments=4`, `context_chars=128`,
`timeout_ms=50`). Up to `max_fragments` fragments are re-evaluated in a context
snippet around the fragment; only active predictions overlapping the fragment
are added. The wall-clock deadline is checked before starting each fragment
and again after inference: on timeout the remaining fragments are skipped and
the late fragment result is discarded, so the first-pass decision is kept
(no request failure). The deadline cannot interrupt an already running ONNX
inference. `/metrics` exposes `camoai_ner_recheck_fragments_total`,
`camoai_ner_recheck_timeouts_total` and `camoai_ner_recheck_detections_total`.
`scripts/measure_recheck.py` runs the real proxy with recheck disabled and
enabled on `tests/fixtures/recheck_probe.json` and fails on lost detections,
new false positives or (with `--min-fragments`) an unexercised pass. Latency is measured on the raw proxy HTTP request
(excluding client-side span alignment) over 4 cases × 3 requests. With the
default threshold no token fell inside the uncertain band (0 fragments,
0 additional detections/0 false positives/0 lost, -0.012 ms mean; baseline
p50/p95/p99 4.511/5.723/6.017 ms versus recheck 4.490/6.029/6.981 ms). With a
widened probe (`--threshold 0.99 --margin 0.49`) the pass evaluated 12
fragments (3 per request), added no detections or false positives, lost 0
detections, and baseline p50/p95/p99 4.246/6.361/7.287 ms versus recheck
5.155/6.604/6.654 ms (+0.063 ms mean). The optional `recheck_probe` CTest
runs this widened probe when ONNX Runtime and the local PrivAiTe model are
present.
