# Independent evaluation v1 (B30)

Codex composed and annotated these fictional developer messages directly for CamoAI, without sampling or adapting privaite-bench or MiniLM training examples. Names are invented and may coincide with real names. Addresses use example domains. No human adjudication was performed.

Each UTF-8 TSV row contains a language code and a message. `[person:…]` marks the full name excluding titles and `[email:…]` the full mailbox. Unmarked text is negative, including code identifiers. The parser derives half-open Unicode character offsets after removing markup. Both splits cover German, English, Spanish, French, Japanese, Polish, Portuguese and Chinese. Each has 24 messages including eight negatives. Development separates names and emails. Held-out messages include combined entities and new wording. This small challenge set cannot establish production accuracy.

From the repository root run

```sh
python3 scripts/independent_eval.py
python3 scripts/independent_eval.py --corpora /path/to/corpora
python3 scripts/independent_eval.py --binary build/camoai --expect-ner off
# Only after freezing configuration and model
CAMOAI_CONFIG=/path/to/frozen.json python3 scripts/independent_eval.py --binary build/camoai --split heldout --expect-ner on
python3 tests/test_independent_quality.py --binary build/camoai --split dev
python3 tests/test_independent_quality.py --binary build/camoai --split heldout
```

Evaluation output records the effective `ner_enabled` state reported by `camoai scan --json`; `--expect-ner on|off` makes a mismatch fail. The regex-only default reports `ner_enabled: false` and intentionally leaves `person` entities visible because it has no name detector. NER stays opt-in until the quality gate passes. Quality thresholds can be overridden without editing the test through `CAMOAI_QUALITY_<SPLIT>_MIN_TP`, `CAMOAI_QUALITY_<SPLIT>_MAX_FP`, `CAMOAI_QUALITY_<SPLIT>_PERSON_MIN_RECALL` and `CAMOAI_QUALITY_<SPLIT>_PERSON_MIN_PRECISION` (or the corresponding CLI flags). With `--expect-ner on` or `CAMOAI_QUALITY_EXPECT_NER=on`, the test also requires configurable person recall and precision. Use `--config` or `CAMOAI_CONFIG` to point it at the frozen NER configuration; without a config it clears `CAMOAI_CONFIG` for the default NER-off gate.

Tune only on dev. Keep heldout out of training, prompt examples, threshold selection and routine development scoring. CTest validates both splits, runs the frozen NER-off dev and heldout quality gates, and smoke-tests scoring on dev. Record the revision, model, configuration and effective NER state with results. Counts are exact mask boundaries regardless of class, per language and pooled. Partial masks count as both a false positive and a miss. Blocked or unalignable results fail evaluation. Retire heldout if its results guide further tuning.

Validation rejects repeated messages and entity values internally after NFKC, case folding and whitespace normalization. External checks compare normalized whole messages against each JSONL `text` field, skipping structured.jsonl. The initial check found zero identical messages in 1,607 pinned benchmark rows (gretel_en 200, gretel_fin 180, mapa 190, nemotron 200, openpii 210, piilo 200, privy 300, tab 127). Only counts are retained. Run the same check on additional training exports when available. It cannot exclude paraphrases, shared fragments or overlap with unseen MiniLM training records.
