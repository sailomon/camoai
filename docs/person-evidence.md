# Document-level PERSON evidence

With `privacy.repeated_mentions` enabled, masking can recover a weak occurrence before or after a confirmed PER or PERSON in the same detector input. Each model uses its own stitched windows. The second pass reads cached token scores and requires no additional ONNX call. It does not revisit previous requests or earlier JSON strings.

For tokens classified as O, retain the summed probability of eligible person labels. A competing winning category, an active detection or a person exception prevents recovery across that token. A decoded title-case name of at most 128 bytes and confidence at least 0.60 can confirm its last word (at least four letters including combining marks). Keep up to 256 distinct last words per call. For a shared surname the longest full form is retained and redaction takes precedence.

Match case-sensitive whole words and prefer an exact full name. The strongest candidate token must reach 0.10 for a surname from a full name or 0.20 for a single-word seed. Its score plus the strongest seed confidence must reach 0.95. These are heuristic gates, not calibrated probabilities. Derived matches cannot populate request memory. The repeated-mention, case-form and surname rules operate separately. Names with particles, different spellings or inflected endings may still be missed. Ambiguous words can still be overmasked.

## Local comparison

Run `camo_exact_spans` before and after the change with the same strict MiniLM int8 configuration (PERSON 0.35, 256 tokens). Supply each document as one JSON string per line. Convert byte offsets to Unicode character indices and compare non-whitespace coverage of non-neutral PERSON annotations. Both builds included the same local particle edits. The previously examined corpora are regression checks, not independent validation.

| Corpus | Documents | Full before → after | Partial | Missed before → after | Newly masked characters outside all annotations |
|---|---:|---:|---:|---:|---:|
| Gretel Finance | 180 | 293 → 293 | 13 | 107 → 107 | 0 |
| MAPA | 190 | 329 → 330 | 4 | 24 → 23 | 6 |
| Gretel English | 200 | 133 → 133 | 1 | 1 → 1 | 0 |

Two MAPA documents changed. Of 16 newly covered non-whitespace characters, ten belonged to a previously missed PERSON and six were unannotated. No previously protected characters were lost. Treat the six as potential false positives. The small gain does not establish a general precision improvement.
