# Compare text predictions

Run this offline after generating the same text corpora and both runs in the pinned privaite-bench checkout. Use Python 3 and replace the example paths and system name with your directories.

```sh
python3 scripts/prediction_diff.py --corpora /path/to/corpora \
  --camo /path/to/results/runs/camoai \
  --competitor /path/to/results/runs/kiji openpii nemotron > differences.json
```

Each directory supplies `<corpus>.jsonl`. The script pairs documents by ID and verifies both text hashes. Duplicate IDs, unknown predictions and stale hashes fail the comparison. Check `counts.paired` and `counts.missing` before interpreting a subset. Missing rows are skipped. Zero counts are omitted. An errored run masks nothing.

Each group lists cases by corpus, language, gold entity type and likely cause. Direct and quasi spans qualify when the competitor covers every non-whitespace character across its combined masks and CamoAI leaves some exposed. Neutral labels are excluded. Filter `cases` by `kind` for direct-only results. Offsets are zero-based Unicode character positions with an exclusive end. `masked_chars` counts covered non-whitespace characters within the gold span.

`system_error` indicates a failed CamoAI request. `no_overlap` means a complete miss. `short_boundary` means an exposed first or last character, and `internal_gap` means uncovered characters between protected ends. These are clues for investigation and cannot identify the responsible detector.

Use trusted benchmark metadata with opaque case IDs. Conventional corpus-prefixed IDs appear verbatim, and other IDs are hashed. Reports omit document text, source labels, prediction labels, metadata payloads and error messages. Keep reports private because offsets and IDs can be linked back to source documents.
