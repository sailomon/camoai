# Compare PERSON coverage by language

Run `scripts/prediction_diff.py` with `--previous` to include the previous run in the JSON report. Each directory must contain one `<corpus>.jsonl` per requested corpus.

```sh
python3 scripts/prediction_diff.py --corpora ../corpora2 \
  --camo ../runs44/exact_strict --previous ../runs36/exact_strict \
  --competitor results/runs/privaite_minilm gretel_fin mapa > person-diff.json
```

`gretel_fin` denotes Gretel Finance. The `person` array groups by corpus and the document's `lang`. Only documents present in all three runs count. `counts.missing` records excluded documents. Stale hashes invalidate the comparison.

Each group counts non-neutral PERSON spans whose non-whitespace characters the competitor fully masks. Compare `previous` and `current` or read `transitions` directly. For example, `prefix->covered` counts recovered names. Absent categories count as zero.

- `prefix` and `suffix` indicate which edge is exposed, even if there are additional gaps.
- `both_edges` means only interior characters received coverage. `internal` means both ends are covered with a gap between them.
- `complete` means no coverage. `covered` means full coverage. `system_error` counts failed predictions separately.

`cases` omits names covered in both runs. Offsets are zero-based Unicode code points with an exclusive end for the whole gold span. With `--previous`, all case IDs are SHA-256 digests of the UTF-8 benchmark ID. Reports omit document text. Treat digests and offsets as linkable benchmark metadata.

Run `python3 tests/test_person_diff.py` and `python3 tests/prediction_diff.py` for synthetic regression checks.
