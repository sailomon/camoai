# Inverted PERSON fields

The baseline reported 77 missed and 32 partial spans. Its offset-only aggregates cannot identify the missing tokens. These results measure independent synthetic fields, not a replay or an estimate of corpus-wide recall.

On development inputs `Firma: Pérez, A.`, `Signed by Turner, J.`, `Signature : Martin, L.`, `Naam: Bakker, P.`, `Name: Klein, U.`, `Nome: Costa, R.`, `Firma: Bianchi, L.` and `Podpis: Mazur, J.` the scan masked only the surname at both 0.40 and 0.20. The tokenizer emitted separate pieces for Pérez (98651), comma (4), A (62) and period (5). The threshold sweep did not recover the initials. It does not establish individual token logits.

After a trusted title-case surname following a colon, include one to three dotted uppercase initials separated by spaces after a comma at field end. This cannot recover absent seeds. An earlier version without the colon check extended three false positives on the first synthetic set. We therefore treated that set as development data. Final development full/partial counts went from 16/16 to 30/2 with five false alarms covering 32 characters in both runs. A mislabeled non-person field can still trigger expansion.

## Frozen validation

Each language has two inverted names, two ordinary or compound names and two negative controls. Each cell shows before → after. A full hit leaves no non-whitespace content in the value. FP counts negative inputs changed by masking.

|Language|Full|Partial|Missed|FP|FP characters|
|---|---|---|---|---|---|
|ES|3 → 4|1 → 0|0 → 0|0 → 0|0 → 0|
|EN|2 → 4|2 → 0|0 → 0|0 → 0|0 → 0|
|FR|2 → 3|2 → 1|0 → 0|1 → 1|8 → 8|
|NL|2 → 4|2 → 0|0 → 0|0 → 0|0 → 0|
|DE|2 → 4|2 → 0|0 → 0|0 → 0|0 → 0|
|PT|2 → 3|2 → 1|0 → 0|0 → 0|0 → 0|
|IT|2 → 4|2 → 0|0 → 0|1 → 1|8 → 8|
|PL|2 → 4|2 → 0|0 → 0|0 → 0|0 → 0|
|Total|17 → 30|15 → 2|0 → 0|2 → 2|16 → 16|

Run `python3 scripts/measure_person_fields.py BEFORE AFTER CONFIG` with two local camoai binaries and the calibrated example from `6471847` next to build-assets, setting every action except PERSON to allow. Keep MiniLM int8, PERSON 0.40 and default 0.50. Both measured builds included the same local particle edits. The first eight lines report development, the next eight validation, in table column order. Each scan runs offline in a fresh process. The small format-enriched sample shares structure across splits and cannot establish generalization to prose.
