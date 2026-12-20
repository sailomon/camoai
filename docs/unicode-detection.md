# Unicode detection

Masking and protected-value inspection always scan the original text. Regex rules, validators, fast scanners and credential patterns also share a temporary Unicode view. NER, entropy estimation and literal discovery keep their own input handling.

ICU (60 or later, `uc` component) applies NFKC, including canonical composition as in NFC. The view drops default-ignorable characters, maps Unicode decimal digits to ASCII, folds dash characters to `-` and maps space separators to ordinary spaces. A further pass joins groups of digits separated by single spaces when the entire run contains 8–34 digits. It leaves newlines intact. Joined numbers can also match unrelated neighboring numeric fields, so use contextual rules and checksums for identifiers.

For example, `ＩＤ—١٢٣٤ ５６７８` can match `ID-12345678`. Each output byte points to the original normalization unit. A match inside an expanded ligature covers the whole ligature. Internal removed characters remain inside the original byte span. The usual overlap and policy rules apply to the combined matches. Reversible masks restore the exact original bytes.

The extra scans are skipped for unchanged views. Plain ASCII without space-separated digits avoids the mapping allocation. Inputs over 256 KiB, invalid UTF-8, normalization units over 64 UTF-16 code units, ICU errors or output over 512 KiB fall back to original scanning only. This is supplementary detection and does not cover arbitrary lookalikes or splitting across messages.
