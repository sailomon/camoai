# Word coordinates with Tesseract

For raster attachments subject to inspection, set `privacy.ocr.command` to an argument array. Use the absolute path to the local executable. For example, on Apple Silicon with Homebrew use

```json
{
  "privacy": {
    "ocr": {
      "command": ["/opt/homebrew/bin/tesseract", "{input}", "stdout", "tsv"]
    }
  }
}
```

CamoAI substitutes the temporary image path for `{input}`. To select installed language data, insert `"-l", "pol+eng"` before `"tsv"`. A final `tsv` argument selects Tesseract TSV parsing. The standard header and a page row with positive dimensions are required for each image. Word boxes must fit inside the page. Omit it for legacy plain text output. Nonempty plain text retains stdout and has no boxes. Empty or whitespace-only plain output cannot confirm a completed page and fails closed.

`camo::media::detail::run_ocr` returns an optional `OcrResult`. Its `text` joins words with spaces and lines with newlines. Each entry in `words` contains `text`, a one-based `page`, pixel coordinates `left` and `top` from the upper-left corner, pixel dimensions `width` and `height`, and `confidence` from 0 to 100. Only level 5 rows produce words. A page without words yields empty text.

Inspection checks the complete text regardless of confidence. Invalid TSV, command failure, timeout or exceeding the output limit fails inspection. The limit applies to raw stdout including the header and layout rows. A completed single TSV page without words returns `no_text() == true`. Failure returns `std::nullopt`. Missing pages, unexpected additional pages, incomplete layout groups and invalid UTF-8 fail inspection. A successful OCR engine can still miss text or emit a syntactically valid partial transcription. A blank result is not proof of an empty image.

## Raster redaction

With OCR enabled, a redacting detection covers every overlapping word and a two-pixel margin. CamoAI runs `python3 -I` with Pillow to paint opaque black pixels and re-encode a single PNG or JPEG without embedded metadata. Install Pillow in the interpreter's environment, not the user site. The service needs a trusted PATH. PNG preserves surrounding ordinary RGB/RGBA pixels. JPEG recompression may change surrounding pixels. Unsupported formats, orientation transforms, missing boxes, mismatched dimensions, more than 20 million pixels or encoding failures cause removal on detection. Unchanged images pass through byte for byte. Flag-only findings leave pixels intact and block actions propagate. Legacy text-only detections remove the image.

## Scanned PDFs

With OCR configured, install Poppler `pdfinfo` and `pdftoppm` on the service PATH. Existing binary and stream checks still run. Classic xref offsets are excluded from identifier matching. Each page renders separately to PNG with a 2400-pixel long edge. The configured timeout covers the whole PDF, so allow enough time for all pages (the benchmark uses 30000 ms). The stdout limit applies per OCR invocation. The maximum is 32 pages and 16 MiB per rendered PNG. Renderer diagnostics, missing tools, page errors and timeouts reject the attachment. Redaction removes the entire PDF. A later block still wins over an earlier OCR redaction. There is no PDF reconstruction. OCR covers visible rendered content and cannot certify hidden layers or recover every glyph.

## Reproducing the benchmark

Configure CMake with Tesseract installed and use the same Tesseract on PATH with English data. Install Pillow and Poppler as above. From the repository root run

```sh
cmake --build build --target camo_core_tests -j 8
python3 scripts/ocr_benchmark.py --binary build/camo_core_tests
```

The script uses the two synthetic JPEG fixtures, PNG conversions and a blank control. It reports character edit distance divided by reference length after folding whitespace, exact email recall, false positives and readable residual emails. The production inspector must preserve clean inputs, black out the reference region without changing surrounding PNG pixels, retain the invoice total, and enforce removal and blocking. PDF cases cover two clean pages, a sensitive second page with and without a separate sensitive title, and a truncated file. A binary finding that requires removal still allows OCR to enforce a request-level block. This small regression set does not estimate accuracy on other fonts, languages or scan quality.
