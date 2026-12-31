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

CamoAI substitutes the temporary image path for `{input}`. To select installed language data, insert `"-l", "pol+eng"` before `"tsv"`. A final `tsv` argument selects Tesseract TSV parsing. The standard header and a page row with positive dimensions are required for each image. Word boxes must fit inside the page. Omit it for plain text output, which preserves stdout and leaves the word list empty.

`camo::media::detail::run_ocr` returns an optional `OcrResult`. Its `text` joins words with spaces and lines with newlines. Each entry in `words` contains `text`, a one-based `page`, pixel coordinates `left` and `top` from the upper-left corner, pixel dimensions `width` and `height`, and `confidence` from 0 to 100. Only level 5 rows produce words. A page without words yields empty text.

Inspection checks the complete text regardless of confidence. Invalid TSV, command failure, timeout or exceeding the output limit fails inspection. The limit applies to raw stdout including the header and layout rows. Coordinates remain internal and do not change the image or the outgoing message.
