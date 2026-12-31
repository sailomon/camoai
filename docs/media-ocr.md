# Local OCR and barcode inspection

Set `privacy.media` to `inspect` and point `privacy.ocr.command` at a trusted, local copy of `scripts/media_ocr.py`. Existing plain text and Tesseract TSV commands keep their previous behavior. Only the worker below enables barcode inspection. Use absolute paths and keep the final `tsv` argument.

```json
{
  "privacy": {
    "media": "inspect",
    "ocr": {
      "command": [
        "/opt/camo-ocr/bin/python", "-I", "/opt/camoai/scripts/media_ocr.py",
        "--codes-v1", "--engines", "tesseract,rapidocr",
        "--tessdata", "/usr/share/tesseract-ocr/5/tessdata",
        "--lang", "eng", "{input}", "tsv"
      ],
      "timeout_ms": 30000,
      "max_output_bytes": 1048576
    }
  }
}
```

Install Python 3 with Pillow, ZXing-C++ and the selected local engines. The following versions were tested on macOS with Python 3.13. Install Tesseract language data separately. Poppler (`pdfinfo`, `pdftoppm`) must be on the service PATH for PDF inspection. The existing PNG/JPEG painter also needs Pillow in `python3 -I` on PATH. The worker runs without a shell. Its Python imports must work in isolated mode.

```sh
python3 -m venv /opt/camo-ocr
/opt/camo-ocr/bin/python -m pip install Pillow==12.2.0 zxing-cpp==3.2.3 tesserocr==2.13.0 rapidocr-onnxruntime==1.2.3
export PATH=/opt/camo-ocr/bin:$PATH
```

* `--engines` selects a comma-separated order, default `tesseract,rapidocr`. Specify one name to disable switching. Tesseract uses `--tessdata` and `--lang` (e.g. `pol+eng`). RapidOCR uses its packaged ONNX models and returns line boxes. It can cover more text than Tesseract word boxes.
* Import, initialization, recognition or invalid word geometry failures try the next engine. `--min-confidence 70` also retries if any score falls below 70 on a 0–100 scale (default 0). Low-confidence text is included for policy checks on successful retry. An empty result after low confidence cannot clear the page. `--retry-empty` requires nonempty OCR even on blank or code-only pages. By default a successful blank page is valid.
* Automatic grayscale conversion, contrast stretching for low dynamic range and inversion of dark backgrounds preserve pixel coordinates. `--no-enhance` sends the original RGB raster to OCR. Codes are read independently from the original raster, including rotated codes. The worker rejects multiple frames, nonstandard EXIF orientation, images over 20 million pixels and nonopaque pixels. Discarding alpha can hide visible text. Fully opaque RGBA images are accepted.
* `--codes-v1` reserves a private stdout format. Each record contains tab-separated x, y, width, height and UTF-8 byte count followed by a tab, newline and the exact payload. `END` on its own line terminates records before page TSV. Never log stdout. Each payload goes through policy independently of OCR text. A block denies the request. Sensitive PNG/JPEG regions are painted over in full. A sensitive PDF is removed and subsequent pages are checked for blocks. Other formats requiring repaint are removed.
* Decoder errors, unsupported binary payloads, exhausted engines, invalid output, size overflow or timeout prevent forwarding the original media. The worker shares one time budget across engines and PDF inspection shares one deadline across all pages. A timed-out worker cannot retry. Recognition is best effort. A missed symbol or text may produce no detection. Use a policy that disallows media if inspection uncertainty is unacceptable.

Run from the checkout with the venv on PATH, the C++ tests built with Tesseract support, and a TrueType font available. Adapt the paths for your system.

```sh
python tests/ocr_codes.py --tessdata /opt/homebrew/share/tessdata --font '/System/Library/Fonts/Supplemental/Arial.ttf'
CAMOAI_BENCH_TESSDATA=/opt/homebrew/share/tessdata python scripts/ocr_benchmark.py
```
