# Local OCR and barcode inspection

Set `privacy.media` to `inspect` and point `privacy.ocr.command` at a trusted, local copy of `scripts/media_ocr.py`. Existing plain text and Tesseract TSV commands retain their file-based invocation. Only the worker below enables barcode inspection. Use absolute paths and keep the final `tsv` argument.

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

Install Python 3 with Pillow, ZXing-C++ and the selected local engines. The following versions were tested on macOS with Python 3.13. Install Tesseract language data separately. PDF masking with TSV requires PyMuPDF in `python3 -I` on PATH. Check its AGPL/commercial licensing before deployment. Plain output and shadow inspection use Poppler (`pdfinfo`, `pdftoppm`). The existing PNG/JPEG painter also needs Pillow in `python3 -I` on PATH. The worker runs without a shell. Its Python imports must work in isolated mode.

```sh
python3 -m venv /opt/camo-ocr
/opt/camo-ocr/bin/python -m pip install PyMuPDF Pillow==12.2.0 zxing-cpp==3.2.3 tesserocr==2.13.0 rapidocr-onnxruntime==1.2.3
export PATH=/opt/camo-ocr/bin:$PATH
```

* `--engines` selects a comma-separated order, default `tesseract,rapidocr`. Specify one name to disable switching. Tesseract uses `--tessdata` and `--lang` (e.g. `pol+eng`). RapidOCR uses its packaged ONNX models and returns line boxes. It can cover more text than Tesseract word boxes.
* Import, initialization, recognition or invalid word geometry failures try the next engine. `--min-confidence 70` also retries if any score falls below 70 on a 0–100 scale (default 0). Low-confidence text is included for policy checks on successful retry. An empty result after low confidence cannot clear the page. `--retry-empty` requires nonempty OCR even on blank or code-only pages. By default a successful blank page is valid.
* Automatic grayscale conversion, contrast stretching for low dynamic range and inversion of dark backgrounds preserve pixel coordinates. `--no-enhance` sends the original RGB raster to OCR. Codes are read independently from the original raster, including rotated codes. The worker rejects multiple frames, nonstandard EXIF orientation, images over 20 million pixels and nonopaque pixels. Discarding alpha can hide visible text. Fully opaque RGBA images are accepted.
* `--codes-v1` reserves a private stdout format. Each record contains tab-separated x, y, width, height and UTF-8 byte count followed by a tab, newline and the exact payload. `END` on its own line terminates records before page TSV. Never log stdout. Each payload goes through policy independently of OCR text. A block denies the request. Sensitive PNG/JPEG regions are painted over in full. PDF pages are checked for blocks even after earlier matches. Other formats requiring repaint are removed.
* Decoder errors, unsupported binary payloads, exhausted engines, invalid output, size overflow or timeout prevent forwarding the original media. The worker shares one time budget across engines and PDF inspection shares one deadline across all pages. A timed-out worker cannot retry. Recognition is best effort. A missed symbol or text may produce no detection. Use a policy that disallows media if inspection uncertainty is unacceptable.

## Optional English handwriting recognition

Add `"--handwriting-model", "/opt/camo-ocr/models/trocr"` before `"{input}"` in the worker command. The worker keeps the printed OCR results and adds English line readings for policy checks. A match in a handwritten line masks the whole line. `--lang` only selects Tesseract languages.

Install the extra Python packages and provision the [quantized TrOCR model](https://huggingface.co/Xenova/trocr-small-handwritten/tree/02bea33ca09a70e2e2d91140a7e6e1a729606a5b) before running offline. Run these commands in the OCR environment during setup.

```sh
/opt/camo-ocr/bin/python -m pip install numpy onnxruntime
model=/opt/camo-ocr/models/trocr
mkdir -p "$model/onnx"
for file in tokenizer.json onnx/encoder_model_quantized.onnx onnx/decoder_model_quantized.onnx; do
  curl -fL "https://huggingface.co/Xenova/trocr-small-handwritten/resolve/02bea33ca09a70e2e2d91140a7e6e1a729606a5b/$file" -o "$model/$file" || exit 1
done
```

The model reads every horizontal band of dark ink, including printed text. Use high-contrast lines separated by at least three blank pixel rows. Columns, grids, skew and touching lines can merge into one region. More than 64 bands, an incomplete decode after 64 tokens or a score below `--min-confidence` fails inspection.

To test the worker and policy handling with a Tesseract-enabled build, download the [sample handwritten line](https://huggingface.co/datasets/Xenova/transformers.js-docs/resolve/main/handwriting.jpg) and run `python -B tests/ocr_handwriting.py build/camo_core_tests /usr/share/tesseract-ocr/5/tessdata "$model" handwriting.jpg` from the repository root in the OCR environment.

Each active worker loads its own model. Allow extra memory and CPU time, especially on multi-page PDFs. Handwriting recognition may miss or misread names, numbers and addresses. Test representative samples before relying on it for redaction.

## Optional face and identity document masking

Add `"--visual-pii"` immediately after `"--codes-v1"` in the command above. Install **one** OpenCV 4.x distribution in the worker environment. Both distributions provide `cv2` and the frontal face cascade. The worker loads the model locally on first use.

* With RapidOCR, add `'opencv-python>=4.10,<5'` to the installation command above. RapidOCR already depends on `opencv-python`.
* For Tesseract alone, use `"--engines", "tesseract"` and replace `rapidocr-onnxruntime==1.2.3` in the installation command with `'opencv-python-headless>=4.10,<5'`.

OpenCV detects frontal faces and the painter masks each detected region with padding. The detector does not identify people. It can miss small, rotated, obscured or side-facing faces. The worker scales the longer edge down to at most 1600 pixels and searches for faces at least 24 pixels across at that scale.

A machine-readable zone pattern or a Polish or English identity card or passport heading with at least two distinct field labels triggers masking of the **entire image or PDF page**. Use `pol+eng` and install both language packs for Polish documents. This heuristic can miss unreadable or unfamiliar documents and can cover unrelated content on the same page. It does not authenticate documents. Text and code checks still run, including block rules.

The option extends the private protocol with `VISUAL` followed by a tab and a geometry record with zero payload length. `VISUAL-END` replaces `END` even when there are no detections. Mismatched workers and detector errors fail inspection.

Run the optional integration test from the repository root with a Tesseract-enabled test build. Only the test needs `scikit-image` for its sample portrait.

```sh
uv run --no-project --with 'opencv-python-headless>=4.10,<5' --with pillow --with zxing-cpp --with tesserocr --with scikit-image python -B tests/ocr_visual.py build/camo_core_tests /usr/share/tesseract-ocr/5/tessdata
```

## Worker lifetime and PDF output

The bundled `media_ocr.py --codes-v1` command uses two process slots per proxy, started on demand. Each slot serves one image at a time over a private socket. Request and response frames use a network-order 32-bit sequence number and 32-bit payload length. Engines load on first use. Tesseract clears its page and adaptive classifier between images. A command change replaces the selected worker. Queueing counts against the timeout. A crash, incomplete frame or timeout discards the worker and fails the current inspection. The next request can start a replacement. Proxy shutdown terminates and reaps both workers. Restart the proxy after replacing model files in place.

With TSV and masking enabled, each PDF is rebuilt as an image-only document, including clean pages. Native word boxes and OCR boxes share a raster with a 2400-pixel long edge. The bundled worker also checks codes. Each changed raster is checked again before assembly. Source objects, attachments, metadata, links and selectable text are discarded. The page order and displayed dimensions are preserved. The limit is 32 pages and the media byte limit also applies to intermediate streams. Missing dependencies, invalid geometry and failed verification remove the attachment. Plain text OCR lacks coordinates and retains removal on detection.

Run from the checkout with the venv on PATH, the C++ tests built with Tesseract support, `pypdf` and the `tesseract` CLI installed, and a TrueType font available. Adapt the paths for your system.

```sh
python tests/ocr_codes.py --tessdata /opt/homebrew/share/tessdata --font '/System/Library/Fonts/Supplemental/Arial.ttf'
CAMOAI_BENCH_TESSDATA=/opt/homebrew/share/tessdata python scripts/ocr_benchmark.py
```
