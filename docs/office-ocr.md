# Embedded image inspection in Office documents

With `privacy.ocr_command` configured, the ZIP scanner sends raster images in DOCX (`word/media/`), PPTX (`ppt/media/`) and XLSX (`xl/media/`) through the configured local OCR command. Paths are matched case-insensitively even when the attachment is labeled as a generic ZIP. The scanner checks stored and deflated entries without extracting archive paths to disk. External links are never fetched.

OCR text and enabled barcode results use the same detection rules as PDF pages. A block rule stops the request. A sensitive finding requiring removal drops the entire attachment because the scanner cannot safely replace individual images in the package. Clean files retain their original bytes. With OCR disabled, only the existing binary and text scans run.

The input and cumulative expanded data are each limited to 16 MiB. Up to 32 media entries share one `ocr_timeout_ms` deadline. Each OCR call also uses `ocr_max_output_bytes`. Exceeding a limit, malformed ZIP records, encrypted entries, unsupported media (including vector graphics or video in the media folders), and OCR failures cause attachment removal. A successful OCR run with no text is allowed. OCR accuracy depends on the configured engine.
