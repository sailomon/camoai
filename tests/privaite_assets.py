# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Check the pinned PrivAiTe asset manifest and default Core ML fallback profile."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import fetch_privaite_model as assets  # noqa: E402


class PrivaiteAssetManifestTest(unittest.TestCase):
    def test_pinned_manifest_and_license(self):
        manifest = assets.load_manifest()
        self.assertEqual(manifest["repository"], "crp4222/privaite-pii-minilm")
        self.assertEqual(manifest["revision"], "e5f6a01d465c9a2489a74a95ff1151359b759213")
        self.assertEqual(manifest["license"]["name"], "BSD-3-Clause")
        self.assertEqual(manifest["license"]["file"], "LICENSE")
        by_destination = {entry["destination"]: entry for entry in manifest["files"]}
        for required in (
            "config.json",
            "tokenizer.json",
            "model_int8.onnx",
            "pilot_ane_256.mlpackage/Manifest.json",
            "pilot_ane_256.mlpackage/Data/com.apple.CoreML/model.mlmodel",
            "pilot_ane_256.mlpackage/Data/com.apple.CoreML/weights/weight.bin",
            "LICENSE",
            "NOTICE",
        ):
            self.assertIn(required, by_destination)
        self.assertEqual(by_destination["LICENSE"]["sha256"],
                         manifest["license"]["sha256"])

    def test_example_uses_pinned_coreml_and_fallback(self):
        example = json.loads((ROOT / "examples" / "camoai.ner.privaite.example.json").read_text())
        spec = example["ner"]["models"]["privaite"]
        self.assertEqual(spec["backend"], "auto")
        base = (ROOT / "examples").resolve()
        self.assertEqual((base / spec["model"]).resolve(),
                         (assets.DEFAULT_DEST / "pilot_ane_256.mlpackage").resolve())
        self.assertEqual((base / spec["fallback_model"]).resolve(),
                         (assets.DEFAULT_DEST / "model_int8.onnx").resolve())
        self.assertEqual((base / spec["config"]).resolve(),
                         (assets.DEFAULT_DEST / "config.json").resolve())
        self.assertEqual((base / spec["tokenizer"]["path"]).resolve(),
                         (assets.DEFAULT_DEST / "tokenizer.json").resolve())
        self.assertEqual(spec["max_tokens"], 256)

    def test_install_and_validation_docs(self):
        specialist = (ROOT / "docs" / "specialist-model.md").read_text()
        privacy = (ROOT / "docs" / "privacy.md").read_text()
        for text in (specialist, privacy):
            self.assertIn("scripts/fetch_privaite_model.py --dest build-assets/privaite", text)
            self.assertIn("scripts/fetch_privaite_model.py --dest build-assets/privaite --check", text)
        self.assertIn("config validate --config examples/camoai.ner.privaite.example.json", privacy)

    def test_verify_file_reports_missing_and_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "asset.bin"
            entry = {"size": 4, "sha256": "0" * 64}
            self.assertEqual(assets.verify_file(path, entry), "missing")
            path.write_bytes(b"test")
            entry["sha256"] = assets.sha256_file(path)
            self.assertIsNone(assets.verify_file(path, entry))
            self.assertIn("size mismatch", assets.verify_file(path, {**entry, "size": 5}))
            entry["sha256"] = "f" * 64
            self.assertIn("SHA-256 mismatch", assets.verify_file(path, entry))

    def test_download_writes_nested_path_and_rejects_mismatch(self):
        payload = b"pinned-coreml-asset"
        entry = {
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "pkg" / "Data" / "model.bin"
            with mock.patch.object(assets.urllib.request, "urlopen",
                                   return_value=io.BytesIO(payload)):
                assets.download("https://example.invalid/model.bin", destination, entry)
            self.assertEqual(destination.read_bytes(), payload)
            self.assertFalse(destination.with_suffix(".bin.part").exists())

            bad = Path(directory) / "pkg" / "Data" / "bad.bin"
            with mock.patch.object(assets.urllib.request, "urlopen",
                                   return_value=io.BytesIO(payload)):
                with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                    assets.download("https://example.invalid/bad.bin", bad,
                                    {**entry, "sha256": "0" * 64})
            self.assertFalse(bad.exists())
            self.assertFalse(bad.with_suffix(".bin.part").exists())


if __name__ == "__main__":
    unittest.main()
