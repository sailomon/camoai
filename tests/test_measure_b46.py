# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import measure_b46 as b46


def mask(text, spans):
    covered = bytearray(len(text))
    for start, end in spans:
        covered[start:end] = b"\x01" * (end - start)
    return covered


class MeasureB46(unittest.TestCase):
    def test_classify_miss_type(self):
        text = "Anna Kowalska"
        end = len(text)
        self.assertEqual(b46.classify_miss_type(text, mask(text, []), 0, end), "complete")
        self.assertEqual(
            b46.classify_miss_type(text, mask(text, [(0, end)]), 0, end),
            "fully_protected",
        )
        self.assertEqual(
            b46.classify_miss_type(text, mask(text, [(0, 4)]), 0, end), "suffix"
        )
        self.assertEqual(
            b46.classify_miss_type(text, mask(text, [(5, end)]), 0, end), "prefix"
        )
        self.assertEqual(
            b46.classify_miss_type(text, mask(text, [(1, 3)]), 0, end), "both_edges"
        )
        self.assertEqual(
            b46.classify_miss_type(text, mask(text, [(0, 1), (12, 13)]), 0, end),
            "internal_gap",
        )

    def test_analyze_document_uses_camo_coverage(self):
        doc = {
            "text": "Anna Kowalska",
            "spans": [[0, 13, 1.0, "PERSON", "direct"]],
        }
        competitor = {"spans": [[0, 13]]}
        rows = list(b46.analyze_document(doc, {"spans": [[0, 4]]}, competitor))
        self.assertEqual(rows, [("PERSON", "direct", 0, 13, 4, "suffix")])
        partial_competitor = {"spans": [[0, 4]]}
        self.assertEqual(list(b46.analyze_document(doc, {"spans": []}, partial_competitor)), [])

    def _run_cli(self, corpora, camo, competitor):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, rows in (("corpora", corpora), ("camo", camo),
                               ("competitor", competitor)):
                paths[name] = Path(tmp) / f"{name}.jsonl"
                if isinstance(rows, str):
                    paths[name].write_text(rows)
                else:
                    paths[name].write_text(
                        "".join(json.dumps(row) + "\n" for row in rows))
            cmd = [sys.executable,
                   Path(__file__).resolve().parents[1] / "scripts/measure_b46.py",
                   "--corpora", str(paths["corpora"]),
                   "--camo", str(paths["camo"]),
                   "--competitor", str(paths["competitor"]),
                   "--languages", "pl"]
            return subprocess.run(cmd, capture_output=True, text=True)

    def test_invalid_inputs(self):
        secret = "secret-b46-id"
        text = "Anna Kowalska"
        digest = hashlib.sha256(text.encode()).hexdigest()
        doc = {
            "id": secret,
            "text": text,
            "lang": "pl",
            "spans": [[0, 13, 1.0, "PERSON", "direct"]],
        }
        prediction = {"id": secret, "sha256": digest, "spans": [[0, 4]]}
        def missing(row, key):
            return {k: v for k, v in row.items() if k != key}
        cases = [
            ("empty_corpora", "", [prediction], [prediction]),
            ("empty_camo", [doc], "", [prediction]),
            ("empty_competitor", [doc], [prediction], ""),
            ("malformed_corpora_json", '{"id": "' + secret, [prediction], [prediction]),
            ("malformed_prediction_json", [doc], '{"id": "' + secret, [prediction]),
            ("missing_text_field", [missing(doc, "text")], [prediction], [prediction]),
            ("missing_prediction_hash", [doc], [missing(prediction, "sha256")], [prediction]),
            ("duplicate_corpus_id", [doc, doc], [prediction], [prediction]),
            ("duplicate_prediction_id", [doc], [prediction, prediction], [prediction]),
        ]
        for name, corpora, camo, competitor in cases:
            with self.subTest(name=name):
                result = self._run_cli(corpora, camo, competitor)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)
                self.assertNotIn(secret, result.stderr)
                self.assertNotIn(text, result.stderr)


if __name__ == "__main__":
    unittest.main()
