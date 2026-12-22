# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import unittest
from pathlib import Path
import sys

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


if __name__ == "__main__":
    unittest.main()
