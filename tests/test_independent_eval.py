#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for independent evaluator boundary, coverage and class scoring."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from test_independent_quality import check_counts, compare

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("independent_eval", SCRIPTS / "independent_eval.py")
evaluator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluator)

FAKE_BINARY = '''#!/usr/bin/env python3
import json
import sys
responses = json.loads({responses!r})
text = sys.stdin.read()
print(json.dumps(responses[text], sort_keys=True))
'''


def evaluate_case(lines, responses):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "dev.tsv").write_text("".join(lines), encoding="utf8")
        binary = root / "fake-scan.py"
        binary.write_text(FAKE_BINARY.format(responses=json.dumps(responses)), encoding="utf8")
        binary.chmod(0o755)
        old_root = evaluator.ROOT
        evaluator.ROOT = root
        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                report = evaluator.evaluate(str(binary), "dev", expect_ner=False)
        finally:
            evaluator.ROOT = old_root
        if json.loads(output.getvalue()) != report:
            raise AssertionError("evaluator stdout does not match returned report")
    return report


def response(text, *, spans=None, masked=1, redacted=0, preview="CAMO_aaa_"):
    result = {
        "blocked": False,
        "ner_enabled": False,
        "rules": {},
        "preview": preview,
        "masked": masked,
        "redacted": redacted,
    }
    if spans is not None:
        result["spans"] = spans
    return result


class IndependentEvaluatorTests(unittest.TestCase):
    def test_check_counts_rejects_inconsistent_metrics(self):
        counts = dict(tp=1, fp=1, fn=0)
        for invalid in (dict(tp=True), dict(precision=1.0), dict(recall=0.0)):
            with self.subTest(invalid=invalid):
                reported = dict(counts, precision=0.5, recall=1.0)
                reported.update(invalid)
                with self.assertRaises(ValueError):
                    check_counts(counts.copy(), reported)

    def test_compare_scores_case_differences_and_rejects_invalid_data(self):
        # Moving errors between cases preserves both total and per-category scores.
        a, b = 'a' * 16, 'b' * 16
        hit, miss = ['person:tp:0'], ['person:fn:0', 'email:fp:2-5']
        delta, errors = compare({a: hit, b: miss}, {a: miss, b: hit})
        self.assertTrue(all(not any(row.values()) for row in delta.values()))
        self.assertEqual(errors['new_leaks'], [dict(case_id=a, category='person', position='0')])
        self.assertEqual(errors['new_false_positives'], [dict(case_id=a, category='email', position='2-5')])
        delta, errors = compare({a: miss}, {a: hit})
        self.assertEqual(delta['email']['fp'], -1)
        self.assertFalse(any(errors.values()))
        self.assertTrue(compare({a: miss}, {a: ['person:fn:0', 'email:fp:2-6']})[1]['new_false_positives'])
        for invalid in ({}, {b: hit}, {a: ['raw input']}, {a: []}, {a: hit * 2},
                        {a: ['email:tp:0']}, {a: hit + ['email:fp:5-2']}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    compare({a: hit}, invalid)

    def test_wrong_label_is_miss_and_false_positive(self):
        # S1: a wrong label must be a miss of the actual class and a false positive of the predicted class.
        report = evaluate_case(
            ["en\t[person:Anna]\n"],
            {"Anna": response("Anna", spans=[{"start": 0, "end": 4, "label": "email", "action": "mask"}])},
        )
        self.assertIs(report["class_labels_available"], True)
        self.assertEqual(report["scores"]["total"], {"tp": 1, "fp": 0, "fn": 0})
        self.assertEqual(report["coverage"]["tp"], 4)
        self.assertEqual(report["coverage"]["recall"], 1.0)
        self.assertEqual(report["classes"]["person"]["tp"], 0)
        self.assertEqual(report["classes"]["person"]["fn"], 1)
        self.assertEqual(report["classes"]["person"]["recall"], 0.0)
        self.assertEqual(list(report['cases'].values()), [['person:covered:0', 'email:fp:0-4']])
        a = 'a' * 16
        hit, miss = ['person:tp:0'], ['person:fn:0', 'email:fp:2-5']
        covered = ['person:covered:0', 'email:fp:0-4']
        _, errors = compare({a: hit}, {a: covered})
        self.assertTrue(errors['new_class_misses'])
        self.assertFalse(errors['new_leaks'])
        _, errors = compare({a: covered}, {a: ['person:fn:0']})
        self.assertTrue(errors['new_leaks'])
        self.assertFalse(errors['new_class_misses'])
        _, errors = compare({a: miss}, {a: ['person:covered:0', 'email:fp:2-5']})
        self.assertFalse(any(errors.values()))
        self.assertNotIn('Anna', json.dumps(report))
        self.assertEqual(report["classes"]["email"]["tp"], 0)
        self.assertEqual(report["classes"]["email"]["fp"], 1)
        self.assertEqual(report["classes"]["email"]["precision"], 0.0)

    def test_spurious_span_of_other_class_preserves_precision(self):
        # S1: a spurious span of another class must not reduce this class's precision.
        report = evaluate_case(
            ["en\t[person:Anna] [email:a@b.pl] cc\n"],
            {"Anna a@b.pl cc": response(
                "Anna a@b.pl cc",
                spans=[
                    {"start": 0, "end": 4, "label": "person", "action": "mask"},
                    {"start": 5, "end": 11, "label": "email", "action": "mask"},
                    {"start": 12, "end": 14, "label": "email", "action": "mask"},
                ],
                preview="CAMO_aaa_ CAMO_aaa_ CAMO_aaa_",
                masked=3,
            )},
        )
        self.assertEqual(report["scores"]["total"], {"tp": 2, "fp": 1, "fn": 0})
        self.assertEqual(report["classes"]["person"]["tp"], 1)
        self.assertEqual(report["classes"]["person"]["fp"], 0)
        self.assertEqual(report["classes"]["person"]["precision"], 1.0)
        self.assertEqual(report["classes"]["email"]["tp"], 1)
        self.assertEqual(report["classes"]["email"]["fp"], 1)
        self.assertEqual(report["classes"]["email"]["precision"], 0.5)

    def test_adjacent_preview_masks_are_reported_as_merged(self):
        # S2: adjacent masks in preview-only output are reported as merged with full character coverage.
        report = evaluate_case(
            ["en\t[person:\u017ban][person:Jan]\n"],
            {"\u017banJan": response(
                "\u017banJan",
                preview="CAMO_aaa_CAMO_aaa_",
                masked=2,
            )},
        )
        self.assertIs(report["class_labels_available"], False)
        self.assertNotIn("classes", report)
        self.assertEqual(report["scores"]["total"], {"tp": 0, "fp": 1, "fn": 2})
        self.assertEqual(report["coverage"]["tp"], 6)
        self.assertEqual(report["coverage"]["fp"], 0)
        self.assertEqual(report["coverage"]["fn"], 0)
        self.assertEqual(report["coverage"]["recall"], 1.0)
        self.assertEqual(report["coverage"]["precision"], 1.0)
        self.assertEqual(report["merged_groups"], 1)
        self.assertEqual(report["merged_cases"], 1)

    def test_multibyte_labeled_byte_offsets_are_converted_to_code_points(self):
        # S2: labeled UTF-8 byte offsets are converted once to code points for multibyte prefixes.
        report = evaluate_case(
            ["en\t[person:\u017ban][person:Jan]\n"],
            {"\u017banJan": response(
                "\u017banJan",
                spans=[
                    {"start": 0, "end": 4, "label": "person", "action": "mask"},
                    {"start": 4, "end": 7, "label": "person", "action": "mask"},
                ],
                preview="CAMO_aaa_CAMO_aaa_",
                masked=2,
            )},
        )
        self.assertEqual(report["scores"]["total"], {"tp": 2, "fp": 0, "fn": 0})
        self.assertEqual(report["classes"]["person"]["tp"], 2)
        self.assertEqual(report["classes"]["person"]["precision"], 1.0)
        self.assertEqual(report["classes"]["person"]["recall"], 1.0)

    def test_labeled_spans_must_match_real_preview(self):
        # A regression in substitution must not pass when labeled spans claim protection.
        with self.assertRaisesRegex(RuntimeError, "labeled spans do not match preview"):
            evaluate_case(
                ["en\t[person:Anna]\n"],
                {"Anna": response(
                    "Anna", preview="Anna", masked=1,
                    spans=[{"start": 0, "end": 4, "label": "person", "action": "mask"}],
                )},
            )

    def test_adjacent_labeled_spans_allow_merged_preview_replacements(self):
        report = evaluate_case(
            ["en\t[person:\u017ban][person:Jan]\n"],
            {"\u017banJan": response(
                "\u017banJan",
                spans=[
                    {"start": 0, "end": 4, "label": "person", "action": "mask"},
                    {"start": 4, "end": 7, "label": "person", "action": "mask"},
                ],
                preview="CAMO_aaa_CAMO_aaa_",
                masked=2,
            )},
        )
        self.assertEqual(report["scores"]["total"], {"tp": 2, "fp": 0, "fn": 0})

    def test_utf8_character_boundary_is_validated(self):
        # Offsets inside a multibyte character are rejected instead of silently shifting spans.
        with self.assertRaisesRegex(RuntimeError, "UTF-8 character boundary"):
            evaluate_case(
                ["en\t[person:\u017ban]\n"],
                {"\u017ban": response(
                    "\u017ban",
                    spans=[{"start": 1, "end": 3, "label": "person", "action": "mask"}],
                )},
            )


if __name__ == "__main__":
    unittest.main()