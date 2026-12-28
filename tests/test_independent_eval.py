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
        assert json.loads(output.getvalue()) == report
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


counts = dict(tp=1, fp=1, fn=0)
for invalid in (dict(tp=True), dict(precision=1.0), dict(recall=0.0)):
    reported = dict(counts, precision=0.5, recall=1.0)
    reported.update(invalid)
    try:
        check_counts(counts.copy(), reported)
    except ValueError:
        continue
    raise AssertionError('inconsistent evaluator metrics accepted')

# Moving errors between cases preserves both total and per-category scores.
a, b = 'a' * 16, 'b' * 16
hit, miss = ['person:tp:0'], ['person:fn:0', 'email:fp:2-5']
delta, errors = compare({a: hit, b: miss}, {a: miss, b: hit})
assert all(not any(row.values()) for row in delta.values())
assert errors['new_leaks'] == [dict(case_id=a, category='person', position='0')]
assert errors['new_false_positives'] == [dict(case_id=a, category='email', position='2-5')]
delta, errors = compare({a: miss}, {a: hit})
assert delta['email']['fp'] == -1 and not any(errors.values())
assert compare({a: miss}, {a: ['person:fn:0', 'email:fp:2-6']})[1]['new_false_positives']
for invalid in ({}, {b: hit}, {a: ['raw input']}, {a: []}, {a: hit * 2},
                {a: ['email:tp:0']}, {a: hit + ['email:fp:5-2']}):
    try:
        compare({a: hit}, invalid)
    except ValueError:
        continue
    raise AssertionError('invalid case data accepted')

# S1: a wrong label must be a miss of the actual class and a false positive of the predicted class.
report = evaluate_case(
    ["en\t[person:Anna]\n"],
    {"Anna": response("Anna", spans=[{"start": 0, "end": 4, "label": "email", "action": "mask"}])},
)
assert report["class_labels_available"] is True
assert report["scores"]["total"] == {"tp": 1, "fp": 0, "fn": 0}
assert report["coverage"]["tp"] == 4 and report["coverage"]["recall"] == 1.0
assert report["classes"]["person"]["tp"] == 0 and report["classes"]["person"]["fn"] == 1
assert report["classes"]["person"]["recall"] == 0.0
assert list(report['cases'].values()) == [['person:covered:0', 'email:fp:0-4']]
covered = ['person:covered:0', 'email:fp:0-4']
_, errors = compare({a: hit}, {a: covered})
assert errors['new_class_misses'] and not errors['new_leaks']
_, errors = compare({a: covered}, {a: ['person:fn:0']})
assert errors['new_leaks'] and not errors['new_class_misses']
_, errors = compare({a: miss}, {a: ['person:covered:0', 'email:fp:2-5']})
assert not any(errors.values())
assert 'Anna' not in json.dumps(report)
assert report["classes"]["email"]["tp"] == 0 and report["classes"]["email"]["fp"] == 1
assert report["classes"]["email"]["precision"] == 0.0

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
        masked=3,
    )},
)
assert report["scores"]["total"] == {"tp": 2, "fp": 1, "fn": 0}
assert report["classes"]["person"]["tp"] == 1
assert report["classes"]["person"]["fp"] == 0
assert report["classes"]["person"]["precision"] == 1.0
assert report["classes"]["email"]["tp"] == 1
assert report["classes"]["email"]["fp"] == 1
assert report["classes"]["email"]["precision"] == 0.5

# S2: adjacent masks in preview-only output are reported as merged with full character coverage.
report = evaluate_case(
    ["en\t[person:\u017ban][person:Jan]\n"],
    {"\u017banJan": response(
        "\u017banJan",
        preview="CAMO_aaa_CAMO_aaa_",
        masked=2,
    )},
)
assert report["class_labels_available"] is False
assert "classes" not in report
assert report["scores"]["total"] == {"tp": 0, "fp": 1, "fn": 2}
assert report["coverage"]["tp"] == 6
assert report["coverage"]["fp"] == 0 and report["coverage"]["fn"] == 0
assert report["coverage"]["recall"] == 1.0 and report["coverage"]["precision"] == 1.0
assert report["merged_groups"] == 1 and report["merged_cases"] == 1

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
assert report["scores"]["total"] == {"tp": 2, "fp": 0, "fn": 0}
assert report["classes"]["person"]["tp"] == 2
assert report["classes"]["person"]["precision"] == 1.0
assert report["classes"]["person"]["recall"] == 1.0

# Offsets inside a multibyte character are rejected instead of silently shifting spans.
try:
    evaluate_case(
        ["en\t[person:\u017ban]\n"],
        {"\u017ban": response(
            "\u017ban",
            spans=[{"start": 1, "end": 3, "label": "person", "action": "mask"}],
        )},
    )
except RuntimeError as error:
    assert "UTF-8 character boundary" in str(error)
else:
    raise AssertionError("invalid UTF-8 boundary was accepted")

print("independent evaluator regression tests passed")