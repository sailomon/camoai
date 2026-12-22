#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Validate benchmark span reconstruction against known offsets.

Covers irreversible redactions, repeated delimiters, adjacent masks and Unicode
strings. Ambiguous mappings are flagged and their character-coverage difference
against the expected span is quantified in aggregate; no fixture text is emitted.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import _align_masked_spans_detailed  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "span_reconstruction.json"


def _covered(text: str, spans: list[tuple[int, int]]) -> set[int]:
    covered: set[int] = set()
    for begin, end in spans:
        covered.update(range(max(0, begin), min(len(text), end)))
    return covered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text())
    mismatches = 0
    ambiguous = 0
    fallback = 0
    expected_ambiguous = 0
    character_delta = 0
    results = []
    for case in fixture["cases"]:
        text, masked = case["text"], case["masked"]
        spans, report = _align_masked_spans_detailed(text, masked)
        actual = [[begin, end] for begin, end, _label in spans]
        expected = case["expected"]
        matched = actual == expected
        if not matched:
            mismatches += 1
        ambiguous += int(report["ambiguous"])
        fallback += int(report["fallback"])
        expected_ambiguous += int(case.get("ambiguous", False))
        expected_set = _covered(text, [tuple(span) for span in expected])
        actual_set = _covered(text, [tuple(span) for span in actual])
        delta = len(expected_set ^ actual_set)
        character_delta += delta
        results.append({
            "id": case["id"],
            "matched": matched,
            "ambiguous": report["ambiguous"],
            "expected_ambiguous": case.get("ambiguous", False),
            "solutions": report["solutions"],
            "character_delta": delta,
            "fallback": report["fallback"],
        })
    report = {
        "schema": "camoai-span-reconstruction-v1",
        "aggregate_only": True,
        "cases": len(fixture["cases"]),
        "mismatches": mismatches,
        "ambiguous_cases": ambiguous,
        "expected_ambiguous_cases": expected_ambiguous,
        "fallback_cases": fallback,
        "character_coverage_delta": character_delta,
        "results": results,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({key: report[key] for key in (
        "cases", "mismatches", "ambiguous_cases", "expected_ambiguous_cases",
        "fallback_cases", "character_coverage_delta")}, sort_keys=True))
    failed = (
        mismatches
        or fallback
        or ambiguous != expected_ambiguous
        or character_delta != 0
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
