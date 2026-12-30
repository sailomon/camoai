#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure prose date-of-birth coverage and precision.

Runs `camoai scan --stdin --json` over a synthetic prose fixture, derives masked
character spans from the preview and reports coverage and precision for the
category. Unrelated dates are checked as false-positive controls. Only
aggregate counts/ratios are written; no fixture text or entity value is retained.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import _align_masked_spans

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "prose_pii.json"
CATEGORIES = ("date_of_birth",)


def scan(binary: Path, text: str, config: Path) -> tuple[int, dict]:
    env = os.environ.copy()
    env.pop("CAMOAI_CONFIG", None)
    result = subprocess.run(
        [str(binary), "scan", "--stdin", "--json", "--config", str(config)],
        input=text, capture_output=True, text=True, env=env, timeout=120,
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {"error": result.stdout + result.stderr}
    return result.returncode, payload


def parse_shard(value: str) -> tuple[int, int]:
    try:
        index, count = (int(part) for part in value.split("/"))
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("expected INDEX/COUNT")
    if count < 1 or not 1 <= index <= count:
        raise argparse.ArgumentTypeError("expected INDEX/COUNT with 1 <= INDEX <= COUNT")
    return index, count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--shard", type=parse_shard, metavar="INDEX/COUNT")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text())
    cases = fixture["cases"]
    if args.shard:
        index, count = args.shard
        cases = [case for position, case in enumerate(cases)
                 if position % count == index - 1]
    stats = {category: {"cases": 0, "gold_spans": 0, "protected_spans": 0,
                        "masked_chars": 0, "masked_gold_chars": 0,
                        "false_positives": 0, "unrelated_leaks": 0}
             for category in CATEGORIES}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump({"enabled": ["date_of_birth"]}, handle)
        config = Path(handle.name)
    try:
        for case in cases:
            category = case["category"]
            stats[category]["cases"] += 1
            text = case["text"]
            code, payload = scan(args.binary, text, config)
            if code not in (0, 1) or payload.get("error") or "preview" not in payload:
                raise SystemExit(f"scan failed for fixture case {case['id']}: {payload}")
            preview = payload.get("preview", "")
            spans = _align_masked_spans(text, preview) if preview != text else []
            masked = [False] * len(text)
            for begin, end, _label in spans:
                for index in range(max(0, begin), min(len(text), end)):
                    masked[index] = True
            gold_flags = [False] * len(text)
            gold_spans = []
            for value in case["gold"]:
                position = text.find(value)
                if position < 0:
                    raise SystemExit(f"gold value missing in fixture case {case['id']}")
                for found in range(position, position + len(value)):
                    if found < len(text):
                        gold_flags[found] = True
                gold_spans.append((position, position + len(value)))
            protected = 0
            for begin, end in gold_spans:
                if all(masked[index] for index in range(begin, end)
                       if not text[index].isspace()):
                    protected += 1
            masked_total = sum(1 for index, flag in enumerate(masked)
                               if flag and not text[index].isspace())
            masked_gold = sum(1 for index, flag in enumerate(masked)
                              if flag and gold_flags[index] and not text[index].isspace())
            stats[category]["gold_spans"] += len(gold_spans)
            stats[category]["protected_spans"] += protected
            stats[category]["masked_chars"] += masked_total
            stats[category]["masked_gold_chars"] += masked_gold
            if preview != text:
                if not gold_spans:
                    stats[category]["false_positives"] += 1
            for value in case.get("unrelated", []):
                if value not in preview:
                    stats[category]["unrelated_leaks"] += 1
    finally:
        config.unlink(missing_ok=True)
        preview = payload.get("preview", "")
        spans = _align_masked_spans(text, preview) if preview != text else []
        masked = [False] * len(text)
        for begin, end, _label in spans:
            for index in range(max(0, begin), min(len(text), end)):
                masked[index] = True
        gold_flags = [False] * len(text)
        gold_spans = []
        for value in case["gold"]:
            position = text.find(value)
            if position < 0:
                raise SystemExit(f"gold value missing in fixture case {case['id']}")
            for found in range(position, position + len(value)):
                if found < len(text):
                    gold_flags[found] = True
            gold_spans.append((position, position + len(value)))
        protected = 0
        for begin, end in gold_spans:
            if all(masked[index] for index in range(begin, end)
                   if not text[index].isspace()):
                protected += 1
        masked_total = sum(1 for index, flag in enumerate(masked)
                           if flag and not text[index].isspace())
        masked_gold = sum(1 for index, flag in enumerate(masked)
                          if flag and gold_flags[index] and not text[index].isspace())
        stats[category]["gold_spans"] += len(gold_spans)
        stats[category]["protected_spans"] += protected
        stats[category]["masked_chars"] += masked_total
        stats[category]["masked_gold_chars"] += masked_gold
        if preview != text:
            if not gold_spans:
                stats[category]["false_positives"] += 1
        for value in case.get("unrelated", []):
            if value not in preview:
                stats[category]["unrelated_leaks"] += 1
    report = {
        "schema": "camoai-prose-pii-v1",
        "aggregate_only": True,
        "by_category": {
            category: {
                **values,
                "coverage": (values["protected_spans"] / values["gold_spans"])
                if values["gold_spans"] else None,
                "precision": (values["masked_gold_chars"] / values["masked_chars"])
                if values["masked_chars"] else 1.0,
            }
            for category, values in stats.items()
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({category: {"coverage": values["coverage"],
                                 "precision": values["precision"],
                                 "false_positives": values["false_positives"]}
                      for category, values in report["by_category"].items()}, sort_keys=True))
    failed = any(
        values["false_positives"] or values["unrelated_leaks"] or
        (values["gold_spans"] and values["protected_spans"] != values["gold_spans"]) or
        values["precision"] < 1.0
        for values in report["by_category"].values())
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
