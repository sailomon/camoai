#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure deterministic language-specific PII coverage and precision.

Runs `camoai scan --stdin --json` over a synthetic Polish and English
fixture covering inflected/diacritic local addresses and national identifiers.
The report is grouped by language and category and keeps only aggregate counts,
ratios and offsets; no fixture text or raw PII is retained.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import _align_masked_spans  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "multilingual_local_pii.json"


def scan(binary: Path, text: str, config: Path | None = None) -> tuple[int, dict]:
    env = os.environ.copy()
    env.pop("CAMOAI_CONFIG", None)
    command = [str(binary), "scan", "--stdin", "--json"]
    if config is not None:
        command += ["--config", str(config)]
    result = subprocess.run(
        command, input=text,
        capture_output=True, text=True, env=env, timeout=120,
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {"error": result.stdout + result.stderr}
    return result.returncode, payload


def _stats() -> dict:
    return {
        "cases": 0,
        "gold_spans": 0,
        "protected_spans": 0,
        "masked_chars": 0,
        "masked_gold_chars": 0,
        "false_positives": 0,
        "unrelated_leaks": 0,
    }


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
    parser.add_argument("--enabled", action="append", default=[], metavar="DETECTOR")
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text())
    cases = fixture["cases"]
    if args.shard:
        index, count = args.shard
        cases = [case for position, case in enumerate(cases)
                 if position % count == index - 1]
    config_path = None
    if args.enabled:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"enabled": args.enabled}, handle)
            config_path = Path(handle.name)
    by_language: dict[str, dict[str, dict]] = {}
    for case in cases:
        language = case.get("language", "unspecified")
        category = case["category"]
        stats = by_language.setdefault(language, {}).setdefault(category, _stats())
        stats["cases"] += 1
        text = case["text"]
        code, payload = scan(args.binary, text, config_path)
        if code not in (0, 1) or payload.get("error"):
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
        protected = sum(
            1 for begin, end in gold_spans
            if all(masked[index] for index in range(begin, end) if not text[index].isspace())
        )
        masked_total = sum(1 for index, flag in enumerate(masked)
                           if flag and not text[index].isspace())
        masked_gold = sum(1 for index, flag in enumerate(masked)
                          if flag and gold_flags[index] and not text[index].isspace())
        stats["gold_spans"] += len(gold_spans)
        stats["protected_spans"] += protected
        stats["masked_chars"] += masked_total
        stats["masked_gold_chars"] += masked_gold
        if preview != text and not gold_spans:
            stats["false_positives"] += 1
        for value in case.get("unrelated", []):
            if value not in preview:
                stats["unrelated_leaks"] += 1
    if config_path is not None:
        config_path.unlink(missing_ok=True)

    def finalize(stats: dict) -> dict:
        return {
            **stats,
            "coverage": stats["protected_spans"] / stats["gold_spans"]
            if stats["gold_spans"] else None,
            "precision": stats["masked_gold_chars"] / stats["masked_chars"]
            if stats["masked_chars"] else 1.0,
        }

    report = {
        "schema": "camoai-multilingual-local-pii-v1",
        "aggregate_only": True,
        "by_language": {
            language: {
                category: finalize(stats)
                for category, stats in sorted(categories.items())
            }
            for language, categories in sorted(by_language.items())
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    summary = {
        language: {
            category: {
                "coverage": values["coverage"],
                "precision": values["precision"],
                "false_positives": values["false_positives"],
                "unrelated_leaks": values["unrelated_leaks"],
            }
            for category, values in categories.items()
        }
        for language, categories in report["by_language"].items()
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    failed = any(
        values["false_positives"] or values["unrelated_leaks"]
        or (values["gold_spans"] and values["protected_spans"] != values["gold_spans"])
        or values["precision"] < 1.0
        for categories in report["by_language"].values()
        for values in categories.values()
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
