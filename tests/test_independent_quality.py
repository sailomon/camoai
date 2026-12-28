#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Run frozen quality gates on the independent evaluation splits."""
from __future__ import annotations

import argparse
from collections import Counter
import re
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVALUATOR = ROOT / "scripts" / "independent_eval.py"
DEFAULT_MIN_TP = {"dev": 8, "heldout": 7}
DEFAULT_MAX_FP = {"dev": 0, "heldout": 1}
DEFAULT_PERSON_RECALL = 0.90
DEFAULT_PERSON_PRECISION = 0.90


def env_value(names, default, cast):
    for name in names:
        value = os.environ.get(name)
        if value is not None and value != "":
            try:
                return cast(value)
            except ValueError as error:
                raise SystemExit(f"invalid {name}: {error}")
    return default


BASELINE = ROOT / 'tests/fixtures/independent_quality.json'
METRICS = ('tp', 'fp', 'fn')


def categories(cases):
    if not isinstance(cases, dict) or not cases:
        raise ValueError('missing cases')
    counts = {}
    for case_id, events in cases.items():
        if not re.fullmatch('[a-f0-9]{16}', case_id) or not isinstance(events, list):
            raise ValueError('invalid case')
        indices = set()
        for event in events:
            if not re.fullmatch(r'[a-z][a-z0-9_]*:(?:(?:tp|fn|covered):[0-9]+|fp:[0-9]+-[0-9]+)', event):
                raise ValueError('invalid event')
            label, metric, position = event.split(':')
            if metric == 'fp':
                start, end = map(int, position.split('-'))
                if start >= end:
                    raise ValueError('invalid prediction bounds')
            else:
                if position in indices:
                    raise ValueError('duplicate gold index')
                indices.add(position)
                if metric == 'covered':
                    metric = 'fn'
            counts.setdefault(label, dict.fromkeys(METRICS, 0))[metric] += 1
    return counts


def gold_labels(events):
    return {index: label for label, metric, index in (e.split(':') for e in events)
            if metric != 'fp'}


def compare(previous, current):
    before, after = categories(previous), categories(current)
    if previous.keys() != current.keys():
        raise ValueError('corpus changed')
    delta = {label: {m: after.get(label, {}).get(m, 0) - before.get(label, {}).get(m, 0)
                     for m in METRICS} for label in before.keys() | after.keys()}
    errors = {'new_leaks': [], 'new_false_positives': [], 'new_class_misses': []}
    for case_id in sorted(current):
        old = Counter(previous[case_id])
        new = Counter(current[case_id])
        if gold_labels(old) != gold_labels(new):
            raise ValueError('gold annotation mismatch')
        for event in sorted((new - old).elements()):
            label, metric, position = event.split(':')
            detail = dict(case_id=case_id, category=label, position=position)
            if metric == 'fp':
                errors['new_false_positives'].append(detail)
            elif metric != 'tp':
                if metric == 'fn':
                    errors['new_leaks'].append(detail)
                if f'{label}:tp:{position}' in old:
                    errors['new_class_misses'].append(detail)
    return delta, errors


def check_counts(counts, reported):
    # Only emit validated counts and ratios computed from those counts.
    if any(type(reported[m]) is not int or reported[m] < 0 or reported[m] != counts[m]
           for m in METRICS):
        raise ValueError('invalid counts')
    for name, error in (('precision', 'fp'), ('recall', 'fn')):
        denominator = counts['tp'] + counts[error]
        counts[name] = counts['tp'] / denominator if denominator else None
        if reported[name] != counts[name]:
            raise ValueError('inconsistent ratio')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--split", choices=("dev", "heldout"), default="dev")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--expect-ner", choices=("on", "off"))
    parser.add_argument("--min-tp", type=int)
    parser.add_argument("--max-fp", type=int)
    parser.add_argument("--person-min-recall", type=float)
    parser.add_argument("--person-min-precision", type=float)
    parser.add_argument('--candidate', action='store_true', help='emit one baseline entry for review')
    args = parser.parse_args()

    mode = (args.expect_ner or os.environ.get("CAMOAI_QUALITY_EXPECT_NER") or "off")
    if mode not in ("on", "off"):
        raise SystemExit("CAMOAI_QUALITY_EXPECT_NER must be on or off")
    expected_ner = mode == "on"
    split = args.split
    upper = split.upper()

    config = args.config
    if config is None and os.environ.get("CAMOAI_QUALITY_CONFIG"):
        config = Path(os.environ["CAMOAI_QUALITY_CONFIG"])
    if config is None and expected_ner and os.environ.get("CAMOAI_CONFIG"):
        config = Path(os.environ["CAMOAI_CONFIG"])
    if config is not None:
        config = config.expanduser().resolve()

    min_tp = args.min_tp
    if min_tp is None:
        min_tp = env_value(
            [f"CAMOAI_QUALITY_{upper}_MIN_TP", "CAMOAI_QUALITY_MIN_TP"],
            DEFAULT_MIN_TP[split], int)
    max_fp = args.max_fp
    if max_fp is None:
        max_fp = env_value(
            [f"CAMOAI_QUALITY_{upper}_MAX_FP", "CAMOAI_QUALITY_MAX_FP"],
            DEFAULT_MAX_FP[split], int)
    person_recall = args.person_min_recall
    if person_recall is None:
        person_recall = env_value(
            [f"CAMOAI_QUALITY_{upper}_PERSON_MIN_RECALL",
             "CAMOAI_QUALITY_PERSON_MIN_RECALL"],
            DEFAULT_PERSON_RECALL, float)
    person_precision = args.person_min_precision
    if person_precision is None:
        person_precision = env_value(
            [f"CAMOAI_QUALITY_{upper}_PERSON_MIN_PRECISION",
             "CAMOAI_QUALITY_PERSON_MIN_PRECISION"],
            DEFAULT_PERSON_PRECISION, float)

    env = os.environ.copy()
    if config is not None:
        env["CAMOAI_CONFIG"] = str(config)
    else:
        env.pop("CAMOAI_CONFIG", None)
    command = [
        sys.executable, str(EVALUATOR),
        "--binary", str(args.binary.expanduser().resolve()),
        "--split", split,
        "--expect-ner", mode,
    ]
    proc = subprocess.run(command, capture_output=True, text=True, env=env,
                          timeout=600)
    if proc.returncode != 0:
        print(f"quality evaluation failed (exit {proc.returncode})", file=sys.stderr)
        return 1
    try:
        report = json.loads(proc.stdout)
        if not isinstance(report, dict) or report.get('split') != split or report.get('ner_enabled') is not expected_ner:
            print('invalid evaluation report, split or NER state', file=sys.stderr)
            return 1
    except json.JSONDecodeError as error:
        print(f"invalid evaluation output: {error}", file=sys.stderr)
        return 1

    failures = []
    try:
        cases = report['cases']
        classes = categories(cases)
        if report.get('class_labels_available') is not True or classes.keys() != report['classes'].keys():
            raise ValueError('missing categories')
        for label, counts in classes.items():
            check_counts(counts, report['classes'][label])
        coverage = {m: report['coverage'][m] for m in METRICS}
        check_counts(coverage, report['coverage'])
        merged_groups = report.get('merged_groups', 0)
        if type(merged_groups) is not int or merged_groups < 0:
            raise ValueError('invalid merged group count')
    except (KeyError, TypeError, ValueError, AttributeError):
        print('invalid or inconsistent labeled evaluation data', file=sys.stderr)
        return 1
    scores = report.get("scores", {})
    total = scores.get("total") if isinstance(scores, dict) else None
    if not isinstance(total, dict) or not all(
            type(total.get(name)) is int and total[name] >= 0
            for name in ("tp", "fp", "fn")):
        failures.append("missing total tp/fp/fn counts")
        total = {"tp": 0, "fp": 0, "fn": 0}
    else:
        total = {name: total[name] for name in ("tp", "fp", "fn")}
    if total["tp"] + total["fp"] == 0:
        failures.append("zero detections (no hits)")
    if total["tp"] < min_tp:
        failures.append(f"total tp {total['tp']} < minimum {min_tp}")
    if total["fp"] > max_fp:
        failures.append(f"total fp {total['fp']} > maximum {max_fp}")

    person = classes.get("person")
    recall = person.get("recall") if isinstance(person, dict) else None
    precision = person.get("precision") if isinstance(person, dict) else None
    if expected_ner:
        if not isinstance(recall, (int, float)) or recall < person_recall:
            failures.append(
                f"person recall {recall!r} < minimum {person_recall}")
        if not isinstance(precision, (int, float)) or precision < person_precision:
            failures.append(
                f"person precision {precision!r} < minimum {person_precision}")

    profile = 'ner' if expected_ner else 'rules'
    delta, errors = {}, {}
    try:
        if args.candidate:
            print(json.dumps({profile: {split: cases}}, sort_keys=True))
        else:
            baseline = json.loads(BASELINE.read_text(encoding='utf8'))
            if type(baseline['version']) is not int or baseline['version'] != 2:
                raise ValueError('unsupported baseline')
            delta, errors = compare(baseline[profile][split], cases)
            if any(d['tp'] < 0 or d['fp'] > 0 or d['fn'] > 0 for d in delta.values()):
                failures.append('category regression')
            if any(errors.values()):
                failures.append('new case errors')
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        failures.append('invalid baseline, changed corpus or inconsistent evaluation data')

    summary = {
        'profile': profile,
        'category_delta': delta,
        **errors,
        "split": split,
        "ner_enabled": report.get("ner_enabled"),
        "scores": total,
        "coverage": coverage,
        "class_labels_available": True,
        "classes": classes,
        "merged_groups": merged_groups,
        "thresholds": {
            "min_tp": min_tp,
            "max_fp": max_fp,
            "person_min_recall": person_recall if expected_ner else None,
            "person_min_precision": person_precision if expected_ner else None,
        },
        "passed": not failures,
    }
    if config is not None:
        summary["config"] = str(config)
    if not args.candidate:
        print(json.dumps(summary, sort_keys=True))
    for failure in failures:
        print(f"quality gate failed: {failure}", file=sys.stderr)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())