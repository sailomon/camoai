#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare context-sensitive NER thresholds with the frozen B18 calibration.

The script injects the reviewed B18 validation and held-out fixtures into one
configured local NER model, sweeps `ner.continuation_margin` on the validation
fixture, freezes the margin that maximizes aggregate F1, and then re-evaluates
the held-out fixture with and without the margin. It reports recall gains and
precision losses by language and category. Only aggregate counts, ratios and
thresholds are written; no sample text or entity value is emitted.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402
from calibrate_ner_thresholds import _absolutize, _target_model  # noqa: E402
from measure_multilingual_ner import _parse_metrics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.calibrated.example.json"
DEFAULT_VALIDATION = ROOT / "tests" / "fixtures" / "ner_calibration_validation.json"
DEFAULT_HELDOUT = ROOT / "tests" / "fixtures" / "ner_calibration_heldout.json"

_COUNT_KEYS = ("true_positives", "true_negatives", "false_positives", "false_negatives")


def _margin_grid(spec: str) -> list[float]:
    parts = spec.split(":")
    if len(parts) == 1:
        return [float(parts[0])]
    start, stop = float(parts[0]), float(parts[1])
    step = float(parts[2]) if len(parts) == 3 else 0.05
    values = []
    current = start
    while current <= stop + 1e-9:
        values.append(round(current, 6))
        current += step
    return values


def _with_margin(config: dict, samples: list[dict], model: str | None,
                 margin: float) -> dict:
    candidate = copy.deepcopy(config)
    spec, _ = _target_model(candidate, model)
    spec["verified_samples"] = samples
    spec["continuation_margin"] = margin
    return candidate


def _scores(counts: dict[str, float]) -> dict[str, object]:
    tp = counts.get("true_positives", 0.0)
    tn = counts.get("true_negatives", 0.0)
    fp = counts.get("false_positives", 0.0)
    fn = counts.get("false_negatives", 0.0)
    return {
        "support": int(tp + tn + fp + fn),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "precision": tp / (tp + fp) if tp + fp else 1.0,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": (2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0,
    }


def _summarize(parsed: dict) -> dict:
    groups: dict[str, dict[str, dict[str, float]]] = {}
    totals = {key: 0.0 for key in _COUNT_KEYS}
    for language, categories in parsed["by_language_category"].items():
        for category, values in categories.items():
            target = groups.setdefault(language, {}).setdefault(
                category, {key: 0.0 for key in _COUNT_KEYS})
            for key in _COUNT_KEYS:
                target[key] += values.get(key, 0.0)
                totals[key] += values.get(key, 0.0)
    return {
        "global": _scores(totals),
        "by_language_category": {
            language: {category: _scores(counts) for category, counts in sorted(categories.items())}
            for language, categories in sorted(groups.items())
        },
    }


def _run(binary: Path, config: dict) -> dict:
    system = System(binary=binary, config=config)
    try:
        system.setup()
        status, _, raw = system._request("GET", "/metrics")
        if status != 200:
            raise SystemExit(f"/metrics returned HTTP {status}")
        parsed = _parse_metrics(raw.decode("utf-8"))
    finally:
        system.teardown()
    return _summarize(parsed)


def _macro_f1(summary: dict) -> float:
    # Global F1 hides per-category regressions, so the margin is selected on the
    # macro average across every language/category group in the validation set.
    scores = [entry["f1"] for categories in summary["by_language_category"].values()
              for entry in categories.values()]
    return sum(scores) / len(scores) if scores else 0.0


def _deltas(baseline: dict, context: dict) -> dict:
    result: dict[str, dict[str, dict[str, object]]] = {}
    for language, categories in context["by_language_category"].items():
        base_categories = baseline["by_language_category"].get(language, {})
        for category, values in categories.items():
            base = base_categories.get(category)
            if base is None:
                continue
            result.setdefault(language, {})[category] = {
                "recall_delta": None if values["recall"] is None or base["recall"] is None
                else round(values["recall"] - base["recall"], 6),
                "precision_delta": round(values["precision"] - base["precision"], 6),
                "true_positive_delta": values["true_positives"] - base["true_positives"],
                "false_positive_delta": values["false_positives"] - base["false_positives"],
                "false_negative_delta": values["false_negatives"] - base["false_negatives"],
            }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG,
                        help="configuration with the frozen B18 thresholds")
    parser.add_argument("--model", help="model name when --config uses ner.models")
    parser.add_argument("--validation", type=Path, default=DEFAULT_VALIDATION)
    parser.add_argument("--heldout", type=Path, default=DEFAULT_HELDOUT)
    parser.add_argument("--margins", default="0:0.3:0.05",
                        help="continuation-margin grid as start:stop[:step]")
    parser.add_argument("--output", type=Path, help="write aggregate report")
    args = parser.parse_args()

    config = _absolutize(json.loads(args.config.read_text()), args.config.resolve().parent)
    validation = json.loads(args.validation.read_text())
    heldout = json.loads(args.heldout.read_text())
    if not validation or not heldout:
        raise SystemExit("Validation and held-out fixtures must be non-empty")
    spec, model_name = _target_model(config, args.model)
    margins = _margin_grid(args.margins)
    if not margins:
        raise SystemExit("Empty continuation-margin grid")

    validation_runs = []
    selected_margin = margins[0]
    selected_score = None
    for margin in margins:
        summary = _run(args.binary, _with_margin(config, validation, model_name, margin))
        f1 = _macro_f1(summary)
        precision = summary["global"]["precision"]
        validation_runs.append({
            "margin": margin,
            "macro_f1": round(f1, 6),
            "precision": round(precision, 6),
            "recall": summary["global"]["recall"],
            "false_positives": summary["global"]["false_positives"],
            "false_negatives": summary["global"]["false_negatives"],
        })
        score = (f1, precision, -margin)
        if selected_score is None or score > selected_score:
            selected_score = score
            selected_margin = margin

    baseline = _run(args.binary, _with_margin(config, heldout, model_name, 0.0))
    context = _run(args.binary, _with_margin(config, heldout, model_name, selected_margin))
    report = {
        "schema": "camoai-ner-context-thresholds-v1",
        "aggregate_only": True,
        "model": model_name,
        "validation_fixture": args.validation.name,
        "heldout_fixture": args.heldout.name,
        "margins": margins,
        "selected_margin": selected_margin,
        "validation_runs": validation_runs,
        "heldout": {
            "baseline": baseline,
            "context": context,
            "deltas": _deltas(baseline, context),
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({
        "selected_margin": selected_margin,
        "validation_runs": validation_runs,
        "heldout_global": {"baseline": baseline["global"], "context": context["global"]},
        "heldout_deltas": report["heldout"]["deltas"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
