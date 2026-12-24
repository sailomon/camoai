#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Calibrate per-category NER thresholds on validation data, then report held-out metrics.

The script injects the reviewed `verified_samples` fixtures into one configured
local NER model, sweeps a threshold grid through the real CamoAI HTTP service,
and chooses one threshold per category on the validation fixture. Thresholds
are frozen before the held-out fixture is evaluated. Only aggregate counts,
ratios and thresholds are written; no sample text or entity value is emitted.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402
from measure_multilingual_ner import _parse_metrics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.privaite.example.json"
DEFAULT_VALIDATION = ROOT / "tests" / "fixtures" / "ner_calibration_validation.json"
DEFAULT_HELDOUT = ROOT / "tests" / "fixtures" / "ner_calibration_heldout.json"


def _absolutize(value: object, base: Path) -> object:
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            if key in ("model", "fallback_model", "vocab", "config", "path", "file") and isinstance(child, str):
                result[key] = str((base / child).resolve()) if not Path(child).is_absolute() else child
            else:
                result[key] = _absolutize(child, base)
        return result
    if isinstance(value, list):
        return [_absolutize(child, base) for child in value]
    return value


def _target_model(config: dict, name: str | None) -> tuple[dict, str | None]:
    ner = config.get("ner")
    if not isinstance(ner, dict):
        raise SystemExit("configuration has no ner object")
    models = ner.get("models")
    if isinstance(models, dict):
        if name is None:
            if len(models) != 1:
                raise SystemExit("Use --model when the configuration defines several NER models")
            name = next(iter(models))
        if name not in models:
            raise SystemExit(f"Unknown NER model: {name}")
        return models[name], name
    if name:
        raise SystemExit("--model requires an ner.models configuration")
    return ner, None


def _inject(config: dict, samples: list[dict], name: str | None) -> None:
    spec, _ = _target_model(config, name)
    spec["verified_samples"] = samples


def _run_metrics(binary: Path, config: dict, samples: list[dict], name: str | None) -> dict:
    candidate = copy.deepcopy(config)
    _inject(candidate, samples, name)
    system = System(binary=binary, config=candidate)
    try:
        system.setup()
        status, _, raw = system._request("GET", "/metrics")
        if status != 200:
            raise SystemExit(f"/metrics returned HTTP {status}")
        parsed = _parse_metrics(raw.decode("utf-8"))
    finally:
        system.teardown()
    grouped: dict[str, dict[str, float]] = {}
    for languages in parsed["by_language_category"].values():
        for category, values in languages.items():
            target = grouped.setdefault(category, {
                "true_positives": 0.0, "true_negatives": 0.0,
                "false_positives": 0.0, "false_negatives": 0.0,
            })
            for key in target:
                target[key] += values.get(key, 0.0)
    report = {}
    for category, counts in sorted(grouped.items()):
        tp = counts["true_positives"]
        tn = counts["true_negatives"]
        fp = counts["false_positives"]
        fn = counts["false_negatives"]
        report[category] = {
            "support": int(tp + tn + fp + fn),
            "true_positives": int(tp),
            "true_negatives": int(tn),
            "false_positives": int(fp),
            "false_negatives": int(fn),
            "precision": tp / (tp + fp) if tp + fp else 1.0,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": (2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0,
        }
    return {"categories": report}


def _threshold_grid(spec: str) -> list[float]:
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--model", help="model name when --config uses ner.models")
    parser.add_argument("--validation", type=Path, default=DEFAULT_VALIDATION)
    parser.add_argument("--heldout", type=Path, default=DEFAULT_HELDOUT)
    parser.add_argument("--grid", default="0.05:0.95:0.05",
                        help="threshold grid as start:stop[:step]")
    parser.add_argument("--output", type=Path, help="write aggregate calibration report")
    parser.add_argument("--frozen-output", type=Path,
                        help="write frozen thresholds JSON for reuse")
    args = parser.parse_args()

    base = args.config.resolve().parent
    config = _absolutize(json.loads(args.config.read_text()), base)
    validation = json.loads(args.validation.read_text())
    heldout = json.loads(args.heldout.read_text())
    if not validation or not heldout:
        raise SystemExit("Validation and held-out fixtures must be non-empty")
    spec, model_name = _target_model(config, args.model)
    categories = sorted({sample["category"] for sample in validation})
    grid = _threshold_grid(args.grid)
    if not grid:
        raise SystemExit("Empty threshold grid")

    # Evaluate the original configuration once as a baseline on held-out data.
    baseline_config = copy.deepcopy(config)
    baseline = _run_metrics(args.binary, baseline_config, heldout, model_name)

    validation_runs = []
    for threshold in grid:
        candidate = copy.deepcopy(config)
        target, _ = _target_model(candidate, model_name)
        target["thresholds"] = {category: threshold for category in categories}
        metrics = _run_metrics(args.binary, candidate, validation, model_name)
        validation_runs.append({"threshold": threshold, "categories": metrics["categories"]})

    frozen: dict[str, float] = {}
    validation_selected: dict[str, dict] = {}
    for category in categories:
        candidates = []
        for run in validation_runs:
            result = run["categories"].get(category)
            if result is not None:
                candidates.append((run["threshold"], result))
        if not candidates:
            raise SystemExit(f"No metrics produced for category {category}")
        best_f1 = max(result["f1"] for _, result in candidates)
        tied = [(threshold, result) for threshold, result in candidates
                if abs(result["f1"] - best_f1) <= 1e-12]
        best_precision = max(result["precision"] for _, result in tied)
        tied = [(threshold, result) for threshold, result in tied
                if abs(result["precision"] - best_precision) <= 1e-12]
        tied.sort(key=lambda item: item[0])
        # On a flat optimum plateau, pick the median threshold instead of an
        # arbitrary grid edge, then freeze it before held-out evaluation.
        threshold, result = tied[len(tied) // 2]
        frozen[category] = threshold
        validation_selected[category] = result

    calibrated = copy.deepcopy(config)
    target, _ = _target_model(calibrated, model_name)
    target["thresholds"] = frozen
    heldout_report = _run_metrics(args.binary, calibrated, heldout, model_name)

    report = {
        "schema": "camoai-ner-threshold-calibration-v1",
        "aggregate_only": True,
        "model": model_name,
        "validation_fixture": args.validation.name,
        "heldout_fixture": args.heldout.name,
        "grid": grid,
        "frozen_thresholds": frozen,
        "validation_metrics": validation_selected,
        "heldout_metrics": heldout_report["categories"],
        "baseline_heldout_metrics": baseline["categories"],
        "validation_runs": validation_runs,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    if args.frozen_output:
        args.frozen_output.parent.mkdir(parents=True, exist_ok=True)
        args.frozen_output.write_text(json.dumps({
            "schema": "camoai-ner-frozen-thresholds-v1",
            "model": model_name,
            "thresholds": frozen,
        }, indent=2, sort_keys=True) + "\n")
    print(json.dumps({
        "frozen_thresholds": frozen,
        "validation": {category: {"f1": values["f1"], "precision": values["precision"],
                                  "recall": values["recall"], "false_positives": values["false_positives"]}
                       for category, values in validation_selected.items()},
        "heldout": {category: {"f1": values["f1"], "precision": values["precision"],
                               "recall": values["recall"], "false_positives": values["false_positives"]}
                    for category, values in heldout_report["categories"].items()},
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
