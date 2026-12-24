#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure labeled multilingual NER samples against a local CamoAI config.

The script injects a labeled sample file into the `verified_samples` of each
NER model in a supplied configuration, starts the real local HTTP service and
reads its aggregate-only `camoai_ner_verified_*` Prometheus lines. It writes no
sample text or raw PII; only language/category counts and ratios are emitted.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SAMPLES = ROOT / "tests" / "fixtures" / "multilingual_ner_samples.json"


def _inject_samples(ner_config: dict, samples: list[dict], model_name: str | None) -> None:
    if "models" in ner_config:
        models = ner_config["models"]
        if model_name:
            if model_name not in models:
                raise SystemExit(f"Unknown NER model: {model_name}")
            models[model_name]["verified_samples"] = samples
        else:
            for model in models.values():
                model["verified_samples"] = samples
    else:
        ner_config["verified_samples"] = samples


def _parse_metrics(text: str) -> dict:
    global_values: dict[str, float] = {}
    grouped: dict[str, dict[str, dict[str, float]]] = {}
    for line in text.splitlines():
        if line.startswith("camoai_ner_verified_") and "{" in line:
            metric, rest = line.split("{", 1)
            labels, value = rest.rsplit("}", 1)
            language = category = ""
            for part in labels.split(","):
                if part.startswith("language="):
                    language = part.split("=", 1)[1].strip('"')
                elif part.startswith("category="):
                    category = part.split("=", 1)[1].strip('"')
            if language and category:
                grouped.setdefault(language, {}).setdefault(category, {})[
                    metric.removeprefix("camoai_ner_verified_")
                ] = float(value.strip())
        elif line.startswith("camoai_ner_verified_"):
            metric, value = line.rsplit(" ", 1)
            global_values[metric.removeprefix("camoai_ner_verified_")] = float(value)
    return {"global": global_values, "by_language_category": grouped}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, required=True,
                        help="JSON config file containing a ner object")
    parser.add_argument("--samples", type=Path, default=DEFAULT_SAMPLES)
    parser.add_argument("--model", help="model name when config uses ner.models")
    parser.add_argument("--output", type=Path, help="write aggregate JSON report")
    args = parser.parse_args()
    from calibrate_ner_thresholds import _absolutize  # avoid circular import at module load
    config = _absolutize(json.loads(args.config.read_text()), args.config.resolve().parent)
    if "ner" not in config:
        raise SystemExit("configuration has no ner object")
    samples = json.loads(args.samples.read_text())
    _inject_samples(config["ner"], samples, args.model)
    system = System(binary=args.binary, config=config)
    try:
        system.setup()
        status, _, raw = system._request("GET", "/metrics")
        if status != 200:
            raise SystemExit(f"/metrics returned HTTP {status}")
        report = _parse_metrics(raw.decode("utf-8"))
    finally:
        system.teardown()
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.write_text(rendered + "\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
