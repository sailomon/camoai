#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure bounded low-confidence NER rechecks against the enabled baseline.

Runs the real CamoAI proxy twice on the same pinned synthetic fixture: once with
`ner.recheck.enabled=false` and once with the configured recheck pass. It
reports additional detections, additional false positives on controls, lost
detections and tail latency percentiles. Only aggregate counts/ratios and span
offsets are written; no fixture text or raw PII is retained.
"""
from __future__ import annotations

import argparse
import copy
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402
from calibrate_ner_thresholds import _absolutize, _target_model  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.privaite.example.json"
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "recheck_probe.json"


def _set_recheck(base: dict, model: str | None, enabled: bool,
                 margin: float | None, threshold: float | None) -> dict:
    config = copy.deepcopy(base)
    spec, _ = _target_model(config, model)
    recheck = dict(spec.get("recheck") or {})
    recheck["enabled"] = enabled
    if margin is not None:
        recheck["margin"] = margin
    if threshold is not None:
        spec["threshold"] = threshold
    spec["recheck"] = recheck
    config.setdefault("cache", {"enabled": False})
    return config


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 3)


def _gold_offsets(text: str, gold: list[str]) -> list[tuple[int, int]]:
    spans = []
    for value in gold:
        position = text.find(value)
        if position < 0:
            raise SystemExit("gold value missing in recheck fixture")
        spans.append((position, position + len(value)))
    return spans


def _run(binary: Path, config: dict, fixture: dict, requests: int) -> tuple[dict, list[float], dict]:
    system = System(binary=binary, config=config)
    spans_by_case: dict[str, list[tuple[int, int]]] = {}
    latencies: list[float] = []
    try:
        system.setup()
        for case in fixture["cases"]:
            text = case["text"]
            # Capture spans separately so latency only covers the proxy request,
            # not client-side token alignment in system.detect().
            spans = system.detect(text, case.get("language", "en"))
            spans_by_case[case["id"]] = [(begin, end) for begin, end, *_ in spans]
            body = {"model": "benchmark-model",
                    "messages": [{"role": "user", "content": text}]}
            case_latencies = []
            for _ in range(max(1, requests)):
                started = time.perf_counter()
                status, _parsed, _raw = system._request("POST", "/v1/chat/completions", body)
                case_latencies.append((time.perf_counter() - started) * 1000)
                if status != 200:
                    raise SystemExit(f"raw latency request returned HTTP {status}")
            latencies.extend(case_latencies)
        status, _, raw = system._request("GET", "/metrics")
        metrics = {}
        if status == 200:
            for line in raw.decode("utf-8").splitlines():
                if line.startswith("camoai_ner_recheck_"):
                    name, value = line.rsplit(" ", 1)
                    try:
                        metrics[name] = float(value)
                    except ValueError:
                        pass
    finally:
        system.teardown()
    return spans_by_case, latencies, metrics


def _overlaps(span: tuple[int, int], other: tuple[int, int]) -> bool:
    return span[0] < other[1] and other[0] < span[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--model")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--requests", type=int, default=5)
    parser.add_argument("--margin", type=float,
                        help="override ner.recheck.margin for the enabled run")
    parser.add_argument("--threshold", type=float,
                        help="override model threshold for both runs")
    parser.add_argument("--min-fragments", type=int, default=0,
                        help="fail unless the recheck pass evaluated at least N fragments")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    base = _absolutize(json.loads(args.config.read_text()), args.config.resolve().parent)
    fixture = json.loads(args.fixture.read_text())
    _target_model(base, args.model)
    baseline_spans, baseline_latencies, baseline_metrics = _run(
        args.binary, _set_recheck(base, args.model, False, None, args.threshold),
        fixture, args.requests)
    enabled_spans, enabled_latencies, enabled_metrics = _run(
        args.binary, _set_recheck(base, args.model, True, args.margin, args.threshold),
        fixture, args.requests)

    additional = 0
    additional_gold = 0
    additional_fp = 0
    lost = 0
    for case in fixture["cases"]:
        text = case["text"]
        gold = _gold_offsets(text, case.get("gold", []))
        baseline = baseline_spans.get(case["id"], [])
        enabled = enabled_spans.get(case["id"], [])
        added = [span for span in enabled if not any(
            span[0] == old[0] and span[1] == old[1] for old in baseline)]
        removed = [span for span in baseline if not any(
            span[0] == new[0] and span[1] == new[1] for new in enabled)]
        additional += len(added)
        lost += len(removed)
        for span in added:
            if any(_overlaps(span, gold_span) for gold_span in gold):
                additional_gold += 1
            else:
                additional_fp += 1
    report = {
        "schema": "camoai-recheck-measurement-v1",
        "aggregate_only": True,
        "fixture_cases": len(fixture["cases"]),
        "requests_per_case": args.requests,
        "additional_detections": additional,
        "additional_gold_detections": additional_gold,
        "additional_false_positives": additional_fp,
        "lost_detections": lost,
        "latency_ms": {
            "baseline": {
                "p50": _percentile(baseline_latencies, 0.50),
                "p95": _percentile(baseline_latencies, 0.95),
                "p99": _percentile(baseline_latencies, 0.99),
            },
            "recheck": {
                "p50": _percentile(enabled_latencies, 0.50),
                "p95": _percentile(enabled_latencies, 0.95),
                "p99": _percentile(enabled_latencies, 0.99),
            },
            "mean_delta_ms": round(
                statistics.fmean(enabled_latencies) - statistics.fmean(baseline_latencies), 3)
            if enabled_latencies and baseline_latencies else None,
        },
        "metrics": {
            "baseline": {k: v for k, v in baseline_metrics.items()
                         if k.startswith("camoai_ner_recheck_")},
            "recheck": {k: v for k, v in enabled_metrics.items()
                        if k.startswith("camoai_ner_recheck_")},
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({
        "additional_detections": additional,
        "additional_gold_detections": additional_gold,
        "additional_false_positives": additional_fp,
        "lost_detections": lost,
        "latency_ms": report["latency_ms"],
    }, indent=2, sort_keys=True))
    fragments = enabled_metrics.get("camoai_ner_recheck_fragments_total", 0.0)
    failed = lost > 0 or additional_fp > 0 or fragments < args.min_fragments
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
