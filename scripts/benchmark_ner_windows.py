#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Benchmark local ONNX NER quality and latency across window sizes.

The script drives the real CamoAI HTTP proxy with the pinned PrivAiTe MiniLM
int8 ONNX model for quality metrics, and a small C++ helper
(`camo_ner_window_bench`) for tokenization/model latency breakdown, window
counts, warm-up and repeated runs. It writes only aggregate counts, ratios,
timings and input hashes; no fixture text, document text or entity values are
emitted into the report.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402
from independent_eval import parse as parse_independent  # noqa: E402
from measure_multilingual_ner import _parse_metrics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_DIR = ROOT / "build-assets" / "privaite"
DEFAULT_HELPER = ROOT / "build" / "camo_ner_window_bench"
DEFAULT_BINARY = ROOT / "build" / "camoai"
DEFAULT_WINDOWS = (256, 192, 128)
DEFAULT_THREADS = (1, 4, 8)
QUALITY_THREADS = 4
THRESHOLD = 0.5
TARGET_MODEL = "privaite"

BUILTINS = [
    "private_key", "email", "openai", "aws", "github", "gitlab", "azure", "google",
    "stripe", "connection_string", "api_key", "cookie_header", "github_pat", "slack",
    "jwt", "phone", "ipv4", "ipv6", "payment_card", "iban", "pesel", "nip", "regon",
    "ssn", "bearer", "postal_address", "date_of_birth",
    "atlassian", "azure_ad_secret", "teams_webhook", "sendgrid", "shopify", "digitalocean",
    "notion", "linear", "hashicorp", "postman", "square", "databricks", "grafana",
    "docker", "doppler", "onepassword", "mailchimp", "groq", "perplexity", "mapbox",
]

ACTIONS = {
    "PERSON": "mask", "ORGANIZATION": "redact", "LOCATION": "mask",
    "CONTACT": "mask", "ADDRESS": "mask", "GOV_ID": "mask",
    "FINANCIAL": "mask", "NETWORK_ID": "mask", "RECORD_ID": "mask",
    "DATE_OF_BIRTH": "mask", "SECRET": "redact",
    "DATE": "allow", "AGE": "allow", "DEMOGRAPHIC": "allow", "OTHER": "allow",
}

SPECIALIST_CATEGORY_MAP = {
    "PER": "PERSON",
    "ORG": "ORGANIZATION",
    "LOC": "LOCATION",
    "DOB": "DATE_OF_BIRTH",
}
MULTILINGUAL_SAMPLE_CATEGORY_MAP = {
    "PER": "PERSON",
    "ORG": "ORGANIZATION",
    "LOC": "LOCATION",
}
INDEPENDENT_CATEGORY_MAP = {"person": "PERSON", "email": "CONTACT"}


def _geometry(window: int) -> dict:
    capacity = window - 2
    overlap = min(window // 4, capacity // 2)
    return {
        "window": window,
        "capacity": capacity,
        "overlap": overlap,
        "stride": capacity - overlap,
    }


def _model_spec(model_dir: Path, window: int, threads: int) -> dict:
    return {
        "model": str((model_dir / "model_int8.onnx").resolve()),
        "tokenizer": {
            "type": "unigram",
            "path": str((model_dir / "tokenizer.json").resolve()),
        },
        "config": str((model_dir / "config.json").resolve()),
        "architecture": "xlm-roberta",
        "max_tokens": window,
        "threshold": THRESHOLD,
        "intra_op_threads": threads,
        "default_action": "allow",
        "actions": dict(ACTIONS),
    }


def _config(model_dir: Path, window: int, threads: int,
            verified_samples: list[dict] | None = None) -> dict:
    spec = _model_spec(model_dir, window, threads)
    if verified_samples is not None:
        spec["verified_samples"] = verified_samples
    return {
        "cache": {"enabled": False},
        "disabled": list(BUILTINS),
        "ner": {"models": {TARGET_MODEL: spec}},
    }


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[position], 3)


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _load_verified_samples(path: Path, remap: dict[str, str] | None = None) -> list[dict]:
    samples = json.loads(path.read_text(encoding="utf-8"))
    if remap:
        mapped = []
        for sample in samples:
            item = copy.deepcopy(sample)
            item["category"] = remap.get(item["category"], item["category"])
            mapped.append(item)
        return mapped
    return samples


def _verified_metrics(binary: Path, model_dir: Path, window: int,
                      samples: list[dict]) -> dict:
    config = _config(model_dir, window, QUALITY_THREADS, verified_samples=samples)
    system = System(binary=binary, config=config)
    try:
        system.setup()
        status, _, raw = system._request("GET", "/metrics")
        if status != 200:
            raise RuntimeError(f"/metrics returned HTTP {status}")
        parsed = _parse_metrics(raw.decode("utf-8"))
    finally:
        system.teardown()
    counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"true_positives": 0, "true_negatives": 0,
                 "false_positives": 0, "false_negatives": 0})
    for languages in parsed["by_language_category"].values():
        for category, values in languages.items():
            for key in ("true_positives", "true_negatives",
                        "false_positives", "false_negatives"):
                counts[category][key] += int(round(values.get(key, 0.0)))
    categories = {}
    totals = {"true_positives": 0, "true_negatives": 0,
              "false_positives": 0, "false_negatives": 0}
    for category, row in sorted(counts.items()):
        tp, tn, fp, fn = (row[key] for key in
                          ("true_positives", "true_negatives",
                           "false_positives", "false_negatives"))
        for key in totals:
            totals[key] += row[key]
        categories[category] = {
            "support": tp + tn + fp + fn,
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(tp / (tp + fp), 6) if tp + fp else None,
            "recall": round(tp / (tp + fn), 6) if tp + fn else None,
            "f1": round(2 * tp / (2 * tp + fp + fn), 6) if 2 * tp + fp + fn else None,
        }
    tp, tn, fp, fn = (totals[key] for key in
                      ("true_positives", "true_negatives",
                       "false_positives", "false_negatives"))
    totals.update({
        "support": tp + tn + fp + fn,
        "precision": round(tp / (tp + fp), 6) if tp + fp else None,
        "recall": round(tp / (tp + fn), 6) if tp + fn else None,
        "f1": round(2 * tp / (2 * tp + fp + fn), 6) if 2 * tp + fp + fn else None,
    })
    return {"categories": categories, "totals": totals}


def _gold_spans(text: str, gold: list[dict], mapping: dict[str, str]) -> list[tuple[int, int, str]]:
    spans = []
    for item in gold:
        value = item["value"]
        category = mapping.get(item["category"], item["category"])
        position = 0
        found = False
        while True:
            position = text.find(value, position)
            if position < 0:
                break
            spans.append((position, position + len(value), category))
            found = True
            position += max(1, len(value))
        if not found:
            raise RuntimeError(f"gold value missing: category={category}")
    return spans


def _document_fixtures() -> dict[str, list[dict]]:
    suites: dict[str, list[dict]] = {}

    specialist = json.loads(
        (ROOT / "tests" / "fixtures" / "specialist_ner_comparison.json").read_text(encoding="utf-8"))
    suites["specialist_ner_comparison"] = [
        {
            "id": doc["id"],
            "lang": doc["lang"],
            "text": doc["text"],
            "gold": _gold_spans(doc["text"], doc["gold"], SPECIALIST_CATEGORY_MAP),
        }
        for doc in specialist["documents"]
    ]

    for split in ("dev", "heldout"):
        documents = []
        path = ROOT / "tests" / "independent" / f"{split}.tsv"
        for index, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                continue
            lang, text, gold = parse_independent(line)
            spans = [
                (start, end, INDEPENDENT_CATEGORY_MAP.get(label, label))
                for (start, end), label in gold.items()
            ]
            documents.append({
                "id": f"{split}-{index}",
                "lang": lang,
                "text": text,
                "gold": spans,
            })
        suites[f"independent_{split}"] = documents
    suites.update(_long_document_fixtures(suites))
    return suites


def _pack_long_document(name: str, documents: list[dict], target_bytes: int) -> dict:
    chunks: list[str] = []
    gold: list[tuple[int, int, str]] = []
    offset = 0
    index = 0
    byte_count = 0
    language = "mixed"
    while byte_count < target_bytes:
        document = documents[index % len(documents)]
        index += 1
        separator = "\n\n" if chunks else ""
        addition = separator + document["text"]
        chunks.append(addition)
        offset += len(separator)
        for start, end, category in document["gold"]:
            gold.append((offset + start, offset + end, category))
        offset += len(document["text"])
        byte_count += len(addition.encode("utf-8"))
    return {
        "id": name,
        "lang": language,
        "text": "".join(chunks),
        "gold": gold,
    }


def _long_document_fixtures(suites: dict[str, list[dict]]) -> dict[str, list[dict]]:
    result: dict[str, list[dict]] = {}
    independent = suites["independent_dev"] + suites["independent_heldout"]
    specialist = suites["specialist_ner_comparison"]
    for target in (2048, 8192, 32768):
        label = f"{target // 1024}k"
        result[f"independent_long_{label}"] = [
            _pack_long_document(f"independent-long-{label}-all", independent, target)
        ]
        result[f"specialist_long_{label}"] = [
            _pack_long_document(f"specialist-long-{label}-all", specialist, target)
        ]
    return result


def _document_quality(binary: Path, model_dir: Path, window: int,
                      suites: dict[str, list[dict]]) -> dict:
    config = _config(model_dir, window, QUALITY_THREADS)
    system = System(binary=binary, config=config)
    stats: dict[str, dict] = {}
    try:
        system.setup()
        # Warm up the proxy and ONNX session before scoring.
        system.detect("Warm up the local detector.", "en")
        for suite, documents in suites.items():
            suite_stats = {
                "documents": len(documents),
                "gold_spans": 0,
                "protected_spans": 0,
                "masked_characters": 0,
                "gold_overlap_masked_characters": 0,
                "masked_spans_total": 0,
                "ambiguous_alignments": 0,
                "fallback_alignments": 0,
                "categories": {},
            }
            for document in documents:
                text = document["text"]
                spans = system.detect(text, document["lang"])
                report = system.last_span_report
                suite_stats["ambiguous_alignments"] += int(bool(report.get("ambiguous")))
                suite_stats["fallback_alignments"] += int(bool(report.get("fallback")))
                suite_stats["masked_spans_total"] += len(spans)
                masked = bytearray(len(text))
                for start, end, *_rest in spans:
                    for position in range(max(0, start), min(len(text), end)):
                        masked[position] = 1
                suite_stats["masked_characters"] += sum(
                    1 for position, character in enumerate(text)
                    if masked[position] and not character.isspace())
                gold_flags = bytearray(len(text))
                for start, end, category in document["gold"]:
                    row = suite_stats["categories"].setdefault(
                        category, {"gold_spans": 0, "protected_spans": 0})
                    row["gold_spans"] += 1
                    suite_stats["gold_spans"] += 1
                    for position in range(max(0, start), min(len(text), end)):
                        if not text[position].isspace():
                            gold_flags[position] = 1
                    covered = all(
                        masked[position] for position in range(max(0, start), min(len(text), end))
                        if not text[position].isspace())
                    if covered:
                        row["protected_spans"] += 1
                        suite_stats["protected_spans"] += 1
                suite_stats["gold_overlap_masked_characters"] += sum(
                    1 for position in range(len(text))
                    if masked[position] and gold_flags[position]
                    and not text[position].isspace())
            suite_stats["recall"] = _ratio(suite_stats["protected_spans"],
                                           suite_stats["gold_spans"])
            suite_stats["precision"] = _ratio(
                suite_stats["gold_overlap_masked_characters"],
                suite_stats["masked_characters"])
            for row in suite_stats["categories"].values():
                row["recall"] = _ratio(row["protected_spans"], row["gold_spans"])
            stats[suite] = suite_stats
    finally:
        system.teardown()
    return stats


def _add_quality_deltas(quality: dict, windows: tuple[int, ...]) -> None:
    baseline = 256 if 256 in windows else windows[0]
    for fixture, by_window in quality["verified_samples"].items():
        base = by_window.get(str(baseline))
        if not base:
            continue
        for window, result in by_window.items():
            if window == str(baseline):
                continue
            delta = {"totals": {}}
            for key in ("precision", "recall", "f1"):
                if base["totals"].get(key) is not None and result["totals"].get(key) is not None:
                    delta["totals"][key] = round(result["totals"][key] - base["totals"][key], 6)
            delta["categories"] = {}
            for category, base_row in base["categories"].items():
                row = result["categories"].get(category)
                if not row:
                    continue
                changes = {}
                for key in ("precision", "recall", "f1"):
                    if base_row.get(key) is not None and row.get(key) is not None:
                        changes[key] = round(row[key] - base_row[key], 6)
                if changes:
                    delta["categories"][category] = changes
            result["delta_vs_baseline"] = delta
    for suite, by_window in quality["document_fixtures"].items():
        base = by_window.get(str(baseline))
        if not base:
            continue
        for window, result in by_window.items():
            if window == str(baseline):
                continue
            delta = {
                "recall": (round(result["recall"] - base["recall"], 6)
                           if base["recall"] is not None and result["recall"] is not None else None),
                "precision": (round(result["precision"] - base["precision"], 6)
                              if base["precision"] is not None and result["precision"] is not None else None),
                "categories": {},
            }
            for category, base_row in base["categories"].items():
                row = result["categories"].get(category)
                if row and base_row.get("recall") is not None and row.get("recall") is not None:
                    delta["categories"][category] = {
                        "recall": round(row["recall"] - base_row["recall"], 6)}
            result["delta_vs_baseline"] = delta


def _prose_sources(privaite_bench_dir: Path | None) -> list[Path]:
    sources = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    if privaite_bench_dir is not None:
        for name in ("README.md", "METHODOLOGY.md", "RESULTS.md", "CHANGELOG.md"):
            candidate = privaite_bench_dir / name
            if candidate.exists():
                sources.append(candidate)
    return [path for path in sources if path.exists() and path.is_file()]


def _source_paragraphs(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    return [part.strip() for part in re.split(r"\n\s*\n", text) if part.strip()]


def _build_prose(sources: list[Path], target_bytes: int) -> str:
    streams = [_source_paragraphs(path) for path in sources]
    indices = [0] * len(streams)
    chunks: list[str] = []
    byte_count = 0
    while byte_count < target_bytes:
        progressed = False
        for index, stream in enumerate(streams):
            if indices[index] >= len(stream):
                continue
            progressed = True
            addition = stream[indices[index]] + "\n\n"
            indices[index] += 1
            chunks.append(addition)
            byte_count += len(addition.encode("utf-8"))
            if byte_count >= target_bytes:
                break
        if not progressed:
            break
    raw = "".join(chunks).encode("utf-8")
    return raw[:target_bytes].decode("utf-8", errors="ignore")


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run_helper(helper: Path, model_dir: Path, input_path: Path,
                window: int, threads: int, warmup: int, iterations: int) -> dict:
    command = [
        str(helper),
        "--model", str((model_dir / "model_int8.onnx").resolve()),
        "--tokenizer", str((model_dir / "tokenizer.json").resolve()),
        "--input", str(input_path),
        "--window", str(window),
        "--threads", str(threads),
        "--warmup", str(warmup),
        "--iterations", str(iterations),
        "--threshold", str(THRESHOLD),
    ]
    process = subprocess.run(command, capture_output=True, text=True, timeout=1800)
    if process.returncode != 0:
        raise RuntimeError(f"helper failed for window={window} threads={threads}: {process.stderr}")
    return json.loads(process.stdout)


def _e2e_benchmark(binary: Path, config: dict, input_path: Path, iterations: int) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
        json.dump(config, handle)
        config_path = Path(handle.name)
    try:
        started = time.perf_counter()
        process = subprocess.run(
            [str(binary), "benchmark", "--config", str(config_path),
             "--file", str(input_path), "--iterations", str(iterations), "--json"],
            capture_output=True, text=True, timeout=1800)
        wall_ms = (time.perf_counter() - started) * 1000
        if process.returncode != 0:
            raise RuntimeError(f"e2e benchmark failed: {process.stdout} {process.stderr}")
        data = json.loads(process.stdout)
        return {
            "iterations": iterations,
            "p50_ms": round(data["p50_us"] / 1000.0, 3),
            "p95_ms": round(data["p95_us"] / 1000.0, 3),
            "p99_ms": round(data["p99_us"] / 1000.0, 3),
            "throughput_per_s": round(data.get("throughput_per_s", 0.0), 3),
            "process_wall_ms": round(wall_ms, 3),
        }
    finally:
        config_path.unlink(missing_ok=True)


def _machine() -> dict:
    info = {
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
    }
    try:
        cpu = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                             capture_output=True, text=True, timeout=5)
        if cpu.returncode == 0 and cpu.stdout.strip():
            info["cpu"] = cpu.stdout.strip()
        ncpu = subprocess.run(["sysctl", "-n", "hw.ncpu"],
                              capture_output=True, text=True, timeout=5)
        if ncpu.returncode == 0 and ncpu.stdout.strip().isdigit():
            info["logical_cpus"] = int(ncpu.stdout.strip())
    except OSError:
        pass
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--helper", type=Path, default=DEFAULT_HELPER)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--windows", default="256,192,128",
                        help="comma-separated max_tokens values")
    parser.add_argument("--threads", default="1,4,8",
                        help="comma-separated intra_op_threads values for core latency")
    parser.add_argument("--e2e-threads", type=int, default=4,
                        help="intra_op_threads for end-to-end detector benchmark")
    parser.add_argument("--iterations-2k", type=int, default=60)
    parser.add_argument("--iterations-8k", type=int, default=30)
    parser.add_argument("--iterations-32k", type=int, default=15)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--e2e-iterations-2k", type=int, default=30)
    parser.add_argument("--e2e-iterations-8k", type=int, default=20)
    parser.add_argument("--e2e-iterations-32k", type=int, default=10)
    parser.add_argument("--sizes", default="2048,8192,32768",
                        help="comma-separated prose input sizes in bytes")
    parser.add_argument("--privaite-bench-dir", type=Path, default=None,
                        help="optional /path/to/privaite-bench for prose sources")
    parser.add_argument("--skip-quality", action="store_true")
    parser.add_argument("--skip-latency", action="store_true")
    parser.add_argument("--skip-e2e", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    windows = tuple(int(value) for value in args.windows.split(","))
    sizes = tuple(int(value) for value in args.sizes.split(","))
    sizes = tuple(sorted(set(sizes)))
    threads = tuple(int(value) for value in args.threads.split(","))
    model_dir = args.model_dir.resolve()
    sources = _prose_sources(args.privaite_bench_dir.resolve() if args.privaite_bench_dir else None)
    report: dict = {
        "schema": "camoai-ner-window-benchmark-v1",
        "aggregate_only": True,
        "model": {
            "name": TARGET_MODEL,
            "files": {
                name: {"bytes": (model_dir / name).stat().st_size,
                       "sha256": _hash_file(model_dir / name)}
                for name in ("model_int8.onnx", "tokenizer.json", "config.json")
            },
            "threshold": THRESHOLD,
            "actions": dict(ACTIONS),
            "quality_threads": QUALITY_THREADS,
        },
        "stride_configurable": False,
        "geometry": {str(window): _geometry(window) for window in windows},
        "environment": {
            **_machine(),
            "binary": "build/camoai",
            "binary_sha256": _hash_file(args.binary) if args.binary.exists() else None,
            "helper": "build/camo_ner_window_bench",
        },
    }

    if not args.skip_quality:
        quality = {"verified_samples": {}, "document_fixtures": {}}
        suites = _document_fixtures()
        for window in windows:
            print(f"quality window={window}", file=sys.stderr, flush=True)
            multilingual = _load_verified_samples(
                ROOT / "tests" / "fixtures" / "multilingual_ner_samples.json",
                MULTILINGUAL_SAMPLE_CATEGORY_MAP)
            calibration = _load_verified_samples(
                ROOT / "tests" / "fixtures" / "ner_calibration_heldout.json")
            quality["verified_samples"].setdefault("multilingual_ner_samples", {})[str(window)] = (
                _verified_metrics(args.binary, model_dir, window, multilingual))
            quality["verified_samples"].setdefault("ner_calibration_heldout", {})[str(window)] = (
                _verified_metrics(args.binary, model_dir, window, calibration))
            document = _document_quality(args.binary, model_dir, window, suites)
            for suite, result in document.items():
                quality["document_fixtures"].setdefault(suite, {})[str(window)] = result
        _add_quality_deltas(quality, windows)
        report["quality"] = quality

    if not args.skip_latency:
        latency: dict = {"inputs": {}, "core": {}, "e2e": {}}
        helper = args.helper.resolve()
        if not helper.exists():
            raise SystemExit(f"helper missing: {helper}; build target camo_ner_window_bench")
        with tempfile.TemporaryDirectory(prefix="camo-ner-window-") as tempdir:
            temp = Path(tempdir)

            def iterations_for(size: int) -> tuple[int, int]:
                table = {
                    2048: (args.iterations_2k, args.e2e_iterations_2k),
                    8192: (args.iterations_8k, args.e2e_iterations_8k),
                    32768: (args.iterations_32k, args.e2e_iterations_32k),
                }
                return table.get(size, (max(5, args.iterations_32k), max(3, args.e2e_iterations_32k)))

            for size in sizes:
                iterations, e2e_iterations = iterations_for(size)
                text = _build_prose(sources, size)
                input_path = temp / f"prose_{size}.txt"
                input_path.write_text(text, encoding="utf-8")
                input_bytes = input_path.stat().st_size
                latency["inputs"][str(size)] = {
                    "bytes": input_bytes,
                    "sha256": _hash_file(input_path),
                    "sources": [
                        {"name": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT)
                         else f"privaite-bench:{path.name}",
                         "bytes": path.stat().st_size,
                         "sha256": _hash_file(path)}
                        for path in sources
                    ],
                }
                latency["core"].setdefault(str(size), {})
                for window in windows:
                    latency["core"][str(size)].setdefault(str(window), {})
                    for thread_count in threads:
                        print(f"core size={size} window={window} threads={thread_count}",
                              file=sys.stderr, flush=True)
                        latency["core"][str(size)][str(window)][str(thread_count)] = _run_helper(
                            helper, model_dir, input_path, window, thread_count,
                            args.warmup, iterations)
                if not args.skip_e2e:
                    e2e_config = _config(model_dir, windows[0], args.e2e_threads)
                    latency["e2e"].setdefault(str(size), {})
                    for window in windows:
                        e2e_config["ner"]["models"][TARGET_MODEL]["max_tokens"] = window
                        print(f"e2e size={size} window={window} threads={args.e2e_threads}",
                              file=sys.stderr, flush=True)
                        latency["e2e"][str(size)][str(window)] = _e2e_benchmark(
                            args.binary, e2e_config, input_path, e2e_iterations)
        latency["core_threads_measured"] = list(threads)
        latency["e2e_threads_measured"] = args.e2e_threads
        report["latency"] = latency

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    summary = {
        "output": str(args.output),
        "windows": list(windows),
        "quality_fixtures": (list(report.get("quality", {}).get("verified_samples", {}))
                             + list(report.get("quality", {}).get("document_fixtures", {}))),
        "core_configs": (sum(len(by_thread) for by_window in report.get("latency", {}).get("core", {}).values()
                             for by_thread in by_window.values())
                         if "latency" in report else 0),
        "output_bytes": len(rendered.encode("utf-8")),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
