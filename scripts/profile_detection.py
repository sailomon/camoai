#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Profile individual built-in detectors and the full local HTTP proxy.

Uses the fixed synthetic input tests/fixtures/performance_input.txt and the real
CamoAI executable. Individual detectors are profiled in-process through
`camoai benchmark --file` with the detection cache disabled and all other
built-ins disabled; the full proxy is profiled over HTTP against the local mock
provider. Both cold process/startup timings and repeated warm-run p50/p95/p99
latencies and throughput are reported. Only aggregate timings are retained.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT / "tests" / "fixtures" / "performance_input.txt"
BUILTINS = [
    "private_key", "email", "openai", "aws", "github", "gitlab", "azure", "google",
    "stripe", "connection_string", "api_key", "cookie_header", "github_pat", "slack",
    "jwt", "phone", "ipv4", "ipv6", "mac_address", "payment_card", "iban",
    "bic_swift", "vin", "imei", "iccid", "pesel", "nip", "regon", "ssn", "bearer",
    "atlassian", "azure_ad_secret", "teams_webhook", "sendgrid", "shopify", "digitalocean",
    "notion", "linear", "hashicorp", "postman", "square", "databricks", "grafana",
    "docker", "doppler", "onepassword", "mailchimp", "groq", "perplexity", "mapbox",
    "calendar_date",
    "filesystem_path", "crypto_wallet",
]


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[index], 3)


def latency_summary_ms(values: list[float]) -> dict:
    total = sum(values)
    return {
        "runs": len(values),
        "p50_ms": percentile(values, 0.50),
        "p95_ms": percentile(values, 0.95),
        "p99_ms": percentile(values, 0.99),
        "mean_ms": round(statistics.fmean(values), 3) if values else None,
        "throughput_per_s": round(len(values) / total, 3) if total > 0 else None,
    }


def benchmark_once(binary: Path, config: dict, input_file: Path, iterations: int,
                   input_bytes: str) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(config, handle)
        path = Path(handle.name)
    try:
        started = time.perf_counter()
        result = subprocess.run(
            [str(binary), "benchmark", "--config", str(path), "--file", str(input_file),
             "--iterations", str(iterations), "--json"],
            capture_output=True, text=True, timeout=120,
        )
        wall_ms = (time.perf_counter() - started) * 1000
        if result.returncode != 0:
            raise RuntimeError(f"benchmark failed for input {input_bytes}: {result.stdout} {result.stderr}")
        data = json.loads(result.stdout)
        data["process_wall_ms"] = round(wall_ms, 3)
        return data
    finally:
        path.unlink(missing_ok=True)


def profile_detector(binary: Path, name: str, input_file: Path, repeats: int,
                     warm_iterations: int, cold_runs: int) -> dict:
    config = {"cache": {"enabled": False}, "disabled": [item for item in BUILTINS if item != name]}
    if name in ("calendar_date", "bic_swift"):
        config["enabled"] = [name]
    cold = []
    for _ in range(cold_runs):
        data = benchmark_once(binary, config, input_file, 1, name)
        cold.append(data["process_wall_ms"])
    warm = []
    for _ in range(repeats):
        data = benchmark_once(binary, config, input_file, warm_iterations, name)
        warm.append(data)
    samples = {
        "p50_us": [entry["p50_us"] for entry in warm],
        "p95_us": [entry["p95_us"] for entry in warm],
        "p99_us": [entry["p99_us"] for entry in warm],
        "throughput_per_s": [entry["throughput_per_s"] for entry in warm],
    }
    return {
        "detector": name,
        "cold_process_ms": {
            "runs": len(cold), "p50_ms": round(statistics.median(cold), 3),
            "min_ms": round(min(cold), 3),
        },
        "warm": {
            "iterations_per_run": warm_iterations,
            "p50_us": round(statistics.median(samples["p50_us"]), 3),
            "p95_us": round(statistics.median(samples["p95_us"]), 3),
            "p99_us": round(statistics.median(samples["p99_us"]), 3),
            "throughput_per_s": round(statistics.median(samples["throughput_per_s"]), 3),
        },
    }


def profile_full_proxy(binary: Path, text: str, repeats: int, requests: int,
                       cold_runs: int, skip_cold: bool = False,
                       skip_warm: bool = False) -> dict:
    config = {"cache": {"enabled": False}}
    cold_startup = []
    first_request = []
    warm_samples = []
    throughputs = []
    body = {"model": "benchmark-model", "messages": [{"role": "user", "content": text}]}
    if not skip_cold:
        for _ in range(cold_runs):
            system = System(binary=binary, config=config)
            started = time.perf_counter()
            system.setup()
            cold_startup.append((time.perf_counter() - started) * 1000)
            try:
                started = time.perf_counter()
                status, _, _ = system._request("POST", "/v1/chat/completions", body)
                first_request.append((time.perf_counter() - started) * 1000)
                if status != 200:
                    raise RuntimeError(f"full proxy cold request returned HTTP {status}")
            finally:
                system.teardown()
    if skip_warm:
        return {
            "cold_startup_ms": {
                "runs": len(cold_startup),
                "p50_ms": round(statistics.median(cold_startup), 3),
                "min_ms": round(min(cold_startup), 3),
            } if cold_startup else None,
            "cold_first_request_ms": {
                "runs": len(first_request),
                "p50_ms": round(statistics.median(first_request), 3),
                "min_ms": round(min(first_request), 3),
            } if first_request else None,
            "warm": None,
        }
    system = System(binary=binary, config=config)
    system.setup()
    connection = http.client.HTTPConnection("127.0.0.1", system.port, timeout=120)
    payload_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    try:
        for _ in range(3):
            connection.request("POST", "/v1/chat/completions", body=payload_bytes, headers=headers)
            response = connection.getresponse()
            response.read()
        for _ in range(repeats):
            with system.provider.lock:
                system.provider.recorded.clear()
            run_latencies = []
            for _ in range(requests):
                started = time.perf_counter()
                connection.request("POST", "/v1/chat/completions", body=payload_bytes, headers=headers)
                response = connection.getresponse()
                response.read()
                run_latencies.append((time.perf_counter() - started) * 1000)
                if response.status != 200:
                    raise RuntimeError(f"full proxy warm request returned HTTP {response.status}")
                with system.provider.lock:
                    system.provider.recorded.clear()
            elapsed_ms = sum(run_latencies)
            warm_samples.extend(run_latencies)
            throughputs.append(requests / (elapsed_ms / 1000))
    finally:
        connection.close()
        system.teardown()
    summary = latency_summary_ms(warm_samples)
    summary["requests_per_run"] = requests
    summary["runs"] = repeats
    summary["throughput_per_s"] = round(statistics.median(throughputs), 3)
    return {
        "cold_startup_ms": {
            "runs": len(cold_startup),
            "p50_ms": round(statistics.median(cold_startup), 3),
            "min_ms": round(min(cold_startup), 3),
        } if cold_startup else None,
        "cold_first_request_ms": {
            "runs": len(first_request),
            "p50_ms": round(statistics.median(first_request), 3),
            "min_ms": round(min(first_request), 3),
        } if first_request else None,
        "warm": summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--iterations", type=int, default=400)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--cold-runs", type=int, default=3)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--detector", action="append", help="limit to named detector(s)")
    parser.add_argument("--mode", choices=("all", "detector", "proxy"), default="all",
                        help="run detector profiles, full proxy, or both")
    parser.add_argument("--skip-cold", action="store_true", help="skip cold proxy runs")
    parser.add_argument("--skip-warm", action="store_true", help="skip warm proxy runs")
    args = parser.parse_args()
    text = args.input.read_text()
    detectors = (args.detector or BUILTINS) if args.mode != "proxy" else []
    report = {
        "schema": "camoai-detector-profile-v1",
        "aggregate_only": True,
        "input_bytes": len(text.encode("utf-8")),
        "cache_enabled": False,
        "detectors": [
            profile_detector(args.binary, name, args.input, args.repeats,
                             args.iterations, args.cold_runs)
            for name in detectors
        ],
    }
    if args.mode != "detector":
        report["full_proxy"] = profile_full_proxy(args.binary, text, args.repeats,
                                                  args.requests, args.cold_runs,
                                                  args.skip_cold, args.skip_warm)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    summary = {"input_bytes": report["input_bytes"]}
    if report["detectors"]:
        summary["slowest_detectors"] = sorted(
            ({"detector": item["detector"], "p50_us": item["warm"]["p50_us"]}
             for item in report["detectors"]),
            key=lambda row: row["p50_us"], reverse=True)[:5]
        summary["fastest_detectors"] = sorted(
            ({"detector": item["detector"], "p50_us": item["warm"]["p50_us"]}
             for item in report["detectors"]),
            key=lambda row: row["p50_us"])[:5]
    if "full_proxy" in report:
        summary["full_proxy"] = report["full_proxy"]["warm"]
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
