# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare two Linux Release builds in sibling worktrees on the same runner."""

import json
import math
import platform
import subprocess
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory

WARMUP = 1000
ITERATIONS = 10000
RUNS = 5
TREES = ("baseline", "candidate")
SIZES = (75, 2048, 32768, 262144)
LIMITS = {"p50_us": 5, "p95_us": 10, "p99_us": 15, "throughput_per_s": 5, "peak_rss_kib": 10}
CONFIG = ("system", "architecture", "workers", "max_concurrent_requests", "routes", "projects",
          "ner", "management", "discovery", "background_jobs", "stable_tokens")


def payload(size):
    prompt = b"Please send the synthetic release report to person@example.org and confirm."
    line = b"\nThe release passed all checks and is ready for publication."
    return (prompt + line * (size // len(line) + 1))[:size]


def measure(tree, source, warmup):
    rss = source.with_suffix(".rss")
    cmd = ["/usr/bin/time", "-f", "%M", "-o", str(rss), "./build/camoai", "benchmark",
           "--json", "--iterations", str(ITERATIONS), "--file", str(source)]
    if warmup > 1:
        cmd.extend(["--warmup", str(warmup)])
    sample = json.loads(subprocess.check_output(cmd, cwd=tree))
    sample["peak_rss_kib"] = int(rss.read_text())
    return sample


def compare(samples, size, warmup):
    reference = samples["baseline"][0]
    expected = {key: reference[key] for key in CONFIG}
    expected.update(iterations=ITERATIONS, sample_bytes=size, blocked=0, configuration_valid=True)
    for tree, runs in samples.items():
        for index, run in enumerate(runs, 1):
            errors = [key for key, value in expected.items() if run.get(key) != value]
            if run.get("warmup", 1) != warmup:
                errors.append("warmup")
            for key in LIMITS:
                value = run.get(key)
                if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                    errors.append(key)
            if errors:
                return {"invalid": f"{tree} run {index}: {', '.join(errors)}"}

    metrics = {}
    for key, limit in LIMITS.items():
        stats = {}
        for tree, runs in samples.items():
            values = [run[key] for run in runs]
            center = median(values)
            stats[tree] = {"median": center, "min": min(values), "max": max(values)}
            stats[tree]["mad"] = median(abs(value - center) for value in values)
        base = stats["baseline"]["median"]
        delta = 100 * (stats["candidate"]["median"] - base) / base
        loss = -delta if key == "throughput_per_s" else delta
        status = "within threshold"
        if abs(loss) >= limit:
            spread = sum(stats[tree]["mad"] for tree in TREES)
            if abs(stats["candidate"]["median"] - base) <= spread:
                status = "inconclusive (noise)"
            else:
                status = "regression" if loss > 0 else "improvement"
        metrics[key] = {**stats, "change_percent": delta, "status": status}
    return {"metrics": metrics}


def summary(size, result):
    print(f"\n### {size} bytes\n")
    if "invalid" in result:
        print(f"Invalid comparison — {result['invalid']}")
        return
    print("| Metric | Baseline | Candidate | Change | Threshold | Result |")
    print("|---|---:|---:|---:|---:|---|")
    for key, metric in result["metrics"].items():
        cells = []
        for tree in TREES:
            stat = metric[tree]
            cells.append(f"{stat['median']:.3f} [{stat['min']:.3f}–{stat['max']:.3f}]")
        print(f"| {key} | {cells[0]} | {cells[1]} | {metric['change_percent']:+.2f}% "
              f"| ±{LIMITS[key]}% | {metric['status']} |")


def main():
    commits = {tree: subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tree, text=True).strip()
               for tree in TREES}
    supported = all(b"--warmup" in subprocess.check_output(
        ["./build/camoai", "--help"], cwd=tree, stderr=subprocess.STDOUT) for tree in TREES)
    warmup = WARMUP if supported else 1
    arch = platform.machine()
    report = {"architecture": arch, "commits": commits, "warmup_iterations": warmup,
              "iterations": ITERATIONS, "threshold_percent": LIMITS, "scenarios": {}}
    print(f"## Linux {arch} · Release · GCC 14")
    print(f"Baseline `{commits['baseline']}` → candidate `{commits['candidate']}`\n")
    if not supported:
        print("**Legacy CLI detected. Both builds use the original single warm-up iteration.**\n")
    print(f"In-process warm-up: {warmup}. Median [min–max] of {RUNS} × {ITERATIONS} iterations.")
    print("Peak RSS includes process startup and warm-up. Regressions are advisory.")
    print("Changes within the sum of both median absolute deviations are inconclusive at threshold.")
    with TemporaryDirectory() as directory:
        source = Path(directory).resolve() / "prompt.txt"
        for size in SIZES:
            source.write_bytes(payload(size))
            samples = {tree: [] for tree in TREES}
            for index in range(RUNS):
                for tree in (TREES if index % 2 == 0 else reversed(TREES)):
                    samples[tree].append(measure(tree, source, warmup))
            result = compare(samples, size, warmup)
            summary(size, result)
            report["scenarios"][str(size)] = {"samples": samples, **result}
    Path("performance.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
