# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import linux_performance as perf


def sample(size, warmup):
    row = dict.fromkeys(perf.CONFIG, False)
    row.update(dict.fromkeys(perf.LIMITS, 100))
    row.update(iterations=perf.ITERATIONS, warmup=warmup, blocked=0,
               sample_bytes=size, configuration_valid=True)
    return row


class LinuxPerformanceTests(unittest.TestCase):
    def setUp(self):
        self.samples = {tree: [sample(75, 1000) for _ in range(5)] for tree in perf.TREES}

    def test_incompatible_run_invalidates_scenario(self):
        for field, value in (("blocked", 10000), ("sample_bytes", 74), ("workers", 8),
                             ("iterations", 10), ("warmup", 1), ("p99_us", 0)):
            with self.subTest(field=field):
                self.samples["candidate"][-1] = {**sample(75, 1000), field: value}
                result = perf.compare(self.samples, 75, 1000)
                self.assertIn(field, result["invalid"])
                self.assertNotIn("metrics", result)

    def test_thresholds_and_dispersion(self):
        for run, latency in zip(self.samples["candidate"], [101, 105, 104, 106, 500]):
            run.update(p50_us=latency, p95_us=109, p99_us=85, throughput_per_s=95, peak_rss_kib=100.001)
        metrics = perf.compare(self.samples, 75, 1000)["metrics"]
        self.assertEqual(metrics["p50_us"]["candidate"], {"median": 105, "min": 101, "max": 500, "mad": 1})
        self.assertEqual(metrics["p50_us"]["status"], "regression")
        self.assertEqual(metrics["p95_us"]["status"], "within threshold")
        self.assertEqual(metrics["p99_us"]["status"], "improvement")
        self.assertEqual(metrics["throughput_per_s"]["status"], "regression")
        self.assertEqual(metrics["peak_rss_kib"]["status"], "within threshold")

    def test_noisy_tail_is_inconclusive(self):
        for run, latency in zip(self.samples["candidate"], [80, 90, 120, 150, 200]):
            run["p99_us"] = latency
        result = perf.compare(self.samples, 75, 1000)
        self.assertEqual(result["metrics"]["p99_us"]["status"], "inconclusive (noise)")

    def test_report_and_legacy_baseline(self):
        for help_text, expected in ((b"--warmup", 1000), (b"--iterations", 1)):
            def execute(cmd, cwd, **kwargs):
                if cmd[0] == "git":
                    return cwd
                if cmd[-1] == "--help":
                    return help_text if cwd == "baseline" else b"--warmup"
                self.assertEqual("--warmup" in cmd, expected > 1)
                if expected > 1:
                    self.assertEqual(cmd[-1], "1000")
                Path(cmd[4]).write_text("2048")
                size = Path(cmd[cmd.index("--file") + 1]).stat().st_size
                return json.dumps(sample(size, expected))

            original = Path.write_text
            reports = []

            def capture(path, data):
                if path.name == "performance.json":
                    reports.append(json.loads(data))
                else:
                    original(path, data)

            with patch.object(perf.subprocess, "check_output", execute), patch.object(Path, "write_text", capture), redirect_stdout(io.StringIO()) as output:
                perf.main()
            self.assertNotIn("Invalid comparison", output.getvalue())
            self.assertEqual(reports[0]["warmup_iterations"], expected)
            for size in (75, 2048, 32768, 262144):
                result = reports[0]["scenarios"][str(size)]
                for tree in perf.TREES:
                    self.assertEqual(len(result["samples"][tree]), 5)
                    self.assertEqual(result["metrics"]["peak_rss_kib"][tree]["median"], 2048)
