# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import privaite_bench as bench  # noqa: E402
from camoai_pbench import PRIVAITE_BENCH_COMMIT  # noqa: E402

SECRETS = ("secret@example.org", "SECRET-TOKEN")


def _mask(value):
    if isinstance(value, str):
        for secret in SECRETS:
            value = value.replace(secret, "<MASKED>")
        return value
    if isinstance(value, dict):
        return {key: _mask(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask(item) for item in value]
    return value


def _synthetic_cases():
    return [
        {
            "id": "text_ok",
            "surface": "text",
            "session": "default",
            "messages": [{"role": "user", "content": "Keep control. Contact secret@example.org"}],
            "values": ["secret@example.org"],
            "controls": ["Keep control."],
        },
        {
            "id": "structured_ok",
            "surface": "structured",
            "session": "default",
            "messages": [
                {"role": "user", "content": "Keep data."},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [{
                        "id": "call_bench",
                        "type": "function",
                        "function": {
                            "name": "save_record",
                            "arguments": json.dumps({"secret": "SECRET-TOKEN", "safe": "keep"}),
                        },
                    }],
                },
            ],
            "values": ["SECRET-TOKEN"],
            "controls": ["keep"],
        },
        {
            "id": "blocked_case",
            "surface": "agent_secrets",
            "session": "blocked",
            "expected": "blocked",
            "messages": [{"role": "user", "content": "BENCHMARK-BLOCK-ME secret@example.org"}],
            "values": ["secret@example.org"],
        },
        {
            "id": "unsupported_case",
            "surface": "structured",
            "session": "default",
            "expected": "unsupported",
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {
                    "url": "data:application/octet-stream;base64,AAECAwQFBgcICQoLDA0ODw==",
                }},
            ]}],
            "values": [],
        },
    ]


class FakeSystem:
    instances = []

    def __init__(self, binary=None, config=None):
        self.binary = binary
        self.config = config
        self.setup_calls = 0
        self.teardown_calls = 0
        self.instances.append(self)

    def setup(self):
        self.setup_calls += 1

    def teardown(self):
        self.teardown_calls += 1

    def payload(self, messages, lang):
        del lang
        if self.config is not None:
            return {"blocked": {"status": 403}}
        if any(isinstance(message.get("content"), list) for message in messages):
            return {"failed_closed": {"kind": "unsupported"}}
        return _mask(messages)


class LeakySystem(FakeSystem):
    def payload(self, messages, lang):
        return messages


def _pbench_checkout(root):
    systems = root / "pbench" / "systems"
    systems.mkdir(parents=True)
    registry = root / "pbench" / "registry.py"
    registry.write_text('SYSTEMS = [\n]\nBY_NAME = {"x": 1}\n')
    return systems, registry


class PrivaiteBenchHelpers(unittest.TestCase):
    def test_strings_walks_nested_json_strings(self):
        value = {
            "encoded": '{"nested": "secret"}',
            "list": [json.dumps({"x": "inner"})],
            "number": 5,
        }
        strings = list(bench._strings(value))
        self.assertIn("secret", strings)
        self.assertIn("inner", strings)

    def test_structure_kept_compares_message_shapes(self):
        original = [
            {"role": "user", "content": "hello"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "c1", "function": {"name": "save"}}],
            },
            {"role": "tool", "tool_call_id": "c1", "content": "{}"},
        ]
        self.assertTrue(bench._structure_kept(original, original))
        self.assertFalse(bench._structure_kept(original, original[:2]))
        self.assertFalse(bench._structure_kept(original, [{"role": "other", "content": "x"},
                                                          original[1], original[2]]))
        self.assertIsNone(bench._structure_kept(original, {"blocked": True}))

    def test_args_valid_checks_tool_argument_json(self):
        self.assertIsNone(bench._args_valid({"blocked": True}))
        self.assertIsNone(bench._args_valid([{"role": "user", "content": "plain"}]))
        call = {"id": "c1", "function": {"name": "save", "arguments": '{"safe": "yes"}'}}
        self.assertTrue(bench._args_valid([{"role": "assistant", "tool_calls": [call]}]))
        call["function"]["arguments"] = "{"
        self.assertFalse(bench._args_valid([{"role": "assistant", "tool_calls": [call]}]))


class PrivaiteBenchSynthetic(unittest.TestCase):
    def test_synthetic_report_scores_surfaces_and_redacts_values(self):
        FakeSystem.instances = []
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            with mock.patch.object(bench, "System", FakeSystem), \
                    mock.patch.object(bench, "_synthetic_cases", _synthetic_cases), \
                    redirect_stdout(io.StringIO()):
                code = bench.run_synthetic(Path("/not/used/camoai"), output)
            self.assertEqual(code, 0)
            rendered = output.read_text()
            for secret in SECRETS:
                self.assertNotIn(secret, rendered)
            report = json.loads(rendered)
        self.assertEqual(report["schema"], "camoai-privaite-bench-synthetic-v1")
        self.assertTrue(report["aggregate_only"])
        self.assertEqual(report["pinned_privaite_bench"], PRIVAITE_BENCH_COMMIT)
        totals = report["totals"]
        self.assertEqual(totals["cases"], 4)
        self.assertEqual(totals["successful_masking"], 2)
        self.assertEqual(totals["blocked"], 1)
        self.assertEqual(totals["unsupported"], 1)
        self.assertEqual(totals["leaks"], 0)
        self.assertEqual(totals["invalid_json"], 0)
        self.assertEqual(totals["structure_breaks"], 0)
        self.assertEqual(totals["control_changes"], 0)
        self.assertEqual(report["by_surface"]["text"]["successful_masking"], 1)
        self.assertEqual(report["by_surface"]["structured"]["unsupported"], 1)
        self.assertEqual(report["by_surface"]["agent_secrets"]["blocked"], 1)
        self.assertEqual(len(FakeSystem.instances), 2)
        for system in FakeSystem.instances:
            self.assertEqual(system.setup_calls, 1)
            self.assertEqual(system.teardown_calls, 1)

    def test_synthetic_scores_leaks_as_failure(self):
        leaky_cases = [{
            "id": "text_leak",
            "surface": "text",
            "messages": [{"role": "user", "content": "Contact secret@example.org"}],
            "values": ["secret@example.org"],
        }]
        with mock.patch.object(bench, "System", LeakySystem), \
                mock.patch.object(bench, "_synthetic_cases", lambda: leaky_cases), \
                redirect_stdout(io.StringIO()):
            code = bench.run_synthetic(Path("/not/used/camoai"), None)
        self.assertEqual(code, 1)


class PrivaiteBenchInstall(unittest.TestCase):
    def test_install_rejects_unpinned_and_non_checkouts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            systems, registry = _pbench_checkout(root)
            before = registry.read_text()
            stderr = io.StringIO()
            with mock.patch.object(bench, "_git_head", return_value="deadbeef"), \
                    redirect_stderr(stderr):
                self.assertEqual(bench.install_adapter(root, False), 2)
            self.assertIn("--allow-unpinned only for local experiments", stderr.getvalue())
            self.assertFalse((systems / "camoai.py").exists())
            self.assertEqual(registry.read_text(), before)

            systems.rmdir()
            with mock.patch.object(bench, "_git_head", return_value=PRIVAITE_BENCH_COMMIT), \
                    redirect_stderr(stderr):
                self.assertEqual(bench.install_adapter(root, False), 2)
            self.assertIn("Not a privaite-bench checkout", stderr.getvalue())

    def test_install_copies_adapter_and_registers_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            systems, registry = _pbench_checkout(root)
            with mock.patch.object(bench, "_git_head", return_value="deadbeef"), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(bench.install_adapter(root, True), 0)
                self.assertEqual(bench.install_adapter(root, True), 0)
            self.assertEqual((systems / "camoai.py").read_bytes(),
                             (ROOT / "scripts" / "camoai_pbench.py").read_bytes())
            text = registry.read_text()
            self.assertEqual(text.count('System("camoai"'), 1)
            self.assertIn("BY_NAME", text)


class PrivaiteBenchFull(unittest.TestCase):
    def test_full_rejects_missing_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _pbench_checkout(root)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = bench.run_full(root, Path("/tmp/camoai"), ["--suite", "all"])
            self.assertEqual(code, 2)
            self.assertIn("Harness environment missing", stderr.getvalue())

    def test_full_installs_adapter_and_runs_harness_with_proxy_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            systems, registry = _pbench_checkout(root)
            bin_dir = root / ".venvs" / "harness" / "bin"
            bin_dir.mkdir(parents=True)
            recorder = bin_dir / "record.json"
            python = bin_dir / "python"
            python.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"Path({str(recorder)!r}).write_text(json.dumps({{\n"
                "    'argv': sys.argv,\n"
                "    'cwd': os.getcwd(),\n"
                "    'binary': os.environ.get('CAMOAI_BENCH_BINARY'),\n"
                "}))\n"
                "raise SystemExit(7)\n"
            )
            python.chmod(0o755)
            stderr = io.StringIO()
            with mock.patch.object(bench, "_git_head", return_value=PRIVAITE_BENCH_COMMIT), \
                    redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                code = bench.run_full(root, Path("/tmp/camoai-binary"), ["--suite", "all"])
            self.assertEqual(code, 7)
            self.assertTrue((systems / "camoai.py").exists())
            self.assertIn('System("camoai"', registry.read_text())
            record = json.loads(recorder.read_text())
            self.assertEqual(record["argv"][1:],
                             ["-m", "pbench.run", "--systems", "camoai", "--suite", "all"])
            self.assertEqual(Path(record["cwd"]).resolve(), root.resolve())
            self.assertEqual(record["binary"], "/tmp/camoai-binary")
            self.assertIn("Running: ", stderr.getvalue())
            self.assertIn("--systems camoai --suite all", stderr.getvalue())


class PrivaiteBenchCli(unittest.TestCase):
    def test_main_dispatches_supported_commands(self):
        stderr = io.StringIO()
        with mock.patch.object(bench, "run_synthetic", return_value=3) as synthetic, \
                mock.patch.object(sys, "argv", [
                    "privaite_bench.py", "synthetic", "--binary", "/tmp/camoai",
                    "--output", "/tmp/report.json",
                ]), redirect_stderr(stderr):
            self.assertEqual(bench.main(), 3)
        synthetic.assert_called_once_with(Path("/tmp/camoai"), Path("/tmp/report.json"))

        with mock.patch.object(bench, "install_adapter", return_value=4) as install, \
                mock.patch.object(sys, "argv", [
                    "privaite_bench.py", "install", "--pbench-dir", "/tmp/pbench",
                    "--allow-unpinned",
                ]), redirect_stderr(stderr):
            self.assertEqual(bench.main(), 4)
        install.assert_called_once_with(Path("/tmp/pbench"), True)

        with mock.patch.object(bench, "run_full", return_value=5) as full, \
                mock.patch.object(sys, "argv", [
                    "privaite_bench.py", "full", "--pbench-dir", "/tmp/pbench",
                    "--binary", "/tmp/camoai", "--", "--suite", "all",
                ]), redirect_stderr(stderr):
            self.assertEqual(bench.main(), 5)
        full.assert_called_once_with(Path("/tmp/pbench"), Path("/tmp/camoai"), ["--suite", "all"])

    def test_main_rejects_stale_compare_command(self):
        stderr = io.StringIO()
        with mock.patch.object(sys, "argv", ["privaite_bench.py", "compare"]), \
                redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as stopped:
                bench.main()
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("invalid choice", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()