# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import config_schema

FAKE_PROXY = '''#!{python}
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
if args[:2] != ["config", "validate"] or "--config" not in args or "--json" not in args:
    raise SystemExit(f"unexpected arguments: {{args}}")
config = json.loads(Path(args[args.index("--config") + 1]).read_text())
errors = []
if "unknown" in config:
    errors.append("Unknown configuration field: unknown")
if isinstance(config.get("server"), dict) and config["server"].get("workers") == "eight":
    errors.append("Invalid configuration value type")
env = os.environ.get("CAMOAI_TEST_ENV") or os.environ.get("OPENAI_API_KEY")
if not env:
    errors.append("validation environment is missing")
print(json.dumps({{
    "valid": not errors,
    "errors": errors,
    "environment": env,
}}, sort_keys=True))
raise SystemExit(0 if not errors else 2)
'''


class ConfigSchemaCli(unittest.TestCase):
    def write_proxy(self, directory):
        proxy = Path(directory) / "fake-camoai"
        proxy.write_text(FAKE_PROXY.format(python=sys.executable))
        proxy.chmod(0o755)
        return proxy

    def test_runtime_validate_valid_fixture_and_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            proxy = self.write_proxy(directory)
            env = {"CAMOAI_TEST_ENV": "from-test"}
            code, payload = config_schema.runtime_validate(
                str(proxy), {"server": {"workers": 8}}, env)
        self.assertEqual(code, 0)
        self.assertIs(payload["valid"], True)
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["environment"], "from-test")

    def test_runtime_validate_reports_unknown_key_and_wrong_type(self):
        with tempfile.TemporaryDirectory() as directory:
            proxy = self.write_proxy(directory)
            cases = (
                ({"server": {"workers": 8}, "unknown": 1},
                 "Unknown configuration field: unknown"),
                ({"server": {"workers": "eight"}},
                 "Invalid configuration value type"),
            )
            for config, expected in cases:
                with self.subTest(config=config):
                    code, payload = config_schema.runtime_validate(
                        str(proxy), config, {"CAMOAI_TEST_ENV": "from-test"})
                    self.assertEqual(code, 2)
                    self.assertIs(payload["valid"], False)
                    self.assertEqual(payload["errors"], [expected])

    def test_check_valid_example_propagates_synthetic_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proxy = self.write_proxy(directory)
            examples = root / "examples"
            examples.mkdir()
            (examples / "camoai.example.json").write_text(
                '{"server": {"workers": 8}}')
            with mock.patch.object(config_schema, "ROOT", root), \
                    mock.patch.object(config_schema, "validate_examples", return_value=([], None)):
                self.assertEqual(config_schema.check(str(proxy), ["examples_core"]), 0)

    def test_check_invalid_examples_report_runtime_errors(self):
        for config, expected in (
            ('{"unknown": 1}', "Unknown configuration field: unknown"),
            ('{"server": {"workers": "eight"}}', "Invalid configuration value type"),
        ):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                proxy = self.write_proxy(directory)
                examples = root / "examples"
                examples.mkdir()
                (examples / "camoai.example.json").write_text(config)
                stderr = io.StringIO()
                with mock.patch.object(config_schema, "ROOT", root), \
                        mock.patch.object(config_schema, "validate_examples", return_value=([], None)), \
                        contextlib.redirect_stderr(stderr):
                    code = config_schema.check(str(proxy), ["examples_core"])
            with self.subTest(expected=expected):
                self.assertEqual(code, 1)
                output = stderr.getvalue()
                self.assertIn("example camoai.example.json failed runtime validation: 2", output)
                self.assertIn(expected, output)
    def test_check_missing_binary_fails_cleanly(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = config_schema.check("/nonexistent/camoai")
        self.assertEqual(code, 2)
        self.assertIn("cannot execute camoai binary: /nonexistent/camoai", stderr.getvalue())

    def test_main_check_missing_binary_has_no_traceback(self):
        stderr = io.StringIO()
        argv = ["config_schema.py", "check", "/nonexistent/camoai"]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(stderr):
            code = config_schema.main()
        output = stderr.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("cannot execute camoai binary: /nonexistent/camoai", output)
        self.assertNotIn("Traceback", output)

    def test_check_corrupt_binary_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "camoai"
            binary.write_text("not a binary")
            binary.chmod(0o755)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = config_schema.check(str(binary))
        output = stderr.getvalue()
        self.assertEqual(code, 2)
        self.assertIn(f"cannot execute camoai binary: {binary}", output)
        self.assertNotIn("Traceback", output)

    def test_runtime_validate_missing_binary_reports_error(self):
        with self.assertRaisesRegex(RuntimeError, "cannot execute camoai binary"):
            config_schema.runtime_validate("/nonexistent/camoai", {}, os.environ.copy())


if __name__ == "__main__":
    unittest.main()
