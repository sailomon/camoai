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


class ConfigSchemaCli(unittest.TestCase):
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
