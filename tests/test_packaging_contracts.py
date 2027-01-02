# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Network-free contract tests for quickstart, Linux packaging and Homebrew."""

import os
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def write_executable(path, content):
    path.write_text("#!/bin/sh\nset -eu\n" + content)
    path.chmod(0o755)


class QuickstartContractTest(unittest.TestCase):
    RUNTIMES = {
        ("Darwin", "arm64"): (
            "onnxruntime-osx-arm64-1.22.0",
            "cab6dcbd77e7ec775390e7b73a8939d45fec3379b017c7cb74f5b204c1a1cc07",
        ),
        ("Darwin", "x86_64"): (
            "onnxruntime-osx-x86_64-1.22.0",
            "e4ec94a7696de74fb1b12846569aa94e499958af6ffa186022cfde16c9d617f0",
        ),
        ("Linux", "x86_64"): (
            "onnxruntime-linux-x64-1.22.0",
            "8344d55f93d5bc5021ce342db5f62079daf39aaafb5d311a451846228be49b3",
        ),
        ("Linux", "aarch64"): (
            "onnxruntime-linux-aarch64-1.22.0",
            "bb76395092d150b52c7092dc6b8f2fe4d80f0f3bf0416d2f269193e347e24702",
        ),
    }

    def install_stubs(self, fakebin):
        write_executable(fakebin / "uname", """
case "$1" in
    -s) printf '%s\\n' "$STUB_OS" ;;
    -m) printf '%s\\n' "$STUB_ARCH" ;;
    *) /usr/bin/uname "$@" ;;
esac
""")
        write_executable(fakebin / "brew", """
printf 'brew|%s\\n' "$*" >> "$STUB_LOG"
""")
        write_executable(fakebin / "apt-get", """
printf 'apt-get|%s\\n' "$*" >> "$STUB_LOG"
""")
        write_executable(fakebin / "id", """
printf '0\\n'
""")
        write_executable(fakebin / "sudo", """
printf 'sudo|%s\\n' "$*" >> "$STUB_LOG"
""")
        write_executable(fakebin / "curl", """
out=""
want_out=0
for arg in "$@"; do
    if [ "$want_out" -eq 1 ]; then
        out=$arg
        want_out=0
    elif [ "$arg" = "-o" ]; then
        want_out=1
    fi
done
printf 'curl|%s\\n' "$*" >> "$STUB_LOG"
if [ -n "$out" ]; then
    : > "$out"
fi
""")
        write_executable(fakebin / "sha256sum", """
payload=$(cat)
printf 'sha256sum|%s\\n' "$payload" >> "$STUB_LOG"
""")
        write_executable(fakebin / "shasum", """
payload=$(cat)
printf 'shasum|%s\\n' "$*|$payload" >> "$STUB_LOG"
""")
        write_executable(fakebin / "tar", """
printf 'tar|%s\\n' "$*" >> "$STUB_LOG"
""")
        write_executable(fakebin / "cmake", """
printf 'cmake|%s\\n' "$*" >> "$STUB_LOG"
""")
        write_executable(fakebin / "python3", """
printf 'python3|%s\\n' "$*" >> "$STUB_LOG"
""")

    def run_quickstart(self, os_name, arch):
        runtime, runtime_sha256 = self.RUNTIMES[(os_name, arch)]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "scripts").mkdir()
            (root / "examples").mkdir()
            (root / "build").mkdir()
            (root / "examples" / "camoai.ner.example.json").write_text("{}")
            script = root / "scripts" / "quickstart.sh"
            script.write_text((ROOT / "scripts" / "quickstart.sh").read_text())
            script.chmod(0o755)
            write_executable(root / "build" / "camoai", """
printf 'binary|config=%s|args=%s\\n' "${CAMOAI_CONFIG:-}" "$*" >> "$STUB_LOG"
""")
            fakebin = root / "fakebin"
            fakebin.mkdir()
            self.install_stubs(fakebin)
            log = root / "stub.log"
            env = os.environ.copy()
            env.pop("CAMOAI_CONFIG", None)
            env.update(
                PATH=f"{fakebin}{os.pathsep}{env['PATH']}",
                STUB_LOG=str(log),
                STUB_OS=os_name,
                STUB_ARCH=arch,
            )
            result = subprocess.run(
                ["bash", str(script), "--version"],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = log.read_text().splitlines()

            curl_line = next(line for line in lines if line.startswith("curl|"))
            self.assertIn(
                "https://github.com/microsoft/onnxruntime/releases/download/"
                f"v1.22.0/{runtime}.tgz",
                curl_line,
            )
            self.assertTrue(curl_line.endswith("-o build-assets/ort.tgz"))
            self.assertIn(
                f"sha256sum|{runtime_sha256}  build-assets/ort.tgz",
                lines,
            )

            cmake_lines = [
                line.split("|", 1)[1] for line in lines if line.startswith("cmake|")
            ]
            self.assertEqual(len(cmake_lines), 2)
            configure = cmake_lines[0].split()
            prefix = "-DCAMOAI_ONNXRUNTIME_ROOT="
            ort_arg = next(arg[len(prefix):] for arg in configure if arg.startswith(prefix))
            self.assertEqual(
                Path(ort_arg).resolve(),
                (root / "build-assets" / runtime).resolve(),
            )
            self.assertEqual(cmake_lines[1], "--build build --parallel")

            python_lines = [
                line.split("|", 1)[1] for line in lines if line.startswith("python3|")
            ]
            self.assertEqual(python_lines, [
                "scripts/fetch_camoai_model.py --dest build-assets/camoai",
                "scripts/fetch_camoai_model.py --dest build-assets/camoai --check",
            ])

            binary_line = next(line for line in lines if line.startswith("binary|"))
            fields = binary_line.split("|")
            self.assertEqual(fields[0], "binary")
            config = fields[1][len("config="):]
            self.assertEqual(
                Path(config).resolve(),
                (root / "examples" / "camoai.ner.example.json").resolve(),
            )
            self.assertEqual(fields[2], "args=--version")

            prefixes = ("curl|", "sha256sum|", "tar|", "cmake|", "python3|", "binary|")
            positions = [
                next(index for index, line in enumerate(lines) if line.startswith(marker))
                for marker in prefixes
            ]
            self.assertEqual(positions, sorted(positions))

            return lines

    def test_fetches_verified_ort_and_starts_default_ner_profile(self):
        for (os_name, arch), (runtime, _sha256) in self.RUNTIMES.items():
            with self.subTest(os=os_name, arch=arch):
                lines = self.run_quickstart(os_name, arch)
                self.assertIn(f"build-assets/{runtime}", "\n".join(lines))


class LinuxPackageContractTest(unittest.TestCase):
    def test_stages_ort_libraries_before_dependency_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            fakebin = root / "fakebin"
            fakebin.mkdir()
            onnx_root = root / "onnxruntime"
            onnx_lib = onnx_root / "lib"
            onnx_lib.mkdir(parents=True)
            (onnx_lib / "libonnxruntime.so.1").write_text("ort")
            (onnx_lib / "libonnxruntime.so").symlink_to("libonnxruntime.so.0")
            (onnx_lib / "libonnxruntime.so.0").symlink_to("libonnxruntime.so.1")
            (onnx_lib / "libonnxruntime_providers_shared.so").write_text("provider")
            (onnx_root / "LICENSE").write_text("ort-license")
            (onnx_root / "ThirdPartyNotices.txt").write_text("ort-notices")

            external_dir = root / "system-libs"
            external_dir.mkdir()
            external_lib = external_dir / "libexternal.so.1"
            external_lib.write_text("external")

            binary = root / "camoai"
            write_executable(binary, """
exit 0
""")
            log = root / "stub.log"
            shell_tmp = root / "tmp"
            shell_tmp.mkdir()
            out_dir = root / "dist"

            write_executable(fakebin / "patchelf", """
{
    printf 'patchelf'
    for arg in "$@"; do
        printf '|%s' "$arg"
    done
    printf '\\n'
} >> "$STUB_LOG"
""")
            ldd_body = """
bin=$1
bundle=$(cd "$(dirname "$bin")/.." && pwd)
have_ort=no
have_provider=no
[ -e "$bundle/lib/libonnxruntime.so.1" ] && have_ort=yes
[ -e "$bundle/lib/libonnxruntime_providers_shared.so" ] && have_provider=yes
printf 'ldd|ort=%s|provider=%s|bundle=%s\\n' "$have_ort" "$have_provider" "$bundle" >> "$STUB_LOG"
if [ "$have_ort" = yes ]; then
    printf 'libonnxruntime.so.1 => %s/bin/../lib/libonnxruntime.so.1 (0x0000)\\n' "$bundle"
else
    printf 'libonnxruntime.so.1 => not found\\n'
fi
printf 'libexternal.so.1 => @EXTERNAL_LIB@ (0x0000)\\n'
printf 'libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0000)\\n'
""".replace("@EXTERNAL_LIB@", str(external_lib))
            write_executable(fakebin / "ldd", ldd_body)

            env = os.environ.copy()
            env.update(
                PATH=f"{fakebin}{os.pathsep}{env['PATH']}",
                STUB_LOG=str(log),
                TMPDIR=str(shell_tmp),
            )
            result = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "package-release.sh"),
                    "--binary",
                    str(binary),
                    "--version",
                    "0.1.0",
                    "--platform",
                    "linux",
                    "--arch",
                    "x86_64",
                    "--onnxruntime-root",
                    str(onnx_root),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = log.read_text().splitlines()

            ldd_lines = [line for line in lines if line.startswith("ldd|")]
            self.assertEqual(len(ldd_lines), 2)
            for line in ldd_lines:
                self.assertIn("|ort=yes|", line)
                self.assertIn("|provider=yes|", line)

            rpaths = {}
            for line in lines:
                if not line.startswith("patchelf|"):
                    continue
                fields = line.split("|")
                self.assertEqual(len(fields), 4)
                self.assertEqual(fields[1], "--set-rpath")
                rpaths[fields[3]] = fields[2]
            self.assertEqual(
                {rpath for path, rpath in rpaths.items() if path.endswith("/bin/camoai")},
                {"$ORIGIN/../lib"},
            )
            for suffix in (
                "/lib/libonnxruntime.so.1",
                "/lib/libonnxruntime_providers_shared.so",
                "/lib/libexternal.so.1",
            ):
                with self.subTest(suffix=suffix):
                    self.assertIn(
                        "$ORIGIN",
                        {rpath for path, rpath in rpaths.items() if path.endswith(suffix)},
                    )

            archive = Path(result.stdout.strip().splitlines()[-1])
            self.assertEqual(archive.parent, out_dir)
            top = "camoai-0.1.0-linux-x86_64"
            with tarfile.open(archive, "r:gz") as bundle:
                names = set(bundle.getnames())
                expected = {
                    f"{top}/bin/camoai",
                    f"{top}/lib/libonnxruntime.so",
                    f"{top}/lib/libonnxruntime.so.0",
                    f"{top}/lib/libonnxruntime.so.1",
                    f"{top}/lib/libonnxruntime_providers_shared.so",
                    f"{top}/lib/libexternal.so.1",
                    f"{top}/licenses/onnxruntime/LICENSE",
                    f"{top}/licenses/onnxruntime/ThirdPartyNotices.txt",
                }
                self.assertTrue(expected <= names, sorted(expected - names))
                for name, payload in (
                    (f"{top}/lib/libonnxruntime.so.1", b"ort"),
                    (f"{top}/lib/libonnxruntime_providers_shared.so", b"provider"),
                    (f"{top}/lib/libexternal.so.1", b"external"),
                    (f"{top}/licenses/onnxruntime/LICENSE", b"ort-license"),
                    (f"{top}/licenses/onnxruntime/ThirdPartyNotices.txt", b"ort-notices"),
                ):
                    with self.subTest(archive_name=name):
                        member = bundle.extractfile(name)
                        self.assertIsNotNone(member)
                        self.assertEqual(member.read(), payload)
                for name, target in (
                    (f"{top}/lib/libonnxruntime.so", "libonnxruntime.so.0"),
                    (f"{top}/lib/libonnxruntime.so.0", "libonnxruntime.so.1"),
                ):
                    with self.subTest(symlink=name):
                        member = bundle.getmember(name)
                        self.assertTrue(member.issym())
                        self.assertEqual(member.linkname, target)


class FormulaWorkflowContractTest(unittest.TestCase):
    MODEL_MARKERS = {
        "scripts/camoai_assets.json",
        "build-assets/camoai/config.json",
    }

    def test_formula_and_workflow_use_same_model_support_markers(self):
        formula = (ROOT / "Formula" / "camoai.rb").read_text()
        workflow = (ROOT / ".github" / "workflows" / "homebrew.yml").read_text()

        formula_support = re.search(
            r"def source_has_model_support\?\n(.*?)^  end$",
            formula,
            re.S | re.M,
        )
        self.assertIsNotNone(formula_support)
        workflow_step = re.search(
            r"- name: Verify release archive supports models\n(.*?)(?=\n      - name: )",
            workflow,
            re.S,
        )
        self.assertIsNotNone(workflow_step)
        marker_pattern = r"scripts/camoai_assets\.json|build-assets/camoai/config\.json"
        self.assertEqual(
            set(re.findall(marker_pattern, formula_support.group(1))),
            self.MODEL_MARKERS,
        )
        self.assertEqual(
            set(re.findall(marker_pattern, workflow_step.group(1))),
            self.MODEL_MARKERS,
        )
        self.assertLess(
            workflow.index("Verify release archive supports models"),
            workflow.index("Update formula"),
        )

    def test_formula_gates_model_resources_and_ort_root(self):
        formula = (ROOT / "Formula" / "camoai.rb").read_text()
        self.assertIn('depends_on "onnxruntime"', formula)
        install = formula.split("def install", 1)[1].split("def test", 1)[0]
        self.assertLess(
            install.index("if source_has_model_support?"),
            install.index("resource(name).stage"),
        )
        self.assertRegex(
            formula,
            r'args << "-DCAMOAI_ONNXRUNTIME_ROOT='
            r'#\{formula_opt_prefix\("onnxruntime"\)\}" if source_has_model_support\?',
        )
        self.assertIn("return unless source_has_model_support?", install)

    def test_legacy_bert_example_is_optional_and_not_default(self):
        example = ROOT / "examples" / "camoai.ner.bert.example.json"
        self.assertTrue(example.is_file())
        offline = (ROOT / "docs" / "offline.md").read_text()
        self.assertIn("camoai.ner.bert.example.json", offline)
        quickstart = (ROOT / "scripts" / "quickstart.sh").read_text()
        self.assertIn(
            'export CAMOAI_CONFIG="$root/examples/camoai.ner.example.json"',
            quickstart,
        )
        self.assertNotIn("camoai.ner.bert.example.json", quickstart)


if __name__ == "__main__":
    unittest.main()
