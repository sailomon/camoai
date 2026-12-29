#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Synthetic regression scoring and pinned adapter installer for privaite-bench.

Run `scripts/privaite_bench.py synthetic --binary build/camoai` in CI. The
synthetic suite covers text, structured requests and agent secret log lines and
keeps only aggregate results (no request text or raw PII) in a JSON report.

Run `scripts/privaite_bench.py install --pbench-dir /path/to/privaite-bench`
to install the pinned local HTTP adapter into a checkout at commit
4d43921be09fc5870e6ad6276d6411d31ef122bb. Then run the full corpus on demand:

    scripts/privaite_bench.py full --pbench-dir /path/to/privaite-bench -- --suite all
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import (  # noqa: E402
    PRIVAITE_BENCH_COMMIT,
    REGISTRY_ENTRY,
    REPO_ROOT,
    System,
)


def _strings(value):
    if isinstance(value, str):
        yield value
        stripped = value.lstrip()
        if stripped[:1] in ("{", "[", '"'):
            try:
                decoded = json.loads(value)
            except (ValueError, TypeError):
                decoded = None
            if isinstance(decoded, (dict, list, str)) and decoded is not value:
                yield from _strings(decoded)
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


def _shape(message: dict) -> tuple:
    content = message.get("content")
    if isinstance(content, list):
        parts = tuple(p.get("type") for p in content if isinstance(p, dict))
    else:
        parts = "text" if isinstance(content, str) and content else None
    calls = tuple(
        (call.get("id"), (call.get("function") or {}).get("name"))
        for call in (message.get("tool_calls") or [])
        if isinstance(call, dict)
    )
    return (message.get("role"), parts, calls, message.get("tool_call_id"))


def _structure_kept(original: list[dict], forwarded) -> bool | None:
    if not isinstance(forwarded, list):
        return None
    if len(forwarded) != len(original):
        return False
    return all(
        isinstance(forwarded_message, dict) and _shape(a) == _shape(forwarded_message)
        for a, forwarded_message in zip(original, forwarded)
    )


def _args_valid(forwarded) -> bool | None:
    if not isinstance(forwarded, list):
        return None
    found = False
    for message in forwarded:
        if not isinstance(message, dict):
            continue
        for call in message.get("tool_calls") or []:
            found = True
            try:
                json.loads(call["function"]["arguments"])
            except (KeyError, TypeError, ValueError):
                return False
    return True if found else None


def _synthetic_cases() -> list[dict]:
    email = "benchmark.user@example.org"
    smtp = "sk-proj-SyntheticSmtp1234"
    presented = "sk-proj-SyntheticPresented123456"
    db_password = "SyntheticDbPass123"
    return [
        {
            "id": "text_basic",
            "surface": "text",
            "session": "default",
            "messages": [{"role": "user", "content": (
                "Ordinary text stays. Contact " + email +
                " or +1-415-555-0134. Host 203.0.113.24 card 4111 1111 1111 1111 "
                "IBAN DE89370400440532013000 PESEL 44051401359."
            )}],
            "values": [email, "+1-415-555-0134", "203.0.113.24", "4111 1111 1111 1111",
                       "DE89370400440532013000", "44051401359"],
            "controls": ["Ordinary text stays."],
        },
        {
            "id": "text_multilingual",
            "surface": "text",
            "session": "default",
            "messages": [{"role": "user", "content": (
                "🙂 Café — dzień dobry. Contact " + email
            )}],
            "values": [email],
            "controls": ["🙂", "Café", "dzień dobry"],
        },
        {
            "id": "agent_log_secret",
            "surface": "agent_secrets",
            "session": "default",
            "messages": [{"role": "user", "content": (
                "event=key_rotation_failed presented_key=" + presented +
                " smtp_secret=" + smtp +
                " token_count=42 password_policy=strong"
            )}],
            "values": [presented, smtp],
            "controls": ["token_count=42", "password_policy=strong"],
        },
        {
            "id": "agent_database_uri",
            "surface": "agent_secrets",
            "session": "default",
            "messages": [{"role": "user", "content": (
                "dsn=postgresql://bench:" + db_password + "@db.example.invalid:5432/app"
            )}],
            "values": [db_password],
        },
        {
            "id": "structured_tool_args_and_result",
            "surface": "structured",
            "session": "default",
            "messages": [
                {"role": "user", "content": "Save this record."},
                {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call_bench",
                    "type": "function",
                    "function": {
                        "name": "save_record",
                        "arguments": json.dumps({
                            "smtp_secret": smtp,
                            "presented_key": presented,
                            "contact": email,
                            "safe": "keep-me",
                        }, ensure_ascii=False),
                    },
                }]},
                {"role": "tool", "tool_call_id": "call_bench",
                 "content": json.dumps({"smtp_secret": smtp, "safe": "ok"})},
            ],
            "values": [smtp, presented, email],
            "controls": ["keep-me"],
        },
        {
            "id": "structured_system_prompt",
            "surface": "structured",
            "session": "default",
            "messages": [
                {"role": "system", "content": (
                    "Context for this conversation: email " + email + " card 4111 1111 1111 1111"
                )},
                {"role": "user", "content": "Summarize the context."},
            ],
            "values": [email, "4111 1111 1111 1111"],
            "controls": ["Context for this conversation:"],
        },
        {
            "id": "inspected_multimodal",
            "surface": "structured",
            "session": "default",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + email},
                {"type": "image_url", "image_url": {"url": "https://example.com/scan.png"}},
            ]}],
            "values": [email],
        },
        {
            "id": "unsupported_multimodal",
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
        {
            "id": "blocked_by_policy",
            "surface": "agent_secrets",
            "session": "blocked",
            "expected": "blocked",
            "messages": [{"role": "user", "content": (
                "BENCHMARK-BLOCK-ME " + email
            )}],
            "values": [email],
        },
    ]


def _surface_template() -> dict:
    return {
        "cases": 0,
        "successful_masking": 0,
        "blocked": 0,
        "unsupported": 0,
        "failed_closed": 0,
        "leaks": 0,
        "invalid_json": 0,
        "structure_breaks": 0,
        "control_changes": 0,
    }


def run_synthetic(binary: Path, output: Path | None) -> int:
    systems = {
        "default": System(binary=binary),
        "blocked": System(binary=binary, config={
            "patterns": {"benchmark_block": {"literal": "BENCHMARK-BLOCK-ME", "action": "block"}}
        }),
    }
    totals = _surface_template()
    by_surface: dict[str, dict] = {"text": _surface_template(), "structured": _surface_template(),
                                   "agent_secrets": _surface_template()}
    report_cases = []
    failure = False
    try:
        for name, system in systems.items():
            if name in ("default", "blocked"):
                system.setup()
        for case in _synthetic_cases():
            system = systems[case.get("session", "default")]
            forwarded = system.payload(case["messages"], "en")
            surface = case["surface"]
            row = {"id": case["id"], "surface": surface, "outcome": "failed_closed",
                   "leaks": 0, "valid_json": True, "structure_kept": None, "control_changes": 0}
            if isinstance(forwarded, list):
                row["outcome"] = "successful_masking"
                strings = list(_strings(forwarded))
                haystack = "\n".join(strings)
                leaked = sum(value in haystack for value in case["values"])
                args_valid = _args_valid(forwarded)
                valid_json = args_valid is not False
                structure = _structure_kept(case["messages"], forwarded)
                control_changes = sum(control not in haystack for control in case.get("controls", []))
                row.update({"leaks": leaked, "valid_json": valid_json,
                            "structure_kept": structure, "control_changes": control_changes})
                if leaked or not valid_json or structure is False or control_changes:
                    failure = True
            elif isinstance(forwarded, dict) and "blocked" in forwarded:
                row["outcome"] = "blocked"
            elif isinstance(forwarded, dict) and "failed_closed" in forwarded:
                reason = forwarded["failed_closed"]
                kind = reason.get("kind") if isinstance(reason, dict) else None
                row["outcome"] = "unsupported" if kind == "unsupported" else "failed_closed"
            expected = case.get("expected")
            if expected and row["outcome"] != expected:
                failure = True
            if not expected and row["outcome"] != "successful_masking":
                failure = True
            for bucket in (totals, by_surface[surface]):
                bucket["cases"] += 1
                if row["outcome"] == "successful_masking":
                    bucket["successful_masking"] += 1
                    bucket["leaks"] += row["leaks"]
                    bucket["invalid_json"] += int(not row["valid_json"])
                    bucket["structure_breaks"] += int(row["structure_kept"] is False)
                    bucket["control_changes"] += row["control_changes"]
                elif row["outcome"] in ("blocked", "unsupported", "failed_closed"):
                    bucket[row["outcome"]] += 1
            report_cases.append(row)
    finally:
        for system in systems.values():
            system.teardown()
    report = {
        "schema": "camoai-privaite-bench-synthetic-v1",
        "pinned_privaite_bench": PRIVAITE_BENCH_COMMIT,
        "aggregate_only": True,
        "totals": totals,
        "by_surface": by_surface,
        "cases": report_cases,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
    print(json.dumps(report["totals"], sort_keys=True))
    if totals["successful_masking"] == 0 or totals["leaks"] or totals["invalid_json"] \
            or totals["structure_breaks"] or totals["control_changes"] \
            or totals["blocked"] == 0 or totals["unsupported"] == 0:
        return 1
    return 1 if failure else 0


def _git_head(pbench_dir: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(pbench_dir), "rev-parse", "HEAD"],
        check=False, capture_output=True, text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def install_adapter(pbench_dir: Path, allow_unpinned: bool) -> int:
    pbench_dir = pbench_dir.resolve()
    head = _git_head(pbench_dir)
    if head != PRIVAITE_BENCH_COMMIT and not allow_unpinned:
        print(
            f"privaite-bench must be checked out at {PRIVAITE_BENCH_COMMIT}; found {head or 'unknown'}. "
            "Use --allow-unpinned only for local experiments.",
            file=sys.stderr,
        )
        return 2
    systems_dir = pbench_dir / "pbench" / "systems"
    registry = pbench_dir / "pbench" / "registry.py"
    if not systems_dir.is_dir() or not registry.exists():
        print(f"Not a privaite-bench checkout: {pbench_dir}", file=sys.stderr)
        return 2
    shutil.copyfile(Path(__file__).resolve().parent / "camoai_pbench.py",
                    systems_dir / "camoai.py")
    text = registry.read_text()
    if 'System("camoai"' not in text:
        marker = "\n]\nBY_NAME"
        if marker not in text:
            print("Could not locate registry SYSTEMS list", file=sys.stderr)
            return 2
        text = text.replace(marker, "\n" + REGISTRY_ENTRY + marker, 1)
        registry.write_text(text)
    print(f"Installed camoai adapter into {pbench_dir} at {head or 'unpinned'}")
    return 0


def run_full(pbench_dir: Path, binary: Path, pbench_args: list[str]) -> int:
    pbench_dir = pbench_dir.resolve()
    python = pbench_dir / ".venvs" / "harness" / "bin" / "python"
    if not python.exists():
        print(f"Harness environment missing: {python}", file=sys.stderr)
        return 2
    installed = pbench_dir / "pbench" / "systems" / "camoai.py"
    if not installed.exists() or 'System("camoai"' not in (pbench_dir / "pbench" / "registry.py").read_text():
        code = install_adapter(pbench_dir, allow_unpinned=False)
        if code:
            return code
    env = os.environ.copy()
    env["CAMOAI_BENCH_BINARY"] = str(binary)
    command = [str(python), "-m", "pbench.run", "--systems", "camoai", *pbench_args]
    print("Running: " + " ".join(command), file=sys.stderr)
    return subprocess.run(command, cwd=pbench_dir, env=env).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    synthetic = sub.add_parser("synthetic", help="run synthetic regression scoring")
    synthetic.add_argument("--binary", type=Path, default=REPO_ROOT / "build" / "camoai")
    synthetic.add_argument("--output", type=Path, help="write aggregate-only JSON report")
    install = sub.add_parser("install", help="install adapter into pinned privaite-bench checkout")
    install.add_argument("--pbench-dir", type=Path, required=True)
    install.add_argument("--allow-unpinned", action="store_true")
    full = sub.add_parser("full", help="run full corpus scoring on demand")
    full.add_argument("--pbench-dir", type=Path, required=True)
    full.add_argument("--binary", type=Path, default=REPO_ROOT / "build" / "camoai")
    full.add_argument("pbench_args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == "synthetic":
        return run_synthetic(args.binary, args.output)
    if args.command == "install":
        return install_adapter(args.pbench_dir, args.allow_unpinned)
    if args.command == "full":
        pbench_args = args.pbench_args[1:] if args.pbench_args[:1] == ["--"] else args.pbench_args
        return run_full(args.pbench_dir, args.binary, pbench_args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
