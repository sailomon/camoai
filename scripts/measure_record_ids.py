#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure record-ID protection in prose and structured inputs against an NER baseline.

Runs the record-ID fixture through `camoai scan --stdin --json` for prose and
through the real HTTP proxy's tool-call arguments for structured fields. The
baseline disables the deterministic `record_id` detector and JSON field context
so only the configured local NER model contributes. Only aggregate counts are
written; no fixture text or raw identifier value is retained.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System, _align_masked_spans  # noqa: E402
from calibrate_ner_thresholds import _absolutize, _target_model  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.privaite.example.json"
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "record_ids.json"


def _scan(binary: Path, config_path: Path, text: str) -> str:
    env = os.environ.copy()
    env["CAMOAI_CONFIG"] = str(config_path)
    result = subprocess.run(
        [str(binary), "scan", "--stdin", "--json"], input=text,
        capture_output=True, text=True, env=env, timeout=120,
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {"error": result.stdout + result.stderr}
    if result.returncode not in (0, 1) or payload.get("error") or "preview" not in payload:
        raise SystemExit(f"scan failed: {payload}")
    return payload.get("preview", "")


def _prose_metrics(binary: Path, config_path: Path, cases: list[dict]) -> dict:
    protected = 0
    total = 0
    unrelated_preserved = 0
    unrelated_total = 0
    false_positives = 0
    masked_chars = 0
    masked_gold_chars = 0
    for case in cases:
        text = case["text"]
        preview = _scan(binary, config_path, text)
        spans = _align_masked_spans(text, preview) if preview != text else []
        masked = [False] * len(text)
        for begin, end, _label in spans:
            for index in range(max(0, begin), min(len(text), end)):
                masked[index] = True
        gold_flags = [False] * len(text)
        for value in case["gold"]:
            position = text.find(value)
            if position < 0:
                raise SystemExit(f"gold value missing in case {case['id']}")
            chars = [index for index in range(position, position + len(value))
                     if not text[index].isspace()]
            total += 1
            protected += int(bool(chars) and all(masked[index] for index in chars))
            for index in range(position, position + len(value)):
                gold_flags[index] = True
        for value in case.get("unrelated", []):
            unrelated_total += 1
            unrelated_preserved += int(value in preview)
        if not case["gold"] and preview != text:
            false_positives += 1
        masked_chars += sum(1 for index, flag in enumerate(masked)
                            if flag and not text[index].isspace())
        masked_gold_chars += sum(1 for index, flag in enumerate(masked)
                                 if flag and gold_flags[index] and not text[index].isspace())
    return {
        "cases": len(cases),
        "gold_spans": total,
        "protected_spans": protected,
        "protection": protected / total if total else None,
        "unrelated_total": unrelated_total,
        "unrelated_preserved": unrelated_preserved,
        "false_positive_cases": false_positives,
        "character_precision": masked_gold_chars / masked_chars if masked_chars else 1.0,
    }


def _structured_metrics(binary: Path, config: dict, cases: list[dict]) -> dict:
    protected = 0
    total = 0
    safe_preserved = 0
    safe_total = 0
    protocol_preserved = 0
    protocol_total = 0
    system = System(binary=binary, config=config)
    try:
        system.setup()
        for case in cases:
            arguments = json.dumps(case["arguments"], ensure_ascii=False)
            messages = [
                {"role": "user", "content": "Update the record."},
                {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call_record_fixture",
                    "type": "function",
                    "function": {"name": "update_record", "arguments": arguments},
                }]},
                {"role": "tool", "tool_call_id": "call_record_fixture", "content": "ok"},
            ]
            forwarded = system.payload(messages, "en")
            if not isinstance(forwarded, list):
                raise SystemExit(f"Request failed for structured case {case['id']}")
            forwarded_arguments = forwarded[1]["tool_calls"][0]["function"]["arguments"]
            value = case["value"]
            if value:
                total += 1
                protected += int(value not in forwarded_arguments)
            safe_total += 1
            safe_preserved += int('"keep-me"' in forwarded_arguments)
            protocol_total += 2
            protocol_preserved += int(forwarded[1]["tool_calls"][0]["id"] == "call_record_fixture")
            protocol_preserved += int(forwarded[2]["tool_call_id"] == "call_record_fixture")
    finally:
        system.teardown()
    return {
        "cases": len(cases),
        "gold_spans": total,
        "protected_spans": protected,
        "protection": protected / total if total else None,
        "safe_preserved": safe_preserved,
        "safe_total": safe_total,
        "protocol_preserved": protocol_preserved,
        "protocol_total": protocol_total,
    }


def _baseline_config(base: dict, model: str | None) -> dict:
    config = copy.deepcopy(base)
    _target_model(config, model)
    config["json_context"] = {"enabled": False}
    disabled = list(config.get("disabled", []))
    if "record_id" not in disabled:
        disabled.append("record_id")
    config["disabled"] = disabled
    return config


def _enhanced_config(base: dict) -> dict:
    config = copy.deepcopy(base)
    config.pop("disabled", None)
    config.pop("json_context", None)
    return config


def _write_temp_config(directory: Path, name: str, config: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(config))
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--model")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--scratch-dir", type=Path)
    args = parser.parse_args()

    base = _absolutize(json.loads(args.config.read_text()), args.config.resolve().parent)
    fixture = json.loads(args.fixture.read_text())
    baseline = _baseline_config(base, args.model)
    enhanced = _enhanced_config(base)
    scratch = args.scratch_dir or Path(os.environ.get("TMPDIR", "/tmp")) / "camoai-record-ids"
    baseline_path = _write_temp_config(scratch, "baseline.json", baseline)
    enhanced_path = _write_temp_config(scratch, "enhanced.json", enhanced)

    report = {
        "schema": "camoai-record-ids-v1",
        "aggregate_only": True,
        "baseline": {
            "prose": _prose_metrics(args.binary, baseline_path, fixture["prose"]),
            "structured": _structured_metrics(args.binary, baseline, fixture["structured"]),
        },
        "enhanced": {
            "prose": _prose_metrics(args.binary, enhanced_path, fixture["prose"]),
            "structured": _structured_metrics(args.binary, enhanced, fixture["structured"]),
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({
        phase: {
            surface: {
                "protection": values.get("protection"),
                "protected_spans": f"{values['protected_spans']}/{values['gold_spans']}",
                "unrelated_preserved": values.get("unrelated_preserved"),
                "false_positive_cases": values.get("false_positive_cases"),
                "protocol_preserved": values.get("protocol_preserved"),
            }
            for surface, values in surfaces.items()
        }
        for phase, surfaces in report.items() if phase in ("baseline", "enhanced")
    }, indent=2, sort_keys=True))
    prose = report["enhanced"]["prose"]
    structured = report["enhanced"]["structured"]
    failure = (
        prose["false_positive_cases"]
        or prose["unrelated_preserved"] != prose["unrelated_total"]
        or prose["protected_spans"] != prose["gold_spans"]
        or structured["protected_spans"] != structured["gold_spans"]
        or structured["safe_preserved"] != structured["safe_total"]
        or structured["protocol_preserved"] != structured["protocol_total"]
    )
    return 1 if failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
