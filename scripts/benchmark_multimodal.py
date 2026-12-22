#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise mixed text/media requests through the real CamoAI HTTP proxy.

The script reports successful masking, policy blocks and unsupported requests
separately. Media is never forwarded in strip mode, rejected requests never reach
the recording provider, and only aggregate counts/identifiers are retained.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _image_part() -> dict:
    return {"type": "image_url", "image_url": {"url": "https://example.com/synthetic.png"}}


def _cases() -> list[dict]:
    email = "multimodal.user@example.org"
    secret = "SyntheticMultimodalPass123"
    return [
        {
            "id": "text_only_masked",
            "system": "reject",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": "Contact " + email}]},
            "outcome": "successful_masking",
            "values": [email],
        },
        {
            "id": "mixed_text_image_rejected",
            "system": "reject",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + email}, _image_part(),
            ]}]},
            "outcome": "unsupported",
            "values": [email],
        },
        {
            "id": "mixed_text_image_blocked",
            "system": "block",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                _image_part(),
                {"type": "text", "text": "BLOCK-MIXED Contact " + email},
            ]}]},
            "outcome": "blocked",
            "values": [email],
        },
        {
            "id": "mixed_text_image_strip",
            "system": "strip",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "smtp_secret=" + secret + " Contact " + email},
                _image_part(),
            ]}]},
            "outcome": "successful_masking",
            "values": [email, secret],
            "irreversible": ["smtp_secret=[REDACTED]"],
            "forbid_forward": ["image_url", "data:image"],
            "controls": ["Contact "],
        },
        {
            "id": "media_only_rejected",
            "system": "reject",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [_image_part()]}]},
            "outcome": "unsupported",
            "values": [],
        },
        {
            "id": "media_only_strip_unsupported",
            "system": "strip",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [_image_part()]}]},
            "outcome": "unsupported",
            "values": [],
        },
        {
            "id": "messages_native_mixed_rejected",
            "system": "reject",
            "path": "/v1/messages",
            "body": {"model": "mock", "max_tokens": 64, "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + email},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
            ]}]},
            "outcome": "unsupported",
            "values": [email],
        },
        {
            "id": "gemini_inline_media_rejected",
            "system": "reject",
            "path": "/v1beta/models/gemini-mock:generateContent",
            "body": {"contents": [{"role": "user", "parts": [
                {"text": "Contact " + email},
                {"inlineData": {"mimeType": "image/png", "data": "AAAA"}},
            ]}]},
            "outcome": "unsupported",
            "values": [email],
        },
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    systems = {
        "reject": System(binary=args.binary),
        "strip": System(binary=args.binary, config={"privacy": {"media": "strip"}}),
        "block": System(binary=args.binary, config={
            "privacy": {"media": "strip"},
            "patterns": {"multimodal_block": {"literal": "BLOCK-MIXED", "action": "block"}},
        }),
    }
    results = []
    for name, system in systems.items():
        system.setup()
    try:
        for case in _cases():
            system = systems[case["system"]]
            with system.provider.lock:
                system.provider.recorded.clear()
            system.provider.event.clear()
            status, payload, _raw = system._request("POST", case["path"], case["body"])
            forwarded = None
            if system.provider.event.is_set():
                with system.provider.lock:
                    recorded = list(system.provider.recorded)
                if recorded:
                    forwarded = recorded[0].get("body")
            if status == 403:
                outcome = "blocked"
            elif status in (400, 404, 405, 413, 415, 422):
                outcome = "unsupported"
            elif status == 200 and forwarded is not None:
                outcome = "successful_masking"
            else:
                outcome = "failed_closed"
            text = json.dumps(forwarded, ensure_ascii=False) if forwarded is not None else ""
            leaks = sum(1 for value in case.get("values", []) if value and value in text)
            forbidden = sum(1 for value in case.get("forbid_forward", []) if value in text)
            irreversible = all(marker in text for marker in case.get("irreversible", []))
            controls = all(control in text for control in case.get("controls", []))
            row = {
                "id": case["id"],
                "system": case["system"],
                "expected": case["outcome"],
                "outcome": outcome,
                "status": status,
                "forwarded": forwarded is not None,
                "leaks": leaks,
                "forbidden_forwarded": forbidden,
                "irreversible_ok": irreversible,
                "controls_kept": controls,
            }
            results.append(row)
            if outcome != case["outcome"] or leaks or forbidden or not irreversible or not controls:
                raise SystemExit("multimodal case failed: " + json.dumps(row, sort_keys=True))
            if outcome != "successful_masking" and forwarded is not None:
                raise SystemExit("blocked/unsupported case reached provider: " + case["id"])
    finally:
        for system in systems.values():
            system.teardown()
    totals = {"cases": len(results), "successful_masking": 0, "blocked": 0,
              "unsupported": 0, "failed_closed": 0, "leaks": 0,
              "forbidden_forwarded": 0}
    for row in results:
        totals[row["outcome"]] += 1
        totals["leaks"] += row["leaks"]
        totals["forbidden_forwarded"] += row["forbidden_forwarded"]
    report = {
        "schema": "camoai-multimodal-synthetic-v1",
        "aggregate_only": True,
        "totals": totals,
        "cases": results,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps(totals, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
