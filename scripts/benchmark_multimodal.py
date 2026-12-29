#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise mixed text/media requests through the real CamoAI HTTP proxy.

The script reports successful masking, policy blocks and unsupported requests
separately. Default inspect mode forwards safe media, physically redacts
textual media payloads and removes media whose sensitive content cannot be
rewritten. Rejected requests never reach the recording provider, and only
aggregate counts/identifiers are retained.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EMAIL = "multimodal.user@example.org"
SECRET = "sk-proj-SyntheticMultimodalPass123"
TEXT_MEDIA = "Q29udGFjdCBhbGljZUBleGFtcGxlLm9yZw=="
REDACTED_TEXT_MEDIA = "Q29udGFjdCBbUkVEQUNURURd"


def _image_part() -> dict:
    return {"type": "image_url", "image_url": {"url": "https://example.com/synthetic.png"}}


def _cases() -> list[dict]:
    return [
        {
            "id": "text_only_masked",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": "Contact " + EMAIL}]},
            "outcome": "successful_masking",
            "values": [EMAIL],
        },
        {
            "id": "mixed_text_image_inspect",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + EMAIL}, _image_part(),
            ]}]},
            "outcome": "successful_masking",
            "values": [EMAIL],
            "forbid_forward": [],
            "controls": ["Contact ", "synthetic.png"],
        },
        {
            "id": "mixed_text_image_rejected",
            "system": "reject",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + EMAIL}, _image_part(),
            ]}]},
            "outcome": "unsupported",
            "values": [EMAIL],
        },
        {
            "id": "mixed_text_image_blocked",
            "system": "block",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                _image_part(),
                {"type": "text", "text": "BLOCK-MIXED Contact " + EMAIL},
            ]}]},
            "outcome": "blocked",
            "values": [EMAIL],
        },
        {
            "id": "mixed_text_image_strip",
            "system": "strip",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "smtp_secret=" + SECRET + " Contact " + EMAIL},
                _image_part(),
            ]}]},
            "outcome": "successful_masking",
            "values": [EMAIL, SECRET],
            "irreversible": ["smtp_secret=[REDACTED]"],
            "forbid_forward": ["image_url", "data:image"],
            "controls": ["Contact "],
        },
        {
            "id": "media_only_inspect",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [_image_part()]}]},
            "outcome": "successful_masking",
            "values": [],
            "controls": ["synthetic.png"],
        },
        {
            "id": "media_only_inspect_unreadable",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {
                    "url": "data:application/octet-stream;base64,AAECAwQFBgcICQoLDA0ODw==",
                }},
            ]}]},
            "outcome": "unsupported",
            "values": [],
        },
        {
            "id": "inspect_redacts_text_media",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Approved"},
                {"type": "input_file", "filename": "note.txt",
                 "file_data": "data:text/plain;base64," + TEXT_MEDIA},
            ]}]},
            "outcome": "successful_masking",
            "values": [EMAIL],
            "irreversible": [REDACTED_TEXT_MEDIA],
            "forbid_forward": [TEXT_MEDIA, "alice@example.org"],
            "controls": ["Approved", "note.txt"],
        },
        {
            "id": "inspect_removes_sensitive_pdf",
            "system": "inspect",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "summarize"},
                {"type": "input_file", "filename": "report.pdf",
                 "file_data": ("data:application/pdf;base64,JVBERi0xLjQKMSAwIG9iago8PCAvRmlsdGVyIC9GbGF0ZURl"
                               "Y29kZSA+PgpzdHJlYW0KeJxzClHQSMzJTE51SK1IzC3ISdXLL0rXVAjJUnAN"
                               "AQCHvQk/CmVuZHN0cmVhbQplbmRvYmoKJSVFT0YK")},
            ]}]},
            "outcome": "successful_masking",
            "values": [],
            "forbid_forward": ["report.pdf", "data:application/pdf", "JVBERi0"],
            "controls": ["summarize"],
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
            "id": "ocr_sensitive_removes_raster",
            "system": "ocr",
            "path": "/v1/chat/completions",
            "body": {"model": "mock", "messages": [{"role": "user", "content": [
                {"type": "text", "text": "describe scan"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}},
            ]}]},
            "outcome": "successful_masking",
            "values": [EMAIL],
            "forbid_forward": ["image_url", "iVBORw0KGgo="],
            "controls": ["describe scan"],
        },
        {
            "id": "messages_native_mixed_rejected",
            "system": "reject",
            "path": "/v1/messages",
            "body": {"model": "mock", "max_tokens": 64, "messages": [{"role": "user", "content": [
                {"type": "text", "text": "Contact " + EMAIL},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
            ]}]},
            "outcome": "unsupported",
            "values": [EMAIL],
        },
        {
            "id": "gemini_inline_media_rejected",
            "system": "reject",
            "path": "/v1beta/models/gemini-mock:generateContent",
            "body": {"contents": [{"role": "user", "parts": [
                {"text": "Contact " + EMAIL},
                {"inlineData": {"mimeType": "image/png", "data": "AAAA"}},
            ]}]},
            "outcome": "unsupported",
            "values": [EMAIL],
        },
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--system", action="append",
                        choices=("inspect", "reject", "strip", "block", "ocr"),
                        help="limit to named system(s)")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    available_systems = {
        "inspect": System(binary=args.binary),
        "reject": System(binary=args.binary, config={"privacy": {"media": "reject"}}),
        "strip": System(binary=args.binary, config={"privacy": {"media": "strip"}}),
        "block": System(binary=args.binary, config={
            "patterns": {"multimodal_block": {"literal": "BLOCK-MIXED", "action": "block"}},
        }),
        "ocr": System(binary=args.binary, config={
            "privacy": {"ocr": {"command": ["/bin/echo", EMAIL, "{input}"], "timeout_ms": 2000}},
        }),
    }
    selected_systems = args.system or list(available_systems)
    systems = {name: available_systems[name] for name in selected_systems}
    results = []
    for _name, system in systems.items():
        system.setup()
    try:
        for case in _cases():
            if case["system"] not in systems:
                continue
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
