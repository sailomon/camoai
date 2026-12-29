#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Measure synthetic secret-format coverage and benign false positives.

Runs the local `camoai scan --stdin --json` for each synthetic fixture case, so
the measurement is independent from the SMTP replay and structured benchmark.
Only aggregate counts and category names are written; no raw fixture text or
secret value is included in the report.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "secret_formats.json"
BUILTINS = {
    "private_key", "email", "openai", "aws", "github", "gitlab", "azure", "google",
    "stripe", "connection_string", "github_pat", "slack", "jwt", "api_key",
    "cookie_header", "phone", "ipv4", "ipv6", "payment_card", "iban", "pesel",
    "nip", "regon", "ssn", "bearer", "postal_address", "date_of_birth",
    "atlassian", "azure_ad_secret", "teams_webhook", "sendgrid", "shopify", "digitalocean",
    "notion", "linear", "hashicorp", "postman", "square", "databricks", "grafana",
    "docker", "doppler", "onepassword", "mailchimp", "groq", "perplexity", "mapbox",
}


def scan(binary: Path, text: str, config: Path | None) -> tuple[int, dict]:
    env = os.environ.copy()
    env.pop("CAMOAI_CONFIG", None)
    if config is not None:
        env["CAMOAI_CONFIG"] = str(config)
    result = subprocess.run(
        [str(binary), "scan", "--stdin", "--json"], input=text,
        capture_output=True, text=True, env=env, timeout=120,
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        payload = {"error": result.stdout + result.stderr}
    return result.returncode, payload


def parse_shard(value: str) -> tuple[int, int]:
    try:
        index, count = (int(part) for part in value.split("/"))
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("expected INDEX/COUNT")
    if count < 1 or not 1 <= index <= count:
        raise argparse.ArgumentTypeError("expected INDEX/COUNT with 1 <= INDEX <= COUNT")
    return index, count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--shard", type=parse_shard, metavar="INDEX/COUNT")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text())
    cases = fixture["cases"]
    if args.shard:
        index, count = args.shard
        cases = [case for position, case in enumerate(cases)
                 if position % count == index - 1]
    categories: dict[str, dict[str, int]] = {}
    categories["benign"] = {"cases": 0, "protected": 0, "false_positives": 0}
    for case in cases:
        category = case["category"]
        if category != "benign":
            categories.setdefault(category, {"cases": 0, "protected": 0, "false_positives": 0})
        categories[category]["cases"] += 1
        if case["expected"]:
            code, payload = scan(args.binary, case["text"], None)
            preview = payload.get("preview", "")
            protected = code == 1 and case["secret"] not in preview and "[REDACTED]" in preview
            if protected:
                categories[category]["protected"] += 1
        else:
            code, payload = scan(args.binary, case["text"], None)
            preview = payload.get("preview", "")
            if preview != case["text"] or code != 0:
                categories[category]["false_positives"] += 1
    report = {
        "schema": "camoai-secret-formats-v1",
        "aggregate_only": True,
        "totals": {
            "positive_cases": sum(v["cases"] for k, v in categories.items() if k != "benign"),
            "protected": sum(v["protected"] for k, v in categories.items() if k != "benign"),
            "benign_cases": categories["benign"]["cases"],
            "false_positives": categories["benign"]["false_positives"],
        },
        "by_category": {
            name: {
                **counts,
                "coverage": (counts["protected"] / counts["cases"]) if name != "benign" and counts["cases"] else None,
            }
            for name, counts in sorted(categories.items())
        },
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps(report["totals"], sort_keys=True))
    if report["totals"]["protected"] != report["totals"]["positive_cases"] or \
            report["totals"]["false_positives"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
