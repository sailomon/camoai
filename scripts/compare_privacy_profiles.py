#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare balanced, strict and maximum privacy profiles on a pinned synthetic corpus.

Each profile runs through the real CamoAI HTTP proxy with the same local NER
model and detection policy, without explicit per-category actions so the profile
supplies the defaults. The report contains aggregate character recall, precision
and F2 per profile and category, and never emits document text or entity values.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402
from calibrate_ner_thresholds import _absolutize, _target_model  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.privaite.example.json"
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "privacy_profiles.json"
PROFILES = ("balanced", "strict", "maximum")


def _profile_config(base: dict, model: str | None, profile: str) -> dict:
    config = copy.deepcopy(base)
    spec, _ = _target_model(config, model)
    # Explicit actions override profile defaults; remove them so the profile is
    # the sole source of category actions for this comparison.
    spec.pop("actions", None)
    spec.pop("default_action", None)
    config["privacy"] = dict(config.get("privacy") or {})
    config["privacy"]["profile"] = profile
    config.setdefault("cache", {"enabled": False})
    return config


def _gold_spans(text: str, gold: list[dict]) -> list[tuple[int, int, str]]:
    spans = []
    for item in gold:
        value = item["value"]
        position = text.find(value)
        if position < 0:
            raise SystemExit(f"gold value missing for category {item['category']}")
        while position >= 0:
            spans.append((position, position + len(value), item["category"]))
            position = text.find(value, position + max(1, len(value)))
    return spans


def _evaluate(binary: Path, config: dict, fixture: dict) -> dict:
    system = System(binary=binary, config=config)
    masked_chars = 0
    masked_gold = 0
    total_gold = 0
    protected = 0
    gold_total = 0
    by_category: dict[str, dict[str, int]] = {}
    try:
        system.setup()
        for document in fixture["documents"]:
            text = document["text"]
            spans = system.detect(text, document["lang"])
            masked = [False] * len(text)
            for begin, end, *_ in spans:
                for index in range(max(0, begin), min(len(text), end)):
                    masked[index] = True
            gold_flags = [False] * len(text)
            for begin, end, category in _gold_spans(text, document["gold"]):
                stats = by_category.setdefault(category, {"protected": 0, "total": 0, "chars": 0, "masked_gold": 0})
                chars = [index for index in range(begin, end) if not text[index].isspace()]
                fully = bool(chars) and all(masked[index] for index in chars)
                stats["total"] += 1
                stats["protected"] += int(fully)
                stats["chars"] += len(chars)
                stats["masked_gold"] += sum(1 for index in chars if masked[index])
                for index in range(begin, end):
                    gold_flags[index] = True
                gold_total += 1
                protected += int(fully)
                total_gold += len(chars)
            document_masked = sum(1 for index, flag in enumerate(masked)
                                  if flag and not text[index].isspace())
            document_gold_masked = sum(1 for index, flag in enumerate(masked)
                                       if flag and gold_flags[index] and not text[index].isspace())
            masked_chars += document_masked
            masked_gold += document_gold_masked
    finally:
        system.teardown()
    recall = masked_gold / total_gold if total_gold else 1.0
    precision = masked_gold / masked_chars if masked_chars else 1.0
    f2 = (5 * precision * recall / (4 * precision + recall)) if precision + recall else 0.0
    return {
        "character_recall": recall,
        "character_precision": precision,
        "f2": f2,
        "masked_chars": masked_chars,
        "gold_chars": total_gold,
        "masked_gold_chars": masked_gold,
        "protected_spans": protected,
        "gold_spans": gold_total,
        "by_category": {
            category: {
                **stats,
                "protection": stats["protected"] / stats["total"] if stats["total"] else None,
                "recall": stats["masked_gold"] / stats["chars"] if stats["chars"] else None,
            }
            for category, stats in sorted(by_category.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--model")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    base = _absolutize(json.loads(args.config.read_text()), args.config.resolve().parent)
    fixture = json.loads(args.fixture.read_text())
    _target_model(base, args.model)
    profiles = {}
    for profile in PROFILES:
        profiles[profile] = _evaluate(args.binary, _profile_config(base, args.model, profile), fixture)
    report = {
        "schema": "camoai-privacy-profiles-v1",
        "aggregate_only": True,
        "fixture_documents": len(fixture["documents"]),
        "profiles": profiles,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps({
        profile: {
            "character_recall": round(values["character_recall"], 4),
            "character_precision": round(values["character_precision"], 4),
            "f2": round(values["f2"], 4),
            "protected_spans": f"{values['protected_spans']}/{values['gold_spans']}",
        }
        for profile, values in profiles.items()
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
