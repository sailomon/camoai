#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare the generic BERT and PrivAiTe MiniLM NER profiles on pinned inputs.

Both profiles run through the real local CamoAI HTTP proxy with an in-process
recording provider. The same pinned documents are evaluated as free text and as
five structured request carriers; the report contains only aggregate counts,
per-category protection, precision, raw HTTP request latency percentiles and
max-sampled process RSS (no raw text or entity values).
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System, _align_masked_spans  # noqa: E402
from privaite_bench import _args_valid, _strings, _structure_kept  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "specialist_ner_comparison.json"


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = min(len(ordered) - 1, max(0, int(round(fraction * (len(ordered) - 1)))))
    return round(ordered[position], 3)


def _latency(values: list[float]) -> dict:
    return {
        "runs": len(values),
        "p50_ms": _percentile(values, 0.50),
        "p95_ms": _percentile(values, 0.95),
        "mean_ms": round(statistics.fmean(values), 3) if values else None,
    }


def _rss_mib(pid: int) -> float | None:
    try:
        result = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                                check=False, capture_output=True, text=True)
        text = result.stdout.strip()
        return round(int(text) / 1024, 1) if text.isdigit() else None
    except OSError:
        return None


def bert_config(model_dir: Path) -> dict:
    model_dir = model_dir.resolve()
    return {
        "cache": {"enabled": False},
        "ner": {
            "model": str(model_dir / "model_quantized.onnx"),
            "vocab": str(model_dir / "vocab.txt"),
            "config": str(model_dir / "config.json"),
            "architecture": "bert",
            "max_tokens": 256,
            "intra_op_threads": 4,
            "threshold": 0.8,
            "actions": {"PER": "mask", "ORG": "redact", "LOC": "mask", "MISC": "allow"},
        }
    }


def privaite_config(model_dir: Path) -> dict:
    model_dir = model_dir.resolve()
    return {
        "cache": {"enabled": False},
        "ner": {
            "models": {
                "privaite": {
                    "model": str(model_dir / "model_int8.onnx"),
                    "tokenizer": {"type": "unigram", "path": str(model_dir / "tokenizer.json")},
                    "config": str(model_dir / "config.json"),
                    "architecture": "xlm-roberta",
                    "max_tokens": 256,
                    "intra_op_threads": 4,
                    "threshold": 0.5,
                    "default_action": "allow",
                    "actions": {
                        "PERSON": "mask", "ORGANIZATION": "redact", "LOCATION": "mask",
                        "CONTACT": "mask", "ADDRESS": "mask", "GOV_ID": "mask",
                        "FINANCIAL": "mask", "NETWORK_ID": "mask", "RECORD_ID": "mask",
                        "DATE_OF_BIRTH": "mask", "SECRET": "redact",
                        "DATE": "allow", "AGE": "allow", "DEMOGRAPHIC": "allow", "OTHER": "allow",
                    },
                }
            }
        }
    }


def carriers(text: str) -> dict[str, list[dict]]:
    tool_args = json.dumps({"record": text}, ensure_ascii=False)
    nested_lines = [line for line in text.splitlines() if line.strip()] or [text]
    nested = json.dumps({
        "customer": {
            "history": [{"entry": {"text": line}} for line in nested_lines],
            "source": "crm",
        }
    }, ensure_ascii=False)
    return {
        "user_text": [{"role": "user", "content": text}],
        "system_prompt": [
            {"role": "system", "content": "Context for this conversation:\n" + text},
            {"role": "user", "content": "Summarize the context."},
        ],
        "tool_call_args": [
            {"role": "user", "content": "Save this record."},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "save_record", "arguments": tool_args},
            }]},
            {"role": "tool", "tool_call_id": "call_1", "content": "saved"},
        ],
        "tool_call_nested": [
            {"role": "user", "content": "Update the customer file."},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "update_customer", "arguments": nested},
            }]},
            {"role": "tool", "tool_call_id": "call_1", "content": "updated"},
        ],
        "tool_result": [
            {"role": "user", "content": "Look up the record."},
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "get_record", "arguments": json.dumps({"id": "42"})},
            }]},
            {"role": "tool", "tool_call_id": "call_1", "content": text},
        ],
    }


def _forwarded_document_text(carrier: str, text: str, forwarded: list) -> str | None:
    try:
        if carrier == "user_text":
            value = forwarded[0]["content"]
            return value if isinstance(value, str) else None
        if carrier == "system_prompt":
            value = forwarded[0]["content"]
            prefix = "Context for this conversation:\n"
            if isinstance(value, str) and value.startswith(prefix):
                return value[len(prefix):]
            return None
        if carrier == "tool_call_args":
            arguments = json.loads(forwarded[1]["tool_calls"][0]["function"]["arguments"])
            value = arguments.get("record")
            return value if isinstance(value, str) else None
        if carrier == "tool_call_nested":
            arguments = json.loads(forwarded[1]["tool_calls"][0]["function"]["arguments"])
            entries = arguments.get("customer", {}).get("history", [])
            lines = [entry.get("entry", {}).get("text") for entry in entries]
            return "\n".join(line for line in lines if isinstance(line, str))
        if carrier == "tool_result":
            value = forwarded[2]["content"]
            return value if isinstance(value, str) else None
    except (IndexError, KeyError, TypeError, ValueError):
        return None
    return None


def _gold_spans(text: str, gold: list[dict]) -> list[tuple[int, int, str]]:
    spans = []
    for item in gold:
        value = item["value"]
        position = 0
        found = False
        while True:
            position = text.find(value, position)
            if position < 0:
                break
            spans.append((position, position + len(value), item["category"]))
            found = True
            position += max(1, len(value))
        if not found:
            raise SystemExit(f"gold value not present in text: category={item['category']}")
    return spans


def _rate(protected: int, total: int) -> float | None:
    return protected / total if total else None


def _evaluate_profile(name: str, config: dict, fixture: dict, binary: Path, repeats: int) -> dict:
    system = System(binary=binary, config=config)
    cold_start = time.perf_counter()
    system.setup()
    cold_start_ms = round((time.perf_counter() - cold_start) * 1000, 3)
    rss = _rss_mib(system.process.pid) if system.process else None
    text_protected: dict[str, int] = {}
    text_total: dict[str, int] = {}
    masked_chars_total = 0
    masked_chars_gold = 0
    text_latencies: list[float] = []
    structured_latencies: list[float] = []
    structured_categories = {"protected": {}, "total": {}}
    structured = {"requests": 0, "successful": 0, "blocked": 0, "unsupported": 0,
                  "failed_closed": 0, "leaks": 0, "valid_json": True, "structure_kept": True,
                  "by_carrier": {}}
    try:
        with system.provider.lock:
            system.provider.recorded.clear()
        # Warm up both routes and the ONNX session.
        system.detect("Warm up the local detector.", "en")
        system.payload([{"role": "user", "content": "Warm up the local detector."}], "en")
        rss = max(filter(None, [rss, _rss_mib(system.process.pid) if system.process else None]))

        documents = fixture["documents"]
        for document in documents:
            text = document["text"]
            lang = document["lang"]
            gold = _gold_spans(text, document["gold"])
            spans = system.detect(text, lang)
            raw_text_body = {"model": "benchmark-model",
                             "messages": [{"role": "user", "content": text}]}
            for _ in range(max(1, repeats)):
                start = time.perf_counter()
                status, _parsed, _raw = system._request(
                    "POST", "/v1/chat/completions", raw_text_body)
                text_latencies.append((time.perf_counter() - start) * 1000)
                if status != 200:
                    raise RuntimeError(f"raw text latency request returned HTTP {status}")
            masked = [False] * len(text)
            for begin, end, _label in spans:
                for index in range(max(0, begin), min(len(text), end)):
                    masked[index] = True
            masked_count = sum(1 for index, flag in enumerate(masked)
                               if flag and not text[index].isspace())
            gold_chars = [False] * len(text)
            for begin, end, category in gold:
                # Whitespace is ignored, as in privaite-bench: two adjacent
                # masked words protect "Jane Doe".
                fully = all(masked[index] for index in range(begin, end)
                            if not text[index].isspace())
                text_protected[category] = text_protected.get(category, 0) + int(fully)
                text_total[category] = text_total.get(category, 0) + 1
                for index in range(begin, end):
                    if 0 <= index < len(gold_chars):
                        gold_chars[index] = True
            masked_chars_total += masked_count
            masked_chars_gold += sum(1 for index, flag in enumerate(masked)
                                     if flag and gold_chars[index]
                                     and not text[index].isspace())
            for carrier, messages in carriers(text).items():
                forwarded = system.payload(messages, lang)
                raw_structured_body = {"model": "benchmark-model", "messages": messages}
                for _ in range(max(1, repeats)):
                    start = time.perf_counter()
                    status, _parsed, _raw = system._request(
                        "POST", "/v1/chat/completions", raw_structured_body)
                    structured_latencies.append((time.perf_counter() - start) * 1000)
                    if status != 200:
                        raise RuntimeError(
                            f"raw structured latency request returned HTTP {status}")
                structured["requests"] += 1
                carrier_stats = structured["by_carrier"].setdefault(
                    carrier, {"requests": 0, "successful": 0, "leaks": 0,
                              "valid_json": True, "structure_kept": True})
                carrier_stats["requests"] += 1
                if isinstance(forwarded, list):
                    structured["successful"] += 1
                    carrier_stats["successful"] += 1
                    strings = list(_strings(forwarded))
                    haystack = "\n".join(strings)
                    args_valid = _args_valid(forwarded)
                    if args_valid is False:
                        structured["valid_json"] = False
                        carrier_stats["valid_json"] = False
                    if _structure_kept(messages, forwarded) is False:
                        structured["structure_kept"] = False
                        carrier_stats["structure_kept"] = False
                    forwarded_text = _forwarded_document_text(carrier, text, forwarded)
                    if forwarded_text is not None:
                        carrier_masked = [False] * len(text)
                        for begin, end, _label in _align_masked_spans(text, forwarded_text):
                            for index in range(max(0, begin), min(len(text), end)):
                                carrier_masked[index] = True
                    else:
                        carrier_masked = [False] * len(text)
                    for begin, end, category in gold:
                        structured_categories["total"][category] = (
                            structured_categories["total"].get(category, 0) + 1)
                        fully = forwarded_text is not None and all(
                            carrier_masked[index] for index in range(begin, end)
                            if not text[index].isspace())
                        if fully:
                            structured_categories["protected"][category] = (
                                structured_categories["protected"].get(category, 0) + 1)
                        if document["gold"] and any(
                                item["value"] in haystack for item in document["gold"]
                                if item["category"] == category and item["value"] == text[begin:end]):
                            structured["leaks"] += 1
                            carrier_stats["leaks"] += 1
                elif isinstance(forwarded, dict) and "blocked" in forwarded:
                    structured["blocked"] += 1
                elif isinstance(forwarded, dict) and "failed_closed" in forwarded:
                    reason = forwarded["failed_closed"]
                    kind = reason.get("kind") if isinstance(reason, dict) else None
                    if kind == "unsupported":
                        structured["unsupported"] += 1
                    else:
                        structured["failed_closed"] += 1
                else:
                    structured["failed_closed"] += 1
            rss = max(filter(None, [rss, _rss_mib(system.process.pid) if system.process else None]))
        rss = max(filter(None, [rss, _rss_mib(system.process.pid) if system.process else None]))
    finally:
        system.teardown()
    categories = sorted(text_total)
    text_by_category = {
        category: {
            "protected": text_protected.get(category, 0),
            "total": text_total.get(category, 0),
            "protection": _rate(text_protected.get(category, 0), text_total.get(category, 0)),
        }
        for category in categories
    }
    structured_by_category = {
        category: {
            "protected": structured_categories["protected"].get(category, 0),
            "total": structured_categories["total"].get(category, 0),
            "protection": _rate(structured_categories["protected"].get(category, 0),
                                structured_categories["total"].get(category, 0)),
        }
        for category in sorted(structured_categories["total"])
    }
    return {
        "profile": name,
        "settings": config["ner"],
        "cold_start_ms": cold_start_ms,
        "max_sampled_rss_mib": rss,
        "text": {
            "documents": len(documents),
            "by_category": text_by_category,
            "masked_chars": masked_chars_total,
            "precision": (_rate(masked_chars_gold, masked_chars_total)
                          if masked_chars_total else 1.0),
            "latency": _latency(text_latencies),
        },
        "structured": {
            **structured,
            "by_category": structured_by_category,
            "protection": _rate(sum(structured_categories["protected"].values()),
                                sum(structured_categories["total"].values())),
            "latency": _latency(structured_latencies),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--bert-dir", type=Path, default=ROOT / "build-assets" / "bert")
    parser.add_argument("--privaite-dir", type=Path, default=ROOT / "build-assets" / "privaite")
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = json.loads(args.fixture.read_text())
    report = {
        "schema": "camoai-specialist-ner-comparison-v1",
        "aggregate_only": True,
        "fixture_documents": len(fixture["documents"]),
        "profiles": {},
    }
    report["profiles"]["bert"] = _evaluate_profile(
        "bert", bert_config(args.bert_dir), fixture, args.binary, args.repeats)
    report["profiles"]["privaite"] = _evaluate_profile(
        "privaite", privaite_config(args.privaite_dir), fixture, args.binary, args.repeats)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
