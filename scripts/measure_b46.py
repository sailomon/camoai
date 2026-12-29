#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""B46 · Measure partial and missed names by language.

Extends the prediction_diff framework to produce a language-specific report
distinguishing prefix misses, suffix misses, internal gaps, and complete misses
for Finnish Gretel and MAPA name entities.

Usage (from repository root):
    python3 scripts/measure_b46.py --corpora corpus.jsonl --camo camo.jsonl \
        --competitor competitor.jsonl --languages fi,pl,en [--output report.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

TYPES = set(
    "PERSON CONTACT ADDRESS GOV_ID FINANCIAL SECRET NETWORK_ID RECORD_ID "
    "DATE_OF_BIRTH DATE LOCATION ORGANIZATION AGE DEMOGRAPHIC OTHER".split()
)


def records(path):
    """Read JSONL yielding (id, row), with deduplication."""
    seen = set()
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("invalid record")
            key = row["id"]
            if not isinstance(key, str) or not key or key in seen:
                raise ValueError("invalid or duplicate id")
            seen.add(key)
            yield key, row
    if not seen:
        raise ValueError("empty input")


def mask_spans(run, size):
    """Build bytearray mask: 1 where span covers, 0 elsewhere.

    A position is covered if the run's spans cover it.
    """
    covered = bytearray(size)
    if "error" not in run:
        for start, end, *_ in run["spans"]:
            s, e = max(0, start), min(size, end)
            if e > s:
                covered[s:e] = b"\x01" * (e - s)
    return covered


MISS_TYPES = (
    "complete", "prefix", "suffix", "both_edges", "internal_gap", "fully_protected"
)


def classify_miss_type(text, camo_mask, start, end):
    """Classify camo coverage of a gold span within [start, end)."""
    size = len(text)
    positions = [i for i in range(start, end) if i < size and not text[i].isspace()]
    if not positions:
        return "complete"
    hits = [camo_mask[i] for i in positions]
    if all(hits):
        return "fully_protected"
    if not any(hits):
        return "complete"
    if hits[0] and hits[-1]:
        return "internal_gap"
    if not hits[0] and not hits[-1]:
        return "both_edges"
    return "suffix" if hits[0] else "prefix"


def analyze_document(doc, camo, competitor):
    """Analyze one document against camo and competitor predictions.

    Yields (entity_type, kind, start, end, hits, miss_type) for each span.
    """
    text = doc["text"]
    size = len(text)

    camo_mask = mask_spans(camo, size)
    comp_mask = mask_spans(competitor, size)

    for start, end, *_ in doc["spans"]:
        # Span format: [start, end, score, entity_type, kind]
        # After extracting start, end, _ = [score, entity_type, kind]
        span_rest = _  # [score, entity_type, kind]
        if len(span_rest) < 2:
            continue
        entity_type = span_rest[1] if span_rest[1] else None
        kind = span_rest[2] if len(span_rest) > 2 else None

        if entity_type not in TYPES or kind not in ("direct", "quasi", "neutral"):
            continue
        if kind == "neutral":
            continue

        # Only compare spans the competitor fully covers.
        positions = [i for i in range(start, end) if i < size and not text[i].isspace()]
        if not positions or not all(comp_mask[i] for i in positions):
            continue
        hits = sum(camo_mask[i] for i in positions)
        miss_type = classify_miss_type(text, camo_mask, start, end)
        yield entity_type, kind, start, end, hits, miss_type


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpora", type=Path, required=True,
                        help="Path to corpus JSONL (source of truth)")
    parser.add_argument("--camo", type=Path, required=True,
                        help="Path to camo AI predictions JSONL")
    parser.add_argument("--competitor", type=Path, required=True,
                        help="Path to competitor predictions JSONL")
    parser.add_argument(
        "--languages",
        type=str,
        default="fi,pl,en",
        help="Comma-separated list of language codes to include (default: fi,pl,en)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write JSON report to file (default: stdout)",
    )
    args = parser.parse_args()

    try:
        lang_set = {l.strip() for l in args.languages.split(",") if l.strip()}

        # Read all data sources
        corpus = dict(records(args.corpora))
        camo_preds = dict(records(args.camo))
        competitor_preds = dict(records(args.competitor))
        for rows in (camo_preds, competitor_preds):
            for row in rows.values():
                if ("sha256" not in row
                        or ("error" not in row and "spans" not in row)):
                    raise ValueError("invalid prediction")
        for doc in corpus.values():
            if any(field not in doc for field in ("text", "lang", "spans")):
                raise ValueError("invalid document")

        # Analyze
        counts = Counter()
        groups = defaultdict(list)

        for key, doc in corpus.items():
            lang = doc.get("lang", "")
            if lang not in lang_set:
                continue

            camo_row = camo_preds.get(key)
            comp_row = competitor_preds.get(key)

            if camo_row is None or comp_row is None:
                counts["missing_predictions"] += 1
                continue
            digest = hashlib.sha256(doc["text"].encode()).hexdigest()
            if any(row["sha256"] != digest for row in (camo_row, comp_row)):
                raise ValueError("stale predictions")
            case = "sha256-" + hashlib.sha256(key.encode()).hexdigest()

            # Analyze each span in the document
            for entity_type, kind, start, end, hits, miss_type in analyze_document(
                doc, camo_row, comp_row
            ):
                counts["total_spans"] += 1
                if hits == 0:
                    counts["missed_spans"] += 1
                elif miss_type != "fully_protected":
                    counts["partial_spans"] += 1
                group_key = (lang, entity_type, miss_type)
                counts[group_key] += 1
                if miss_type in MISS_TYPES:
                    groups[group_key].append(
                        {
                            "id": case,
                            "start": start,
                            "end": end,
                            "kind": kind,
                            "miss_type": miss_type,
                            "hits": hits,
                        }
                    )

        # Build the report - convert tuple keys to strings for JSON compatibility
        report_counts = {}
        for key, value in counts.items():
            if isinstance(key, tuple):
                report_counts[f"{key[0]}_{key[1]}_{key[2]}"] = value
            else:
                report_counts[str(key)] = value
        report = {"counts": report_counts}

        # Sort groups by converting tuple key to string for JSON compatibility
        sorted_groups = sorted(groups.items(), key=lambda x: str(x[0]))
        report["groups"] = [
            {
                "language": g[0],
                "entity": g[1],
                "miss_type": g[2],
                "count": len(items),
                "cases": items,
            }
            for g, items in sorted_groups
        ]

        # Summary by language
        lang_summary = defaultdict(lambda: Counter())
        for (lang, entity, miss_type), items in groups.items():
            lang_summary[lang][f"{entity}_{miss_type}"] += len(items)
        report["language_summary"] = dict(sorted(lang_summary.items()))

        if args.output:
            args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps(report, sort_keys=True))
        return 0
    except Exception:
        print(
            "Invalid B46 input. Check files, IDs, hashes, metadata and spans.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())