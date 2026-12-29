#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Verify local NER tokenizer and inference parity with the reference implementation.

Compares CamoAI's C++ tokenizer (`camo_ner_tokens`) with Hugging Face
`tokenizers` for token IDs and byte offsets after the same control-character
translation, then compares CamoAI proxy spans with a Python `tokenizers` +
`onnxruntime` reference pipeline using identical weights, Unicode normalization,
254-token content windows and 64-token overlap. Compare winning scores and
labels in each window and merged detector spans before proxy processing.
Reports contain counts, settings and divergence indices only.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
from itertools import zip_longest
import subprocess
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "ner_parity.json"
DEFAULT_MODEL_DIR = ROOT / "build-assets" / "privaite"
DEFAULT_CONFIG = ROOT / "examples/camoai.ner.privaite.example.json"
WINDOW = 254
OVERLAP = 64


def _translate(text: str) -> str:
    out = []
    for char in text:
        cp = ord(char)
        out.append(" " if ((cp < 0x20 and cp not in (9, 10, 13)) or 0x7F <= cp <= 0x9F) else char)
    return "".join(out)


def _char_to_byte(text: str) -> list[int]:
    mapping = [0]
    total = 0
    for char in text:
        total += len(char.encode("utf-8"))
        mapping.append(total)
    return mapping


def _ranges(count: int) -> list[tuple[int, int]]:
    result = []
    start = 0
    while start < count:
        end = min(start + WINDOW, count)
        result.append((start, end))
        if end == count:
            break
        start += WINDOW - OVERLAP
    return result


def _shared_run(previous: list[tuple[int, int]], current: list[tuple[int, int]], expected: int) -> int:
    limit = min(len(previous), len(current))
    expected = min(expected, limit)
    if expected and previous[-expected:] == current[:expected]:
        return expected
    for run in range(limit, 0, -1):
        if previous[-run:] == current[:run]:
            return run
    return 0


def _is_word_char(text: str, index: int) -> bool:
    char = text[index]
    return char.isalnum() or unicodedata.category(char) in ("Mn", "Me")


def _reference_spans(text: str, tokenizer, session, labels: dict, actions: dict,
                     threshold: float, trace=None) -> list[tuple[int, int]]:
    import numpy as np

    translated = _translate(text)
    encoding = tokenizer.encode(translated, add_special_tokens=False)
    ids = list(encoding.ids)
    mapping = _char_to_byte(translated)
    offsets = [(int(start), int(end)) for start, end in encoding.offsets]
    rows = []
    cls, sep = tokenizer.token_to_id("<s>"), tokenizer.token_to_id("</s>")
    for start, end in _ranges(len(ids)):
        framed = [cls, *ids[start:end], sep]
        feed = np.asarray([framed], dtype=np.int64)
        logits = session.run(None, {"input_ids": feed, "attention_mask": np.ones_like(feed)})[0][0]
        logits = logits.astype(np.float32)[1:-1]
        exp = np.exp(logits - logits.max(axis=-1, keepdims=True))
        probs = exp / exp.sum(axis=-1, keepdims=True)
        window_labels, window_scores, kept = [], [], []
        for index, (token_start, token_end) in enumerate(offsets[start:end]):
            best = int(probs[index].argmax())
            if trace is not None:
                trace.append((start, start + index, best, float(probs[index, best])))
            if token_start == token_end:
                continue
            window_labels.append(labels.get(best, "O"))
            window_scores.append(float(probs[index].max()))
            kept.append((token_start, token_end))
        rows.append((window_labels, window_scores, kept))
    if not rows:
        return []
    if len(rows) == 1:
        stitched_labels, stitched_scores, stitched_offsets = rows[0]
    else:
        shared = [_shared_run(rows[r][2], rows[r + 1][2], OVERLAP) for r in range(len(rows) - 1)]
        stitched_labels, stitched_scores, stitched_offsets = [], [], []
        for r, (row_labels, row_scores, row_offsets) in enumerate(rows):
            head = shared[r - 1] // 2 if r > 0 else 0
            tail = len(row_offsets)
            if r < len(rows) - 1:
                tail -= shared[r] - shared[r] // 2
            stitched_labels += row_labels[head:tail]
            stitched_scores += row_scores[head:tail]
            stitched_offsets += row_offsets[head:tail]
    spans = []
    current_type = None
    current = []
    current_scores = []

    def flush() -> None:
        nonlocal current_type, current, current_scores
        if current and current_type and actions.get(current_type, "allow") != "allow":
            if sum(current_scores) / len(current_scores) >= threshold:
                spans.append((stitched_offsets[current[0]][0], stitched_offsets[current[-1]][1]))
        current_type, current, current_scores = None, [], []

    for index, label in enumerate(stitched_labels):
        prefix, _, entity = label.partition("-")
        if prefix == "S":
            flush()
            if actions.get(entity, "allow") != "allow" and stitched_scores[index] >= threshold:
                spans.append(stitched_offsets[index])
        elif prefix == "B":
            flush()
            current_type, current, current_scores = entity, [index], [stitched_scores[index]]
        elif prefix in ("I", "E"):
            if current_type == entity:
                current.append(index)
                current_scores.append(stitched_scores[index])
                if prefix == "E":
                    flush()
            else:
                flush()
                current_type, current, current_scores = entity, [index], [stitched_scores[index]]
        else:
            flush()
    flush()
    result = []
    for start, end in spans:
        while start < end and translated[start].isspace():
            start += 1
        while end > start and translated[end - 1].isspace():
            end -= 1
        if start >= end:
            continue
        while end < len(translated) and unicodedata.category(translated[end]) in ("Mn", "Me"):
            end += 1
        if 0 < start < len(translated) and _is_word_char(translated, start - 1) and _is_word_char(translated, start):
            candidate = start
            while candidate > 0 and _is_word_char(translated, candidate - 1):
                candidate -= 1
            if start - candidate <= 64:
                start = candidate
        if 0 < end < len(translated) and _is_word_char(translated, end - 1) and _is_word_char(translated, end):
            candidate = end
            while candidate < len(translated) and _is_word_char(translated, candidate):
                candidate += 1
            if candidate - end <= 64:
                end = candidate
        result.append((start, end))
    return sorted(set(result))


SCORE_ATOL = 1e-6


def _difference(expected, actual, stage):
    for index, (left, right) in enumerate(zip_longest(expected, actual)):
        if stage == 'windows':
            start, token, *_ = left or right
            where = dict(window_start=start, token_index=token)
            if left is None or right is None or left[:2] != right[:2]:
                return dict(stage=stage, **where)
            if left[2] != right[2]:
                return dict(stage='labels', **where)
            if not math.isclose(left[3], right[3], rel_tol=0, abs_tol=SCORE_ATOL):
                return dict(stage='scores', **where)
        elif left != right:
            if stage == 'tokens':
                kind = 'offsets' if left and right and left[0] == right[0] else 'token_ids'
                return dict(stage=kind, token_index=index)
            return dict(stage=stage, span_index=index)
    return None


def _trace(helper, spec, texts):
    process = subprocess.run([str(helper), '--trace'], capture_output=True,
                             input=json.dumps(dict(spec=spec, texts=texts)).encode())
    docs = []
    if process.returncode == 0:
        version, *lines = process.stdout.decode().splitlines()
        for line in lines:
            if line == 'document':
                docs.append(([], []))
            elif line.startswith('span '):
                docs[-1][1].append(tuple(map(int, line.split()[1:])))
            else:
                start, token, label, score = line.split()
                docs[-1][0].append((int(start), int(token), int(label), float(score)))
    if len(docs) != len(texts):
        raise RuntimeError('Invalid detector trace')
    return version, docs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--tokens-helper", type=Path, default=None)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    texts = json.loads(args.fixture.read_text())
    if (not isinstance(texts, list) or not texts
            or any(not isinstance(text, str) or not text for text in texts)):
        raise ValueError('invalid fixture')

    try:
        import onnxruntime
        import tokenizers
        from tokenizers import Tokenizer
    except ImportError as error:
        print(f"verify_ner_parity requires tokenizers and onnxruntime: {error}", file=sys.stderr)
        return 2
    if args.tokens_helper is None:
        candidates = []
        if os.environ.get("CAMOAI_BUILD_DIR"):
            candidates.append(Path(os.environ["CAMOAI_BUILD_DIR"]) / "camo_ner_tokens")
        candidates.append(ROOT / "build" / "camo_ner_tokens")
        candidates.extend(sorted(ROOT.glob("build*/camo_ner_tokens")))
        args.tokens_helper = next((path for path in candidates if path.exists()),
                                  ROOT / "build" / "camo_ner_tokens")
    if not args.tokens_helper.exists():
        print(f"Tokenizer helper missing: {args.tokens_helper}; pass --tokens-helper or set CAMOAI_BUILD_DIR", file=sys.stderr)
        return 2
    model_dir = args.model_dir.resolve()
    tokenizer_path = model_dir / "tokenizer.json"
    model_path = model_dir / "model_int8.onnx"
    config_path = model_dir / "config.json"
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    if not hasattr(tokenizer, 'encode'):
        print('Install tokenizers<1 for the reference encoder', file=sys.stderr)
        return 2
    tokenizer.no_truncation()

    helper = subprocess.run(
        [str(args.tokens_helper), str(tokenizer_path)],
        input=b"\0".join(text.encode("utf-8") for text in texts),
        capture_output=True, check=False,
    )
    if helper.returncode != 0:
        print('Tokenizer helper failed', file=sys.stderr)
        return 2
    cpp_tokens: dict[int, list[tuple[int, int, int]]] = {index: [] for index in range(len(texts))}
    for line in helper.stdout.decode().splitlines():
        document, token_id, start, end = map(int, line.split())
        cpp_tokens[document].append((token_id, start, end))

    token_mismatches = 0
    offset_mismatches = 0
    differences = {}
    for index, text in enumerate(texts):
        translated = _translate(text)
        encoding = tokenizer.encode(translated, add_special_tokens=False)
        mapping = _char_to_byte(translated)
        reference = [
            (token_id, mapping[start], mapping[end])
            for token_id, (start, end) in zip(encoding.ids, encoding.offsets)
        ]
        actual = cpp_tokens[index]
        if [item[0] for item in actual] != [item[0] for item in reference]:
            token_mismatches += 1
            differences[index] = _difference(reference, actual, 'tokens')
        elif actual != reference:
            offset_mismatches += 1
            differences[index] = _difference(reference, actual, 'tokens')

    config = copy.deepcopy(json.loads(args.config.read_text()))
    absolute = args.config.resolve().parent
    spec = config["ner"]["models"]["privaite"] if "models" in config["ner"] else config["ner"]
    for key, value in list(spec.items()):
        if key in ("model", "config", "vocab", "path", "file") and isinstance(value, str):
            spec[key] = str((absolute / value).resolve())
        elif key == "tokenizer" and isinstance(value, dict):
            for nested in ("path", "file", "vocab"):
                if nested in value and isinstance(value[nested], str):
                    value[nested] = str((absolute / value[nested]).resolve())
    spec["model"] = str(model_path)
    spec.pop("fallback_model", None)
    spec.pop("backend", None)
    spec["config"] = str(config_path)
    if "tokenizer" in spec:
        if isinstance(spec["tokenizer"], str):
            spec["tokenizer"] = str(tokenizer_path)
        else:
            spec["tokenizer"]["path"] = str(tokenizer_path)
    config.setdefault("cache", {"enabled": False})
    actions = spec.get("actions", {})
    threshold = float(spec.get("threshold", 0.85))
    labels = {int(key): value for key, value in json.loads(config_path.read_text())["id2label"].items()}
    session = onnxruntime.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])

    cpp_version, traces = _trace(args.tokens_helper, spec, texts)
    window_mismatches = merged_mismatches = predictions = 0
    prediction_mismatches = 0
    details = []
    system = System(binary=args.binary, config=config)
    try:
        system.setup()
        for index, text in enumerate(texts):
            reference_trace = []
            expected = _reference_spans(text, tokenizer, session, labels, actions, threshold, reference_trace)
            trace, spans = traces[index]
            predictions += len(reference_trace)
            mismatch = _difference(reference_trace, trace, 'windows')
            if mismatch:
                window_mismatches += 1
                differences.setdefault(index, mismatch)
            mapping = _char_to_byte(text)
            expected_bytes = [(mapping[a], mapping[b]) for a, b in expected]
            mismatch = _difference(expected_bytes, sorted(spans), 'merged_spans')
            if mismatch:
                merged_mismatches += 1
                differences.setdefault(index, mismatch)
            actual = sorted((int(begin), int(end)) for begin, end, *_ in system.detect(text, "en"))
            if actual != expected:
                differences.setdefault(index, _difference(expected, actual, 'proxy_spans'))
                prediction_mismatches += 1
                details.append({
                    "fixture_index": index,
                    "expected_spans": len(expected),
                    "actual_spans": len(actual),
                })
            if "ambiguous" in getattr(system, "last_span_report", {}) and system.last_span_report["ambiguous"]:
                differences.setdefault(index, dict(stage='ambiguous_reconstruction'))
                details.append({"fixture_index": index, "ambiguous_reconstruction": True})
    finally:
        system.teardown()

    report = {
        "schema": "camoai-ner-parity-v1",
        "aggregate_only": True,
        "runtime": {
            "cpp_onnxruntime": cpp_version,
            "python_onnxruntime": onnxruntime.__version__,
            "tokenizers": tokenizers.__version__,
        },
        "fixture_texts": len(texts),
        "window_content_tokens": WINDOW,
        "window_overlap_tokens": OVERLAP,
        "token_mismatches": token_mismatches,
        "offset_mismatches": offset_mismatches,
        "prediction_mismatches": prediction_mismatches,
        "window_predictions": predictions,
        "score_absolute_tolerance": SCORE_ATOL,
        "window_mismatches": window_mismatches,
        "merged_span_mismatches": merged_mismatches,
        "first_divergence": dict(fixture_index=min(differences), **differences[min(differences)]) if differences else None,
        "prediction_details": details,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(differences))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print('Parity check failed. Check model, config, fixtures and rebuilt helper.', file=sys.stderr)
        raise SystemExit(2) from None
