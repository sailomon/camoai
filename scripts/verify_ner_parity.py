#!/usr/bin/env python3
"""Verify local NER tokenizer and inference parity with the reference implementation.

Compares CamoAI's C++ tokenizer (`camo_ner_tokens`) with Hugging Face
`tokenizers` for token IDs and byte offsets after the same control-character
translation, then compares CamoAI proxy spans with a Python `tokenizers` +
`onnxruntime` reference pipeline using identical weights, Unicode normalization,
254-token content windows and 64-token overlap. Only aggregate counts and
labels are emitted; fixture text is synthetic and never printed.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from camoai_pbench import System  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE = ROOT / "tests" / "fixtures" / "ner_parity.json"
DEFAULT_MODEL_DIR = ROOT / "build-assets" / "privaite"
DEFAULT_CONFIG = ROOT / "camoai.ner.privaite.example.json"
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
                     threshold: float) -> list[tuple[int, int]]:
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
            if token_start == token_end:
                continue
            best = int(probs[index].argmax())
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "build" / "camoai")
    parser.add_argument("--tokens-helper", type=Path, default=None)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--fixture", type=Path, default=DEFAULT_FIXTURE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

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
    texts = json.loads(args.fixture.read_text())
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    tokenizer.no_truncation()

    helper = subprocess.run(
        [str(args.tokens_helper), str(tokenizer_path)],
        input=b"\0".join(text.encode("utf-8") for text in texts),
        capture_output=True, check=False,
    )
    if helper.returncode != 0:
        print(helper.stderr.decode("utf-8", "replace"), file=sys.stderr)
        return 2
    cpp_tokens: dict[int, list[tuple[int, int, int]]] = {index: [] for index in range(len(texts))}
    for line in helper.stdout.decode().splitlines():
        document, token_id, start, end = map(int, line.split())
        cpp_tokens[document].append((token_id, start, end))

    token_mismatches = 0
    offset_mismatches = 0
    first_divergence = None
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
            if first_divergence is None:
                first_divergence = {"fixture_index": index, "stage": "token_ids"}
        elif actual != reference:
            offset_mismatches += 1
            if first_divergence is None:
                first_divergence = {"fixture_index": index, "stage": "offsets"}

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

    prediction_mismatches = 0
    details = []
    system = System(binary=args.binary, config=config)
    try:
        system.setup()
        for index, text in enumerate(texts):
            expected = _reference_spans(text, tokenizer, session, labels, actions, threshold)
            actual = sorted((int(begin), int(end)) for begin, end, *_ in system.detect(text, "en"))
            if actual != expected:
                prediction_mismatches += 1
                details.append({
                    "fixture_index": index,
                    "expected_spans": len(expected),
                    "actual_spans": len(actual),
                })
            if "ambiguous" in getattr(system, "last_span_report", {}) and system.last_span_report["ambiguous"]:
                details.append({"fixture_index": index, "ambiguous_reconstruction": True})
    finally:
        system.teardown()

    report = {
        "schema": "camoai-ner-parity-v1",
        "aggregate_only": True,
        "runtime": {
            "python_onnxruntime": onnxruntime.__version__,
            "tokenizers": tokenizers.__version__,
        },
        "fixture_texts": len(texts),
        "window_content_tokens": WINDOW,
        "window_overlap_tokens": OVERLAP,
        "token_mismatches": token_mismatches,
        "offset_mismatches": offset_mismatches,
        "prediction_mismatches": prediction_mismatches,
        "first_divergence": first_divergence,
        "prediction_details": details,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered)
    print(json.dumps(report, indent=2, sort_keys=True))
    ambiguous = any(detail.get("ambiguous_reconstruction") for detail in details)
    return 1 if (token_mismatches or offset_mismatches or prediction_mismatches or ambiguous) else 0


if __name__ == "__main__":
    raise SystemExit(main())
