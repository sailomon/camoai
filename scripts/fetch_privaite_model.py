#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Fetch the pinned PrivAiTe MiniLM ONNX model selected in B03.

Downloads the model metadata, XLM-R Unigram tokenizer and int8 ONNX weights
from revision e5f6a01d465c9a2489a74a95ff1151359b759213 of
crp4222/privaite-pii-minilm, checks their SHA-256 digests and writes them to
build-assets/privaite (ignored by git). No benchmark text or raw PII is involved.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REVISION = "e5f6a01d465c9a2489a74a95ff1151359b759213"
BASE = f"https://huggingface.co/crp4222/privaite-pii-minilm/resolve/{REVISION}/"
FILES = {
    "config.json": "21cd11839c2ce490d941cb954c797ea757fafd98fa053bdf04d38f57ec33fc3d",
    "tokenizer.json": "6a6f2c02b4616015a30796de35f617d6a0edfb7d7ab666732f31492c2ebcaebd",
    "model_int8.onnx": "35cb6a950f5b278e7e1b351a7a8b2c5abd568748b85cfdf86765bff4b5a81fe8",
}


def download(url: str, destination: Path, expected: str) -> None:
    digest = hashlib.sha256()
    temporary = destination.with_suffix(destination.suffix + ".part")
    with urllib.request.urlopen(url, timeout=180) as response, temporary.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            digest.update(chunk)
            output.write(chunk)
    actual = digest.hexdigest()
    if actual != expected:
        temporary.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 mismatch for {destination.name}: {actual} != {expected}")
    temporary.replace(destination)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=ROOT / "build-assets" / "privaite")
    args = parser.parse_args()
    args.dest.mkdir(parents=True, exist_ok=True)
    for name, sha in FILES.items():
        target = args.dest / name
        if target.exists():
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            if digest == sha:
                print(f"{name}: present")
                continue
            print(f"{name}: digest mismatch, re-downloading", file=sys.stderr)
        download(BASE + name, target, sha)
        print(f"{name}: downloaded")
    print(f"PrivAiTe MiniLM ready at {args.dest} (revision {REVISION})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
