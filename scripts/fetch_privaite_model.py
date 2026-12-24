#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Fetch the pinned PrivAiTe MiniLM ONNX and Core ML assets selected in B03/B49.

Downloads the model metadata, XLM-R Unigram tokenizer, int8 ONNX fallback,
fixed-shape 256-token Core ML package and license notices from revision
e5f6a01d465c9a2489a74a95ff1151359b759213 of crp4222/privaite-pii-minilm.
Every file, destination, size and SHA-256 digest is pinned in
scripts/privaite_assets.json. Files are written to build-assets/privaite
(ignored by git). No benchmark text or raw PII is involved.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "scripts" / "privaite_assets.json"
DEFAULT_DEST = ROOT / "build-assets" / "privaite"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _safe_relative(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a non-empty relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise ValueError(f"{label} must stay inside the destination directory: {value}")
    return value


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict:
    manifest = json.loads(path.read_text())
    if not isinstance(manifest, dict) or manifest.get("schema") != "camoai-privaite-assets-v1":
        raise ValueError("Unsupported PrivAiTe asset manifest schema")
    repository = manifest.get("repository")
    revision = manifest.get("revision")
    if not isinstance(repository, str) or not repository or "/" not in repository:
        raise ValueError("PrivAiTe asset manifest has an invalid repository")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("PrivAiTe asset manifest has an invalid revision")
    license_info = manifest.get("license")
    if not isinstance(license_info, dict):
        raise ValueError("PrivAiTe asset manifest is missing license metadata")
    if not isinstance(license_info.get("name"), str) or not license_info["name"]:
        raise ValueError("PrivAiTe asset manifest is missing license name")
    license_file = _safe_relative(license_info.get("file"), "license.file")
    license_sha = license_info.get("sha256")
    if not isinstance(license_sha, str) or not SHA256_RE.fullmatch(license_sha):
        raise ValueError("PrivAiTe asset manifest has an invalid license digest")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("PrivAiTe asset manifest has no files")
    seen_sources: set[str] = set()
    seen_destinations: set[str] = set()
    found_license = False
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("PrivAiTe asset manifest file entry must be an object")
        source = _safe_relative(entry.get("source"), "file.source")
        destination = _safe_relative(entry.get("destination"), "file.destination")
        sha = entry.get("sha256")
        size = entry.get("size")
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            raise ValueError(f"Invalid SHA-256 for {source}")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise ValueError(f"Invalid size for {source}")
        if source in seen_sources or destination in seen_destinations:
            raise ValueError(f"Duplicate path in PrivAiTe asset manifest: {source}")
        seen_sources.add(source)
        seen_destinations.add(destination)
        if destination == license_file:
            found_license = True
            if sha != license_sha:
                raise ValueError("License digest does not match the manifest license file")
    if not found_license:
        raise ValueError("PrivAiTe asset manifest license file is not listed in files")
    return manifest


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path: Path, entry: dict) -> str | None:
    if not path.exists():
        return "missing"
    if not path.is_file():
        return "not a regular file"
    actual_size = path.stat().st_size
    if actual_size != entry["size"]:
        return f"size mismatch ({actual_size} != {entry['size']})"
    actual = sha256_file(path)
    if actual != entry["sha256"]:
        return f"SHA-256 mismatch ({actual} != {entry['sha256']})"
    return None


def download(url: str, destination: Path, entry: dict) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    digest = hashlib.sha256()
    size = 0
    try:
        with urllib.request.urlopen(url, timeout=180) as response, temporary.open("wb") as output:
            while chunk := response.read(8 * 1024 * 1024):
                digest.update(chunk)
                size += len(chunk)
                output.write(chunk)
        actual = digest.hexdigest()
        if size != entry["size"]:
            raise RuntimeError(
                f"Size mismatch for {destination.name}: {size} != {entry['size']}"
            )
        if actual != entry["sha256"]:
            raise RuntimeError(
                f"SHA-256 mismatch for {destination.name}: {actual} != {entry['sha256']}"
            )
        temporary.replace(destination)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--check", action="store_true",
                        help="verify pinned files in --dest without downloading")
    args = parser.parse_args()
    manifest = load_manifest(args.manifest)
    base = (f"https://huggingface.co/{manifest['repository']}/resolve/"
            f"{manifest['revision']}/")
    failures = 0
    if not args.check:
        args.dest.mkdir(parents=True, exist_ok=True)
    for entry in manifest["files"]:
        name = entry["destination"]
        target = args.dest / name
        problem = verify_file(target, entry)
        if problem is None:
            print(f"{name}: present")
            continue
        if args.check:
            print(f"{name}: {problem}", file=sys.stderr)
            failures += 1
            continue
        if problem != "missing":
            print(f"{name}: {problem}, re-downloading", file=sys.stderr)
        download(base + entry["source"], target, entry)
        print(f"{name}: downloaded")
    if failures:
        print(f"PrivAiTe MiniLM asset check failed for {failures} file(s) at {args.dest}",
              file=sys.stderr)
        return 1
    license_info = manifest["license"]
    if args.check:
        print(f"PrivAiTe MiniLM asset manifest verified at {args.dest} "
              f"(revision {manifest['revision']}, license {license_info['name']})")
    else:
        print(f"PrivAiTe MiniLM ready at {args.dest} (revision {manifest['revision']}, "
              f"license {license_info['name']}, {len(manifest['files'])} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
