#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Install build dependencies, build a Release binary, and start CamoAI.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

platform=$(uname -s)
if [ "$platform" = "Darwin" ]; then
    if ! command -v brew >/dev/null 2>&1; then
        echo "Homebrew is required on macOS: https://brew.sh" >&2
        exit 1
    fi
    brew install cmake boost zstd libyaml icu4c tesseract
elif [ "$platform" = "Linux" ]; then
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "Install the build dependencies listed in README.md, then rerun this script." >&2
        exit 1
    fi
    if [ "$(id -u)" -eq 0 ]; then
        apt=(apt-get)
    else
        apt=(sudo apt-get)
    fi
    "${apt[@]}" update
    "${apt[@]}" install -y build-essential cmake git python3 libboost-dev libssl-dev \
        libcurl4-openssl-dev zlib1g-dev libzstd-dev \
        libyaml-dev libicu-dev tesseract-ocr tesseract-ocr-eng
else
    echo "Unsupported platform: $platform. Install the dependencies listed in README.md." >&2
    exit 1
fi

arch=$(uname -m)
case "$platform-$arch" in
    Darwin-arm64)
        runtime=onnxruntime-osx-arm64-1.22.0
        runtime_sha256=cab6dcbd77e7ec775390e7b73a8939d45fec3379b017c7cb74f5b204c1a1cc07
        ;;
    Darwin-x86_64)
        runtime=onnxruntime-osx-x86_64-1.22.0
        runtime_sha256=e4ec94a7696de74fb1b12846569aa94e499958af6ffa186022cfde16c9d617f0
        ;;
    Linux-x86_64)
        runtime=onnxruntime-linux-x64-1.22.0
        runtime_sha256=8344d55f93d5bc5021ce342db5f62079daf39aaafb5d311a451846228be49b3
        ;;
    Linux-aarch64|Linux-arm64)
        runtime=onnxruntime-linux-aarch64-1.22.0
        runtime_sha256=bb76395092d150b52c7092dc6b8f2fe4d80f0f3bf0416d2f269193e347e24702
        ;;
    *)
        echo "Unsupported platform: $platform-$arch. Install ONNX Runtime 1.22.0 manually." >&2
        exit 1
        ;;
esac

mkdir -p build-assets
curl -fsSL --retry 3 "https://github.com/microsoft/onnxruntime/releases/download/v1.22.0/${runtime}.tgz" \
    -o build-assets/ort.tgz
if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "${runtime_sha256}" build-assets/ort.tgz | sha256sum -c -
else
    printf '%s  %s\n' "${runtime_sha256}" build-assets/ort.tgz | shasum -a 256 -c -
fi
tar -xzf build-assets/ort.tgz -C build-assets

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    -DCAMOAI_ONNXRUNTIME_ROOT="$PWD/build-assets/$runtime"
cmake --build build --parallel
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai --check
if [ -z "${CAMOAI_CONFIG:-}" ]; then
    export CAMOAI_CONFIG="$root/examples/camoai.ner.example.json"
fi
exec ./build/camoai "$@"
