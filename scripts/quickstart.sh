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
    brew install cmake boost zstd libyaml icu4c nlohmann-json tesseract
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
    "${apt[@]}" install -y build-essential cmake git libboost-dev libssl-dev \
        libcurl4-openssl-dev nlohmann-json3-dev zlib1g-dev libzstd-dev \
        libyaml-dev libicu-dev tesseract-ocr tesseract-ocr-eng
else
    echo "Unsupported platform: $platform. Install the dependencies listed in README.md." >&2
    exit 1
fi

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --parallel
exec ./build/camoai "$@"
