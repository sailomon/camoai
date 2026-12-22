#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Run the full CTest suite in parallel for a fast local check.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
build_dir="${CAMOAI_BUILD_DIR:-$root/build}"
jobs="${CAMOAI_TEST_JOBS:-4}"

if [ ! -f "$build_dir/CTestTestfile.cmake" ]; then
    echo "No CTest configuration in $build_dir. Configure with -DBUILD_TESTING=ON first." >&2
    exit 1
fi

ctest --test-dir "$build_dir" --output-on-failure --timeout 120 --parallel "$jobs" "$@"
