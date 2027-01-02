#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
# Build and run the libFuzzer harnesses with a shared time or run budget.
# Findings, logs and reproducer inputs are kept under fuzz-artifacts/.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

usage() {
    cat <<'EOF'
Usage: scripts/run_fuzz.sh [OPTIONS]

Build and run the camo_fuzz_* harnesses (masking, stream, config,
compression, text, usage). A finding in one harness does not stop the
remaining harnesses or fuzz jobs. Crash/timeout inputs, logs and a summary
are written to fuzz-artifacts/<timestamp>/.

Options:
  --time SECONDS       Wall-clock budget per harness (default: 60)
  --runs N             Total test iterations per harness, split across jobs
  --iterations N       Alias for --runs
  --jobs N             Parallel libFuzzer worker processes (default: 1)
  --max-len BYTES      Maximum generated input size (default: 4096)
  --timeout SECONDS    Per-input timeout in seconds (default: 10)
  --harness NAME       Run only masking, stream, config, compression, text,
                       or usage (repeatable)
  --build-dir DIR      CMake build directory (default: build-fuzz)
  --corpus-dir DIR     Persistent corpus root (default: .cache/fuzz-corpus)
  --artifact-dir DIR   Findings/log root (default: fuzz-artifacts)
  --no-build           Skip CMake configure/build
  -h, --help           Show this help

Environment:
  CAMOAI_FUZZ_CXX      Compiler for the fuzz build (default: Homebrew LLVM
                       clang++ on macOS, otherwise clang++).
  CAMOAI_FUZZ_BUILD_JOBS  Parallel build jobs (default: 4).

Examples:
  ./scripts/run_fuzz.sh --time 600 --jobs 4
  ./scripts/run_fuzz.sh --runs 100000 --jobs 4
  ./scripts/run_fuzz.sh --time 60 --harness config
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

positive_int() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        0) return 1 ;;
        *) return 0 ;;
    esac
}

mode="time"
mode_set=0
time_sec=60
runs=0
jobs=1
max_len=4096
unit_timeout=10
build_dir="${CAMOAI_FUZZ_BUILD_DIR:-$root/build-fuzz}"
corpus_root="${CAMOAI_FUZZ_CORPUS_DIR:-$root/.cache/fuzz-corpus}"
artifact_base="${CAMOAI_FUZZ_ARTIFACT_DIR:-$root/fuzz-artifacts}"
build_jobs="${CAMOAI_FUZZ_BUILD_JOBS:-4}"
do_build=1
harnesses=()

while [ $# -gt 0 ]; do
    case "$1" in
        --time)
            [ $# -ge 2 ] || die "--time requires a value"
            positive_int "$2" || die "--time must be a positive integer"
            [ "$mode_set" -eq 0 ] || [ "$mode" = time ] || die "--time and --runs are mutually exclusive"
            mode="time"
            mode_set=1
            time_sec="$2"
            shift 2
            ;;
        --runs|--iterations)
            [ $# -ge 2 ] || die "$1 requires a value"
            positive_int "$2" || die "$1 must be a positive integer"
            [ "$mode_set" -eq 0 ] || [ "$mode" = runs ] || die "--time and --runs are mutually exclusive"
            mode=runs
            mode_set=1
            runs="$2"
            shift 2
            ;;
        --jobs)
            [ $# -ge 2 ] || die "--jobs requires a value"
            positive_int "$2" || die "--jobs must be a positive integer"
            jobs="$2"
            shift 2
            ;;
        --max-len)
            [ $# -ge 2 ] || die "--max-len requires a value"
            positive_int "$2" || die "--max-len must be a positive integer"
            max_len="$2"
            shift 2
            ;;
        --timeout)
            [ $# -ge 2 ] || die "--timeout requires a value"
            positive_int "$2" || die "--timeout must be a positive integer"
            unit_timeout="$2"
            shift 2
            ;;
        --harness)
            [ $# -ge 2 ] || die "--harness requires a value"
            case "$2" in
                masking|stream|config|compression|text|usage) harnesses+=("$2") ;;
                camo_fuzz_masking) harnesses+=(masking) ;;
                camo_fuzz_stream) harnesses+=(stream) ;;
                camo_fuzz_config) harnesses+=(config) ;;
                camo_fuzz_compression) harnesses+=(compression) ;;
                camo_fuzz_text) harnesses+=(text) ;;
                camo_fuzz_usage) harnesses+=(usage) ;;
                *) die "--harness must be masking, stream, config, compression, text, or usage" ;;
            esac
            shift 2
            ;;
        --build-dir)
            [ $# -ge 2 ] || die "--build-dir requires a value"
            build_dir="$2"
            shift 2
            ;;
        --corpus-dir)
            [ $# -ge 2 ] || die "--corpus-dir requires a value"
            corpus_root="$2"
            shift 2
            ;;
        --artifact-dir)
            [ $# -ge 2 ] || die "--artifact-dir requires a value"
            artifact_base="$2"
            shift 2
            ;;
        --no-build)
            do_build=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (try --help)"
            ;;
    esac
done

if [ ${#harnesses[@]} -eq 0 ]; then
    harnesses=(masking stream config compression text usage)
fi

if [ "$do_build" -eq 1 ]; then
    cxx="${CAMOAI_FUZZ_CXX:-}"
    if [ -z "$cxx" ] && [ "$(uname -s)" = Darwin ] && command -v brew >/dev/null 2>&1; then
        llvm_prefix=$(brew --prefix llvm 2>/dev/null || true)
        if [ -n "$llvm_prefix" ] && [ -x "$llvm_prefix/bin/clang++" ]; then
            cxx="$llvm_prefix/bin/clang++"
        fi
    fi
    if [ -z "$cxx" ]; then
        cxx="${CXX:-clang++}"
    fi
    if [ "${cxx#*/}" = "$cxx" ]; then
        command -v "$cxx" >/dev/null 2>&1 || die "compiler not found: $cxx"
    else
        [ -x "$cxx" ] || die "compiler not executable: $cxx"
    fi

    if [ ! -f "$build_dir/CMakeCache.txt" ]; then
        echo "Configuring $build_dir with $cxx"
        cmake_args=(-S "$root" -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug -DCAMOAI_FUZZING=ON -DCMAKE_CXX_COMPILER="$cxx")
        if command -v ninja >/dev/null 2>&1; then
            cmake_args+=(-G Ninja)
        fi
        cmake "${cmake_args[@]}"
    elif ! grep -q '^CAMOAI_FUZZING:BOOL=ON$' "$build_dir/CMakeCache.txt"; then
        die "$build_dir was configured without CAMOAI_FUZZING=ON; use a fresh --build-dir"
    fi
    build_targets=()
    for name in "${harnesses[@]}"; do
        build_targets+=("camo_fuzz_$name")
    done
    cmake --build "$build_dir" --target "${build_targets[@]}" --parallel "$build_jobs"
fi

mkdir -p "$artifact_base"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
run_dir="$artifact_base/$stamp"
suffix=1
while ! mkdir "$run_dir" 2>/dev/null; do
    run_dir="$artifact_base/$stamp-$suffix"
    suffix=$((suffix + 1))
    [ "$suffix" -lt 1000 ] || die "cannot create artifact directory under $artifact_base"
done
summary="$run_dir/summary.txt"

export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:detect_leaks=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"

{
    echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "build: $build_dir"
    echo "harnesses: ${harnesses[*]}"
    if [ "$mode" = time ]; then
        echo "budget: ${time_sec}s per harness"
    else
        echo "budget: $runs total iterations per harness"
    fi
    echo "jobs: $jobs"
    echo "max_len: $max_len"
    echo "timeout: ${unit_timeout}s"
    echo
} > "$summary"

failed=0
for name in "${harnesses[@]}"; do
    binary="$build_dir/camo_fuzz_$name"
    work_dir="$run_dir/$name"
    corpus_dir="$corpus_root/$name"
    artifacts_dir="$work_dir/artifacts"
    log="$work_dir/fuzzer.log"
    mkdir -p "$artifacts_dir" "$corpus_dir"

    args=(-max_len="$max_len" -timeout="$unit_timeout" -artifact_prefix="$artifacts_dir/")
    if [ "$mode" = time ]; then
        args+=(-max_total_time="$time_sec")
        if [ "$jobs" -gt 1 ]; then
            args+=(-jobs="$jobs" -workers="$jobs")
        fi
    else
        per_job="$runs"
        if [ "$jobs" -gt 1 ]; then
            per_job=$(( (runs + jobs - 1) / jobs ))
            args+=(-jobs="$jobs" -workers="$jobs")
        fi
        args+=(-runs="$per_job")
    fi

    status=0
    if [ ! -x "$binary" ]; then
        status=127
        echo "missing fuzz harness binary: $binary" > "$log"
    else
        (cd "$work_dir" && "$binary" "${args[@]}" "$corpus_dir") > "$log" 2>&1 || status=$?
    fi

    find "$artifacts_dir" -type f | sort > "$work_dir/findings.txt"
    finding_count=$(wc -l < "$work_dir/findings.txt" | tr -d '[:space:]')
    if [ "$status" -eq 0 ] && [ "$finding_count" -eq 0 ]; then
        echo "ok   $name (log: $log)"
        {
            echo "[$name] ok exit=0 artifacts=0"
            echo "  log: $log"
            echo "  corpus: $corpus_dir"
            echo
        } >> "$summary"
    else
        failed=$((failed + 1))
        echo "FAIL $name exit=$status artifacts=$finding_count"
        echo "  log:       $log"
        echo "  artifacts: $artifacts_dir"
        {
            echo "[$name] FAIL exit=$status artifacts=$finding_count"
            echo "  log: $log"
            echo "  artifacts: $artifacts_dir"
            echo "  corpus: $corpus_dir"
            while IFS= read -r artifact; do
                [ -n "$artifact" ] || continue
                echo "  reproduce: \"$binary\" \"$artifact\""
            done < "$work_dir/findings.txt"
            echo
        } >> "$summary"
    fi
done

total=${#harnesses[@]}
{
    echo "result: $failed/$total harness(es) reported findings or errors"
    echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >> "$summary"

echo "summary: $summary"
echo "result:  $failed/$total harness(es) reported findings or errors"
if [ "$failed" -gt 0 ]; then
    exit 1
fi
