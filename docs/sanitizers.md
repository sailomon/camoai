# Memory and concurrency tests

Use the [normal build prerequisites](../README.md), CMake 3.24+, Ninja and a Clang or GCC toolchain with sanitizer runtimes. Run these commands from the repository root. Each preset builds the proxy and its tests together in a separate `build/quality` directory.

```sh
cmake --preset asan
cmake --build --preset asan -j 4
ctest --preset asan

cmake --preset ubsan
cmake --build --preset ubsan -j 4
ctest --preset ubsan

cmake --preset tsan
cmake --build --preset tsan -j 4
ctest --preset tsan
```

The same presets run as separate jobs in [sanitizers.yml](../.github/workflows/sanitizers.yml) on Linux with GCC 14 and Ninja. The TSan job lowers `vm.mmap_rnd_bits` on the runner. The combined `asan-ubsan` preset remains available for one-build ASan/UBSan runs.

AddressSanitizer checks memory access. UndefinedBehaviorSanitizer detects invalid operations. ThreadSanitizer checks data races in a separate build. A clean run only covers the schedules and inputs exercised. HTTP suites get a 300-second timeout under instrumentation. Inspect the first diagnostic and `Testing/Temporary/LastTest.log` in the relevant build directory if a run fails. Optional NER and agent fixtures require their usual configuration flags on the preset configure command.

## Properties and fuzzing

The deterministic `properties` CTest checks masking/restoration round trips, irreversible redaction, arbitrary SSE chunk boundaries, stream budget release, encoded keys and bounded random inputs. Enable libFuzzer with ASan/UBSan explicitly. libFuzzer requires LLVM Clang; AppleClang does not ship the fuzzer runtime, so on macOS use a Homebrew LLVM `clang++` (on Linux use `clang++`). The sanitizer presets above also work with GCC.

```sh
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCAMOAI_FUZZING=ON \
  -DCMAKE_CXX_COMPILER="$(brew --prefix llvm)/bin/clang++"
cmake --build build-fuzz --parallel
./build-fuzz/camo_fuzz_masking -max_total_time=30 corpus/masking
./build-fuzz/camo_fuzz_stream -max_total_time=30 corpus/stream
./build-fuzz/camo_fuzz_config -max_total_time=30 corpus/config
./build-fuzz/camo_fuzz_compression -max_total_time=30 corpus/compression
./build-fuzz/camo_fuzz_text -max_total_time=30 corpus/text
./build-fuzz/camo_fuzz_usage -max_total_time=30 corpus/usage
```

The fuzz targets accept arbitrary bytes, bound input to 64 KiB and only catch
controlled policy, parse, decompression and restoration exceptions; crashes or
sanitizer findings are failures. They cover protocol masking/SSE streaming
(`fuzz_masking`, `fuzz_stream`), settings parsing and validation
(`fuzz_config`), decompression output limits (`fuzz_compression`), raw-text
masking/restoration invariants (`fuzz_text`), and SSE usage counter parsing
(`fuzz_usage`). They are not part of the default build or test run.
[fuzz.yml](../.github/workflows/fuzz.yml) runs short libFuzzer smoke sessions
for all six harnesses on pushes to `main` and pull requests.

For longer local runs, [run_fuzz.sh](../scripts/run_fuzz.sh) configures and
builds the harnesses, then runs all six with a shared time or iteration budget
and parallel jobs; `--harness` selects one. Findings do not stop the remaining
harnesses. Logs, a summary and reproducer commands are written under
`fuzz-artifacts/<timestamp>/`, and inputs and the corpus persist in
`fuzz-artifacts/` and `.cache/fuzz-corpus/`:

```sh
./scripts/run_fuzz.sh --time 600 --jobs 4
./scripts/run_fuzz.sh --runs 100000 --jobs 4
./scripts/run_fuzz.sh --time 60 --harness config
```

On macOS, when `leaks` is available, the regular uninstrumented suite also checks the core test process and the offline scanner at exit. Run those checks separately with `ctest --test-dir build -L memory --output-on-failure`. These checks do not inspect spawned proxy processes. On supported Linux toolchains, ASan can run LeakSanitizer at exit.

macOS CoreFoundation can report a one-time preferences initialization leak (`__CFTSDGetTable`/`_CFPrefsSearchListSource`) at process exit in custom fuzz harnesses, with no project frames on the stack. Treat it as a system-library allocation and suppress that symbol when running LSan on affected macOS hosts, for example via `LSAN_OPTIONS=suppressions=lsan-suppress.txt` containing `leak:__CFTSDGetTable` and `leak:_CFPrefsSearchListSource`; keep suppressions for project code out of the file. Reproduce by running the affected harness with ASan/LSan enabled and inspect the full allocation stack before adding any suppression.

To reproduce the config schema CLI error handling path without a binary, run `python3 scripts/config_schema.py check /nonexistent/camoai`; it should exit 2 with a clear `cannot execute camoai binary` message on stderr and no Python traceback.

The [configuration reference](configuration.md) lists runtime settings. Production builds default to `CAMOAI_SANITIZER=none`.
