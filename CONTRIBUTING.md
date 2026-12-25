# Contributing to CamoAI

[Overview](README.md) · [Documentation](docs/README.md) · [Security policy](SECURITY.md)

Thanks for your interest in CamoAI. It is a local C++23 privacy proxy for AI
coding agents. Contributions that improve detection quality, portability,
safety and documentation are welcome.

## License

CamoAI is licensed under the [Apache License 2.0](LICENSE). Unless a pull
request states otherwise, contributions are accepted under Apache-2.0. No CLA
or DCO sign-off is required.

- Do not add code or model weights that are incompatible with Apache-2.0.
- Update [NOTICE](NOTICE) when a change adds a dependency, bundled asset or
  optional model with different attribution terms.
- Do not include real secrets, credentials, prompts, customer data or personal
  data in commits, issues, fixtures, tests, logs or screenshots. Use synthetic
  values and reserved documentation domains such as `example.org`.

## Reporting bugs, false positives and false negatives

Open a GitHub issue with:

- the commit or version, operating system, compiler and CMake options;
- the relevant configuration, with secrets and internal names removed;
- a minimal synthetic reproduction and the expected and actual behavior;
- whether the detection uses regex rules, context rules, a local NER model or
  a combination (for detection-quality reports).

For a false positive, include the benign synthetic text and why it should stay
untouched. For a false negative, include the category and a synthetic lookalike
in the same format. Keep raw personal data out of reports.

Do not report suspected vulnerabilities in a public issue, discussion or pull
request. Follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability
Reporting. For larger features, open an issue or discussion before writing
code so the approach and scope can be agreed first.

## Build and test

Prerequisites match the [build instructions](README.md#build): CMake 3.24+, a
C++23 compiler and standard library with `std::expected`, Boost 1.83+ and its
test framework, libcurl 7.63+, zlib, zstd 1.4+, libyaml, Git, and ICU for local
NER. Python 3 with `jsonschema` is needed for the schema and benchmark tests.
CMake uses compatible system, vcpkg or Conan packages when available and fetches
pinned revisions of RE2, Abseil and nlohmann/json only when no usable package is
installed. The [vcpkg.json](vcpkg.json) manifest and
[conanfile.txt](conanfile.txt) recipe declare every required dependency; see the
[build instructions](README.md#build) for commands.

Install dependencies on macOS with Xcode Command Line Tools:

```sh
brew install cmake boost zstd libyaml icu4c tesseract
```

On Debian or Ubuntu with CMake 3.24+ available:

```sh
sudo apt install build-essential cmake git libboost-dev libboost-test-dev libssl-dev libcurl4-openssl-dev nlohmann-json3-dev zlib1g-dev libzstd-dev libyaml-dev libicu-dev python3 python3-jsonschema tesseract-ocr tesseract-ocr-eng
```

`tesseract` is optional at runtime (only needed when `privacy.ocr` is
configured) and enables the real OCR media test during `ctest`.

To install a release build from the in-repo Homebrew tap instead of building
this checkout, see the [Homebrew installation instructions](README.md#homebrew-macos).

Build and run the suite from the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

For a faster local check, run the suite in parallel (four jobs by default):

```sh
scripts/quick_test.sh
```

Override the build directory or job count with `CAMOAI_BUILD_DIR` and
`CAMOAI_TEST_JOBS`. Extra arguments are passed to `ctest`, for example
`scripts/quick_test.sh -R core`.

Run a focused test with `ctest --test-dir build -R <test-name> --output-on-failure`.
The C++ tests use Boost.Test. The integration suite starts the real proxy and a
local Boost.Beast mock provider on ephemeral loopback ports; all test traffic
stays on the local machine. Do not add tests that contact live providers or
require real credentials; live calls are opt-in only.

Keep line coverage above 90% across production sources. The
[coverage commands](README.md#line-coverage-on-macos) use Apple Clang and LLVM
continuous profiling so child processes also contribute counters.

### Sanitizers, properties and fuzzing

Run the instrumented presets from [sanitizers.md](docs/sanitizers.md) when
changing memory management, streaming, concurrency, caching or request parsing:

```sh
cmake --preset asan-ubsan
cmake --build --preset asan-ubsan -j 4
ctest --preset asan-ubsan

cmake --preset tsan
cmake --build --preset tsan -j 4
ctest --preset tsan
```

The deterministic `properties` CTest covers masking/restoration round trips,
irreversible redaction, arbitrary SSE boundaries, budget release, encoded keys
and bounded random inputs. Optional libFuzzer targets require LLVM Clang
(`CAMOAI_FUZZING=ON`); see [sanitizers.md](docs/sanitizers.md#properties-and-fuzzing)
for commands. Optional NER and agent tests need their documented configuration
and local model assets.

### Benchmarks and Python tooling

Keep benchmarks local, reproducible and aggregate-only. Do not commit raw
corpus text or PII.

```sh
./build/camo_bench
./build/camoai benchmark --file tests/fixtures/performance_input.txt --iterations 10000 --json
```

The benchmark compares repeated identical prompts with and without a warm
cache. Report p50, p95 and p99 on the same host and policy, and check that
protection and precision did not regress. Detector-only and end-to-end runs
should be reported separately. Python analysis scripts live in `scripts/` and
write counts, ratios and offsets, not fixture text; a script should use the
standard library unless its documentation says otherwise. See
[performance](docs/performance.md), [benchmark integration](docs/benchmark.md)
and [detection quality](docs/detection-quality.md) for the measurement
workflows and pinned privaite-bench adapter.

## Adding or changing detection

Read [privacy policy](docs/privacy.md), [Privacy Discovery Mode](docs/discovery.md)
and [detection quality](docs/detection-quality.md) before changing detectors.

### Regex, context or action rules

- Add synthetic positive fixtures and benign lookalikes for every format or
  context change, including near misses, Unicode and boundary cases.
- Preserve exact restoration, irreversible credential redaction, request
  isolation and policy precedence. Credentials remain redacted by default
  unless explicitly overridden.
- Update the documented list of built-ins and examples in [privacy.md](docs/privacy.md)
  when names, formats, defaults or actions change.
- A new custom action or configuration field also requires a schema update and
  generated documentation (below).

### Local NER models

A model change must document tokenizer and ONNX runtime compatibility, label
mapping, thresholds, actions, licenses and local resource use. Evaluate on
independent data as well as the pinned benchmark; do not tune thresholds to
specific benchmark cases. Report per-category precision, recall, latency and
memory, and keep model weights out of the repository unless their license and
size are approved.

### Configuration schema and documentation

The versioned schema is [schema/config.schema.json](schema/config.schema.json).
When adding or changing a setting:

1. Update the schema and the relevant `examples/camoai.*.example.json` files.
2. Regenerate the configuration reference:

   ```sh
   python3 scripts/config_schema.py docs > docs/configuration.md
   ```

3. Run `ctest --test-dir build -R config_schema --output-on-failure`. This test
   validates examples, generated documentation and runtime validation parity.
4. Update the relevant guide under `docs/` and the index in
   [docs/README.md](docs/README.md). Update [README.md](README.md) when
   user-facing behavior, prerequisites, compatibility or limits change.

Source code changes should keep stable error codes in `src/core/errors.hpp`, use
bounded parsing and decompression for untrusted input, and avoid writing
prompts, secrets or reversal maps to logs, metrics, audit events or disk.

## Pull requests

- Branch from `main`, keep each pull request focused, and include tests and
  documentation for behavior changes.
- Write concise imperative commit subjects; explain the reason and any
  migration or compatibility impact in the body.
- Include the commands you ran and any platform-specific notes in the pull
  request description.
- Make sure the build and test suite pass, including affected Python tests,
  coverage and sanitizers where relevant. The CI workflow
  (`.github/workflows/ci.yml`) can be dispatched manually and runs Linux x86_64
  and arm64 builds with GCC 14 and Clang 19 in Release and Debug, plus NER and
  lint jobs.
- Do not commit local configuration, model weights, logs or generated build
  directories. Follow [SECURITY.md](SECURITY.md) for vulnerability reports.
