# CamoAI

[![CI](https://github.com/sailomon/camoai/actions/workflows/ci.yml/badge.svg)](https://github.com/sailomon/camoai/actions/workflows/ci.yml)
[![Coverage](https://github.com/sailomon/camoai/actions/workflows/coverage.yml/badge.svg)](https://github.com/sailomon/camoai/actions/workflows/coverage.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C?logo=cplusplus)](https://en.cppreference.com/w/cpp/23)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)](#build)
[![GitHub repository](https://img.shields.io/badge/GitHub-sailomon%2Fcamoai-181717?logo=github)](https://github.com/sailomon/camoai)

**CamoAI is a local C++23 privacy proxy for AI prompts.** It masks PII and
redacts secrets before requests reach OpenAI, Anthropic, Codex, Claude Code,
Ollama or any compatible API, then restores reversible tokens in JSON and
Server-Sent Events (SSE) responses — in a single native application.

<p align="center">
  <img src="docs/assets/demo.svg" width="860" alt="CamoAI masks an email address, phone number, API key, IP address, payment card and IBAN before forwarding a prompt, then restores all six in the response">
</p>

## Why CamoAI

- **Low overhead at real prompt sizes.** With all 44 built-in detectors (NER models not loaded), the
  full HTTP proxy runs at **0.75 ms p50 on 1 KiB, 15.77 ms cold / 2.51 ms warm
  on 500 KiB, and 10.08 ms cold / 3.75 ms warm on 1 MiB** at closed-loop
  concurrency 1 (median of three runs on an Apple MacBook M3 Pro). At the same
  concurrency, pass-through runs at **0.80 ms, 1.78 ms and 3.12 ms** cold p50.
- **Correct round-trip, even in streams.** Every request gets fresh random
  tokens; repeated values share one token, and restoration works in JSON,
  fragmented SSE events and tool calls. `[REDACTED]` is permanent.
- **Local by design.** No cloud dependency and no prompts, responses or token
  maps written to disk. The token map lives in memory for one request.
- **Native deployment, no runtime stack.** C++23 built as a native executable;
  Docker, Python and Node.js are unnecessary at runtime. Release archives link
  RE2, Abseil, yyjson, zlib, zstd and libyaml statically, and ship the
  remaining non-system shared libraries in `lib/`; Homebrew builds link the
  Homebrew-provided shared libraries instead.
- **Built for real clients.** OpenAI Chat Completions, Responses/Codex
  WebSocket, Messages/Claude Code, Ollama and Claude Desktop; several providers
  concurrently, plus a layered corporate gateway with scoped credentials.

<p align="center">
  <img src="docs/assets/performance.svg" width="860" alt="Bar chart: CamoAI proxy latency on a 500 KiB prompt, cold and warm, p50 and p99">
</p>

### How it compares

On the same Apple MacBook M3 Pro and identical synthetic payloads (1 KiB, 50 KiB,
100 KiB, 500 KiB and 1 MiB at closed-loop concurrency 1, 4 and 8, plus
open-loop 1 and 2 QPS), CamoAI is compared with its own no-detection
pass-through mode and the local Python pass-through reference proxy used by the
repository's
[proxy comparison benchmark](docs/agent-benchmarks.md#compare-proxies-on-identical-hardware).
Cold runs use a unique payload per request; warm runs repeat an identical
payload so CamoAI's detection cache can hit. Values are medians of three
sequential runs; in closed-loop runs warm was consistently faster than cold for
CamoAI.

| System | Outbound leaks | Best p50 (cold / warm) | Max p99 (cold / warm) | Max sampled RSS |
|---|---:|---:|---:|---:|
| CamoAI (masks / redacts) | 0 / 5 | 0.75 / 0.53 ms | 32.00 / 18.70 ms | 60.2 MB |
| CamoAI pass-through (no scanning) | 5 / 5 | 0.77 / 0.55 ms | 15.41 / 16.22 ms | 31.5 MB |
| Python pass-through reference (no scanning) | 5 / 5 | 0.80 / 0.65 ms | 20.26 / 23.62 ms | 34.1 MB |

At the 500 KiB agent-prompt size, CamoAI pass-through is **1.78 ms p50 (cold) /
1.58 ms (warm)**, comparable to the Python reference at **2.22 / 1.72 ms**;
full CamoAI is **5.31 / 2.51 ms** (best over concurrency). At 1 MiB, CamoAI
pass-through is **3.12 / 3.02 ms** versus **3.38 / 3.17 ms** for Python, while
full CamoAI is **10.08 / 3.75 ms**.

Both pass-through modes are baselines without privacy detection, not
privacy-product competitors. Cache hits reduce CamoAI's detector and
single-stream latency. Aggregates here span all sizes; the
[per-size and 1–2 QPS breakdown](docs/agent-benchmarks.md#compare-proxies-on-identical-hardware)
shows that scanning cost grows with prompt size: at 1 MiB and 1–2 QPS CamoAI's
p50 is about 6.7–8.4 ms cold (9.0–9.4 ms warm) versus 4.7–6.0 ms for the Python
reference, with CamoAI pass-through at about 3.6–4.8 ms. These are the only
proxy comparison numbers currently measured in this repository.

See [offline scans, config validation, secret discovery and restoration](docs/offline.md), [memory and concurrency tests](docs/sanitizers.md) and the [documentation and configuration guides](docs/README.md).

## Quick start

One copy-paste block clones the repository, installs build dependencies,
builds a Release binary and starts CamoAI:

```sh
git clone https://github.com/sailomon/camoai.git && cd camoai
OPENAI_API_KEY=sk-... ./scripts/quickstart.sh
```

The script downloads the pinned CamoAI PII MiniLM model with SHA-256
verification into `build-assets/camoai` and starts with the local NER profile
(`CAMOAI_CONFIG=examples/camoai.ner.example.json`) unless you set
`CAMOAI_CONFIG` yourself. The first build compiles pinned RE2 and Abseil and
takes a few minutes; later runs start immediately. To use a local Ollama instance instead:

```sh
CAMOAI_PORT=8081 CAMOAI_UPSTREAM=http://127.0.0.1:11434/v1 CAMOAI_API_KEY= ./scripts/quickstart.sh
```

In another terminal, check the local server and send a request. Choose a model
available to your account:

```sh
curl -fsS http://127.0.0.1:8080/healthz

curl -fsSN http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{
    "model": "gpt-6-luna",
    "messages": [
      {"role": "user", "content": "Repeat my email address exactly: ala@example.org"}
    ],
    "stream": true
  }'
```

Omit `stream` or set it to `false` for a single JSON response. The provider
receives a temporary token instead of `ala@example.org`, and the client stream
contains the restored address. In an OpenAI SDK, set `base_url` or `baseURL` to
`http://127.0.0.1:8080/v1` and call `chat.completions.create`. If your SDK
requires a client key, use a placeholder such as `camoai-local`; CamoAI reads
the provider key from its own environment.

Prefer to install dependencies yourself? Follow [Build](#build) below, then run
`./build/camoai init` to detect installed clients (Claude Code, Codex CLI,
Cursor, Cline, Ollama), generate a ready configuration file and print the
client environment variables such as `ANTHROPIC_BASE_URL` and
`OPENAI_BASE_URL`. Start the proxy with `./build/camoai` afterwards.

## Install from packages

[GitHub Releases](https://github.com/sailomon/camoai/releases) publish `.deb`
packages for Debian/Ubuntu (`amd64`, `arm64`) and `.rpm` packages for
RPM-based distributions (`x86_64`, `aarch64`). Download the package matching
your architecture and install it locally:

```sh
sudo apt install ./camoai_0.1.0-1_amd64.deb
```

```sh
sudo dnf install ./camoai-0.1.0-1.x86_64.rpm
```

On systems without `dnf`, install the RPM with
`sudo rpm -Uvh ./camoai-0.1.0-1.x86_64.rpm`. Packages install
`/usr/bin/camoai`, documentation under `/usr/share/doc/camoai/`, and the
pinned CamoAI PII MiniLM model with its NER configuration under
`/usr/share/camoai/models/camoai/`. To enable it, start with
`CAMOAI_CONFIG=/usr/share/camoai/models/camoai/camoai.ner.json`. Runtime
shared-library dependencies are detected automatically when the packages are
built. Debian/Ubuntu packages suggest `tesseract-ocr`; on RPM-based
distributions install `tesseract` separately when `privacy.ocr` is enabled,
because it is otherwise optional.

To build both packages locally on Debian or Ubuntu, install `dpkg-dev` and
`rpm` in addition to the [build dependencies](#build), then run:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build --parallel
cpack --config build/CPackConfig.cmake -G DEB -B dist
cpack --config build/CPackConfig.cmake -G RPM -B dist
```

## Homebrew (macOS)

CamoAI is available from the `sailomon/camoai` Homebrew tap:

```sh
brew tap sailomon/camoai
brew install camoai
camoai doctor --json
```

The formula builds CamoAI from source with CMake, downloads the pinned
CamoAI PII MiniLM model resources with SHA-256 verification, and installs the
model and NER configuration under `$(brew --prefix)/share/camoai/models/camoai/`.
Start with `CAMOAI_CONFIG="$(brew --prefix)/share/camoai/models/camoai/camoai.ner.json"`
to enable it. The formula installs its runtime dependencies with Homebrew and
follows Homebrew's shared-library convention, so RE2, Abseil, yyjson and the
other dependencies are linked dynamically from Homebrew rather than statically
bundled. Xcode Command Line Tools are required, and there are no prebuilt
bottles yet. Update an existing installation with
`brew update && brew upgrade camoai`. New stable GitHub releases update the
formula automatically through [homebrew.yml](.github/workflows/homebrew.yml),
which validates it on a hosted macOS runner before committing.

## Prebuilt binaries

Tagged releases publish prebuilt archives on
[GitHub Releases](https://github.com/sailomon/camoai/releases) for Linux
x86_64/arm64 and macOS arm64/x86_64. Each binary archive contains `bin/camoai`,
the non-system runtime libraries it needs in `lib/`, `LICENSE`, `NOTICE` and
`RUNNING.md`; keep `bin/` and `lib/` together. Release archives link RE2,
Abseil and yyjson statically from pinned sources, and zlib, zstd and libyaml
statically from the build platform's static archives. libcurl
and ICU stay dynamically linked (and bundled in `lib/`) because static ICU is
large and ties Unicode data and ABI to the build, while static libcurl would
pull in TLS, CA-store and distribution-specific transport dependencies; Linux
archives also bundle OpenSSL. Releases include
`camoai-pii-minilm.tar.gz` (the pinned model and NER configuration),
`camoai-VERSION-source.tar.gz`, `install.sh` and a `SHA256SUMS` file.

### One-line installer

Install the latest release on Linux x86_64/arm64 or macOS arm64/x86_64:

```sh
curl -fsSL https://raw.githubusercontent.com/sailomon/camoai/main/install.sh | sh
```

The installer detects the platform and architecture, downloads the matching
archive and `camoai-pii-minilm.tar.gz`, verifies both against `SHA256SUMS` and
installs the bundle plus model assets into `$HOME/.local/lib/camoai` with a
`$HOME/.local/bin/camoai` launcher. The launcher selects the installed
`camoai.ner.json` automatically unless `CAMOAI_CONFIG` is already set. Override
the prefix with `CAMOAI_PREFIX=/some/prefix` or pin a release with
`CAMOAI_VERSION=0.1.0`; the installer also accepts `--prefix` and `--version`.
Add `$HOME/.local/bin` to `PATH` if it is not already there.

Linux archives are built on Ubuntu 24.04 and require glibc 2.39 or newer.
macOS archives are built on macOS 15 runners, require macOS 15 or newer and are
ad-hoc signed (not notarized). Windows is not supported.

To download an archive manually on Linux x86_64 (replace `0.1.0` with the
release you want and choose `linux-arm64`, `macos-arm64` or `macos-x86_64` as
needed):

```sh
version=0.1.0
base=https://github.com/sailomon/camoai/releases/latest/download
curl -fsSLO "$base/camoai-$version-linux-x86_64.tar.gz"
curl -fsSLO "$base/camoai-pii-minilm.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
grep "camoai-$version-linux-x86_64.tar.gz" SHA256SUMS | sha256sum -c -
grep "camoai-pii-minilm.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "camoai-$version-linux-x86_64.tar.gz"
mkdir -p camoai-model && tar -xzf camoai-pii-minilm.tar.gz -C camoai-model
CAMOAI_CONFIG=./camoai-model/camoai.ner.json \
  CAMOAI_API_KEY=sk-... "./camoai-$version-linux-x86_64/bin/camoai"
```

The executable works from the extracted directory together with the model
assets; `--help` lists the CLI commands. Optional OCR support uses the `tesseract`
executable from `PATH` when `privacy.ocr` is configured.

## Build

You need CMake 3.24+, GCC 14+ or Clang 19+ with a C++23 standard library
that provides `std::expected`, Boost 1.83+, libcurl 7.63+, zlib, zstd 1.4+,
libyaml and Git. CMake checks for `std::expected` during configuration.
CMake uses compatible system, vcpkg or Conan packages when found. During
initial configuration it fetches pinned versions of RE2, Abseil and yyjson when
they are not installed.

On macOS with Xcode Command Line Tools installed, run

```sh
brew install cmake boost zstd libyaml icu4c tesseract
```

On Debian or Ubuntu with CMake 3.24+ available, run

```sh
sudo apt install build-essential cmake git libboost-dev libboost-test-dev libssl-dev libcurl4-openssl-dev zlib1g-dev libzstd-dev libyaml-dev libicu-dev python3 python3-jsonschema tesseract-ocr tesseract-ocr-eng
```

`tesseract` is optional at runtime (only needed when `privacy.ocr` is
configured) and enables the real OCR media test during `ctest`.

With [vcpkg](https://github.com/microsoft/vcpkg), let manifest mode install all
dependencies declared in [vcpkg.json](vcpkg.json):

```sh
git clone https://github.com/microsoft/vcpkg.git
./vcpkg/bootstrap-vcpkg.sh
export VCPKG_ROOT="$PWD/vcpkg"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake"
```

With [Conan 2](https://conan.io), install the dependencies from
[conanfile.txt](conanfile.txt) and point CMake at the generated toolchain:

```sh
conan install . --output-folder=build/conan --build=missing
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=build/conan/conan_toolchain.cmake
```

Build the release executable from the project root.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Download the pinned PII model (SHA-256 verified) when you want local NER:

```sh
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai
python3 scripts/fetch_camoai_model.py --dest build-assets/camoai --check
CAMOAI_CONFIG=examples/camoai.ner.example.json ./build/camoai
```

The pinned model revision and per-file digests live in
`scripts/camoai_assets.json`; `--check` verifies an existing download without
network access. Run `./build/camoai init` to generate a client configuration.

Run the suite in parallel (four jobs by default) for a quick local check with
`scripts/quick_test.sh`.

Both ARM64 and x86_64 builds passed the Ubuntu 24.04 test suite with GCC 14,
CMake 3.28.3 and Boost 1.83, with and without [local NER](docs/privacy.md#local-named-entity-recognition).
The x86_64 tests ran in a Linux amd64 container under Rosetta on an ARM64 Colima VM.
Linux uses OpenSSL for HMAC. macOS uses CommonCrypto.

CamoAI targets macOS and Linux. Windows is not currently planned; support will be
considered if there is interest.

### Continuous integration

GitHub Actions runs [ci.yml](.github/workflows/ci.yml) on pushes to `main`,
pull requests and manual `workflow_dispatch` runs. It builds and tests on Linux
x86_64 and arm64 with GCC 14 and Clang 19 in Release and Debug, runs the
`doctor` and benchmark smoke checks, and lints workflows, shell scripts,
Markdown links and Python scripts. [coverage.yml](.github/workflows/coverage.yml)
publishes a Linux Clang line-coverage artifact and summary; the `Coverage > 90%`
badge is green only when line coverage is above 90%, and red otherwise.
[sanitizers.yml](.github/workflows/sanitizers.yml) runs the `asan`, `ubsan` and
`tsan` CMake presets as separate Linux jobs with GCC 14.
[fuzz.yml](.github/workflows/fuzz.yml) runs short libFuzzer smoke sessions for
the masking and stream harnesses on pushes to `main` and pull requests.
[release.yml](.github/workflows/release.yml)
builds the Linux and macOS release archives on `v*` tags or a manual
`workflow_dispatch` run and publishes them with checksums, sources, the
installer and release notes on GitHub Releases. Prerelease tags such as
`v0.1.0-rc.1` are marked as prereleases and do not update Homebrew.
[container.yml](.github/workflows/container.yml) builds and publishes the
multi-platform image to GHCR for `v*` tags and manual dispatches.
[packages.yml](.github/workflows/packages.yml) builds `.deb` and `.rpm` packages
for x86_64 and arm64, uploads them as workflow artifacts and attaches them to
GitHub Releases for `v*` tags.

## Docker

Build a minimal runtime image without installing a compiler on the host:

```sh
docker build -t camoai:local .
docker run --rm -p 127.0.0.1:8080:8080 -e OPENAI_API_KEY=sk-... camoai:local
```

The container binds `CAMOAI_HOST=0.0.0.0` internally for port publishing but
still accepts only `localhost` and `127.0.0.1` in `Host` and `Origin` headers,
so keep the published port on loopback. Mount a configuration file, pass
provider keys, run CLI checks and use the optional [compose.yaml](compose.yaml)
example as described in [Docker image](docs/docker.md).

## Configuration

Restart CamoAI after changing environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `CAMOAI_CONFIG` | Unset (installer launcher sets the installed NER profile) | Path to a JSON file with proxy settings. Unset defaults to all built-in detectors. |
| `CAMOAI_HOST` | `127.0.0.1` | IPv4 listen address. Set to `0.0.0.0` inside a container or when a reverse proxy connects from another network. Host header validation still accepts only `localhost` and `127.0.0.1`. |
| `CAMOAI_PORT` | `8080` | Listen on this port. Set to `0` to select an available port. |
| `CAMOAI_UPSTREAM` | `https://api.openai.com/v1` | Provider base URL. CamoAI appends `/chat/completions`. Use HTTPS or local HTTP on `127.0.0.1`. |
| `CAMOAI_API_KEY` | `OPENAI_API_KEY` for the default OpenAI URL, otherwise empty | Provider bearer token. An empty value disables the authorization header. |

For a local Ollama instance, start the proxy with

```sh
CAMOAI_PORT=8081 CAMOAI_UPSTREAM=http://127.0.0.1:11434/v1 CAMOAI_API_KEY= ./build/camoai
```

Point your client at `http://127.0.0.1:8081/v1` and select a model installed in Ollama.

See the [configuration guides](docs/README.md) for examples and defaults.

- [Server limits, detection cache and parallelism](docs/server.md)
- [Codex CLI and Claude Code setup and tool calls](docs/coding-agents.md)
- [Multiple providers, Claude Desktop and corporate gateways](docs/providers.md)
- [Custom masking rules, stable pseudonyms and local NER](docs/privacy.md)
- [Metrics, logs, audit events, live SSE, stats and version](docs/operations.md)

## Many providers at once

A single CamoAI process serves several providers and clients concurrently.
Routing follows the request path: Codex (`/v1/responses`) uses the `responses`
provider, Claude Code (`/v1/messages`) uses `messages`, and Chat Completions
uses `default_provider`. Configure named providers in one configuration file,
start the proxy once, and point each client at the same local port:

```sh
CAMOAI_CONFIG=./examples/camoai.providers.example.json ./build/camoai
```

`server.max_concurrent_requests` (default 6) is shared across all providers and
clients. Raise it and `server.workers` when running several agents in parallel.
See [providers](docs/providers.md) and [coding agents](docs/coding-agents.md).

## Layered deployment

A developer CamoAI instance can forward through a shared corporate CamoAI
instance before reaching the provider. Each layer masks its own recognized
values with its own random tokens. On the way back, restoration happens in
reverse order, so the corporate layer never receives the original values that
the developer layer already tokenized and cannot classify or audit them.
`[REDACTED]` is permanent and is not restored.

The corporate instance validates local installation tokens under
`gateway.credentials` and forwards only its own provider key. A credential
names its active token environment variable with `api_key_env`, accepts an old
token during rotation through `previous_api_key_env`, may restrict access to
configured project or application scopes, and can set `requests_per_minute`
and `max_concurrent_requests` for that installation. Clients present the token
in exactly one of `Authorization: Bearer`, `x-api-key` or `x-goog-api-key`;
missing, duplicate or conflicting credentials return 401, denied scopes 403,
rate limits 429 and saturated concurrency 503. Audit events include a keyed
fingerprint of the credential name as `gateway_credential`, never the plaintext
name or token; fingerprints are keyed by the configured or auto-generated
pseudonym key, or by an ephemeral per-process key when `pseudonyms.enabled=false`.

To rotate without a restart, start the corporate process with both token
variables, switch and reload the credential names via SIGHUP, update
installations, then remove the previous variable on the next reload. Revoke by
removing the credential and reloading; existing connections finish on their
old snapshot. An absent or empty `gateway.credentials` leaves inference
unauthenticated. Startup also rejects credentials that match the management
key.

The listener is plain HTTP on IPv4 loopback by default. Set `CAMOAI_HOST` to
another IPv4 address only when a trusted local reverse proxy or container port
mapping fronts it; a remote corporate instance still needs a TLS-terminating
reverse proxy in front of it, and the developer instance points its provider
`base_url` at that HTTPS gateway. See
[gateway credentials](docs/providers.md#gateway-credentials) and
[`camoai.gateway.example.json`](examples/camoai.gateway.example.json).

## Compatibility

| Provider or client | Support |
|---|---|
| [OpenAI](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | Text Chat Completions with JSON or SSE responses. |
| [Ollama](https://docs.ollama.com/api/openai-compatibility) and compatible servers | Text Chat Completions. Streaming requires a final `[DONE]` event. |
| [Claude models](https://platform.claude.com/docs/en/cli-sdks-libraries/libraries/openai-sdk) | Anthropic documents an OpenAI compatibility layer. Set `CAMOAI_UPSTREAM=https://api.anthropic.com/v1`, set `CAMOAI_API_KEY` to your Claude developer key, and select a Claude model. This configuration has only been checked against the documentation. |
| [Codex](https://developers.openai.com/codex/config-reference) | HTTP and local WebSocket Responses at `/v1/responses`. |
| [Claude Code](https://code.claude.com/docs/en/llm-gateway-protocol) | Messages route at `/v1/messages`. |
| [Claude Desktop on 3P](https://claude.com/docs/third-party/claude-desktop/gateway) | Gateway mode with discovery or explicit models. Desktop verification pending. |

Chat Completions requests must include a `model` and a nonempty `messages` array. Text messages accept a string or an array of text blocks. Supported roles include
`system`, `developer`, `user`, `assistant` and `tool`. See [coding agents](docs/coding-agents.md)
for Gemini CLI, Cline, Aider and OpenCode.

Optional Chat Completions fields include `stream`, `stream_options`, `stop`, `n`, `seed`,
`temperature`, `top_p`, `max_tokens`, `max_completion_tokens`,
`frequency_penalty`, `presence_penalty`, `tools`, `tool_choice`, `parallel_tool_calls`
and `response_format`. CamoAI rejects unknown top-level fields with HTTP 400.
Multimodal media parts and attachments are inspected by default
(`privacy.media: "inspect"`): textual metadata and payloads such as data URLs
and text attachments are physically redacted; PDF streams and ZIP/Office entries
are scanned for sensitive or unreadable content; safe media passes through, and
media with sensitive or unreadable binary content is removed. `privacy.media`
also supports `reject` (HTTP 400) and `strip`.
Optional local OCR for raster images is configured with `privacy.ocr.command`
(an argument array containing `{input}`), `privacy.ocr.timeout_ms` and
`privacy.ocr.max_output_bytes` (default 1 MiB); see
[configuration](docs/configuration.md).

With OpenCV 4.x and `--visual-pii`, the [local OCR worker](docs/media-ocr.md#optional-face-and-identity-document-masking)
masks detected faces and covers the entire image or PDF page when it detects
an identity card or passport.

## Architecture

Source code is grouped under `src/`: `app/` (startup, configuration and server),
`http/` (routing and transports), `api/` (protocol adapters and streaming),
`detection/` (discovery, cache, observation and work sharing), `ops/`
(management, dashboard and diagnostics), `core/` (shared primitives), plus
`masking/` and `ner/` for the masking and NER engines.

```mermaid
flowchart LR
    Client["Client"] -->|"Text request"| Proxy["CamoAI"]
    Proxy -->|"JSON with temporary tokens"| Provider["Provider API"]
    Provider -->|"JSON or SSE events"| Proxy
    Proxy -->|"Restored text"| Client
```

- [main.cpp](src/app/main.cpp) initializes the process and reports startup errors.
- [config.cpp](src/app/config.cpp) orchestrates cross-section validation, runtime
  initialization and the routing table. [config_parse.cpp](src/app/config_parse.cpp)
  owns duplicate-key JSON loading, typed server/management/privacy settings,
  provider URL parsing and aggregated validation issues. Restart-only settings
  are classified for atomic reload diagnostics. [schema/config.schema.json](schema/config.schema.json)
  publishes the versioned configuration schema; `config_schema` checks examples,
  generated [configuration documentation](docs/configuration.md) and runtime parity.
- [errors.hpp](src/core/errors.hpp) is the single catalog of stable error codes,
  HTTP statuses, safe messages and blocked flags shared by HTTP, WebSocket,
  audit, logs and Prometheus counters.
- [server.cpp](src/app/server.cpp) owns listener admission, worker lifecycle, reload
  snapshots and shutdown. [handler.cpp](src/http/handler.cpp) handles request parsing,
  routing, concurrency slots and WebSocket turns. [client.hpp](src/http/client.hpp)
  owns connections and replies; [transport.cpp](src/http/transport.cpp) owns libcurl
  forwarding. [async_transport.cpp](src/http/async_transport.cpp) hands long-lived SSE
  streams to a dedicated Asio coroutine and curl multi pool, freeing HTTP workers
  while retaining request-slot and cancellation accounting. [routing.cpp](src/http/routing.cpp) provides typed scope
  parsing, local Host/media authorization and model-query validation;
  [routes.cpp](src/http/routes.cpp) owns management, discovery and stream routes.
  Eight worker threads handle concurrent connections by default and forward SSE
  events as they arrive. Request preparation returns
  `std::expected<PreparedRequest, RequestError>` so the handler can report a
  catalogued error or forward the masked payload.
- [responses_socket.cpp](src/api/responses_socket.cpp) handles Codex WebSocket
  sessions and relays turns through the Responses HTTP endpoint.
- [compression.cpp](src/api/compression.cpp) bounds decompression of incoming JSON.
- [management.cpp](src/ops/management.cpp) keeps bounded request logs and audit
  events in memory. A dedicated pool serves live management streams.
- [masking.cpp](src/masking/masking.cpp) uses RE2 to detect common ASCII email addresses,
  selected OpenAI, AWS, GitHub, GitLab, Azure, Google, Stripe and Slack credentials,
  connection strings, JWTs and PEM private
  key blocks. Each request gets a random prefix. Repeated values within a request
  share a token.
- [adapters.hpp](src/api/adapters.hpp) and [adapters.cpp](src/api/adapters.cpp) dispatch
  each API through an explicit Chat Completions, Responses, Messages, Gemini or
  MCP adapter, sharing request validation, encoded inspection, response
  restoration and offline scan behavior across HTTP, WebSocket, MCP and CLI paths.
- [streaming.hpp](src/api/streaming.hpp) separates SSE framing from per-API
  decoders and owns a shared RAII byte budget for buffered tool names and
  arguments. Fragment restoration keeps partial tokens per choice, field,
  output index and item; errors reset framing and release pending budget.
- [protocol.cpp](src/api/protocol.cpp) validates requests, masks message content and
  stop sequences, and restores response text in `content` and `refusal`. The SSE
  decoder tracks partial tokens separately for each choice and field.
- [detection_cache.cpp](src/detection/detection_cache.cpp) implements the shared LRU cache
  and coordinates concurrent lookups. [work_sharing.cpp](src/detection/work_sharing.cpp)
  coordinates HTTP acceptance and parallel detection.
- [tests/](tests/) contains core tests, an HTTP integration test with a local
  mock provider, and a request processing benchmark.

## Privacy limits

CamoAI keeps the token map in memory for the duration of a request. It does
not write prompts, responses, or token maps to disk. Restoration requires the
model to reproduce each token exactly.

Detection depends on enabled patterns and optional NER predictions. Names, Polish national
identification numbers (PESEL), and passwords without a recognizable format
may reach the provider. Raster media without a configured OCR command is not
pixel-scanned for rendered text; textual metadata and embedded text are still
inspected. Without `gateway.credentials`, inference routes are
unauthenticated, so other local processes can use the configured provider
credentials. A shared corporate instance should define named gateway
credentials and keep its management key distinct.

## Tests and performance

```sh
ctest --test-dir build --output-on-failure
scripts/quick_test.sh
./build/camo_bench
```

The C++ tests use Boost.Test and require its unit_test_framework library.
The integration suite starts the real proxy and a Boost.Beast mock provider
on ephemeral loopback ports. It checks what the mock provider receives, verifies
JSON and SSE restoration, and checks isolation between concurrent requests.
All test traffic stays on the local machine.

### Line coverage on macOS

Use Apple Clang and LLVM continuous profiling so child processes terminated
by the integration tests also contribute counters. Run from the project root.

```sh
cmake -S . -B build-cov -DCMAKE_BUILD_TYPE=Release -DCAMOAI_COVERAGE=ON
cmake --build build-cov --parallel
profiles=$(mktemp -d "$PWD/build-cov/run.XXXXXX")
LLVM_PROFILE_FILE="$profiles/%p%c.profraw" ctest --test-dir build-cov --output-on-failure
xcrun llvm-profdata merge -sparse "$profiles"/*.profraw -o "$profiles/coverage.profdata"
xcrun llvm-cov report build-cov/camoai -instr-profile="$profiles/coverage.profdata" "$PWD/src"
```

The target is above 90% line coverage across production sources. The report
uses the application binary's coverage map with counters from both test suites.

See the [detector performance profile](docs/performance.md) and the chart above.
The benchmark compares repeated identical prompts with and without a warm
cache. Regex mode reports p50, p95 and p99 over 2,000 iterations per size.
For an ONNX build, run `./build/camo_bench examples/camoai.ner.example.json` for the
median of five 2 KiB runs after warm-up with the configured model. Both modes
measure JSON parsing, validation, masking and serialization on one worker.
They exclude network latency, model startup and upstream generation time.
Actual savings depend on how much text repeats exactly.

## License

CamoAI is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE)
for third-party component and optional model attributions, and
[SECURITY.md](SECURITY.md) for private vulnerability reporting. Unless stated
otherwise, contributions are accepted under Apache-2.0; no CLA or DCO is
required. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow
