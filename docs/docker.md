# Docker image

[Documentation](README.md) · [Server](server.md) · [Providers](providers.md) · [Operations](operations.md) · [Privacy](privacy.md)

The repository includes a multi-stage [Dockerfile](../Dockerfile) that builds
CamoAI on Ubuntu 24.04 and copies only the stripped `camoai` executable into a
minimal Ubuntu 24.04 runtime. The runtime contains the shared libraries reported
by `ldd`, CA certificates for HTTPS upstreams and `curl` for the container
health check. Built-in detectors, masking rules and defaults are compiled into
the binary; no external model, schema or configuration file is required for the
default policy. Optional OCR (`tesseract`) and local ONNX NER runtime/models are
not installed; see [privacy policy](privacy.md#local-named-entity-recognition)
if you need them and extend the runtime stage or mount them read-only.

The image runs as the unprivileged `camoai` user (UID/GID `10001`) and provides
writable configuration, state and log directories at `/etc/camoai`,
`/var/lib/camoai` and `/var/log/camoai` (mode `0750`, owned by `camoai`).
`/var/lib/camoai` stores the auto-generated stable pseudonym key, so mount a
volume there when running with a read-only root filesystem or recreating
containers to keep placeholders stable across restarts.

## Build locally

```sh
docker build -t camoai:local .
```

The builder installs the compiler, CMake and development headers, then fetches
the pinned RE2 and Abseil sources if system packages are unavailable.
`.dockerignore` keeps local build directories, VCS metadata, tests, docs and
local secrets out of the build context.

Both stages use the manifest-digest-pinned `ubuntu:24.04` image and install APT
packages from a fixed `snapshot.ubuntu.com` timestamp (`ARG UBUNTU_SNAPSHOT`,
default `20261221T000000Z`). Update the digest with
`docker buildx imagetools inspect ubuntu:24.04`, bump `UBUNTU_SNAPSHOT` to an
available snapshot timestamp, and refresh the checksum-pinned CA bootstrap
`ADD` when needed. The `dockerfile_policy` test rejects digest-less `FROM`
instructions and APT usage before snapshot pinning.

## Run

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e OPENAI_API_KEY=sk-... \
  camoai:local
```

The image sets `CAMOAI_HOST=0.0.0.0` so Docker port publishing can reach the
process. Publish the port on `127.0.0.1` as above and connect clients to
`http://127.0.0.1:8080/v1` (or `http://localhost:8080/v1`). CamoAI validates
the `Host` and `Origin` headers against `localhost` and `127.0.0.1` only; do
not expose the plain-HTTP listener to untrusted networks.

Check startup and the health endpoint:

```sh
curl -fsS http://127.0.0.1:8080/healthz
docker inspect --format '{{.State.Health.Status}}' <container>
```

The `HEALTHCHECK` calls `curl` against
`http://127.0.0.1:${CAMOAI_PORT:-8080}/healthz` every 30 seconds. `EXPOSE 8080`
documents the default port. If you change `CAMOAI_PORT`, publish the same port
number on the host (for example `-p 127.0.0.1:9090:9090 -e CAMOAI_PORT=9090`),
because `Host` validation checks the configured port.

The entrypoint is the `camoai` binary, so subcommands can be run directly:

```sh
docker run --rm camoai:local --help
docker run --rm camoai:local doctor --json
docker run --rm -v "$PWD/my-camoai.json:/etc/camoai/config.json:ro" \
  camoai:local config validate --config /etc/camoai/config.json --strict
```

## Configuration

| Environment variable | Image default | Purpose |
|---|---|---|
| `CAMOAI_HOST` | `0.0.0.0` | IPv4 listen address. Set by the image for container port publishing. |
| `CAMOAI_PORT` | `8080` | HTTP listen port inside the container. |
| `CAMOAI_CONFIG` | Unset | Path to a mounted JSON policy or provider configuration. |
| `CAMOAI_UPSTREAM` | `https://api.openai.com/v1` | Default provider base URL. |
| `CAMOAI_API_KEY` | Unset | Provider API key; falls back to `OPENAI_API_KEY` for the default OpenAI URL. |

Mount a configuration file read-only and point `CAMOAI_CONFIG` at it:

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e CAMOAI_CONFIG=/etc/camoai/config.json \
  -e CAMOAI_API_KEY=sk-... \
  -v "$PWD/my-camoai.json:/etc/camoai/config.json:ro" \
  camoai:local
```

The mounted file must be readable by UID `10001`. If you configure
`management.log_file`, point it inside a writable directory such as
`/var/log/camoai/access.jsonl`. For a host bind mount, make the directory
writable by the container user (for example, `chown 10001:10001 ./logs`).
See [operations](operations.md#local-dashboard-and-json-logs) for log limits and
permissions.

Pass provider keys through environment variables or a secret manager, not
through the image or a committed configuration file. Restart the container
after changing environment variables.

The first startup creates `/var/lib/camoai/pseudonym.key` with mode `0600` so
stable pseudonyms survive restarts. Persist that directory with a named volume
or bind mount, or pin the key with `pseudonyms.key_file` or
`pseudonyms.key_env` in the configuration. With `--read-only`, mount a writable
volume at `/var/lib/camoai` unless the key is supplied through `key_env`.

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e OPENAI_API_KEY=sk-... \
  -v camoai-state:/var/lib/camoai \
  --read-only \
  --tmpfs /tmp \
  camoai:local
```

## Docker Compose

[`compose.yaml`](../compose.yaml) is an optional local example. It builds the
image, publishes the port on loopback, runs with a read-only root filesystem
and drops all Linux capabilities.

```sh
OPENAI_API_KEY=sk-... docker compose up --build
```

Compose forwards `OPENAI_API_KEY`, `CAMOAI_API_KEY` and `CAMOAI_UPSTREAM` from
the host environment when set; `CAMOAI_API_KEY` takes precedence when both
provider keys are set. The example persists `/var/lib/camoai` in the
`camoai-state` volume so the generated pseudonym key survives container
recreation. For a mounted policy file and writable logs, uncomment the
corresponding `volumes` and `CAMOAI_CONFIG` entries in `compose.yaml`. Use
`docker compose config` to check the rendered configuration.

## Published image

The [container workflow](../.github/workflows/container.yml) builds native
`linux/amd64` and `linux/arm64` images for tags matching `v*` (and manual
dispatches), then pushes a multi-platform manifest to
`ghcr.io/sailomon/camoai`. Stable version tags (for example `v0.1.0`) produce
`0.1.0`, `0.1`, `0` and `latest`; prerelease tags produce only the prerelease
version tag. Every run also pushes a short `sha-<commit>` tag. Pull the
released image with:

```sh
docker pull ghcr.io/sailomon/camoai:latest
```
