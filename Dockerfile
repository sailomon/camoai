# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

FROM ubuntu:24.04 AS builder

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        g++-14 \
        git \
        libboost-dev \
        libcurl4-openssl-dev \
        libicu-dev \
        libssl-dev \
        libyaml-dev \
        libzstd-dev \
        make \
        nlohmann-json3-dev \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY CMakeLists.txt ./
COPY src ./src

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF \
        -DCMAKE_CXX_COMPILER=g++-14 \
    && cmake --build build --parallel "$(nproc)" --target camoai \
    && cmake --install build --prefix /opt/camoai \
    && strip /opt/camoai/bin/camoai

FROM ubuntu:24.04 AS runtime

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libcurl4t64 \
        libicu74 \
        libssl3t64 \
        libyaml-0-2 \
        libzstd1 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 camoai \
    && useradd --uid 10001 --gid camoai --no-create-home --no-log-init \
        --home-dir /nonexistent --shell /usr/sbin/nologin camoai \
    && install -d -o camoai -g camoai -m 0750 /etc/camoai /var/log/camoai

COPY --from=builder /opt/camoai/bin/camoai /usr/local/bin/camoai
COPY LICENSE NOTICE /usr/share/doc/camoai/

LABEL org.opencontainers.image.title="CamoAI" \
      org.opencontainers.image.description="Local privacy proxy for AI prompts" \
      org.opencontainers.image.source="https://github.com/sailomon/camoai" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV CAMOAI_HOST=0.0.0.0
EXPOSE 8080

USER camoai

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${CAMOAI_PORT:-8080}/healthz" > /dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/camoai"]
STOPSIGNAL SIGTERM
