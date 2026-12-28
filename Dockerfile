# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

# Ubuntu 24.04 archive snapshot timestamp; bump explicitly for dependency updates.
ARG UBUNTU_SNAPSHOT=20261221T000000Z

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS builder

ARG DEBIAN_FRONTEND=noninteractive
ARG UBUNTU_SNAPSHOT

# The Ubuntu base image has no CA certificates; bootstrap TLS trust from an
# immutable snapshot package verified by checksum before using the HTTPS APT snapshot.
ADD --checksum=sha256:6feae1120bdccd6ed2c8895b965f83868e6d9bbe02ea95a37c1546ac86608364 \
    https://snapshot.ubuntu.com/ubuntu/20261221T000000Z/pool/main/c/ca-certificates/ca-certificates_20261130ubuntu0.24.04.1_all.deb \
    /tmp/bootstrap-ca.deb

RUN set -eu; \
    dpkg-deb -x /tmp/bootstrap-ca.deb /tmp/bootstrap-ca; \
    cat /tmp/bootstrap-ca/usr/share/ca-certificates/mozilla/*.crt > /tmp/bootstrap-ca.crt; \
    sed -i -E "s#http://(archive|security)\.ubuntu\.com/ubuntu/?#https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/#g" /etc/apt/sources.list.d/ubuntu.sources; \
    ! grep -E 'archive\.ubuntu\.com|security\.ubuntu\.com' /etc/apt/sources.list.d/ubuntu.sources; \
    apt-get -o Acquire::https::CAInfo=/tmp/bootstrap-ca.crt update; \
    apt-get -o Acquire::https::CAInfo=/tmp/bootstrap-ca.crt install -y --no-install-recommends \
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
        zlib1g-dev; \
    rm -rf /tmp/bootstrap-ca.deb /tmp/bootstrap-ca /tmp/bootstrap-ca.crt /var/lib/apt/lists/*

WORKDIR /src

COPY CMakeLists.txt LICENSE NOTICE README.md ./
COPY cmake ./cmake
COPY packaging ./packaging
COPY src ./src

RUN cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF \
        -DCMAKE_C_COMPILER=gcc-14 \
        -DCMAKE_CXX_COMPILER=g++-14 \
    && cmake --build build --parallel "$(nproc)" --target camoai \
    && cmake --install build --prefix /opt/camoai \
    && strip /opt/camoai/bin/camoai

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS runtime

ARG DEBIAN_FRONTEND=noninteractive
ARG UBUNTU_SNAPSHOT

ADD --checksum=sha256:6feae1120bdccd6ed2c8895b965f83868e6d9bbe02ea95a37c1546ac86608364 \
    https://snapshot.ubuntu.com/ubuntu/20261221T000000Z/pool/main/c/ca-certificates/ca-certificates_20261130ubuntu0.24.04.1_all.deb \
    /tmp/bootstrap-ca.deb

RUN set -eu; \
    dpkg-deb -x /tmp/bootstrap-ca.deb /tmp/bootstrap-ca; \
    cat /tmp/bootstrap-ca/usr/share/ca-certificates/mozilla/*.crt > /tmp/bootstrap-ca.crt; \
    sed -i -E "s#http://(archive|security)\.ubuntu\.com/ubuntu/?#https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/#g" /etc/apt/sources.list.d/ubuntu.sources; \
    ! grep -E 'archive\.ubuntu\.com|security\.ubuntu\.com' /etc/apt/sources.list.d/ubuntu.sources; \
    apt-get -o Acquire::https::CAInfo=/tmp/bootstrap-ca.crt update; \
    apt-get -o Acquire::https::CAInfo=/tmp/bootstrap-ca.crt install -y --no-install-recommends \
        ca-certificates \
        curl \
        libcurl4t64 \
        libicu74 \
        libssl3t64 \
        libyaml-0-2 \
        libzstd1 \
        zlib1g; \
    rm -rf /tmp/bootstrap-ca.deb /tmp/bootstrap-ca /tmp/bootstrap-ca.crt /var/lib/apt/lists/*; \
    groupadd --gid 10001 camoai; \
    useradd --uid 10001 --gid camoai --no-create-home --no-log-init \
        --home-dir /nonexistent --shell /usr/sbin/nologin camoai; \
    install -d -o camoai -g camoai -m 0750 /etc/camoai /var/lib/camoai /var/log/camoai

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
