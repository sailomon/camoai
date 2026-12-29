# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.24)

if(NOT DEFINED DOCKERFILE OR DOCKERFILE STREQUAL "")
    message(FATAL_ERROR "DOCKERFILE is required")
endif()
if(NOT EXISTS "${DOCKERFILE}")
    message(FATAL_ERROR "Missing Dockerfile: ${DOCKERFILE}")
endif()

file(READ "${DOCKERFILE}" dockerfile)
string(REPLACE "\r\n" "\n" dockerfile "${dockerfile}")

if(NOT dockerfile MATCHES "(^|\n)[ \t]*ARG[ \t]+UBUNTU_SNAPSHOT=([0-9A-Za-z]+)")
    message(FATAL_ERROR "Dockerfile must declare ARG UBUNTU_SNAPSHOT=<timestamp>")
endif()
set(snapshot "${CMAKE_MATCH_2}")
if(NOT snapshot MATCHES "^[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z$")
    message(FATAL_ERROR
        "UBUNTU_SNAPSHOT must be a snapshot.ubuntu.com UTC timestamp "
        "(YYYYMMDDTHHMMSSZ), got: ${snapshot}")
endif()

# Literal rewritten source line used to point APT at the immutable snapshot.
set(snapshot_pin [=[s#http://(archive|security)\.ubuntu\.com/ubuntu/?#https://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/#g]=])

# Simulate the source rewrite on representative Ubuntu archive sources and
# verify that the timestamped snapshot is the only remaining source location.
set(sample_sources
    "URIs: http://archive.ubuntu.com/ubuntu/\nURIs: http://security.ubuntu.com/ubuntu/")
string(REGEX REPLACE
    "http://(archive|security)\\.ubuntu\\.com/ubuntu/?"
    "https://snapshot.ubuntu.com/ubuntu/${snapshot}/"
    simulated_sources "${sample_sources}")
if(simulated_sources MATCHES "(archive|security)\\.ubuntu\\.com" OR
        NOT simulated_sources MATCHES "https://snapshot\\.ubuntu\\.com/ubuntu/${snapshot}/")
    message(FATAL_ERROR
        "APT source rewrite does not eliminate rolling archive URLs in favor of snapshot ${snapshot}")
endif()

string(REGEX REPLACE "\\\\\n[ \t]*" " " logical "${dockerfile}")
string(REPLACE "\n" ";" instructions "${logical}")

set(from_count 0)
set(apt_count 0)
set(stage_pinned FALSE)
set(stage_has_snapshot_arg FALSE)
set(dollar "$")

foreach(instruction IN LISTS instructions)
    string(STRIP "${instruction}" instruction)
    if(instruction STREQUAL "" OR instruction MATCHES "^#")
        continue()
    endif()

    if(instruction MATCHES "^FROM[ \t]+(.+)$")
        set(from_spec "${CMAKE_MATCH_1}")
        if(NOT from_spec MATCHES "^([^ \t]+)([ \t]+AS[ \t]+[A-Za-z0-9_.-]+)?$")
            message(FATAL_ERROR "Malformed FROM instruction: ${instruction}")
        endif()
        set(base_image "${CMAKE_MATCH_1}")
        if(NOT base_image MATCHES "@sha256:([0-9a-f]+)$")
            message(FATAL_ERROR "FROM image must be pinned by sha256 digest: ${base_image}")
        endif()
        set(base_digest "${CMAKE_MATCH_1}")
        string(LENGTH "${base_digest}" base_digest_length)
        if(NOT base_digest_length EQUAL 64)
            message(FATAL_ERROR "FROM digest must contain 64 hex characters: ${base_image}")
        endif()
        math(EXPR from_count "${from_count} + 1")
        set(stage_pinned FALSE)
        set(stage_has_snapshot_arg FALSE)
        continue()
    endif()

    if(instruction MATCHES "^ARG[ \t]+UBUNTU_SNAPSHOT([ \t]|=|$)")
        set(stage_has_snapshot_arg TRUE)
    endif()

    string(FIND "${instruction}" "${snapshot_pin}" pin_position)
    if(pin_position GREATER_EQUAL 0)
        if(NOT instruction MATCHES "(^|[ \t;])sed([ \t]|$)")
            message(FATAL_ERROR
                "Snapshot substitution must be executed by sed: ${instruction}")
        endif()
        set(stage_pinned TRUE)
    endif()

    set(template_url "https://snapshot.ubuntu.com/ubuntu/${dollar}{UBUNTU_SNAPSHOT}/")
    string(REGEX MATCHALL
        "https?://[^ \t\"'#;]*ubuntu\\.com[^ \t\"'#;]*"
        ubuntu_urls "${instruction}")
    foreach(ubuntu_url IN LISTS ubuntu_urls)
        if(ubuntu_url MATCHES "^https://snapshot\\.ubuntu\\.com/ubuntu/${snapshot}/")
            continue()
        endif()
        if(pin_position GREATER_EQUAL 0 AND ubuntu_url STREQUAL template_url)
            continue()
        endif()
        message(FATAL_ERROR
            "Ubuntu URL must use pinned snapshot ${snapshot}: ${ubuntu_url}")
    endforeach()

    if(instruction MATCHES "URIs:[ \t]*https?://(archive|security)\\.ubuntu\\.com")
        message(FATAL_ERROR
            "APT sources must not point at the rolling Ubuntu archive: ${instruction}")
    endif()

    if(instruction MATCHES "(^|[ \t;])(apt-get|apt)[ \t]")
        if(NOT stage_pinned)
            message(FATAL_ERROR
                "apt is used before configuring the pinned Ubuntu snapshot: "
                "${instruction}")
        endif()
        if(NOT stage_has_snapshot_arg)
            message(FATAL_ERROR
                "Stage running apt must redeclare ARG UBUNTU_SNAPSHOT: ${instruction}")
        endif()
        if(NOT instruction MATCHES "Acquire::https::CAInfo=/tmp/bootstrap-ca\\.crt")
            message(FATAL_ERROR
                "apt against the HTTPS snapshot must use the bootstrap CA: "
                "${instruction}")
        endif()
        string(FIND "${instruction}" "apt" apt_position)
        if(pin_position GREATER_EQUAL 0 AND apt_position LESS pin_position)
            message(FATAL_ERROR
                "apt must run after reconfiguring APT to the pinned snapshot: "
                "${instruction}")
        endif()
        math(EXPR apt_count "${apt_count} + 1")
    endif()

    if(instruction MATCHES "^ADD[ \t]+--checksum=sha256:([0-9a-f]+)[ \t]+([^ \t]+)")
        set(add_checksum "${CMAKE_MATCH_1}")
        set(add_url "${CMAKE_MATCH_2}")
        string(LENGTH "${add_checksum}" add_checksum_length)
        if(NOT add_checksum_length EQUAL 64)
            message(FATAL_ERROR "Remote ADD checksum must contain 64 hex characters: ${add_url}")
        endif()
        if(NOT add_url MATCHES "^https://snapshot\\.ubuntu\\.com/ubuntu/([0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z)/")
            message(FATAL_ERROR
                "Remote ADD must use an immutable snapshot.ubuntu.com timestamp URL: "
                "${add_url}")
        endif()
        if(NOT CMAKE_MATCH_1 STREQUAL snapshot)
            message(FATAL_ERROR
                "Remote ADD snapshot ${CMAKE_MATCH_1} does not match UBUNTU_SNAPSHOT ${snapshot}")
        endif()
    elseif(instruction MATCHES "^ADD[ \t]+https?://")
        message(FATAL_ERROR "Remote ADD must be checksum-pinned: ${instruction}")
    endif()
endforeach()

if(from_count LESS 2)
    message(FATAL_ERROR "Dockerfile must contain at least two digest-pinned FROM stages")
endif()
if(apt_count EQUAL 0)
    message(FATAL_ERROR "Dockerfile defines no APT installation to verify")
endif()