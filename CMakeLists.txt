# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.24)

# Local Homebrew libraries can target a newer macOS major release than the SDK.
# Keep explicit deployment targets and cross-compilation settings intact.
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin" AND NOT CMAKE_SYSTEM_NAME
   AND NOT CMAKE_TOOLCHAIN_FILE AND NOT CMAKE_OSX_DEPLOYMENT_TARGET
   AND "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    execute_process(COMMAND /usr/bin/sw_vers -productVersion
        OUTPUT_VARIABLE camo_host_version OUTPUT_STRIP_TRAILING_WHITESPACE)
    execute_process(COMMAND xcrun --sdk macosx --show-sdk-version
        OUTPUT_VARIABLE camo_sdk_version OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(camo_host_version MATCHES "^([0-9]+)[.]" AND camo_sdk_version)
        set(camo_host_floor "${CMAKE_MATCH_1}.0")
        if(camo_sdk_version VERSION_LESS camo_host_floor)
            set(CMAKE_OSX_DEPLOYMENT_TARGET "${camo_host_floor}")
        endif()
    endif()
endif()

project(CamoAI VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON CACHE BOOL
    "Export compile_commands.json for dependency and sanitizer verification" FORCE)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# C++23 deprecates std::aligned_storage, which Boost 1.83 Beast uses in
# templates. Clang still reports the warning even when Boost headers are
# system includes, so silence deprecation diagnostics globally.
add_compile_options(-Wno-deprecated-declarations)

option(CAMOAI_FUZZING "Build opt-in libFuzzer harnesses with ASan and UBSan" OFF)
if(CAMOAI_FUZZING)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "Fuzzing requires LLVM Clang (on macOS use Homebrew LLVM clang++)")
    endif()
    # -fsanitize=fuzzer-no-link is Clang-only; C dependencies (e.g. yyjson) may
    # be compiled with the system C compiler (GCC), which only gets the other
    # sanitizers.
    add_compile_options(
        "$<$<COMPILE_LANGUAGE:CXX>:-fsanitize=fuzzer-no-link>"
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
    )
    add_link_options(-fsanitize=address,undefined)
endif()

set(CAMOAI_SANITIZER "none" CACHE STRING "Instrumentation: none, address, undefined, address-undefined or thread")
set_property(CACHE CAMOAI_SANITIZER PROPERTY STRINGS none address undefined address-undefined thread)
set(http_timeout 300)
if(NOT CAMOAI_SANITIZER STREQUAL "none")
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        message(FATAL_ERROR "Sanitizers require Clang or GCC")
    endif()
    if(CAMOAI_SANITIZER STREQUAL "address")
        set(sanitizers address)
    elseif(CAMOAI_SANITIZER STREQUAL "undefined")
        set(sanitizers undefined)
    elseif(CAMOAI_SANITIZER STREQUAL "address-undefined")
        set(sanitizers address,undefined)
    elseif(CAMOAI_SANITIZER STREQUAL "thread")
        set(sanitizers thread)
        # Boost.Asio and Abseil use std::atomic_thread_fence, which GCC's TSan
        # explicitly does not support; silence the noisy -Wtsan diagnostic.
        if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            add_compile_options(-Wno-tsan)
        endif()
    else()
        message(FATAL_ERROR "Unknown CAMOAI_SANITIZER")
    endif()
    add_compile_options(-fsanitize=${sanitizers} -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${sanitizers})
    set(http_timeout 900)
endif()

include(CheckCXXSourceCompiles)
check_cxx_source_compiles([=[
    #include <expected>
    int main() {
        std::expected<int, int> result = std::unexpected(1);
        return result.error();
    }
]=] CAMOAI_HAS_STD_EXPECTED)
if(NOT CAMOAI_HAS_STD_EXPECTED)
    message(FATAL_ERROR "CamoAI requires a C++23 compiler and standard library with std::expected")
endif()

if(POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)
endif()
find_package(Boost 1.83 CONFIG QUIET)
if(NOT Boost_FOUND)
    find_package(Boost 1.83 REQUIRED)
endif()
if(APPLE AND NOT CURL_ROOT AND NOT CURL_LIBRARY AND NOT CURL_INCLUDE_DIR)
    set(camo_sdk "${CMAKE_OSX_SYSROOT}")
    if(NOT IS_DIRECTORY "${camo_sdk}")
        execute_process(COMMAND xcrun --sdk macosx --show-sdk-path
            OUTPUT_VARIABLE camo_sdk OUTPUT_STRIP_TRAILING_WHITESPACE)
    endif()
    if(EXISTS "${camo_sdk}/usr/lib/libcurl.tbd" AND EXISTS "${camo_sdk}/usr/include/curl/curl.h")
        add_library(CURL::libcurl UNKNOWN IMPORTED)
        # Do not add <sdk>/usr/include as an explicit system include: it is
        # already on the compiler's sysroot search path, and placing it ahead
        # of libc++ breaks #include_next lookups of C headers such as stddef.h.
        set_target_properties(CURL::libcurl PROPERTIES
            IMPORTED_LOCATION "${camo_sdk}/usr/lib/libcurl.tbd")
    endif()
endif()
if(NOT TARGET CURL::libcurl)
    find_package(CURL 7.63 REQUIRED)
endif()
find_package(Threads REQUIRED)
# Release archives link zlib, zstd and libyaml statically to keep the bundle
# small; source, distro, Homebrew, vcpkg and Conan builds keep shared libraries.
option(CAMOAI_STATIC_ZLIB_ZSTD_YAML
    "Link zlib, zstd and libyaml statically (used by release archives)" OFF)
set(CAMO_ZLIB_TARGET "")
if(CAMOAI_STATIC_ZLIB_ZSTD_YAML)
    find_path(CAMO_ZLIB_STATIC_INCLUDE_DIR zlib.h
        PATHS /opt/homebrew/opt/zlib/include /usr/local/opt/zlib/include
        NO_DEFAULT_PATH)
    if(NOT CAMO_ZLIB_STATIC_INCLUDE_DIR)
        find_path(CAMO_ZLIB_STATIC_INCLUDE_DIR zlib.h)
    endif()
    find_library(CAMO_ZLIB_STATIC_LIBRARY NAMES libz.a
        PATHS /opt/homebrew/opt/zlib/lib /usr/local/opt/zlib/lib)
    if(NOT CAMO_ZLIB_STATIC_INCLUDE_DIR OR NOT CAMO_ZLIB_STATIC_LIBRARY)
        message(FATAL_ERROR
            "CAMOAI_STATIC_ZLIB_ZSTD_YAML requires zlib.h and libz.a")
    endif()
    add_library(camo_zlib_static UNKNOWN IMPORTED)
    set_target_properties(camo_zlib_static PROPERTIES
        IMPORTED_LOCATION "${CAMO_ZLIB_STATIC_LIBRARY}")
    if(NOT CAMO_ZLIB_STATIC_INCLUDE_DIR MATCHES "/MacOSX[^/]*\\.sdk/usr/include/?$")
        set_target_properties(camo_zlib_static PROPERTIES
            INTERFACE_INCLUDE_DIRECTORIES "${CAMO_ZLIB_STATIC_INCLUDE_DIR}")
    endif()
    set(CAMO_ZLIB_TARGET camo_zlib_static)
else()
    find_package(ZLIB REQUIRED)
    if(APPLE AND TARGET ZLIB::ZLIB)
        # FindZLIB resolves headers inside the macOS SDK. Imported include
        # directories are system includes, and the SDK usr/include must not be
        # placed ahead of libc++ (see the CURL note above).
        get_target_property(camo_zlib_includes ZLIB::ZLIB INTERFACE_INCLUDE_DIRECTORIES)
        if(camo_zlib_includes)
            set(camo_zlib_filtered)
            foreach(camo_inc IN LISTS camo_zlib_includes)
                if(NOT camo_inc MATCHES "/MacOSX[^/]*\\.sdk/usr/include$")
                    list(APPEND camo_zlib_filtered "${camo_inc}")
                endif()
            endforeach()
            set_target_properties(ZLIB::ZLIB PROPERTIES
                INTERFACE_INCLUDE_DIRECTORIES "${camo_zlib_filtered}")
        endif()
    endif()
    set(CAMO_ZLIB_TARGET ZLIB::ZLIB)
endif()
find_package(zstd CONFIG QUIET)
set(CAMO_ZSTD_TARGET "")
if(CAMOAI_STATIC_ZLIB_ZSTD_YAML)
    set(camo_zstd_candidates zstd::libzstd_static)
else()
    set(camo_zstd_candidates
        zstd::libzstd_shared zstd::libzstd_static zstd::zstd zstd::libzstd)
endif()
foreach(candidate IN LISTS camo_zstd_candidates)
    if(NOT CAMO_ZSTD_TARGET AND TARGET ${candidate})
        set(CAMO_ZSTD_TARGET ${candidate})
    endif()
endforeach()
if(NOT CAMO_ZSTD_TARGET)
    if(CAMOAI_STATIC_ZLIB_ZSTD_YAML)
        find_path(ZSTD_INCLUDE_DIR zstd.h
            PATHS /opt/homebrew/opt/zstd/include /usr/local/opt/zstd/include)
        find_library(ZSTD_LIBRARY NAMES libzstd.a
            PATHS /opt/homebrew/opt/zstd/lib /usr/local/opt/zstd/lib)
        if(NOT ZSTD_INCLUDE_DIR OR NOT ZSTD_LIBRARY)
            message(FATAL_ERROR
                "CAMOAI_STATIC_ZLIB_ZSTD_YAML requires zstd.h and libzstd.a")
        endif()
    else()
        find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)
        find_library(ZSTD_LIBRARY zstd REQUIRED)
    endif()
    add_library(camo_zstd UNKNOWN IMPORTED)
    set_target_properties(camo_zstd PROPERTIES
        IMPORTED_LOCATION "${ZSTD_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${ZSTD_INCLUDE_DIR}")
    set(CAMO_ZSTD_TARGET camo_zstd)
endif()
include(FetchContent)

# Mark bundled dependency headers as system includes so compiler diagnostics
# originating in third-party headers are suppressed.
function(camo_mark_system_includes)
    set(pending ${ARGN})
    set(visited "")
    while(pending)
        list(POP_FRONT pending target)
        if(NOT TARGET ${target})
            continue()
        endif()
        get_target_property(aliased ${target} ALIASED_TARGET)
        if(aliased)
            set(target ${aliased})
        endif()
        if(target IN_LIST visited)
            continue()
        endif()
        list(APPEND visited ${target})
        get_target_property(includes ${target} INTERFACE_INCLUDE_DIRECTORIES)
        if(includes)
            set_property(TARGET ${target} APPEND PROPERTY
                INTERFACE_SYSTEM_INCLUDE_DIRECTORIES ${includes})
        endif()
        get_target_property(linked ${target} INTERFACE_LINK_LIBRARIES)
        if(linked)
            foreach(dependency IN LISTS linked)
                if(TARGET "${dependency}")
                    list(APPEND pending "${dependency}")
                endif()
            endforeach()
        endif()
    endwhile()
endfunction()

# Use system, vcpkg or Conan packages when both RE2 and Abseil are available;
# otherwise bundle the matching pair from pinned sources so headers, libraries
# and instrumentation always come from the same build. Sanitizer builds always
# force the bundled pair because system packages are not instrumented with the
# project's sanitizer flags.
set(BUILD_SHARED_LIBS OFF)
if(CAMOAI_SANITIZER STREQUAL "none")
    set(CAMOAI_BUNDLED_RE2_ABSL_DEFAULT OFF)
else()
    set(CAMOAI_BUNDLED_RE2_ABSL_DEFAULT ON)
endif()
option(CAMOAI_BUNDLED_RE2_ABSL
    "Build RE2 and Abseil from pinned bundled sources instead of system packages"
    ${CAMOAI_BUNDLED_RE2_ABSL_DEFAULT})

if(NOT CAMOAI_SANITIZER STREQUAL "none" AND NOT CAMOAI_BUNDLED_RE2_ABSL)
    message(FATAL_ERROR
        "CAMOAI_SANITIZER=${CAMOAI_SANITIZER} requires instrumented RE2 and "
        "Abseil built from bundled sources. Set -DCAMOAI_BUNDLED_RE2_ABSL=ON.")
endif()

set(camo_bundle_re2_absl ${CAMOAI_BUNDLED_RE2_ABSL})
if(NOT camo_bundle_re2_absl)
    find_package(absl CONFIG QUIET)
    find_package(re2 CONFIG QUIET)
    if(TARGET absl::base AND TARGET re2::re2)
        set(CAMOAI_RE2_ABSL_SOURCE "system" CACHE INTERNAL "RE2/Abseil dependency origin")
    elseif(TARGET absl::base OR TARGET re2::re2)
        if(TARGET absl::base)
            set(camo_found_dep "Abseil")
            set(camo_missing_dep "RE2")
        else()
            set(camo_found_dep "RE2")
            set(camo_missing_dep "Abseil")
        endif()
        message(FATAL_ERROR
            "Refusing to mix system ${camo_found_dep} with bundled ${camo_missing_dep}. "
            "Install matching system RE2 and Abseil packages, or configure with "
            "-DCAMOAI_BUNDLED_RE2_ABSL=ON to bundle both from pinned sources.")
    else()
        set(camo_bundle_re2_absl TRUE)
    endif()
endif()

if(camo_bundle_re2_absl)
    if(TARGET absl::base OR TARGET re2::re2)
        message(FATAL_ERROR
            "CAMOAI_BUNDLED_RE2_ABSL requires no pre-existing absl::base or re2::re2 "
            "targets; remove system package discovery from the parent/toolchain.")
    endif()
    set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(ABSL_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    # 2026-12-22: post-PR #2484 master commit (GCC sanitizer build fix) so
    # UBSan builds with GCC. Also new enough for RE2's non-deprecated Abseil
    # locking API.
    FetchContent_Declare(abseil GIT_REPOSITORY https://github.com/abseil/abseil-cpp.git
        GIT_TAG 1501656e6cdb6ad8c408010b907dfacf9279d8bf)
    FetchContent_MakeAvailable(abseil)
    camo_mark_system_includes(absl::base)
    set(RE2_INSTALL OFF CACHE BOOL "" FORCE)
    set(RE2_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    # 2026-12-08: uses non-deprecated Abseil MutexLock/lock APIs.
    FetchContent_Declare(re2 GIT_REPOSITORY https://github.com/google/re2.git
        GIT_TAG bacc11854a14cb9dc628f95a489c611a15268431)
    FetchContent_MakeAvailable(re2)
    camo_mark_system_includes(re2::re2)
    foreach(camo_regex_dep IN ITEMS absl::base re2::re2)
        if(NOT TARGET ${camo_regex_dep})
            message(FATAL_ERROR "Bundled dependency target ${camo_regex_dep} was not created")
        endif()
        get_target_property(camo_regex_aliased ${camo_regex_dep} ALIASED_TARGET)
        if(camo_regex_aliased)
            set(camo_regex_imported_target ${camo_regex_aliased})
        else()
            set(camo_regex_imported_target ${camo_regex_dep})
        endif()
        get_target_property(camo_regex_imported ${camo_regex_imported_target} IMPORTED)
        if(camo_regex_imported)
            message(FATAL_ERROR
                "Bundled dependency ${camo_regex_dep} resolved to an imported/system package")
        endif()
    endforeach()
    set(CAMOAI_RE2_ABSL_SOURCE "bundled" CACHE INTERNAL "RE2/Abseil dependency origin")
    FetchContent_GetProperties(abseil SOURCE_DIR camo_absl_source_dir)
    FetchContent_GetProperties(re2 SOURCE_DIR camo_re2_source_dir)
    set(CAMOAI_ABSL_SOURCE_DIR "${camo_absl_source_dir}" CACHE INTERNAL "Bundled Abseil source")
    set(CAMOAI_RE2_SOURCE_DIR "${camo_re2_source_dir}" CACHE INTERNAL "Bundled RE2 source")
else()
    foreach(camo_regex_dep IN ITEMS absl::base re2::re2)
        get_target_property(camo_regex_aliased ${camo_regex_dep} ALIASED_TARGET)
        if(camo_regex_aliased)
            set(camo_regex_imported_target ${camo_regex_aliased})
        else()
            set(camo_regex_imported_target ${camo_regex_dep})
        endif()
        get_target_property(camo_regex_imported ${camo_regex_imported_target} IMPORTED)
        if(NOT camo_regex_imported)
            message(FATAL_ERROR
                "System dependency target ${camo_regex_dep} is not an imported package target")
        endif()
    endforeach()
endif()

# Use a system/vcpkg/Conan Highway package when available; otherwise bundle a
# pinned release. Only hwy::hwy is linked; tests, examples and contrib are off.
find_package(hwy CONFIG QUIET)
if(NOT TARGET hwy::hwy)
    set(HWY_ENABLE_CONTRIB OFF CACHE BOOL "" FORCE)
    set(HWY_ENABLE_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(HWY_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
    set(HWY_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(hwy GIT_REPOSITORY https://github.com/google/highway.git
        GIT_TAG 1.4.0)
    FetchContent_MakeAvailable(hwy)
    if(TARGET hwy AND NOT TARGET hwy::hwy)
        add_library(hwy::hwy ALIAS hwy)
    endif()
    camo_mark_system_includes(hwy::hwy)
endif()

# Use a system/vcpkg/Conan yyjson package when available; otherwise bundle a
# pinned release. The response fast path uses its strict RFC 8259 reader and
# requires UTF-8 validation, so only the library target is needed.
find_package(yyjson CONFIG QUIET)
if(NOT TARGET yyjson::yyjson AND NOT TARGET yyjson)
    set(YYJSON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(YYJSON_BUILD_FUZZER OFF CACHE BOOL "" FORCE)
    set(YYJSON_BUILD_MISC OFF CACHE BOOL "" FORCE)
    set(YYJSON_BUILD_DOC OFF CACHE BOOL "" FORCE)
    set(YYJSON_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(yyjson GIT_REPOSITORY https://github.com/ibireme/yyjson.git
        GIT_TAG 0.13.0)
    FetchContent_MakeAvailable(yyjson)
endif()
if(TARGET yyjson AND NOT TARGET yyjson::yyjson)
    add_library(yyjson::yyjson ALIAS yyjson)
endif()
if(NOT TARGET yyjson::yyjson)
    message(FATAL_ERROR "yyjson target not found")
endif()
camo_mark_system_includes(yyjson::yyjson)

# Self-contained yyjson-backed JSON DOM used across the gateway and tools.
add_library(camo_json STATIC src/core/json.cpp)
target_include_directories(camo_json PUBLIC src)
target_compile_features(camo_json PUBLIC cxx_std_23)
target_link_libraries(camo_json PRIVATE yyjson::yyjson)

find_package(yaml CONFIG QUIET)
find_package(libyaml CONFIG QUIET)
set(CAMO_YAML_TARGET "")
if(NOT CAMOAI_STATIC_ZLIB_ZSTD_YAML)
    foreach(candidate IN ITEMS yaml yaml::yaml libyaml::libyaml)
        if(NOT CAMO_YAML_TARGET AND TARGET ${candidate})
            set(CAMO_YAML_TARGET ${candidate})
        endif()
    endforeach()
endif()
if(NOT CAMO_YAML_TARGET)
    if(CAMOAI_STATIC_ZLIB_ZSTD_YAML)
        find_path(YAML_INCLUDE_DIR yaml.h
            PATHS /opt/homebrew/opt/libyaml/include /opt/homebrew/include
                  /usr/local/opt/libyaml/include /usr/local/include)
        find_library(YAML_LIBRARY NAMES libyaml.a
            PATHS /opt/homebrew/opt/libyaml/lib /opt/homebrew/lib
                  /usr/local/opt/libyaml/lib /usr/local/lib)
        if(NOT YAML_INCLUDE_DIR OR NOT YAML_LIBRARY)
            message(FATAL_ERROR
                "CAMOAI_STATIC_ZLIB_ZSTD_YAML requires yaml.h and libyaml.a")
        endif()
    else()
        find_path(YAML_INCLUDE_DIR yaml.h REQUIRED)
        find_library(YAML_LIBRARY yaml REQUIRED)
    endif()
    add_library(camo_yaml UNKNOWN IMPORTED)
    set_target_properties(camo_yaml PROPERTIES
        IMPORTED_LOCATION "${YAML_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${YAML_INCLUDE_DIR}")
    set(CAMO_YAML_TARGET camo_yaml)
endif()

# LTO is portable and opt-in on non-Apple platforms; macOS builds enable it by
# default. Native-CPU tuning is enabled by default only for local native macOS
# builds; cross-compiled, multi-architecture and non-macOS Apple targets keep it
# off by default and reject an explicit request for it. Release/package
# workflows explicitly disable native tuning so distributed macOS binaries stay
# portable.
# Native-CPU tuning is deliberately limited to native macOS builds: Apple has
# only arm64/x86_64 families, while Linux/Windows binaries span many CPU
# generations. It is never applied to FetchContent dependencies or release
# artifacts.
set(camoai_host_hw_arch "${CMAKE_HOST_SYSTEM_PROCESSOR}")
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin" AND APPLE)
    execute_process(
        COMMAND sysctl -n sysctl.proc_translated
        OUTPUT_VARIABLE camoai_proc_translated
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    if(camoai_proc_translated STREQUAL "1" AND CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL "x86_64")
        set(camoai_host_hw_arch "arm64")
    endif()
endif()

set(camoai_native_arch_blocked "")
if(APPLE)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Darwin")
        set(camoai_native_arch_blocked "target system ${CMAKE_SYSTEM_NAME} is not macOS")
    elseif(CMAKE_CROSSCOMPILING)
        set(camoai_native_arch_blocked "cross-compilation is active")
    elseif(CMAKE_OSX_ARCHITECTURES)
        list(LENGTH CMAKE_OSX_ARCHITECTURES camoai_osx_arch_count)
        if(camoai_osx_arch_count GREATER 1)
            set(camoai_native_arch_blocked "multi-architecture Apple builds are not native")
        elseif(NOT CMAKE_OSX_ARCHITECTURES STREQUAL camoai_host_hw_arch)
            set(camoai_native_arch_blocked "the Apple target architecture differs from the host")
        endif()
    elseif(CMAKE_CXX_COMPILER_TARGET)
        string(REGEX REPLACE "-.*" "" camoai_compiler_target_arch "${CMAKE_CXX_COMPILER_TARGET}")
        if(NOT camoai_compiler_target_arch STREQUAL camoai_host_hw_arch)
            set(camoai_native_arch_blocked "the compiler target architecture differs from the host")
        endif()
    endif()
    if(camoai_native_arch_blocked STREQUAL "" AND CMAKE_OSX_SYSROOT)
        string(TOLOWER "${CMAKE_OSX_SYSROOT}" camoai_osx_sysroot_lower)
        if(NOT camoai_osx_sysroot_lower MATCHES "macosx")
            set(camoai_native_arch_blocked "the selected Apple SDK is not macOS")
        endif()
    endif()
endif()

if(APPLE)
    set(camoai_lto_default ON)
else()
    set(camoai_lto_default OFF)
endif()
if(APPLE AND NOT camoai_native_arch_blocked)
    set(camoai_native_arch_default ON)
else()
    set(camoai_native_arch_default OFF)
endif()
option(CAMOAI_ENABLE_LTO "Enable link-time optimization for CamoAI targets" ${camoai_lto_default})
option(CAMOAI_ENABLE_NATIVE_ARCH
    "Tune native macOS builds for the host CPU (-march=native; local native builds only)"
    ${camoai_native_arch_default})

if(CAMOAI_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT camoai_ipo_supported OUTPUT camoai_ipo_output LANGUAGES CXX)
    if(NOT camoai_ipo_supported)
        message(FATAL_ERROR "CAMOAI_ENABLE_LTO is not supported by this compiler: ${camoai_ipo_output}")
    endif()
    # Initializes INTERPROCEDURAL_OPTIMIZATION on targets created below.
    # CMake maps this to -flto (GCC/Clang) or /GL + /LTCG (MSVC). Dependencies
    # configured above deliberately keep their own compiler flags.
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
    message(STATUS "CamoAI: LTO enabled")
endif()

set(CAMOAI_NATIVE_ARCH_ENABLED FALSE)
if(CAMOAI_ENABLE_NATIVE_ARCH)
    if(MSVC)
        message(WARNING "CAMOAI_ENABLE_NATIVE_ARCH is ignored with MSVC (no -march=native equivalent)")
    elseif(NOT APPLE)
        message(WARNING
            "CAMOAI_ENABLE_NATIVE_ARCH is only applied to native macOS builds; "
            "ignoring on ${CMAKE_SYSTEM_NAME}")
    elseif(NOT CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        message(WARNING "CAMOAI_ENABLE_NATIVE_ARCH is ignored for ${CMAKE_CXX_COMPILER_ID}")
    elseif(camoai_native_arch_blocked)
        message(FATAL_ERROR
            "CAMOAI_ENABLE_NATIVE_ARCH=ON is not allowed here: ${camoai_native_arch_blocked}. "
            "Use a portable target architecture flag for cross/distributed builds.")
    else()
        set(CAMOAI_NATIVE_ARCH_ENABLED TRUE)
        message(STATUS "CamoAI: native architecture tuning enabled on macOS (-march=native)")
    endif()
endif()

set(CAMO_MASKING_SOURCES
    src/masking/masking.cpp
    src/masking/byte_kernels.cpp
    src/masking/tokens.cpp
    src/masking/pattern_config.cpp
    src/masking/restore.cpp
    src/masking/pattern_scanners.cpp
    src/masking/scanners/email.cpp
    src/masking/scanners/bearer.cpp
    src/masking/scanners/calendar_date.cpp
    src/masking/scanners/pesel.cpp
    src/masking/scanners/regon.cpp
    src/masking/scanners/ssn.cpp
    src/masking/scanners/nip.cpp
    src/masking/scanners/ipv4.cpp
    src/masking/scanners/payment_card.cpp
    src/masking/scanners/phone.cpp
    src/masking/scanners/iban.cpp
    src/masking/scanners/identifiers.cpp
    src/masking/identifiers/catalog.cpp
    src/masking/identifiers/checksums.cpp
    src/masking/validators.cpp
    src/masking/validators_text.cpp
    src/masking/builtin_patterns.cpp
    src/masking/guard_index.cpp
    src/masking/credentials.cpp
    src/masking/json_context.cpp
    src/masking/repeated_mentions.cpp)
set(CAMOAI_ONNXRUNTIME_ROOT "" CACHE PATH "Optional ONNX Runtime distribution")
set(CAMO_NER_SOURCES
    src/ner/ner.cpp
    src/ner/tokenizer.cpp
    src/ner/unigram_tokenizer.cpp
    src/ner/window_cache.cpp
    src/ner/model_loader.cpp
    src/ner/bert_detector.cpp
    src/ner/bert_inference.cpp
    src/ner/bert_detect.cpp
    src/ner/bert_evidence.cpp
    src/ner/bert_text.cpp
    src/ner/bert_recheck.cpp)
set(CAMO_COREML_LIBS)
if(APPLE AND CAMOAI_ONNXRUNTIME_ROOT)
    enable_language(OBJCXX)
    set(CMAKE_OBJCXX_STANDARD 23)
    set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
    set(CMAKE_OBJCXX_EXTENSIONS OFF)
    list(APPEND CAMO_NER_SOURCES src/ner/coreml_model.mm)
    set_source_files_properties(src/ner/coreml_model.mm PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    set(CAMO_COREML_LIBS "-framework CoreML" "-framework Foundation")
endif()
set(CAMO_MEDIA_SOURCES
    src/masking/media.cpp
    src/masking/media_codec.cpp
    src/masking/media_binary.cpp
    src/masking/media_ocr.cpp)
add_library(camo_core STATIC src/api/adapters.cpp src/masking/encoded.cpp ${CAMO_MEDIA_SOURCES} src/detection/observation.cpp src/detection/discovery.cpp src/api/compression.cpp ${CAMO_MASKING_SOURCES} src/api/protocol.cpp src/api/fast_response.cpp src/api/native.cpp src/api/streaming.cpp ${CAMO_NER_SOURCES} src/core/pseudonyms.cpp src/core/notifications.cpp src/core/test_hooks.cpp
    src/detection/detection_cache.cpp src/detection/work_sharing.cpp
    src/detection/adaptive_weights.cpp src/detection/adaptive_scheduler.cpp)
target_link_libraries(camo_core PRIVATE ${CAMO_YAML_TARGET})
target_compile_features(camo_core PUBLIC cxx_std_23)
if(CAMOAI_NATIVE_ARCH_ENABLED)
    target_compile_options(camo_core PRIVATE -march=native)
endif()
if(APPLE AND NOT ICU_ROOT)
    find_path(ICU_ROOT include/unicode/normalizer2.h PATHS /opt/homebrew/opt/icu4c /usr/local/opt/icu4c NO_DEFAULT_PATH)
endif()
find_package(ICU 60 REQUIRED COMPONENTS uc)
# Exact-span test executables also compile masking.cpp directly.
target_link_libraries(camo_core PUBLIC ICU::uc)
target_include_directories(camo_core PUBLIC src)
target_link_libraries(camo_core PRIVATE ${CAMO_ZLIB_TARGET} ${CAMO_ZSTD_TARGET})
target_link_libraries(camo_core PUBLIC camo_json Boost::headers PRIVATE re2::re2 hwy::hwy yyjson::yyjson Threads::Threads)

if(NOT APPLE)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(camo_core PRIVATE OpenSSL::Crypto)
endif()

if(CAMOAI_ONNXRUNTIME_ROOT)
    if(EXISTS "${CAMOAI_ONNXRUNTIME_ROOT}/include/onnxruntime")
        set(CAMOAI_ORT_INCLUDE_DIR "${CAMOAI_ONNXRUNTIME_ROOT}/include/onnxruntime")
    else()
        set(CAMOAI_ORT_INCLUDE_DIR "${CAMOAI_ONNXRUNTIME_ROOT}/include")
    endif()
    find_library(CAMOAI_ORT_LIBRARY onnxruntime PATHS "${CAMOAI_ONNXRUNTIME_ROOT}/lib" NO_DEFAULT_PATH REQUIRED NO_CACHE)
    target_include_directories(camo_core SYSTEM PRIVATE "${CAMOAI_ORT_INCLUDE_DIR}")
    target_link_libraries(camo_core PRIVATE "${CAMOAI_ORT_LIBRARY}")
    target_compile_definitions(camo_core PRIVATE CAMOAI_WITH_ONNX)
    if(CAMO_COREML_LIBS)
        target_compile_definitions(camo_core PRIVATE CAMOAI_WITH_COREML)
        target_link_libraries(camo_core PUBLIC ${CAMO_COREML_LIBS})
    endif()
endif()

set(CAMOAI_DASHBOARD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/ops/dashboard")
set(CAMOAI_DASHBOARD_HEADER "${CMAKE_CURRENT_BINARY_DIR}/generated/ops/dashboard_assets.hpp")
add_custom_command(
    OUTPUT "${CAMOAI_DASHBOARD_HEADER}"
    COMMAND ${CMAKE_COMMAND}
        "-DSOURCE_DIR=${CAMOAI_DASHBOARD_DIR}"
        "-DOUTPUT=${CAMOAI_DASHBOARD_HEADER}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_dashboard.cmake"
    DEPENDS
        "${CAMOAI_DASHBOARD_DIR}/index.html"
        "${CAMOAI_DASHBOARD_DIR}/dashboard.css"
        "${CAMOAI_DASHBOARD_DIR}/dashboard.js"
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/embed_dashboard.cmake"
    VERBATIM)
add_custom_target(camoai_dashboard_assets DEPENDS "${CAMOAI_DASHBOARD_HEADER}")

add_executable(camoai src/app/main.cpp src/app/config.cpp src/app/config_parse.cpp src/app/server.cpp src/http/handler.cpp src/http/routes.cpp src/http/routing.cpp src/http/transport.cpp src/http/async_transport.cpp src/api/responses_socket.cpp src/ops/management.cpp "${CAMOAI_DASHBOARD_HEADER}")
target_include_directories(camoai PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
if(CAMOAI_NATIVE_ARCH_ENABLED)
    target_compile_options(camoai PRIVATE -march=native)
endif()
add_dependencies(camoai camoai_dashboard_assets)
target_compile_definitions(camoai PRIVATE CAMOAI_VERSION="${PROJECT_VERSION}")
target_link_libraries(camoai PRIVATE camo_core Boost::headers CURL::libcurl Threads::Threads)
if(NOT APPLE AND CAMOAI_ONNXRUNTIME_ROOT)
    set_target_properties(camoai PROPERTIES INSTALL_RPATH "$ORIGIN/../lib/camoai")
    install(DIRECTORY "${CAMOAI_ONNXRUNTIME_ROOT}/lib/"
        DESTINATION lib/camoai
        FILES_MATCHING PATTERN "libonnxruntime*.so*")
    foreach(ort_doc LICENSE ThirdPartyNotices.txt)
        if(EXISTS "${CAMOAI_ONNXRUNTIME_ROOT}/${ort_doc}")
            install(FILES "${CAMOAI_ONNXRUNTIME_ROOT}/${ort_doc}"
                DESTINATION share/doc/camoai/onnxruntime)
        endif()
    endforeach()
endif()
install(TARGETS camoai RUNTIME DESTINATION bin)
install(FILES LICENSE NOTICE README.md packaging/debian/copyright
    DESTINATION share/doc/camoai)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/build-assets/camoai/config.json")
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/examples/camoai.ner.example.json"
        CAMOAI_NER_EXAMPLE)
    string(REPLACE "../build-assets/camoai/" ""
        CAMOAI_INSTALLED_NER "${CAMOAI_NER_EXAMPLE}")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/generated/camoai.ner.json"
        "${CAMOAI_INSTALLED_NER}")
    install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/build-assets/camoai/"
        DESTINATION share/camoai/models/camoai)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/generated/camoai.ner.json"
        DESTINATION share/camoai/models/camoai)
endif()

include(CTest)
if(BUILD_TESTING)
    # Test-only fault injection hooks and synchronization seams are compiled out of non-test builds.
    target_compile_definitions(camo_core PRIVATE CAMOAI_TEST_COREML_FAILURE_INJECTION CAMOAI_TEST_HOOKS)
    find_package(Boost 1.83 CONFIG QUIET COMPONENTS unit_test_framework)
    if(NOT TARGET Boost::unit_test_framework)
        find_package(Boost 1.83 REQUIRED COMPONENTS unit_test_framework)
    endif()
    add_executable(camo_detection_bench tests/detection.cpp)
    target_link_libraries(camo_detection_bench PRIVATE camo_core)
    foreach(mode IN ITEMS regex project_secret entropy combined)
        add_test(NAME detection_${mode} COMMAND camo_detection_bench ${mode})
    endforeach()
    add_test(NAME detection_unknown_mode COMMAND ${CMAKE_COMMAND}
        -DBENCH=$<TARGET_FILE:camo_detection_bench>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/detection_cli.cmake)
    function(check_cli name expected)
        add_test(NAME ${name} COMMAND ${CMAKE_COMMAND} -DPROXY=$<TARGET_FILE:camoai>
            -DCASE=${name} -DEXPECTED=${expected} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_result.cmake)
    endfunction()
    add_test(NAME init COMMAND ${CMAKE_COMMAND} -DPROXY=$<TARGET_FILE:camoai>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/init.cmake)
    check_cli(doctor 0)
    check_cli(benchmark_cli 0)
    check_cli(benchmark_bounds 2)
    check_cli(duplicate_iterations 2)
    check_cli(validate 0)
    foreach(group IN ITEMS server_capacity server_logging_config
            privacy_profiles privacy_media privacy_ocr credentials_json
            json_context providers_sensitive providers_sensitive_aggregation
            gateway_basics gateway_scopes ner_backend)
        add_test(NAME config_regressions_${group} COMMAND ${CMAKE_COMMAND}
            -DPROXY=$<TARGET_FILE:camoai> -DGROUP=${group}
            -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
            -DONNX_ENABLED=${CAMOAI_ONNXRUNTIME_ROOT}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/config_validation.cmake)
    endforeach()
    add_test(NAME sanitizer_dependencies COMMAND ${CMAKE_COMMAND}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/sanitizer_deps.cmake)
    add_test(NAME dockerfile_policy COMMAND ${CMAKE_COMMAND}
        -DDOCKERFILE=${CMAKE_CURRENT_SOURCE_DIR}/Dockerfile
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/dockerfile_policy.cmake)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/scan.txt" "person@example.org")
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/scan_context.txt" "prefix person@example.org suffix")
    check_cli(offline 1)
    check_cli(offline_context 1)
    check_cli(invalid_args_json 2)
    check_cli(invalid_config_json 2)
    check_cli(invalid_args 2)
    add_executable(camo_core_tests tests/discovery.cpp tests/core_masking.cpp tests/simd_kernels.cpp tests/core_utilities.cpp tests/masking_protocol_edges.cpp tests/mcp_edges.cpp tests/async_log.cpp tests/config_parse.cpp src/app/config.cpp src/app/config_parse.cpp tests/core_credentials.cpp tests/core_identifiers.cpp tests/core_context.cpp tests/core_protocol.cpp tests/core_multimodal.cpp tests/cache.cpp tests/protocol_edges.cpp tests/fast_response.cpp tests/adapters.cpp tests/streaming.cpp tests/ops.cpp src/ops/management.cpp)
    target_compile_definitions(camo_core_tests PRIVATE CAMOAI_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    if(CAMOAI_ONNXRUNTIME_ROOT)
        target_include_directories(camo_core_tests SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
        target_compile_definitions(camo_core_tests PRIVATE CAMOAI_WITH_ONNX)
        if(CAMO_COREML_LIBS)
            target_compile_definitions(camo_core_tests PRIVATE CAMOAI_WITH_COREML)
        endif()
    endif()
    target_compile_definitions(camo_core_tests PRIVATE CAMOAI_TEST_INTERNALS CAMOAI_TEST_HOOKS)
    find_program(CAMOAI_TESSERACT_EXECUTABLE tesseract)
    if(CAMOAI_TESSERACT_EXECUTABLE)
        target_compile_definitions(camo_core_tests PRIVATE
            CAMOAI_TEST_TESSERACT="${CAMOAI_TESSERACT_EXECUTABLE}")
    else()
        message(STATUS "Real OCR media test disabled: tesseract not found")
    endif()
    target_link_libraries(camo_core_tests PRIVATE camo_core Boost::unit_test_framework re2::re2 CURL::libcurl)
    add_executable(camo_transport_tests tests/transport.cpp src/http/transport.cpp src/http/routing.cpp src/api/responses_socket.cpp)
    target_link_libraries(camo_transport_tests PRIVATE camo_core Boost::unit_test_framework CURL::libcurl Threads::Threads)
    add_test(NAME core_transport_retry_observation COMMAND camo_transport_tests)
    set_tests_properties(core_transport_retry_observation PROPERTIES TIMEOUT 60
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    if(APPLE AND CAMOAI_SANITIZER STREQUAL "none")
        find_program(CAMOAI_LEAKS leaks)
    endif()
    function(add_core_group name)
        set(no_leaks FALSE)
        if(ARGV1 STREQUAL "NO_LEAKS")
            set(no_leaks TRUE)
            list(REMOVE_AT ARGN 0)
        endif()
        set(filter "")
        foreach(case IN LISTS ARGN)
            if(filter STREQUAL "")
                set(filter "${case}")
            else()
                string(APPEND filter ":${case}")
            endif()
        endforeach()
        add_test(NAME core_${name} COMMAND camo_core_tests --run_test=${filter})
        if(CAMOAI_LEAKS AND NOT no_leaks)
            add_test(NAME leaks_core_${name} COMMAND ${CAMOAI_LEAKS} --atExit --
                $<TARGET_FILE:camo_core_tests> --run_test=${filter})
            set_tests_properties(leaks_core_${name} PROPERTIES LABELS memory TIMEOUT 240
                ENVIRONMENT "MallocStackLogging=1" FAIL_REGULAR_EXPRESSION "[1-9][0-9]* leaks? for")
        endif()
    endfunction()
    add_core_group(discovery_observability
        notification_contention notification_expiry source_references_and_patch_restoration
        log_rotation_retains_newest_archives rotation_failure_preserves_active_file
        log_permissions_change_while_running log_destination_disappears
        full_log_queue_drops_new_events notification_limits submit_after_close_is_dropped
        oversized_log_record_is_rejected_before_queueing upstream_http_rejects_non_error_status
        stable_token_domain_separation notification_limit_is_process_wide
        observation_truncates_deep_and_excess_matches observation_stops_scanning_after_hit_limit
        observation_preserves_secrets_resembling_mapping_tokens
        observation_submit_does_not_hold_lock_while_building_job)
    add_core_group(discovery_observation_fork NO_LEAKS
        observation_oversized_submit_does_not_copy_payload)
    add_core_group(discovery_encoding encoded_object_keys encoded_and_split_input job_expiry_boundary)
    add_core_group(discovery_processing
        discovery_clear_during_processing discovery_expiration_between_pages
        discovery_worker_options_and_order discovery_lifecycle
        candidate_preview_and_instance_isolation public_literals_matcher_is_cached
        source_file_read_reaches_eof_without_reported_size source_macro_at_end_of_file
        source_trailing_qualified_namespace_terminator)
    add_core_group(discovery_secrets
        project_secret_rotation literal_matcher_matches_many_overlapping_secrets
        secret_source_cache_rotation_failure_and_deletion
        secret_source_env_refresh_and_immediate_mode
        secret_source_refresh_does_not_block_existing_snapshot
        secret_source_rejects_oversized_env_value
        secret_source_truncates_at_distinct_secret_limit)
    add_core_group(masking_detectors
        contextual_financial_government_ids unicode_detection_views document_person_evidence
        structured_person_candidates structured_delimited_skips_non_header_delimiters
        trusted_entity_boundaries filesystem_path_masking
        mac_address_masking bic_swift_masking vin_masking imei_masking iccid_masking
        crypto_wallet_masking continuation_context_rejects_near_zero_probability
        continuation_context_edge_cases
        simd_byte_kernels_parity simd_unicode_view_flags)
    add_core_group(ner_internals ner_extend_span_respects_digit_boundaries window_cache_accounts_container_overhead)
    add_core_group(masking_engine
        masking guard_and_fast_scanner_regressions literal_matcher_dense_ids_parity
        detection_overlap_resolution_is_deterministic
        masking_tokens_lookup_rescope_and_limits)
    add_core_group(core_utilities
        ner_policy_types_and_detector_defaults ner_loader_validation_and_tokenizer_failure
        json_filter_lookup_and_value_matching
        json_parse_callback_lvalue_reference_and_no_copy
        notifications_copy_move_limiter_and_emit)
    add_core_group(mcp_edges
        mcp_media_inspection_and_protection mcp_prepare_request_and_result_edges)
    add_core_group(async_log
        async_log_disabled_console_queue_and_errors
        async_log_file_append_rotation_and_recovery)
    add_core_group(config_parse
        config_parse_validation_helpers config_parse_providers_gateway_and_issues
        config_from_env_sections_overrides_and_errors config_pseudonym_defaults_and_key_files
        editable_settings_reflect_validated_env_overrides)
    add_core_group(credentials
        credential_context_detection credentials_redacted_by_default_with_explicit_overrides
        secret_format_fixture prose_pii_fixture multilingual_local_pii_fixture
        deterministic_pii_detection vendor_secret_boundary_regressions
        phone_pair_split_matches_individual_masks gateway_credential_fingerprint_is_keyed)
    add_core_group(context
        json_context_field_paths_aliases_and_protocol_ids
        stable_pseudonyms_are_scoped_and_request_local inflected_repeated_mentions
        document_surnames repeated_mentions_reuse_within_request streamed_field_rules)
    add_core_group(protocol
        requests sse native_validation_and_serialized_arguments stream_errors_and_limits
        chat_options agent_tool_history_and_signed_blocks
        streamed_tool_arguments_are_valid_json chat_tool_arguments
        native_tool_name_budget_tracks_active_slots
        chat_releases_completed_tool_names)
    add_core_group(multimodal_inspection
        multimodal_text_inspection_and_media_policy
        multimodal_inspect_passes_and_redacts_text_media
        multimodal_ocr_and_mcp_media_inspection)
    add_core_group(multimodal_evidence
        autoreview_round1_media_inspection_boundaries
        autoreview_round2_media_inspection_boundaries multimodal_real_ocr_jpeg_media
        autoreview_round2_evidence_and_context_fixes
        restore_rules_separate_text_and_tool_arguments)
    add_core_group(cache_eviction
        lru_expiry_and_negative_entries cache_bypasses_and_memory_bound
        expiration_during_unrelated_computation concurrent_eviction_in_one_shard
        single_flight_success_and_failure)
    add_core_group(cache_policy
        reject_invalid_settings cache_keeps_masks_request_local
        idle_worker_helps_and_propagates_errors allowlist_is_exact_and_rule_scoped)
    add_core_group(cache_regex
        serial_paths_and_parallel_regex regex_policy_actions_survive_cache_and_overlaps)
    add_core_group(cache_adaptive
        parallel_strategy_dispatch_order
        adaptive_weights_cold_start_and_clamping
        adaptive_weights_reject_invalid_and_nonfinite_values
        adaptive_scheduler_validates_layout_and_options
        adaptive_scheduler_rebalance_rules
        adaptive_samples_and_cache_hits
        adaptive_scoped_extras_merge_with_snapshot
        adaptive_scheduler_pending_samples_and_concurrent_recording
        adaptive_patterns_contains_secret_and_mixed_order
        adaptive_regex_shards_across_action_groups
        adaptive_scheduler_export_requires_shared_ownership
        adaptive_rebalance_preserves_guard_and_scan_results
        adaptive_active_pattern_cache_invalidates_on_rebalance
        adaptive_builtin_allowlist_matches_serial)
    add_core_group(cache_overlap
        ane_overlap_matches_serial_detection_and_counts
        ane_overlap_uses_dedicated_worker_and_only_enables_for_ane
        ane_overlap_propagates_errors_and_respects_shadow
        ane_overlap_early_policy_block_waits_for_ner
        ane_overlap_concurrent_masking_is_cache_safe)
    add_core_group(protocol_edges
        chat_option_boundaries chat_text_blocks_and_nullable_tool_content
        reject_invalid_choices_and_stream_indices interleaved_tool_argument_fragments
        malformed_final_frame_is_not_completion
        stream_finalization_preserves_metadata_and_partial_text
        ner_covers_metadata_and_immutable_fields json_policy_unknown_fields
        native_rejects_invalid_shapes_and_protected_fields
        native_embedded_json_and_opaque_history
        gemini_stream_metadata_tools_and_finish
        native_pending_fragments_are_isolated_by_output
        native_stream_limits_unresolved_fragments
        messages_flush_only_at_matching_stop_or_terminal)
    add_core_group(fast_response
        fast_response_restores_escaped_unicode_and_control_strings
        fast_response_tool_arguments_valid_and_invalid_json
        fast_response_usage_capture_matches_legacy
        fast_response_fallbacks_preserve_state_and_errors
        fast_response_enforces_restored_byte_limit
        fast_response_rejects_excessive_raw_nesting_before_parsing)
    add_core_group(adapters adapter_dispatch_and_text_scan)
    add_core_group(streaming
        byte_budget_leases_and_reset framer_accepts_arbitrary_chunks
        long_stream_budget_release_and_error_cleanup
        disabled_restore_streams_native_tool_arguments_unchanged
        interleaved_chat_choices_restore_independently)
    if(CAMOAI_ONNXRUNTIME_ROOT)
        add_executable(camo_ner_tokens tests/ner_tokens.cpp ${CAMO_NER_SOURCES})
        target_include_directories(camo_ner_tokens SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
        target_compile_definitions(camo_ner_tokens PRIVATE CAMOAI_WITH_ONNX CAMOAI_TEST_NER_TRACE)
        if(CAMO_COREML_LIBS)
            target_compile_definitions(camo_ner_tokens PRIVATE CAMOAI_WITH_COREML)
            target_link_libraries(camo_ner_tokens PRIVATE ${CAMO_COREML_LIBS})
        endif()
        target_link_libraries(camo_ner_tokens PRIVATE camo_core re2::re2)
        add_executable(camo_ner_window_bench tests/ner_window_bench.cpp)
        target_include_directories(camo_ner_window_bench SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
        target_compile_definitions(camo_ner_window_bench PRIVATE CAMOAI_WITH_ONNX)
        if(CAMO_COREML_LIBS)
            target_compile_definitions(camo_ner_window_bench PRIVATE CAMOAI_WITH_COREML)
        endif()
        target_link_libraries(camo_ner_window_bench PRIVATE camo_core re2::re2)
    endif()

    # Reuse the production proxy entry point and configuration, instrumenting only masking.
    get_target_property(proxy_sources camoai SOURCES)
    add_executable(camo_exact_proxy ${proxy_sources} tests/proxy_spans.cpp ${CAMO_MASKING_SOURCES})
    target_include_directories(camo_exact_proxy PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/generated")
    add_dependencies(camo_exact_proxy camoai_dashboard_assets)
    target_compile_definitions(camo_exact_proxy PRIVATE CAMOAI_TEST_PROXY_SPANS CAMOAI_VERSION="${PROJECT_VERSION}")
    target_link_libraries(camo_exact_proxy PRIVATE camo_core CURL::libcurl re2::re2 hwy::hwy Threads::Threads)

    add_executable(camo_exact_spans tests/exact_spans.cpp ${CAMO_MASKING_SOURCES} src/app/config.cpp src/app/config_parse.cpp)
    target_compile_definitions(camo_exact_spans PRIVATE CAMOAI_TEST_SPANS)
    if(CAMOAI_ONNXRUNTIME_ROOT)
        target_compile_definitions(camo_exact_spans PRIVATE CAMOAI_TEST_NER_AVAILABLE)
    endif()
    target_link_libraries(camo_exact_spans PRIVATE camo_core CURL::libcurl re2::re2 hwy::hwy Threads::Threads)

    add_executable(camo_property_tests tests/properties.cpp)
    target_link_libraries(camo_property_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    add_test(NAME properties COMMAND camo_property_tests)
    set_tests_properties(properties PROPERTIES TIMEOUT 180
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")

    add_executable(camo_identifier_catalog_tests tests/identifier_catalog.cpp)
    target_link_libraries(camo_identifier_catalog_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    add_test(NAME identifier_catalog COMMAND camo_identifier_catalog_tests)
    set_tests_properties(identifier_catalog PROPERTIES TIMEOUT 60
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")

    if(CAMOAI_FUZZING)
        foreach(harness IN ITEMS fuzz_masking fuzz_stream fuzz_config fuzz_compression fuzz_text fuzz_usage)
            add_executable(camo_${harness} tests/${harness}.cpp)
            target_link_libraries(camo_${harness} PRIVATE camo_core)
            if(harness STREQUAL "fuzz_config")
                target_sources(camo_${harness} PRIVATE src/app/config_parse.cpp)
                target_link_libraries(camo_${harness} PRIVATE CURL::libcurl)
            endif()
            target_compile_options(camo_${harness} PRIVATE -fsanitize=fuzzer)
            target_link_options(camo_${harness} PRIVATE -fsanitize=fuzzer,address,undefined)
        endforeach()
    endif()

    add_executable(camo_provider_contract_tests tests/provider_contracts.cpp)
    add_dependencies(camo_provider_contract_tests camoai)
    target_compile_definitions(camo_provider_contract_tests PRIVATE
        CAMO_TEST_PROXY="$<TARGET_FILE:camoai>"
        CAMO_TEST_CONTRACTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    target_link_libraries(camo_provider_contract_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    add_test(NAME provider_contracts COMMAND camo_provider_contract_tests)
    set_tests_properties(provider_contracts PROPERTIES TIMEOUT ${http_timeout}
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    if(CAMOAI_LEAKS)
        add_test(NAME leaks_cli COMMAND ${CAMOAI_LEAKS} --atExit -- $<TARGET_FILE:camoai> scan --file scan.txt --json)
        set_tests_properties(leaks_cli PROPERTIES LABELS memory TIMEOUT 240
            ENVIRONMENT "MallocStackLogging=1" FAIL_REGULAR_EXPRESSION "[1-9][0-9]* leaks? for")
    endif()
    check_cli(help 0)

    find_program(CAMOAI_PYTHON3 python3)
    if(CAMOAI_PYTHON3)
        execute_process(COMMAND ${CAMOAI_PYTHON3} -c "import jsonschema"
            RESULT_VARIABLE CAMOAI_JSONSCHEMA_RESULT OUTPUT_QUIET ERROR_QUIET)
        if(CAMOAI_JSONSCHEMA_RESULT EQUAL 0)
            foreach(group IN ITEMS docs examples_core examples_integrations
                    invalid_server invalid_privacy invalid_detection
                    invalid_encoding_runtime invalid_providers invalid_gateway
                    valid_privacy valid_runtime_controls valid_routing valid_gateway)
                add_test(NAME config_schema_${group} COMMAND ${CAMOAI_PYTHON3}
                    ${CMAKE_CURRENT_SOURCE_DIR}/scripts/config_schema.py check
                    $<TARGET_FILE:camoai> ${group})
                set_tests_properties(config_schema_${group} PROPERTIES TIMEOUT 180)
            endforeach()
        else()
            message(STATUS "Skipping config_schema test: Python jsonschema module not found")
        endif()
        add_test(NAME camoai_asset_manifest COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/camoai_assets.py)
        set_tests_properties(camoai_asset_manifest PROPERTIES TIMEOUT 120)
        add_test(NAME ner_ablation_scripts COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_ablation.py)
        set_tests_properties(ner_ablation_scripts PROPERTIES TIMEOUT 180
            ENVIRONMENT "CAMOAI_EXACT_SPANS=$<TARGET_FILE:camo_exact_spans>")
        add_test(NAME privaite_bench_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/privaite_bench.py synthetic
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/privaite_bench_synthetic.json)
        set_tests_properties(privaite_bench_synthetic PROPERTIES TIMEOUT 300)
        add_test(NAME privaite_bench_cli COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_privaite_bench.py)
        set_tests_properties(privaite_bench_cli PROPERTIES TIMEOUT 60)
        add_test(NAME exact_proxy_spans COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_exact_proxy.py $<TARGET_FILE:camo_exact_proxy>)
        add_test(NAME exact_spans COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/exact_spans.py $<TARGET_FILE:camo_exact_spans> --test)
        foreach(shard RANGE 1 5)
            add_test(NAME secret_formats_synthetic_${shard} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_secret_formats.py
                --binary $<TARGET_FILE:camoai> --shard ${shard}/5
                --output ${CMAKE_CURRENT_BINARY_DIR}/secret_formats_${shard}.json)
            set_tests_properties(secret_formats_synthetic_${shard} PROPERTIES TIMEOUT 300)
        endforeach()
        add_test(NAME independent_corpus
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py)
        add_test(NAME independent_invalid_config
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py
            --binary $<TARGET_FILE:camoai>)
        set_tests_properties(independent_invalid_config PROPERTIES WILL_FAIL TRUE
            ENVIRONMENT "CAMOAI_CONFIG=${CMAKE_CURRENT_BINARY_DIR}/missing-independent-config.json")
        foreach(shard RANGE 1 8)
            add_test(NAME independent_dev_scan_${shard}
                COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py
                --binary $<TARGET_FILE:camoai> --shard ${shard}/8)
        endforeach()
        if(UNIX)
            add_test(NAME independent_quality_regressions
                COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_independent_eval.py)
        endif()
        add_test(NAME independent_quality_dev
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_independent_quality.py
            --binary $<TARGET_FILE:camoai> --split dev)
        add_test(NAME independent_quality_heldout
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_independent_quality.py
            --binary $<TARGET_FILE:camoai> --split heldout)
        set_tests_properties(independent_quality_dev independent_quality_heldout
            PROPERTIES TIMEOUT 300)
        add_test(NAME prediction_diff COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/prediction_diff.py)
        add_test(NAME measure_b46 COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_measure_b46.py)
        add_test(NAME config_schema_cli COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_config_schema.py)
        set_tests_properties(config_schema_cli PROPERTIES TIMEOUT 60)
        add_test(NAME packaging_contracts COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_packaging_contracts.py)
        set_tests_properties(packaging_contracts PROPERTIES TIMEOUT 60)
        find_program(CAMOAI_OPENSSL openssl)
        if(CAMOAI_OPENSSL)
            add_test(NAME tls_proxy COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_proxy_test.py)
            set_tests_properties(tls_proxy PROPERTIES TIMEOUT 300)
        else()
            message(STATUS "Skipping tls_proxy test: openssl not found")
        endif()
        foreach(shard RANGE 1 6)
            add_test(NAME prose_pii_synthetic_${shard} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_prose_pii.py
                --binary $<TARGET_FILE:camoai> --shard ${shard}/6
                --output ${CMAKE_CURRENT_BINARY_DIR}/prose_pii_${shard}.json)
            set_tests_properties(prose_pii_synthetic_${shard} PROPERTIES TIMEOUT 300)
        endforeach()
        add_test(NAME span_reconstruction COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/validate_span_reconstruction.py
            --fixture ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/span_reconstruction.json
            --output ${CMAKE_CURRENT_BINARY_DIR}/span_reconstruction.json)
        set_tests_properties(span_reconstruction PROPERTIES TIMEOUT 180)
        add_test(NAME detector_profile_smoke_detector COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/profile_detection.py
            --binary $<TARGET_FILE:camoai> --input ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/performance_input.txt
            --detector email --iterations 10 --repeats 1 --cold-runs 1 --requests 5 --mode detector
            --output ${CMAKE_CURRENT_BINARY_DIR}/detector_profile_smoke_detector.json)
        set_tests_properties(detector_profile_smoke_detector PROPERTIES TIMEOUT 300)
        add_test(NAME detector_profile_smoke_proxy_cold COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/profile_detection.py
            --binary $<TARGET_FILE:camoai> --input ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/performance_input.txt
            --cold-runs 1 --mode proxy --skip-warm
            --output ${CMAKE_CURRENT_BINARY_DIR}/detector_profile_smoke_proxy_cold.json)
        set_tests_properties(detector_profile_smoke_proxy_cold PROPERTIES TIMEOUT 300)
        add_test(NAME detector_profile_smoke_proxy_warm COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/profile_detection.py
            --binary $<TARGET_FILE:camoai> --input ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/performance_input.txt
            --repeats 1 --requests 2 --mode proxy --skip-cold
            --output ${CMAKE_CURRENT_BINARY_DIR}/detector_profile_smoke_proxy_warm.json)
        set_tests_properties(detector_profile_smoke_proxy_warm PROPERTIES TIMEOUT 300)
        foreach(shard RANGE 1 3)
            add_test(NAME multilingual_local_pii_${shard} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_multilingual_coverage.py
                --binary $<TARGET_FILE:camoai> --shard ${shard}/3
                --enabled nl_bsn --enabled regon
                --output ${CMAKE_CURRENT_BINARY_DIR}/multilingual_local_pii_${shard}.json)
            set_tests_properties(multilingual_local_pii_${shard} PROPERTIES TIMEOUT 300)
        endforeach()
        foreach(system IN ITEMS inspect reject strip block ocr)
            add_test(NAME multimodal_synthetic_${system} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/benchmark_multimodal.py
                --binary $<TARGET_FILE:camoai> --system ${system}
                --output ${CMAKE_CURRENT_BINARY_DIR}/multimodal_synthetic_${system}.json)
            set_tests_properties(multimodal_synthetic_${system} PROPERTIES TIMEOUT 300)
        endforeach()
        foreach(detector IN ITEMS email connection_string phone
                ipv4 calendar_date)
            add_test(NAME detector_evidence_synthetic_${detector} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/compare_detector_evidence.py
                --binary $<TARGET_FILE:camoai> --detector ${detector}
                --output ${CMAKE_CURRENT_BINARY_DIR}/detector_evidence_${detector}.json)
            set_tests_properties(detector_evidence_synthetic_${detector} PROPERTIES TIMEOUT 300)
        endforeach()
        foreach(shard RANGE 1 2)
            add_test(NAME detector_evidence_synthetic_combined_${shard} COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/compare_detector_evidence.py
                --binary $<TARGET_FILE:camoai> --detector combined --case-shard ${shard}/2
                --output ${CMAKE_CURRENT_BINARY_DIR}/detector_evidence_combined_${shard}.json)
            set_tests_properties(detector_evidence_synthetic_combined_${shard} PROPERTIES TIMEOUT 300)
        endforeach()
        add_test(NAME proxy_comparison_smoke COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/compare_proxies.py
            --binary $<TARGET_FILE:camoai> --sizes 256 --concurrency 1,2 --requests 3
            --output ${CMAKE_CURRENT_BINARY_DIR}/proxy_comparison_smoke.json)
        set_tests_properties(proxy_comparison_smoke PROPERTIES TIMEOUT 300)
        add_test(NAME agent_workflow_replay COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/benchmark_agents.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/agent_workflow_replay.json)
        set_tests_properties(agent_workflow_replay PROPERTIES TIMEOUT 300)
        add_test(NAME ner_parity_comparison COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/ner_parity.py)
        if(CAMOAI_ONNXRUNTIME_ROOT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/build-assets/camoai/model_int8.onnx")
            add_test(NAME recheck_probe COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_recheck.py
                --binary $<TARGET_FILE:camoai>
                --config ${CMAKE_CURRENT_SOURCE_DIR}/examples/camoai.ner.example.json
                --threshold 0.99 --margin 0.49 --min-fragments 1 --requests 2
                --output ${CMAKE_CURRENT_BINARY_DIR}/recheck_probe.json)
            set_tests_properties(recheck_probe PROPERTIES TIMEOUT 300)
        endif()
    endif()

    option(CAMOAI_BROWSER_TESTS "Run local dashboard checks in Chrome with playwright-core" OFF)
    find_program(CAMOAI_NODE node)
    if(CAMOAI_BROWSER_TESTS)
        if(NOT CAMOAI_NODE)
            message(FATAL_ERROR "Dashboard browser tests require Node.js")
        endif()
        add_test(NAME dashboard_browser COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_browser.mjs $<TARGET_FILE:camoai>)
        set_tests_properties(dashboard_browser PROPERTIES TIMEOUT 180)
    endif()
    if(CAMOAI_NODE)
        add_test(NAME dashboard_time COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_time.mjs)
        set_tests_properties(dashboard_time PROPERTIES ENVIRONMENT "TZ=UTC;LANG=C;LC_ALL=C")
        add_test(NAME dashboard_tabs COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_tabs.mjs)
    endif()

    add_executable(camo_bench tests/benchmark.cpp)
    target_link_libraries(camo_bench PRIVATE camo_core)
    foreach(mode IN ITEMS uncached cached)
        foreach(size IN ITEMS 2048 8192 32768)
            add_test(NAME cache_benchmark_${mode}_${size} COMMAND camo_bench
                --mode=${mode} --size=${size})
            set_tests_properties(cache_benchmark_${mode}_${size} PROPERTIES TIMEOUT 180)
        endforeach()
    endforeach()

    add_executable(camo_source_bench tests/source_cache_bench.cpp)
    target_link_libraries(camo_source_bench PRIVATE camo_core)
    add_test(NAME source_cache_benchmark COMMAND camo_source_bench)
    set_tests_properties(source_cache_benchmark PROPERTIES TIMEOUT 180)

    add_executable(camo_integration_tests tests/integration_proxy.cpp tests/integration_management.cpp
        tests/integration_management_endpoints.cpp tests/integration_privacy.cpp
        tests/integration_ner.cpp tests/integration_ner_proxy.cpp tests/integration_gateway.cpp tests/websocket.cpp)
    add_dependencies(camo_integration_tests camoai)
    target_compile_definitions(camo_integration_tests PRIVATE CAMO_TEST_PROXY="$<TARGET_FILE:camoai>"
        CAMOAI_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    target_link_libraries(camo_integration_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    target_link_libraries(camo_integration_tests PRIVATE ${CAMO_ZLIB_TARGET} ${CAMO_ZSTD_TARGET})
    add_dependencies(camo_integration_tests camoai)
    function(add_integration_group name)
        set(filter "")
        foreach(case IN LISTS ARGN)
            if(filter STREQUAL "")
                set(filter "integration/${case}")
            else()
                string(APPEND filter ":integration/${case}")
            endif()
        endforeach()
        set_property(DIRECTORY APPEND PROPERTY CAMOAI_REGISTERED_INTEGRATION_CASES ${ARGN})
        add_test(NAME ${name} COMMAND camo_integration_tests
            --run_test=${filter} -- $<TARGET_FILE:camoai>)
        set_tests_properties(${name} PROPERTIES TIMEOUT ${http_timeout}
            FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    endfunction()
    set(http_suites providers gateway stable websocket websocket_shutdown
        websocket_invalid_completion_preserves_history
        sensitive_routing sensitive_route_mode sensitive_route_mode_protocols
        sensitive_redacted_routing sensitive_redacted_route_mode sensitive_alias_route
        sensitive_provider_rules sensitive_pseudonym_scope sensitive_compressed_route_mode
        audit_records_model_and_effort)
    add_executable(camo_notifications_integration_tests tests/integration_notifications.cpp)
    add_dependencies(camo_notifications_integration_tests camoai)
    target_compile_definitions(camo_notifications_integration_tests PRIVATE CAMO_TEST_PROXY="$<TARGET_FILE:camoai>")
    target_link_libraries(camo_notifications_integration_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    target_link_libraries(camo_notifications_integration_tests PRIVATE ${CAMO_ZLIB_TARGET} ${CAMO_ZSTD_TARGET})
    add_test(NAME integration_notifications COMMAND camo_notifications_integration_tests
        --run_test=integration/notifications_enabled_block_notifies -- $<TARGET_FILE:camoai>)
    set_tests_properties(integration_notifications PROPERTIES TIMEOUT ${http_timeout}
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    set(CAMOAI_TEST_NER_DIR "" CACHE PATH "Optional Xenova/bert-base-NER test fixture")
    if(CAMOAI_ONNXRUNTIME_ROOT)
        target_include_directories(camo_integration_tests SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
        target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_WITH_ONNX)
        if(CAMO_COREML_LIBS)
            target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_WITH_COREML)
        endif()
    endif()
    add_test(NAME ner_contracts COMMAND camo_integration_tests
        --run_test=ner_contract_config_validation:ner_contract_stub_detector_paths
        -- $<TARGET_FILE:camoai>)
    set_tests_properties(ner_contracts PROPERTIES TIMEOUT ${http_timeout}
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    if(CAMOAI_ONNXRUNTIME_ROOT AND CAMOAI_TEST_NER_DIR)
        target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_TEST_NER_DIR="${CAMOAI_TEST_NER_DIR}")
        if(CAMO_COREML_LIBS)
            target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_TEST_HAS_COREML)
        endif()
        list(APPEND http_suites ner)
        set(ner_regression_cases
            ner_multilingual_verified_metrics
            ner_multiple_models_overlapping_predictions_and_unicode
            ner_unigram_tokenizer_unicode_offsets
            ner_unigram_standalone_metaspace_offsets
            ner_window_cache_reuses_prefix_windows
            ner_recheck_discards_fragment_past_deadline
            ner_privacy_profile_actions
            ner_coreml_backend_validation_and_fallback)
        set(coremml_assets_dir "${CMAKE_CURRENT_SOURCE_DIR}/build-assets/camoai")
        set(coremml_test_model "${coremml_assets_dir}/pii_ane_256.mlpackage")
        set(coremml_test_env "")
        if(CAMO_COREML_LIBS AND EXISTS "${coremml_test_model}"
                AND EXISTS "${coremml_assets_dir}/model_int8.onnx"
                AND EXISTS "${coremml_assets_dir}/tokenizer.json"
                AND EXISTS "${coremml_assets_dir}/config.json")
            list(APPEND ner_regression_cases
                ner_coreml_model_backends_and_shape
                ner_coreml_runtime_failure_degrades_once)
            set(coremml_test_env
                "CAMOAI_TEST_COREML_MODEL=${coremml_test_model}"
                "CAMOAI_TEST_CAMOAI_DIR=${coremml_assets_dir}")
        endif()
        set(ner_filter "")
        foreach(case IN LISTS ner_regression_cases)
            if(ner_filter STREQUAL "")
                set(ner_filter "${case}")
            else()
                string(APPEND ner_filter ":${case}")
            endif()
        endforeach()
        add_test(NAME ner_regressions COMMAND camo_integration_tests
            --run_test=${ner_filter}
            -- $<TARGET_FILE:camoai>)
        set_tests_properties(ner_regressions PROPERTIES TIMEOUT ${http_timeout}
            LABELS "ner_model"
            FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
        if(coremml_test_env)
            set_tests_properties(ner_regressions PROPERTIES ENVIRONMENT "${coremml_test_env}")
        endif()
    endif()
    # integration/opt_in_gateway is a manual external-gateway probe and stays out of
    # CTest because CI has no provisioned gateway/model. The local HTTP contract is
    # covered by integration/local_messages_gateway in the integration_jobs group.
    foreach(suite IN LISTS http_suites)
        add_test(NAME ${suite} COMMAND camo_integration_tests
            --run_test=${suite} -- $<TARGET_FILE:camoai>)
        set_tests_properties(${suite} PROPERTIES TIMEOUT ${http_timeout}
            FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    endforeach()
    add_integration_group(integration_http_encoding compressed_requests encoded_response_keys)
    add_integration_group(integration_http_limits connection_limit_is_distinct error_metrics_without_management
        overload_retry_after_header)
    add_integration_group(integration_keep_alive http_keep_alive_frees_worker keep_alive_idle_eviction
        keep_alive_hub_trims_large_buffers keep_alive_max_requests_closes_connection)
    add_integration_group(integration_keep_alive_idle keep_alive_idle_timeout)
    add_integration_group(integration_shutdown_grace shutdown_grace_does_not_delay_idle_exit
        shutdown_grace_deadline_covers_slow_upload shutdown_grace_completes_in_flight_upload
        shutdown_grace_drains_parked_keep_alive_request shutdown_cancels_upstream_retry_wait
        second_shutdown_signal_forces_immediate_exit)
    add_integration_group(integration_streaming passthrough_streaming passthrough_gemini_streaming stream_handoff_frees_http_worker stream_handoff)
    add_integration_group(integration_jobs background_job_scope local_messages_gateway)
    add_integration_group(integration_shadow_mode shadow_mode_audit_only)
    add_integration_group(integration_sensitive_jobs sensitive_background_jobs sensitive_background_jobs_route_mode)
    add_integration_group(integration_discovery_projects discovery_projects_and_mcp)
    add_integration_group(integration_discovery_stream discovery_only_stream)
    add_integration_group(integration_dashboard local_dashboard dashboard_inspect_config_and_pagination management_endpoints
        trace_stream_event inspect_enrichment_restore_and_validation
        inspect_credential_fields_keep_stronger_actions inspect_semantic_restore_and_redaction_matching
        detection_counts_disabled_hides_trace_counts
        doctor_validation_and_configuration doctor_validation_with_detection_counts_disabled
        doctor_requires_dashboard
        shadow_trace_metadata passthrough_trace_metadata
        settings_defaults_and_updates_include_server_keys
        settings_concurrent_disjoint_updates_persist settings_partial_revert_reloads_active_policy
        settings_null_credential_fields_restore_defaults)
    add_integration_group(integration_json_filter json_filter_value_types)
    add_integration_group(integration_management_profiles profiles_and_routes)
    add_integration_group(integration_management_profile_reload management_reload_in_flight
        adaptive_reload_in_flight)
    add_integration_group(integration_management_reload_failure management_reload_failure)
    add_integration_group(integration_management_reload_reject reload_rejects_restart_only_changes)
    add_integration_group(integration_management_shutdown shutdown_drains_logs)
    add_integration_group(integration_management_log_files log_file_rotation log_file_recovery_and_gaps
        log_file_recovery_moves_backup_to_oldest log_file_backup_name_error log_file_failed_name_error
        log_file_backup_name_inspection_error log_file_verify_failure_after_start log_file_rotating_verify_failure)
    add_integration_group(integration_limits_concurrency default_concurrency_leaves_http_capacity)
    add_integration_group(integration_limits_routes local_routes_and_limits)
    add_integration_group(integration_privacy_secret_source secret_source_failure_is_a_stable_503)
    add_integration_group(integration_privacy_unknown_fields privacy_unknown_fields_config)
    add_integration_group(integration_privacy_credentials credential_context_outbound_payload
        credential_redaction_json_sse_tools)
    add_integration_group(integration_privacy_json_context json_context_outbound_payload)
    add_integration_group(integration_protocol_tool_blocks responses_tool_result_block_lists_are_checked)
    add_integration_group(integration_gateway_auth gateway_auth_scopes_and_management gateway_limits_and_leases)
    add_integration_group(integration_gateway_rotation_reload gateway_rotation_and_reload)
    add_integration_group(integration_gateway_credential_fingerprint gateway_credential_fingerprint_uses_ephemeral_key
        gateway_credential_fingerprint_uses_configured_key)
    add_integration_group(integration_gateway_websocket_jobs gateway_websocket_and_background_jobs)
    add_integration_group(integration_reject_management_settings reject_invalid_management_settings)
    add_integration_group(integration_reject_management_shape reject_invalid_management_shape)
    add_integration_group(integration_reject_pseudonyms reject_invalid_pseudonyms)
    add_integration_group(integration_reject_codex_models reject_invalid_codex_models)
    add_integration_group(integration_reject_root_fields reject_invalid_root_fields)
    add_integration_group(integration_reject_detection_settings reject_invalid_detection_settings)
    add_integration_group(integration_reject_provider_urls reject_invalid_provider_urls)
    add_integration_group(integration_reject_provider_credentials reject_invalid_provider_credentials)
    add_integration_group(integration_reject_provider_defaults reject_invalid_provider_defaults)
    add_integration_group(integration_reject_server_timing reject_invalid_server_timing)
    add_integration_group(integration_reject_server_workers reject_invalid_server_workers)
    add_integration_group(integration_reject_server_limits reject_invalid_server_limits)
    add_integration_group(integration_reject_privacy_fields reject_invalid_privacy_fields)
    add_integration_group(integration_reject_privacy_shape reject_invalid_privacy_shape)
    add_integration_group(integration_reject_server_network reject_invalid_server_network)
    get_directory_property(camo_registered_integration_cases CAMOAI_REGISTERED_INTEGRATION_CASES)
    string(REPLACE ";" "\n" camo_registered_integration_lines "${camo_registered_integration_cases}")
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/registered_integration_cases.txt"
        CONTENT "${camo_registered_integration_lines}\n")
    add_test(NAME integration_case_registration COMMAND ${CMAKE_COMMAND}
        -DBINARY=$<TARGET_FILE:camo_integration_tests>
        -DREGISTERED_FILE=${CMAKE_CURRENT_BINARY_DIR}/registered_integration_cases.txt
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration_case_registration.cmake)
    set_tests_properties(integration_case_registration PROPERTIES TIMEOUT 60)
endif()

option(CAMOAI_COVERAGE "Instrument CamoAI sources for LLVM coverage" OFF)
if(CAMOAI_COVERAGE)
    foreach(target IN ITEMS camo_core camoai)
        target_compile_options(${target} PRIVATE -fprofile-instr-generate -fcoverage-mapping -O0)
        # Highway includes byte_kernels.cpp once per SIMD target; LLVM coverage
        # mappings collide across those copies, so instrument only the baseline.
        target_compile_definitions(${target} PRIVATE HWY_COMPILE_ONLY_STATIC)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # ELF continuous profiling needs the bias variable used by %c.
            target_compile_options(${target} PRIVATE -mllvm -runtime-counter-relocation)
        endif()
    endforeach()
    target_link_options(camo_core PUBLIC -fprofile-instr-generate)
    if(TARGET camo_bench)
        target_compile_definitions(camo_bench PRIVATE CAMOAI_BENCH_COVERAGE)
    endif()
endif()

option(CAMOAI_AGENT_TESTS "Run installed Codex and Claude Code against a local test provider" OFF)
if(BUILD_TESTING AND CAMOAI_AGENT_TESTS)
    find_program(CODEX_CLI codex REQUIRED)
    find_program(CLAUDE_CLI claude REQUIRED)
    add_executable(camo_agent_provider tests/agent_provider.cpp)
    target_link_libraries(camo_agent_provider PRIVATE Boost::headers camo_json Threads::Threads)
    add_test(NAME agents COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/agents.sh"
        $<TARGET_FILE:camoai> $<TARGET_FILE:camo_agent_provider>)
    # Extra CLI checks include provider retry delays for deliberate policy blocks.
    set_tests_properties(agents PROPERTIES TIMEOUT 600 SKIP_RETURN_CODE 77)
endif()

# Ad-hoc sign every test executable with get-task-allow so macOS debugging and
# leak tools (leaks, lldb, malloc_history) can inspect writable memory. Keep
# production binaries such as camoai free of this debugging entitlement.
if(APPLE AND BUILD_TESTING)
    find_program(CAMOAI_CODESIGN_EXECUTABLE codesign)
    if(CAMOAI_CODESIGN_EXECUTABLE)
        set(CAMOAI_DEBUG_ENTITLEMENTS "${CMAKE_CURRENT_BINARY_DIR}/camoai-test-debug.entitlements")
        file(GENERATE OUTPUT "${CAMOAI_DEBUG_ENTITLEMENTS}" CONTENT [=[<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
]=])
        get_directory_property(camo_test_targets DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" BUILDSYSTEM_TARGETS)
        foreach(target IN LISTS camo_test_targets)
            if(target STREQUAL "camoai")
                continue()
            endif()
            get_target_property(target_type "${target}" TYPE)
            if(target_type STREQUAL "EXECUTABLE")
                add_custom_command(TARGET ${target} POST_BUILD
                    # Suppress codesign's harmless "replacing existing signature"
                    # stderr noise, but surface its output if signing fails.
                    COMMAND sh -c [=[out=$("$1" --force --sign - --timestamp=none --entitlements "$2" "$3" 2>&1) || { printf '%s\n' "$out" >&2; exit 1; };]=] sh "${CAMOAI_CODESIGN_EXECUTABLE}"
                        "${CAMOAI_DEBUG_ENTITLEMENTS}" "$<TARGET_FILE:${target}>"
                    VERBATIM)
            endif()
        endforeach()
    else()
        message(STATUS "codesign not found; test binaries will not be made debuggable")
    endif()
endif()

include(packaging/CPackConfig.cmake)
include(CPack)
