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
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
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
        set_target_properties(CURL::libcurl PROPERTIES
            IMPORTED_LOCATION "${camo_sdk}/usr/lib/libcurl.tbd"
            INTERFACE_INCLUDE_DIRECTORIES "${camo_sdk}/usr/include")
    endif()
endif()
if(NOT TARGET CURL::libcurl)
    find_package(CURL 7.63 REQUIRED)
endif()
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(zstd CONFIG QUIET)
set(CAMO_ZSTD_TARGET "")
foreach(candidate IN ITEMS zstd::libzstd_shared zstd::libzstd_static zstd::zstd zstd::libzstd)
    if(NOT CAMO_ZSTD_TARGET AND TARGET ${candidate})
        set(CAMO_ZSTD_TARGET ${candidate})
    endif()
endforeach()
if(NOT CAMO_ZSTD_TARGET)
    find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)
    find_library(ZSTD_LIBRARY zstd REQUIRED)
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

find_package(nlohmann_json 3.11 CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
    set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG 65ee68451d8eb2b5f3a30b410476ab83deb3289b)
    FetchContent_MakeAvailable(json)
    camo_mark_system_includes(nlohmann_json::nlohmann_json)
endif()

# Use system, vcpkg or Conan packages when available; otherwise bundle RE2 and
# Abseil into the executable so users do not need their shared libraries.
set(BUILD_SHARED_LIBS OFF)
find_package(absl CONFIG QUIET)
if(NOT TARGET absl::base)
    set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(ABSL_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    # 2026-12-22: post-PR #2484 master commit (GCC sanitizer build fix) so
    # UBSan builds with GCC. Also new enough for RE2's non-deprecated Abseil
    # locking API.
    FetchContent_Declare(abseil GIT_REPOSITORY https://github.com/abseil/abseil-cpp.git
        GIT_TAG 1501656e6cdb6ad8c408010b907dfacf9279d8bf)
    FetchContent_MakeAvailable(abseil)
    camo_mark_system_includes(absl::base)
endif()
find_package(re2 CONFIG QUIET)
if(NOT TARGET re2::re2)
    set(RE2_INSTALL OFF CACHE BOOL "" FORCE)
    set(RE2_BUILD_TESTING OFF CACHE BOOL "" FORCE)
    # 2026-12-08: uses non-deprecated Abseil MutexLock/lock APIs.
    FetchContent_Declare(re2 GIT_REPOSITORY https://github.com/google/re2.git
        GIT_TAG bacc11854a14cb9dc628f95a489c611a15268431)
    FetchContent_MakeAvailable(re2)
    camo_mark_system_includes(re2::re2)
endif()

find_package(yaml CONFIG QUIET)
find_package(libyaml CONFIG QUIET)
set(CAMO_YAML_TARGET "")
foreach(candidate IN ITEMS yaml yaml::yaml libyaml::libyaml)
    if(NOT CAMO_YAML_TARGET AND TARGET ${candidate})
        set(CAMO_YAML_TARGET ${candidate})
    endif()
endforeach()
if(NOT CAMO_YAML_TARGET)
    find_path(YAML_INCLUDE_DIR yaml.h REQUIRED)
    find_library(YAML_LIBRARY yaml REQUIRED)
    add_library(camo_yaml UNKNOWN IMPORTED)
    set_target_properties(camo_yaml PROPERTIES
        IMPORTED_LOCATION "${YAML_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${YAML_INCLUDE_DIR}")
    set(CAMO_YAML_TARGET camo_yaml)
endif()
set(CAMO_MASKING_SOURCES
    src/masking/masking.cpp
    src/masking/tokens.cpp
    src/masking/pattern_config.cpp
    src/masking/restore.cpp
    src/masking/pattern_scanners.cpp
    src/masking/scanners/email.cpp
    src/masking/scanners/bearer.cpp
    src/masking/scanners/payment_code.cpp
    src/masking/scanners/date_of_birth.cpp
    src/masking/scanners/pesel.cpp
    src/masking/scanners/regon.cpp
    src/masking/scanners/ssn.cpp
    src/masking/scanners/nip.cpp
    src/masking/scanners/ipv4.cpp
    src/masking/scanners/payment_card.cpp
    src/masking/scanners/phone.cpp
    src/masking/scanners/iban.cpp
    src/masking/validators.cpp
    src/masking/validators_text.cpp
    src/masking/builtin_patterns.cpp
    src/masking/guard_index.cpp
    src/masking/credentials.cpp
    src/masking/json_context.cpp
    src/masking/repeated_mentions.cpp)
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
    src/ner/bert_recheck.cpp
    src/ner/record_id_recovery.cpp)
set(CAMO_MEDIA_SOURCES
    src/masking/media.cpp
    src/masking/media_codec.cpp
    src/masking/media_binary.cpp
    src/masking/media_ocr.cpp)
add_library(camo_core STATIC src/api/adapters.cpp src/masking/encoded.cpp ${CAMO_MEDIA_SOURCES} src/detection/observation.cpp src/detection/discovery.cpp src/api/compression.cpp ${CAMO_MASKING_SOURCES} src/api/protocol.cpp src/api/native.cpp src/api/streaming.cpp ${CAMO_NER_SOURCES} src/core/pseudonyms.cpp
    src/detection/detection_cache.cpp src/detection/work_sharing.cpp)
target_link_libraries(camo_core PRIVATE ${CAMO_YAML_TARGET})
target_compile_features(camo_core PUBLIC cxx_std_23)
if(APPLE AND NOT ICU_ROOT)
    find_path(ICU_ROOT include/unicode/normalizer2.h PATHS /opt/homebrew/opt/icu4c /usr/local/opt/icu4c NO_DEFAULT_PATH)
endif()
find_package(ICU 60 REQUIRED COMPONENTS uc)
# Exact-span test executables also compile masking.cpp directly.
target_link_libraries(camo_core PUBLIC ICU::uc)
target_include_directories(camo_core PUBLIC src)
target_link_libraries(camo_core PRIVATE ZLIB::ZLIB ${CAMO_ZSTD_TARGET})
target_link_libraries(camo_core PUBLIC nlohmann_json::nlohmann_json Boost::headers PRIVATE re2::re2 Threads::Threads)

if(NOT APPLE)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(camo_core PRIVATE OpenSSL::Crypto)
endif()

set(CAMOAI_ONNXRUNTIME_ROOT "" CACHE PATH "Optional ONNX Runtime distribution")
if(CAMOAI_ONNXRUNTIME_ROOT)
    find_library(CAMOAI_ORT_LIBRARY onnxruntime PATHS "${CAMOAI_ONNXRUNTIME_ROOT}/lib" NO_DEFAULT_PATH REQUIRED NO_CACHE)
    target_include_directories(camo_core SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
    target_link_libraries(camo_core PRIVATE "${CAMOAI_ORT_LIBRARY}")
    target_compile_definitions(camo_core PRIVATE CAMOAI_WITH_ONNX)
endif()

add_executable(camoai src/app/main.cpp src/app/config.cpp src/app/config_parse.cpp src/app/server.cpp src/http/handler.cpp src/http/routes.cpp src/http/routing.cpp src/http/transport.cpp src/http/async_transport.cpp src/api/responses_socket.cpp src/ops/management.cpp)
target_compile_definitions(camoai PRIVATE CAMOAI_VERSION="${PROJECT_VERSION}")
target_link_libraries(camoai PRIVATE camo_core Boost::headers CURL::libcurl Threads::Threads)
install(TARGETS camoai RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    find_package(Boost 1.83 CONFIG QUIET COMPONENTS unit_test_framework)
    if(NOT TARGET Boost::unit_test_framework)
        find_package(Boost 1.83 REQUIRED COMPONENTS unit_test_framework)
    endif()
    add_executable(camo_detection_bench tests/detection.cpp)
    target_link_libraries(camo_detection_bench PRIVATE camo_core)
    add_test(NAME detection COMMAND camo_detection_bench)
    function(check_cli name expected)
        add_test(NAME ${name} COMMAND ${CMAKE_COMMAND} -DPROXY=$<TARGET_FILE:camoai>
            -DCASE=${name} -DEXPECTED=${expected} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_result.cmake)
    endfunction()
    check_cli(doctor 0)
    check_cli(benchmark_cli 0)
    check_cli(benchmark_bounds 2)
    check_cli(validate 0)
    add_test(NAME config_regressions COMMAND ${CMAKE_COMMAND} -DPROXY=$<TARGET_FILE:camoai>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/config_validation.cmake)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/scan.txt" "person@example.org")
    check_cli(offline 1)
    add_executable(camo_core_tests tests/discovery.cpp tests/core_masking.cpp tests/core_credentials.cpp tests/core_context.cpp tests/core_protocol.cpp tests/core_multimodal.cpp tests/cache.cpp tests/protocol_edges.cpp tests/adapters.cpp tests/streaming.cpp)
    target_compile_definitions(camo_core_tests PRIVATE CAMOAI_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures")
    find_program(CAMOAI_TESSERACT_EXECUTABLE tesseract)
    if(CAMOAI_TESSERACT_EXECUTABLE)
        target_compile_definitions(camo_core_tests PRIVATE
            CAMOAI_TEST_TESSERACT="${CAMOAI_TESSERACT_EXECUTABLE}")
    else()
        message(STATUS "Real OCR media test disabled: tesseract not found")
    endif()
    target_link_libraries(camo_core_tests PRIVATE camo_core Boost::unit_test_framework re2::re2)
    add_test(NAME core COMMAND camo_core_tests)
    if(CAMOAI_ONNXRUNTIME_ROOT)
        add_executable(camo_ner_tokens tests/ner_tokens.cpp ${CAMO_NER_SOURCES})
        target_include_directories(camo_ner_tokens SYSTEM PRIVATE "${CAMOAI_ONNXRUNTIME_ROOT}/include")
        target_compile_definitions(camo_ner_tokens PRIVATE CAMOAI_WITH_ONNX CAMOAI_TEST_NER_TRACE)
        target_link_libraries(camo_ner_tokens PRIVATE camo_core re2::re2)
    endif()

    # Reuse the production proxy entry point and configuration, instrumenting only masking.
    get_target_property(proxy_sources camoai SOURCES)
    add_executable(camo_exact_proxy ${proxy_sources} tests/proxy_spans.cpp ${CAMO_MASKING_SOURCES})
    target_compile_definitions(camo_exact_proxy PRIVATE CAMOAI_TEST_PROXY_SPANS CAMOAI_VERSION="${PROJECT_VERSION}")
    target_link_libraries(camo_exact_proxy PRIVATE camo_core CURL::libcurl re2::re2 Threads::Threads)

    add_executable(camo_exact_spans tests/exact_spans.cpp ${CAMO_MASKING_SOURCES} src/app/config.cpp src/app/config_parse.cpp)
    target_compile_definitions(camo_exact_spans PRIVATE CAMOAI_TEST_SPANS)
    target_link_libraries(camo_exact_spans PRIVATE camo_core CURL::libcurl re2::re2 Threads::Threads)

    add_executable(camo_property_tests tests/properties.cpp)
    target_link_libraries(camo_property_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    add_test(NAME properties COMMAND camo_property_tests)
    set_tests_properties(properties PROPERTIES TIMEOUT 180
        FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")

    if(CAMOAI_FUZZING)
        foreach(harness IN ITEMS fuzz_masking fuzz_stream)
            add_executable(camo_${harness} tests/${harness}.cpp)
            target_link_libraries(camo_${harness} PRIVATE camo_core)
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
    if(APPLE AND CAMOAI_SANITIZER STREQUAL "none")
        find_program(CAMOAI_LEAKS leaks)
        if(CAMOAI_LEAKS)
            add_test(NAME leaks_core COMMAND ${CAMOAI_LEAKS} --atExit -- $<TARGET_FILE:camo_core_tests>)
            add_test(NAME leaks_cli COMMAND ${CAMOAI_LEAKS} --atExit -- $<TARGET_FILE:camoai> scan --file scan.txt --json)
            set_tests_properties(leaks_core leaks_cli PROPERTIES LABELS memory TIMEOUT 240
                ENVIRONMENT "MallocStackLogging=1" FAIL_REGULAR_EXPRESSION "[1-9][0-9]* leaks? for")
        endif()
    endif()
    check_cli(help 0)

    find_program(CAMOAI_PYTHON3 python3)
    if(CAMOAI_PYTHON3)
        execute_process(COMMAND ${CAMOAI_PYTHON3} -c "import jsonschema"
            RESULT_VARIABLE CAMOAI_JSONSCHEMA_RESULT OUTPUT_QUIET ERROR_QUIET)
        if(CAMOAI_JSONSCHEMA_RESULT EQUAL 0)
            add_test(NAME config_schema COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/config_schema.py check $<TARGET_FILE:camoai>)
            set_tests_properties(config_schema PROPERTIES TIMEOUT 180)
        else()
            message(STATUS "Skipping config_schema test: Python jsonschema module not found")
        endif()
        add_test(NAME privaite_bench_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/privaite_bench.py synthetic
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/privaite_bench_synthetic.json)
        set_tests_properties(privaite_bench_synthetic PROPERTIES TIMEOUT 300)
        add_test(NAME exact_proxy_spans COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/test_exact_proxy.py $<TARGET_FILE:camo_exact_proxy>)
        add_test(NAME exact_spans COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/exact_spans.py $<TARGET_FILE:camo_exact_spans> --test)
        add_test(NAME secret_formats_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_secret_formats.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/secret_formats.json)
        set_tests_properties(secret_formats_synthetic PROPERTIES TIMEOUT 300)
        add_test(NAME independent_corpus
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py)
        add_test(NAME independent_invalid_config
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py
            --binary $<TARGET_FILE:camoai>)
        set_tests_properties(independent_invalid_config PROPERTIES WILL_FAIL TRUE
            ENVIRONMENT "CAMOAI_CONFIG=${CMAKE_CURRENT_BINARY_DIR}/missing-independent-config.json")
        add_test(NAME independent_dev_scan
            COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/independent_eval.py
            --binary $<TARGET_FILE:camoai>)
        add_test(NAME prediction_diff COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/prediction_diff.py)
        add_test(NAME measure_b46 COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_measure_b46.py)
        find_program(CAMOAI_OPENSSL openssl)
        if(CAMOAI_OPENSSL)
            add_test(NAME tls_proxy COMMAND ${CAMOAI_PYTHON3} ${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_proxy_test.py)
            set_tests_properties(tls_proxy PROPERTIES TIMEOUT 300)
        else()
            message(STATUS "Skipping tls_proxy test: openssl not found")
        endif()
        add_test(NAME prose_pii_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_prose_pii.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/prose_pii.json)
        set_tests_properties(prose_pii_synthetic PROPERTIES TIMEOUT 300)
        add_test(NAME span_reconstruction COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/validate_span_reconstruction.py
            --fixture ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/span_reconstruction.json
            --output ${CMAKE_CURRENT_BINARY_DIR}/span_reconstruction.json)
        set_tests_properties(span_reconstruction PROPERTIES TIMEOUT 180)
        add_test(NAME detector_profile_smoke COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/profile_detection.py
            --binary $<TARGET_FILE:camoai> --input ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/performance_input.txt
            --detector email --iterations 20 --repeats 1 --cold-runs 1 --requests 5
            --output ${CMAKE_CURRENT_BINARY_DIR}/detector_profile_smoke.json)
        set_tests_properties(detector_profile_smoke PROPERTIES TIMEOUT 300)
        add_test(NAME multilingual_local_pii COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_multilingual_coverage.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/multilingual_local_pii.json)
        set_tests_properties(multilingual_local_pii PROPERTIES TIMEOUT 300)
        add_test(NAME multimodal_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/benchmark_multimodal.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/multimodal_synthetic.json)
        set_tests_properties(multimodal_synthetic PROPERTIES TIMEOUT 300)
        add_test(NAME detector_evidence_synthetic COMMAND ${CAMOAI_PYTHON3}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/compare_detector_evidence.py
            --binary $<TARGET_FILE:camoai>
            --output ${CMAKE_CURRENT_BINARY_DIR}/detector_evidence.json)
        set_tests_properties(detector_evidence_synthetic PROPERTIES TIMEOUT 300)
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
        if(CAMOAI_ONNXRUNTIME_ROOT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/build-assets/privaite/model_int8.onnx")
            add_test(NAME recheck_probe COMMAND ${CAMOAI_PYTHON3}
                ${CMAKE_CURRENT_SOURCE_DIR}/scripts/measure_recheck.py
                --binary $<TARGET_FILE:camoai>
                --config ${CMAKE_CURRENT_SOURCE_DIR}/examples/camoai.ner.privaite.example.json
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
        add_test(NAME dashboard_browser COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_browser.cjs $<TARGET_FILE:camoai>)
        set_tests_properties(dashboard_browser PROPERTIES TIMEOUT 180)
    endif()
    if(CAMOAI_NODE)
        add_test(NAME dashboard_time COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_time.cjs)
    endif()

    add_executable(camo_bench tests/benchmark.cpp)
    target_link_libraries(camo_bench PRIVATE camo_core)
    add_test(NAME cache_benchmark COMMAND camo_bench)
    set_tests_properties(cache_benchmark PROPERTIES TIMEOUT 600)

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
    target_link_libraries(camo_integration_tests PRIVATE ZLIB::ZLIB ${CAMO_ZSTD_TARGET})
    add_dependencies(camo_integration_tests camoai)
    set(http_suites integration providers gateway stable websocket websocket_shutdown)
    set(CAMOAI_TEST_NER_DIR "" CACHE PATH "Optional Xenova/bert-base-NER test fixture")
    if(CAMOAI_ONNXRUNTIME_ROOT AND CAMOAI_TEST_NER_DIR)
        target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_TEST_NER_DIR="${CAMOAI_TEST_NER_DIR}")
        list(APPEND http_suites ner)
    endif()
    add_test(NAME opt_in_gateway COMMAND camo_integration_tests --run_test=integration/opt_in_gateway -- $<TARGET_FILE:camoai>)
    set_tests_properties(opt_in_gateway PROPERTIES SKIP_REGULAR_EXPRESSION "SKIP: gateway probe not enabled" TIMEOUT 600)
    foreach(suite IN LISTS http_suites)
        set(filter --run_test=${suite})
        if(suite STREQUAL "integration")
            list(APPEND filter --run_test=!integration/opt_in_gateway)
        endif()
        add_test(NAME ${suite} COMMAND camo_integration_tests
            ${filter} -- $<TARGET_FILE:camoai>)
        set_tests_properties(${suite} PROPERTIES TIMEOUT ${http_timeout}
            FAIL_REGULAR_EXPRESSION "WARNING: ThreadSanitizer|ERROR: AddressSanitizer|runtime error:")
    endforeach()
endif()

option(CAMOAI_COVERAGE "Instrument CamoAI sources for LLVM coverage" OFF)
if(CAMOAI_COVERAGE)
    foreach(target IN ITEMS camo_core camoai)
        target_compile_options(${target} PRIVATE -fprofile-instr-generate -fcoverage-mapping -O0)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # ELF continuous profiling needs the bias variable used by %c.
            target_compile_options(${target} PRIVATE -mllvm -runtime-counter-relocation)
        endif()
    endforeach()
    target_link_options(camo_core PUBLIC -fprofile-instr-generate)
endif()

option(CAMOAI_AGENT_TESTS "Run installed Codex and Claude Code against a local test provider" OFF)
if(BUILD_TESTING AND CAMOAI_AGENT_TESTS)
    find_program(CODEX_CLI codex REQUIRED)
    find_program(CLAUDE_CLI claude REQUIRED)
    add_executable(camo_agent_provider tests/agent_provider.cpp)
    target_link_libraries(camo_agent_provider PRIVATE Boost::headers nlohmann_json::nlohmann_json Threads::Threads)
    add_test(NAME agents COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/agents.sh"
        $<TARGET_FILE:camoai> $<TARGET_FILE:camo_agent_provider>)
    # Extra CLI checks include provider retry delays for deliberate policy blocks.
    set_tests_properties(agents PROPERTIES TIMEOUT 600)
endif()
