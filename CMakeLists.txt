cmake_minimum_required(VERSION 3.24)
project(CamoAI VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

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
find_package(Boost 1.74 REQUIRED)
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
find_path(ZSTD_INCLUDE_DIR zstd.h REQUIRED)
find_library(ZSTD_LIBRARY zstd REQUIRED)
include(FetchContent)

find_package(nlohmann_json 3.11 CONFIG QUIET)
if(NOT nlohmann_json_FOUND)
    set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG 65ee68451d8eb2b5f3a30b410476ab83deb3289b)
    FetchContent_MakeAvailable(json)
endif()

# Bundle RE2 and Abseil into the executable so users do not need their shared libraries.
set(BUILD_SHARED_LIBS OFF)
set(ABSL_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(ABSL_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(RE2_INSTALL OFF CACHE BOOL "" FORCE)
set(RE2_BUILD_TESTING OFF CACHE BOOL "" FORCE)
FetchContent_Declare(abseil GIT_REPOSITORY https://github.com/abseil/abseil-cpp.git
    GIT_TAG 76bb24329e8bf5f39704eb10d21b9a80befa7c81)
FetchContent_Declare(re2 GIT_REPOSITORY https://github.com/google/re2.git
    GIT_TAG b654eab8f96ef2264105343d56d45d0bf1134231)
FetchContent_MakeAvailable(abseil re2)

find_path(YAML_INCLUDE_DIR yaml.h REQUIRED)
find_library(YAML_LIBRARY yaml REQUIRED)
add_library(camo_core STATIC src/encoded.cpp src/observation.cpp src/discovery.cpp src/compression.cpp src/masking.cpp src/protocol.cpp src/native.cpp src/ner.cpp src/pseudonyms.cpp
    src/detection_cache.cpp src/work_sharing.cpp)
target_include_directories(camo_core PRIVATE "${YAML_INCLUDE_DIR}")
target_link_libraries(camo_core PRIVATE "${YAML_LIBRARY}")
target_compile_features(camo_core PUBLIC cxx_std_23)
target_include_directories(camo_core PUBLIC src PRIVATE "${ZSTD_INCLUDE_DIR}")
target_link_libraries(camo_core PRIVATE ZLIB::ZLIB "${ZSTD_LIBRARY}")
target_link_libraries(camo_core PUBLIC nlohmann_json::nlohmann_json PRIVATE re2::re2 Threads::Threads)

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

add_executable(camoai src/main.cpp src/config.cpp src/server.cpp src/responses_socket.cpp src/management.cpp)
target_compile_definitions(camoai PRIVATE CAMOAI_VERSION="${PROJECT_VERSION}")
target_link_libraries(camoai PRIVATE camo_core Boost::headers CURL::libcurl Threads::Threads)
install(TARGETS camoai RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    find_package(Boost 1.74 REQUIRED COMPONENTS unit_test_framework)
    add_executable(camo_detection_bench tests/detection.cpp)
    target_link_libraries(camo_detection_bench PRIVATE camo_core)
    add_test(NAME detection COMMAND camo_detection_bench)
    add_test(NAME doctor COMMAND camoai doctor --json)
    set_tests_properties(doctor PROPERTIES PASS_REGULAR_EXPRESSION "synthetic_email")
    add_test(NAME benchmark_cli COMMAND camoai benchmark --json --iterations 20)
    set_tests_properties(benchmark_cli PROPERTIES PASS_REGULAR_EXPRESSION "p99_us")
    add_test(NAME benchmark_bounds COMMAND camoai benchmark --iterations 0)
    set_tests_properties(benchmark_bounds PROPERTIES WILL_FAIL TRUE)
    add_test(NAME validate COMMAND camoai config validate --json)
    set_tests_properties(validate PROPERTIES PASS_REGULAR_EXPRESSION "\"valid\":true")
    add_test(NAME config_regressions COMMAND ${CMAKE_COMMAND} -DPROXY=$<TARGET_FILE:camoai>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/config_validation.cmake)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/scan.txt" "person@example.org")
    add_test(NAME offline COMMAND camoai scan --file scan.txt --json)
    set_tests_properties(offline PROPERTIES PASS_REGULAR_EXPRESSION "\"email\":1" FAIL_REGULAR_EXPRESSION "person@example.org")
    add_executable(camo_core_tests tests/discovery.cpp tests/core.cpp tests/cache.cpp tests/protocol_edges.cpp)
    target_link_libraries(camo_core_tests PRIVATE camo_core Boost::unit_test_framework)
    add_test(NAME core COMMAND camo_core_tests)
    add_test(NAME help COMMAND camoai --help)
    set_tests_properties(help PROPERTIES PASS_REGULAR_EXPRESSION "CAMOAI_CONFIG")

    find_program(CAMOAI_NODE node)
    if(CAMOAI_NODE)
        add_test(NAME dashboard_time COMMAND ${CAMOAI_NODE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_time.cjs)
    endif()

    add_executable(camo_bench tests/benchmark.cpp)
    target_link_libraries(camo_bench PRIVATE camo_core)

    add_executable(camo_integration_tests tests/integration.cpp tests/websocket.cpp)
    add_dependencies(camo_integration_tests camoai)
    target_compile_definitions(camo_integration_tests PRIVATE CAMO_TEST_PROXY="$<TARGET_FILE:camoai>")
    target_link_libraries(camo_integration_tests PRIVATE camo_core Boost::unit_test_framework Threads::Threads)
    target_include_directories(camo_integration_tests PRIVATE "${ZSTD_INCLUDE_DIR}")
    target_link_libraries(camo_integration_tests PRIVATE ZLIB::ZLIB "${ZSTD_LIBRARY}")
    add_dependencies(camo_integration_tests camoai)
    set(http_suites integration providers gateway stable websocket)
    set(CAMOAI_TEST_NER_DIR "" CACHE PATH "Optional Xenova/bert-base-NER test fixture")
    if(CAMOAI_ONNXRUNTIME_ROOT AND CAMOAI_TEST_NER_DIR)
        target_compile_definitions(camo_integration_tests PRIVATE CAMOAI_TEST_NER_DIR="${CAMOAI_TEST_NER_DIR}")
        list(APPEND http_suites ner)
    endif()
    foreach(suite IN LISTS http_suites)
        add_test(NAME ${suite} COMMAND camo_integration_tests
            --run_test=${suite} -- $<TARGET_FILE:camoai>)
        set_tests_properties(${suite} PROPERTIES TIMEOUT 20)
    endforeach()
endif()

option(CAMOAI_COVERAGE "Instrument CamoAI sources for LLVM coverage" OFF)
if(CAMOAI_COVERAGE)
    foreach(target IN ITEMS camo_core camoai)
        target_compile_options(${target} PRIVATE -fprofile-instr-generate -fcoverage-mapping -O0)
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
    set_tests_properties(agents PROPERTIES TIMEOUT 210)
endif()
