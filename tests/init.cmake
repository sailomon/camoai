# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.24)
if(NOT DEFINED PROXY)
    message(FATAL_ERROR "PROXY is required")
endif()

set(root "${CMAKE_CURRENT_BINARY_DIR}/init-test")
file(REMOVE_RECURSE "${root}")
file(MAKE_DIRECTORY "${root}/bin" "${root}/home")
foreach(tool IN ITEMS claude codex cline ollama)
    file(WRITE "${root}/bin/${tool}" "#!/bin/sh\nexit 0\n")
    file(CHMOD "${root}/bin/${tool}" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
endforeach()

function(run_init output_var)
    execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
            "${PROXY}" init ${ARGN}
        RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE errors TIMEOUT 60)
    set("${output_var}_status" "${status}" PARENT_SCOPE)
    set("${output_var}" "${output}" PARENT_SCOPE)
    set("${output_var}_errors" "${errors}" PARENT_SCOPE)
endfunction()

set(config "${root}/camo config.json")
run_init(json --config "${config}" --port 9091 --yes --json)
if(NOT json_status EQUAL 0)
    message(FATAL_ERROR "init --json failed with ${json_status}: ${json} ${json_errors}")
endif()
string(JSON written GET "${json}" written)
string(JSON port GET "${json}" port)
string(JSON default_provider GET "${json}" default_provider)
string(JSON anthropic_url GET "${json}" environment ANTHROPIC_BASE_URL)
string(JSON openai_url GET "${json}" environment OPENAI_BASE_URL)
if(NOT written OR NOT port EQUAL 9091 OR NOT default_provider STREQUAL "openai" OR
   NOT anthropic_url STREQUAL "http://127.0.0.1:9091" OR
   NOT openai_url STREQUAL "http://127.0.0.1:9091/v1")
    message(FATAL_ERROR "Unexpected init report: ${json}")
endif()
string(JSON claude_detected GET "${json}" tools 0 detected)
string(JSON codex_detected GET "${json}" tools 1 detected)
string(JSON cline_detected GET "${json}" tools 3 detected)
string(JSON ollama_detected GET "${json}" tools 4 detected)
if(NOT claude_detected OR NOT codex_detected OR NOT cline_detected OR NOT ollama_detected)
    message(FATAL_ERROR "Tool detection failed: ${json}")
endif()
if(NOT EXISTS "${config}")
    message(FATAL_ERROR "init did not write ${config}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "OPENAI_API_KEY=test" "ANTHROPIC_API_KEY=test"
        "${PROXY}" config validate --config "${config}" --json
    RESULT_VARIABLE validate_status OUTPUT_VARIABLE validate_output TIMEOUT 60)
if(NOT validate_status EQUAL 0)
    message(FATAL_ERROR "Generated config is invalid: ${validate_output}")
endif()

run_init(again --config "${config}" --yes --json)
if(NOT again_status EQUAL 2)
    message(FATAL_ERROR "Expected existing config to require --force, got ${again_status}")
endif()
run_init(forced --config "${config}" --port 9093 --yes --force --json)
if(NOT forced_status EQUAL 0)
    message(FATAL_ERROR "Expected --force to overwrite config, got ${forced_status}: ${forced} ${forced_errors}")
endif()

file(WRITE "${root}/cancel_input" "\n\n${config}\nn\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
        "${PROXY}" init
    INPUT_FILE "${root}/cancel_input" RESULT_VARIABLE cancel_status
    OUTPUT_VARIABLE cancel_output ERROR_VARIABLE cancel_errors TIMEOUT 60)
if(NOT cancel_status EQUAL 0 OR NOT cancel_output MATCHES "Cancelled")
    message(FATAL_ERROR "Expected overwrite refusal to cancel cleanly, got ${cancel_status}: ${cancel_output} ${cancel_errors}")
endif()

set(interactive_config "${root}/claude.json")
file(WRITE "${root}/input" ",\n1\n9192\n${interactive_config}\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
        "${PROXY}" init
    INPUT_FILE "${root}/input" RESULT_VARIABLE interactive_status
    OUTPUT_VARIABLE interactive_output ERROR_VARIABLE interactive_errors TIMEOUT 60)
if(NOT interactive_status EQUAL 0)
    message(FATAL_ERROR "Interactive init failed: ${interactive_output} ${interactive_errors}")
endif()
if(NOT interactive_output MATCHES "ANTHROPIC_BASE_URL=http://127\\.0\\.0\\.1:9192")
    message(FATAL_ERROR "Missing Claude Code environment hint: ${interactive_output}")
endif()
file(READ "${interactive_config}" interactive_json)
if(interactive_json MATCHES "\"openai\"")
    message(FATAL_ERROR "Selecting only Claude Code should not configure OpenAI: ${interactive_json}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "ANTHROPIC_API_KEY=test"
        "${PROXY}" config validate --config "${interactive_config}" --json
    RESULT_VARIABLE interactive_validate OUTPUT_VARIABLE interactive_validate_output TIMEOUT 60)
if(NOT interactive_validate EQUAL 0)
    message(FATAL_ERROR "Interactive config is invalid: ${interactive_validate_output}")
endif()

set(dry_config "${root}/dry.json")
run_init(dry --config "${dry_config}" --dry-run --yes --json)
if(NOT dry_status EQUAL 0)
    message(FATAL_ERROR "Dry run failed: ${dry} ${dry_errors}")
endif()
string(JSON dry_written GET "${dry}" written)
if(dry_written OR EXISTS "${dry_config}")
    message(FATAL_ERROR "Dry run wrote a configuration file")
endif()

run_init(help --help)
if(NOT help_status EQUAL 0 OR NOT help MATCHES "Usage: camoai init")
    message(FATAL_ERROR "Missing init usage")
endif()

run_init(bad_json --bad --json)
if(NOT bad_json_status EQUAL 2 OR NOT bad_json MATCHES "\"error\"")
    message(FATAL_ERROR "Expected JSON error regardless of option order: ${bad_json} ${bad_json_errors}")
endif()
run_init(bad_config --config --yes)
if(NOT bad_config_status EQUAL 2 OR NOT bad_config_errors MATCHES "Expected --config PATH")
    message(FATAL_ERROR "Expected --config to reject option-like value: ${bad_config} ${bad_config_errors}")
endif()
