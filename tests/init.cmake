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
run_init(bad_port --port 0 --yes)
if(NOT bad_port_status EQUAL 2 OR NOT bad_port_errors MATCHES "Port must be between 1 and 65535")
    message(FATAL_ERROR "Expected invalid --port value to be rejected: ${bad_port} ${bad_port_errors}")
endif()
run_init(missing_port --port)
if(NOT missing_port_status EQUAL 2 OR NOT missing_port_errors MATCHES "Expected --port PORT")
    message(FATAL_ERROR "Expected --port to reject missing value: ${missing_port} ${missing_port_errors}")
endif()
run_init(again_text --config "${config}" --yes)
if(NOT again_text_status EQUAL 2 OR NOT again_text_errors MATCHES "already exists")
    message(FATAL_ERROR "Expected existing config text error: ${again_text} ${again_text_errors}")
endif()
run_init(home --config "~/camo-home.json" --port 9095 --yes --json)
if(NOT home_status EQUAL 0)
    message(FATAL_ERROR "Expected ~ expansion to succeed: ${home} ${home_errors}")
endif()
string(JSON home_path GET "${home}" config_path)
if(NOT home_path MATCHES "${root}/home/camo-home\\.json" OR NOT EXISTS "${root}/home/camo-home.json")
    message(FATAL_ERROR "Expected HOME expansion for ${home_path}")
endif()

set(all_config "${root}/all.json")
file(WRITE "${root}/all_input" "a\n9292\n${all_config}\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
        "${PROXY}" init
    INPUT_FILE "${root}/all_input" RESULT_VARIABLE all_status
    OUTPUT_VARIABLE all_output ERROR_VARIABLE all_errors TIMEOUT 60)
if(NOT all_status EQUAL 0 OR NOT all_output MATCHES "Codex CLI" OR
   NOT all_output MATCHES "Cline:" OR NOT all_output MATCHES "Cursor:" OR
   NOT all_output MATCHES "Ollama:" OR
   NOT all_output MATCHES "OPENAI_BASE_URL=http://127\\.0\\.0\\.1:9292/v1")
    message(FATAL_ERROR "Interactive all-tools init failed: ${all_status} ${all_output} ${all_errors}")
endif()
if(NOT EXISTS "${all_config}")
    message(FATAL_ERROR "Interactive all-tools init did not write ${all_config}")
endif()
file(READ "${all_config}" all_json)
string(JSON all_port GET "${all_json}" server port)
string(JSON all_providers GET "${all_json}" providers)
string(JSON all_default GET "${all_json}" default_provider)
string(JSON all_messages GET "${all_json}" messages)
string(JSON all_responses GET "${all_json}" responses)
if(NOT all_port EQUAL 9292 OR NOT all_default STREQUAL "openai" OR
   NOT all_messages STREQUAL "anthropic" OR NOT all_responses STREQUAL "openai" OR
   NOT all_providers MATCHES "\"openai\"" OR NOT all_providers MATCHES "\"anthropic\"" OR
   NOT all_providers MATCHES "\"ollama\"")
    message(FATAL_ERROR "Unexpected all-tools config: ${all_json}")
endif()

set(range_config "${root}/range.json")
file(WRITE "${root}/range_input" "9\n1-3\n9293\n${range_config}\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
        "${PROXY}" init
    INPUT_FILE "${root}/range_input" RESULT_VARIABLE range_status
    OUTPUT_VARIABLE range_output ERROR_VARIABLE range_errors TIMEOUT 60)
if(NOT range_status EQUAL 0 OR NOT range_output MATCHES "Enter numbers from 1 to" OR
   NOT range_output MATCHES "Codex CLI" OR NOT range_output MATCHES "Cursor:")
    message(FATAL_ERROR "Interactive range selection failed: ${range_status} ${range_output} ${range_errors}")
endif()
if(NOT EXISTS "${range_config}")
    message(FATAL_ERROR "Interactive range selection did not write ${range_config}")
endif()
file(READ "${range_config}" range_json)
string(JSON range_port GET "${range_json}" server port)
string(JSON range_providers GET "${range_json}" providers)
string(JSON range_default GET "${range_json}" default_provider)
string(JSON range_messages GET "${range_json}" messages)
string(JSON range_responses GET "${range_json}" responses)
if(NOT range_port EQUAL 9293 OR NOT range_default STREQUAL "openai" OR
   NOT range_messages STREQUAL "anthropic" OR NOT range_responses STREQUAL "openai" OR
   NOT range_providers MATCHES "\"openai\"" OR NOT range_providers MATCHES "\"anthropic\"" OR
   range_providers MATCHES "\"ollama\"")
    message(FATAL_ERROR "Unexpected range-tools config: ${range_json}")
endif()

set(port_config "${root}/port.json")
file(WRITE "${root}/port_input" "1\n0\n70000\n9294\n${port_config}\n")
execute_process(COMMAND "${CMAKE_COMMAND}" -E env "PATH=${root}/bin" "HOME=${root}/home"
        "${PROXY}" init
    INPUT_FILE "${root}/port_input" RESULT_VARIABLE port_status
    OUTPUT_VARIABLE port_output ERROR_VARIABLE port_errors TIMEOUT 60)
if(NOT port_status EQUAL 0 OR NOT port_output MATCHES "Port must be between 1 and 65535\\.")
    message(FATAL_ERROR "Interactive port validation failed: ${port_status} ${port_output} ${port_errors}")
endif()
if(NOT EXISTS "${port_config}")
    message(FATAL_ERROR "Interactive port selection did not write ${port_config}")
endif()
file(READ "${port_config}" port_json)
string(JSON chosen_port GET "${port_json}" server port)
string(JSON chosen_providers GET "${port_json}" providers)
string(JSON chosen_default GET "${port_json}" default_provider)
string(JSON chosen_messages GET "${port_json}" messages)
if(NOT chosen_port EQUAL 9294 OR NOT chosen_default STREQUAL "anthropic" OR
   NOT chosen_messages STREQUAL "anthropic" OR
   NOT chosen_providers MATCHES "\"anthropic\"" OR
   chosen_providers MATCHES "\"openai\"" OR chosen_providers MATCHES "\"ollama\"" OR
   port_json MATCHES "\"responses\"")
    message(FATAL_ERROR "Unexpected port-claude config: ${port_json}")
endif()

file(WRITE "${root}/blocker" "not a directory")
run_init(no_dir --config "${root}/blocker/sub/config.json" --port 9295 --yes --json)
if(NOT no_dir_status EQUAL 2 OR NOT no_dir MATCHES "Cannot create configuration directory")
    message(FATAL_ERROR "Expected directory creation failure: ${no_dir} ${no_dir_errors}")
endif()
run_init(no_dir_text --config "${root}/blocker/sub/config.json" --port 9295 --yes)
if(NOT no_dir_text_status EQUAL 2 OR NOT no_dir_text_errors MATCHES "cannot create configuration directory")
    message(FATAL_ERROR "Expected directory creation text failure: ${no_dir_text} ${no_dir_text_errors}")
endif()

file(MAKE_DIRECTORY "${root}/target_dir")
run_init(no_rename --config "${root}/target_dir" --port 9296 --yes --force --json)
if(NOT no_rename_status EQUAL 2 OR NOT no_rename MATCHES "Cannot write configuration file")
    message(FATAL_ERROR "Expected rename failure: ${no_rename} ${no_rename_errors}")
endif()
execute_process(COMMAND id -u RESULT_VARIABLE id_status OUTPUT_VARIABLE run_uid
    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(id_status EQUAL 0 AND NOT run_uid STREQUAL "0")
    file(MAKE_DIRECTORY "${root}/readonly")
    file(CHMOD "${root}/readonly" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
    file(CHMOD "${root}/readonly" PERMISSIONS OWNER_READ OWNER_EXECUTE)
    run_init(no_write --config "${root}/readonly/config.json" --port 9297 --yes)
    if(NOT no_write_status EQUAL 2 OR NOT no_write_errors MATCHES "cannot write configuration file")
        message(FATAL_ERROR "Expected write failure: ${no_write} ${no_write_errors}")
    endif()
    file(CHMOD "${root}/readonly" PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE)
else()
    message(STATUS "Skipping read-only directory write failure check as root")
endif()
