# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.24)

if(NOT DEFINED BINARY OR NOT EXISTS "${BINARY}")
    message(FATAL_ERROR "Missing camo_integration_tests binary: ${BINARY}")
endif()
if(NOT DEFINED REGISTERED_FILE OR NOT EXISTS "${REGISTERED_FILE}")
    message(FATAL_ERROR "Missing registered integration case list: ${REGISTERED_FILE}")
endif()

execute_process(
    COMMAND "${BINARY}" --list_content
    RESULT_VARIABLE list_result
    OUTPUT_VARIABLE listing_output
    ERROR_VARIABLE listing_error)
if(NOT list_result EQUAL 0)
    message(FATAL_ERROR "camo_integration_tests --list_content failed (${list_result}): ${listing_error}")
endif()
set(listing "${listing_output}${listing_error}")

string(REPLACE "\r\n" "\n" listing "${listing}")
string(REPLACE "\n" ";" listing_lines "${listing}")
set(binary_cases "")
set(in_integration FALSE)
foreach(line IN LISTS listing_lines)
    if(line MATCHES "^integration\\*$")
        set(in_integration TRUE)
    elseif(in_integration)
        if(line MATCHES "^    ([A-Za-z0-9_]+)\\*$")
            list(APPEND binary_cases "${CMAKE_MATCH_1}")
        else()
            set(in_integration FALSE)
        endif()
    endif()
endforeach()

file(READ "${REGISTERED_FILE}" registered_text)
string(REPLACE ";" "\n" registered_text "${registered_text}")
string(REPLACE "\r\n" "\n" registered_text "${registered_text}")
string(REPLACE "\n" ";" registered_cases "${registered_text}")
list(REMOVE_ITEM registered_cases "")
list(REMOVE_DUPLICATES registered_cases)

set(missing_cases "")
foreach(case IN LISTS binary_cases)
    if(case STREQUAL "opt_in_gateway")
        continue()
    endif()
    if(NOT case IN_LIST registered_cases)
        list(APPEND missing_cases "${case}")
    endif()
endforeach()
set(unknown_cases "")
foreach(case IN LISTS registered_cases)
    if(NOT case IN_LIST binary_cases)
        list(APPEND unknown_cases "${case}")
    endif()
endforeach()

if(missing_cases OR unknown_cases)
    message(FATAL_ERROR
        "Integration CTest registration is out of sync with camo_integration_tests.\n"
        "Unregistered cases: ${missing_cases}\n"
        "Registered cases missing from binary: ${unknown_cases}")
endif()
