# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

execute_process(COMMAND "${BENCH}" nonsense RESULT_VARIABLE status OUTPUT_QUIET ERROR_VARIABLE errors TIMEOUT 120)
if(NOT status EQUAL 2)
    message(FATAL_ERROR "Unknown detector mode expected exit 2, got ${status}")
endif()
if(NOT errors MATCHES "Unknown detector mode")
    message(FATAL_ERROR "Unknown detector mode error message missing")
endif()