# Fingerprints from an independent build of 82dbbf3 with the pinned Luau
# submodule, tests/scoring.luau and Transformer(1). Production seeds vary.
set(expected_1 9cd70e58cc7b846e205f2726e1991d33d3aa5615fccd122bf996f55db781db81)
set(expected_2 077e298bacd4eae85ebb8348e52e7a049c808bdccd38f673680e84537cb32f28)
foreach(mode 1 2)
    execute_process(
        COMMAND "${RUNNER}" "${CMAKE_CURRENT_LIST_DIR}" "october${mode}"
        OUTPUT_VARIABLE output COMMAND_ERROR_IS_FATAL ANY TIMEOUT 30)
    string(SHA256 actual "${output}")
    if(NOT actual STREQUAL expected_${mode})
        message(FATAL_ERROR "Mode ${mode} output differs from 82dbbf3 for scoring.luau")
    endif()
endforeach()
