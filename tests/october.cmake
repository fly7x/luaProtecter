# October-derived VM, format 6. The old format 3 fingerprints are preserved
# at 1baef3e. Private settings and a helper no longer appear in this fixture.
# Pin both complete files at seed 1. Check actual semantics separately.
set(expected_1 c3a58d7dee6c11f94a91c1c2dcf37295aed533797043f3a39bd1e713bc829f40)
set(expected_2 023d2d61a64fd09e43b87cb8cee35ecb86b57ba31d82635705d0abaf051810f8)
foreach(mode 1 2)
    execute_process(
        COMMAND "${RUNNER}" "${CMAKE_CURRENT_LIST_DIR}" "october${mode}"
        OUTPUT_VARIABLE output COMMAND_ERROR_IS_FATAL ANY TIMEOUT 30)
    string(SHA256 actual "${output}")
    if(NOT actual STREQUAL expected_${mode})
        message(FATAL_ERROR "Mode ${mode} fixed-seed format 6 output changed for scoring.luau")
    endif()
endforeach()
