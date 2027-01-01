# October-derived VM, format 6. The old format 3 fingerprints are preserved
# at 1baef3e. Private settings and a helper no longer appear in this fixture.
# Pin both complete files at seed 1. Check actual semantics separately.
set(expected_1 1fbc2f165d44a684a8594712a4f1df3008c7c64944fc9a1772d0e9116ac2368f)
set(expected_2 d6e0b43763eb04ee174e9aca439394796ebc4484ec77d985b0a58d1733db137f)
foreach(mode 1 2)
    execute_process(
        COMMAND "${RUNNER}" "${CMAKE_CURRENT_LIST_DIR}" "october${mode}"
        OUTPUT_VARIABLE output COMMAND_ERROR_IS_FATAL ANY TIMEOUT 30)
    string(SHA256 actual "${output}")
    if(NOT actual STREQUAL expected_${mode})
        message(FATAL_ERROR "Mode ${mode} fixed-seed format 6 output changed for scoring.luau")
    endif()
endforeach()
