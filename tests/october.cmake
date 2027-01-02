# October-derived VM, format 6. The old format 3 fingerprints are preserved
# at 1baef3e. Private settings and a helper no longer appear in this fixture.
# Pin both complete files at seed 1. Check actual semantics separately.
set(expected_1 30b1d6a8a2322e42de8fd0996f38db1328e50977c0e01e3d76c637f6b53bbcf3)
set(expected_2 07a42b5035764e304bd07634e58bc3623b121eccfdb0b26cd66fe079de6d3210)
foreach(mode 1 2)
    execute_process(
        COMMAND "${RUNNER}" "${CMAKE_CURRENT_LIST_DIR}" "october${mode}"
        OUTPUT_VARIABLE output COMMAND_ERROR_IS_FATAL ANY TIMEOUT 30)
    string(SHA256 actual "${output}")
    if(NOT actual STREQUAL expected_${mode})
        message(FATAL_ERROR "Mode ${mode} fixed-seed format 6 output changed for scoring.luau")
    endif()
endforeach()
