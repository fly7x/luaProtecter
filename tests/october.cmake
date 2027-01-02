# October-derived VM, format 6. The old format 3 fingerprints are preserved
# at 1baef3e. Private settings and a helper no longer appear in this fixture.
# Pin both complete files at seed 1. Check actual semantics separately.
set(expected_1 214e19a635212417596eb551f66cf571725bbabe4bf46a5ab9a0880ddaf8e164)
set(expected_2 486bb3acd24a46dcaac3d0461f6f057889f043a2244329d4641f6a3ba0d0b2ea)
foreach(mode 1 2)
    execute_process(
        COMMAND "${RUNNER}" "${CMAKE_CURRENT_LIST_DIR}" "october${mode}"
        OUTPUT_VARIABLE output COMMAND_ERROR_IS_FATAL ANY TIMEOUT 30)
    string(SHA256 actual "${output}")
    if(NOT actual STREQUAL expected_${mode})
        message(FATAL_ERROR "Mode ${mode} fixed-seed format 6 output changed for scoring.luau")
    endif()
endforeach()
