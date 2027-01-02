cmake_minimum_required(VERSION 3.20)
project(luaProtecter LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(LUAU_BUILD_CLI OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_WEB OFF CACHE BOOL "" FORCE)
set(LUAU_BUILD_SHARED OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/luau)

add_library(protector_core STATIC
    src/compiler.cpp
    src/private_data.cpp
    src/static_values.cpp
    src/transformer.cpp
    src/comments.cpp
    src/obfuscator.cpp
    src/bytecode.cpp
    src/virtualizer.cpp
    src/vm.cpp
    src/translator.cpp
    src/ast_pipeline.cpp
)

target_include_directories(protector_core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/VM/src
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/VM/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/Compiler/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/Bytecode/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/Ast/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/luau/Common/include
)

target_link_libraries(protector_core PUBLIC
    Luau.Compiler
    Luau.Ast
    Luau.VM
)

add_executable(luaProtecter src/main.cpp src/http.cpp)
target_link_libraries(luaProtecter PRIVATE protector_core)

if(UNIX AND NOT APPLE)
    target_link_libraries(luaProtecter PRIVATE pthread)
endif()

set_target_properties(luaProtecter PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
)
include(CTest)
if(BUILD_TESTING)
    add_executable(comment_tests tests/comments.cpp src/comments.cpp)
    target_include_directories(comment_tests PRIVATE src)
    target_link_libraries(comment_tests PRIVATE Luau.Ast)
    add_test(NAME luau_comments COMMAND comment_tests)

    add_executable(vm_validation tests/vm_validation.cpp)
    target_include_directories(vm_validation PRIVATE src)
    target_link_libraries(vm_validation PRIVATE protector_core)
    add_test(NAME vm_validation COMMAND vm_validation)
    set_tests_properties(vm_validation PROPERTIES TIMEOUT 120)

    add_executable(runtime_tests tests/runtime.cpp)
    target_include_directories(runtime_tests PRIVATE src)
    target_link_libraries(runtime_tests PRIVATE protector_core)
    add_executable(differential_tests tests/differential.cpp)
    target_include_directories(differential_tests PRIVATE src)
    target_link_libraries(differential_tests PRIVATE protector_core)
    foreach(case hot strings limits)
        add_test(NAME vm_${case} COMMAND runtime_tests ${case})
        set_tests_properties(vm_${case} PROPERTIES TIMEOUT 60)
    endforeach()
    add_test(NAME vm_scoring COMMAND differential_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests scoring)
    set_tests_properties(vm_scoring PROPERTIES TIMEOUT 120)

    add_test(NAME vm_october_output COMMAND ${CMAKE_COMMAND}
        -DRUNNER=$<TARGET_FILE:differential_tests> -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/october.cmake)

    foreach(case private_records public_records calculations privacy rejection
                 closed_values finite_inputs static_fallbacks specialization live_inputs
                 compiletime projection portable_ops ui_errors)
        add_test(NAME vm_${case} COMMAND differential_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests ${case})
        set_tests_properties(vm_${case} PROPERTIES TIMEOUT 120)
    endforeach()

    # The original October build failed these seven regression checks.
    add_test(NAME vm_semantics COMMAND runtime_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests/semantics.luau)
    add_test(NAME vm_large COMMAND runtime_tests large)
    add_test(NAME vm_recursion COMMAND runtime_tests recursion)
    foreach(case edge_cases semantics constructors environment)
        add_test(NAME diff_${case} COMMAND differential_tests ${CMAKE_CURRENT_SOURCE_DIR}/tests ${case})
    endforeach()
    set_tests_properties(vm_semantics vm_large vm_recursion diff_edge_cases diff_semantics
        diff_constructors diff_environment PROPERTIES LABELS v5_compatibility TIMEOUT 120)

    add_executable(profile_vm EXCLUDE_FROM_ALL tests/profile.cpp)
    target_link_libraries(profile_vm PRIVATE Luau.Compiler Luau.VM)
    add_executable(http_tests tests/http.cpp src/http.cpp)
    target_include_directories(http_tests PRIVATE src)
    add_test(NAME http_inputs COMMAND http_tests)
    set_tests_properties(http_inputs PROPERTIES TIMEOUT 10)

    # The optional offline signing utility adds no server or Roblox dependency.
    find_program(NODE_EXECUTABLE NAMES node)
    if(NODE_EXECUTABLE)
        add_test(NAME release_signatures COMMAND ${NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/release.mjs $<TARGET_FILE:luaProtecter>)
        add_test(NAME web_requests COMMAND ${NODE_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/frontend.mjs)
        set_tests_properties(release_signatures web_requests PROPERTIES TIMEOUT 30)
    endif()
endif()
