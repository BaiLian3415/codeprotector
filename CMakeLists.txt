cmake_minimum_required(VERSION 3.20)
set(version_header "${CMAKE_CURRENT_SOURCE_DIR}/src/version.hpp")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${version_header}")
file(STRINGS "${version_header}" version_line REGEX "^#define CODEPROTECTOR_VERSION ")
if(NOT version_line MATCHES "^#define CODEPROTECTOR_VERSION \"([0-9]+[.][0-9]+[.][0-9]+)(stable|[.][1-9][0-9]*)\"$")
    message(FATAL_ERROR "Invalid version in src/version.hpp")
endif()
set(cp_display_version "${CMAKE_MATCH_1}${CMAKE_MATCH_2}")
string(REGEX REPLACE "stable$" "" cp_version "${cp_display_version}")
project(CodeProtector VERSION "${cp_version}" LANGUAGES CXX)
message(STATUS "CodeProtector ${cp_display_version}")

# Resolve the C API, compiler headers and built-in headers from the same LLVM install.
find_program(CLANG_EXECUTABLE NAMES clang clang-22 clang-21 clang-20 clang-19 clang-18
             HINTS "$ENV{LLVM_PATH}/bin" "C:/Program Files/LLVM/bin" REQUIRED)
execute_process(COMMAND "${CLANG_EXECUTABLE}" -print-resource-dir
                OUTPUT_VARIABLE resource_dir OUTPUT_STRIP_TRAILING_WHITESPACE
                COMMAND_ERROR_IS_FATAL ANY)
file(TO_CMAKE_PATH "${resource_dir}" resource_dir)
get_filename_component(llvm_root "${resource_dir}/../../.." ABSOLUTE)
if(NOT EXISTS "${resource_dir}/include/stddef.h")
    message(FATAL_ERROR "Missing Clang resource headers under ${resource_dir}")
endif()
find_path(LIBCLANG_INCLUDE_DIR clang-c/Index.h HINTS "${llvm_root}/include" REQUIRED)
find_library(LIBCLANG_LIBRARY NAMES clang libclang HINTS "${llvm_root}/lib" REQUIRED)
message(STATUS "libclang: ${LIBCLANG_LIBRARY} (resource directory: ${resource_dir})")

add_executable(codeprotector
    src/main.cpp
    src/files.cpp
    src/parse.cpp
    src/obfuscate.cpp
    src/flow.cpp
    src/structure.cpp
    src/functions.cpp
    src/dispatch.cpp
)
target_compile_features(codeprotector PRIVATE cxx_std_17)
set_target_properties(codeprotector PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(codeprotector SYSTEM PRIVATE "${LIBCLANG_INCLUDE_DIR}")
target_link_libraries(codeprotector PRIVATE "${LIBCLANG_LIBRARY}")
if(MSVC)
    target_compile_options(codeprotector PRIVATE /W4 /utf-8 /permissive-)
else()
    target_compile_options(codeprotector PRIVATE -Wall -Wextra -Wpedantic)
    if(MINGW)
        target_link_options(codeprotector PRIVATE -municode)
    endif()
endif()

install(TARGETS codeprotector RUNTIME DESTINATION .)
install(FILES README.md LICENSE DESTINATION .)
install(DIRECTORY tools DESTINATION tools FILES_MATCHING PATTERN "*.py")
install(FILES examples/fibonacci.cpp examples/branches.cpp
              examples/structure.cpp examples/structure.obf.cpp DESTINATION examples)
if(WIN32)
    find_file(LIBCLANG_DLL libclang.dll HINTS "${llvm_root}/bin" REQUIRED)
    # Keep the extracted Windows package independent of the CI runner's LLVM path.
    add_custom_command(TARGET codeprotector POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${LIBCLANG_DLL}"
                "$<TARGET_FILE_DIR:codeprotector>/libclang.dll"
        COMMAND "${CMAKE_COMMAND}" -E copy_directory "${resource_dir}/include"
                "$<TARGET_FILE_DIR:codeprotector>/clang-resource/include" VERBATIM)
    install(FILES "${LIBCLANG_DLL}" DESTINATION .)
    install(FILES third_party/LLVM-LICENSE.txt DESTINATION third_party)
    install(DIRECTORY "${resource_dir}/include" DESTINATION clang-resource)
else()
    target_compile_definitions(codeprotector PRIVATE CP_RESOURCE_DIR="${resource_dir}")
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
    if(MSVC)
        find_program(CP_TEST_CXX clang++ HINTS "${llvm_root}/bin" REQUIRED)
    else()
        set(CP_TEST_CXX "${CMAKE_CXX_COMPILER}")
    endif()
    add_test(NAME cli COMMAND Python3::Interpreter
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.py" $<TARGET_FILE:codeprotector>
        "${CP_TEST_CXX}" -v)
    set_tests_properties(cli PROPERTIES TIMEOUT 300)
    foreach(language_test IN ITEMS test_go_protector.py test_rust_protector.py
                                  test_java_protector.py test_dispatch_and_pe.py)
        add_test(NAME "${language_test}" COMMAND Python3::Interpreter
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/${language_test}")
        set_tests_properties("${language_test}" PROPERTIES TIMEOUT 60)
    endforeach()
endif()
