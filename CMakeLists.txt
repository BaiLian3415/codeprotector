cmake_minimum_required(VERSION 3.20)
project(CodeProtector VERSION 1.0.0 LANGUAGES CXX)

if(VCPKG_TARGET_TRIPLET MATCHES "-windows-static$")
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set(OPENSSL_USE_STATIC_LIBS TRUE)
    set(OPENSSL_MSVC_STATIC_RT TRUE)
endif()

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
add_executable(codeprotector
    src/main.cpp
    src/files.cpp
    src/encryption.cpp
    src/signing.cpp
)
target_compile_features(codeprotector PRIVATE cxx_std_17)
set_target_properties(codeprotector PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(codeprotector PRIVATE OpenSSL::Crypto)
if(MSVC)
    target_compile_options(codeprotector PRIVATE /W4 /utf-8 /permissive-)
else()
    target_compile_options(codeprotector PRIVATE -Wall -Wextra -Wpedantic)
    if(MINGW)
        target_link_options(codeprotector PRIVATE -municode)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
    add_test(NAME cli COMMAND Python3::Interpreter
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.py" $<TARGET_FILE:codeprotector> -v)
endif()
