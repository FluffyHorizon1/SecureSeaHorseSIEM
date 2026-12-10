cmake_minimum_required(VERSION 3.15)

# =============================================================================
# SecureSeaHorse SIEM -- root superbuild
# -----------------------------------------------------------------------------
# Convenience entry point that configures BOTH programs at once:
#
#     cmake -S . -B build && cmake --build build -j
#
# The server and client remain fully independent projects -- you can still
# build either on its own exactly as the README describes:
#
#     cmake -S server -B server/build && cmake --build server/build
#     cmake -S client -B client/build && cmake --build client/build
#
# This root file only exists so a fresh clone builds in one command and so CI
# has a single configure step. Warning policy (SIEM_WERROR) and the optional
# fuzz target live here; the server and client still compile their own sources.
# =============================================================================
project(SecureSeaHorseSIEM LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_SERVER "Build the SeaHorse analysis server" ON)
option(BUILD_CLIENT "Build the SeaHorse endpoint agent" ON)
option(BUILD_TESTS  "Build the test suite (Phase 29)" ON)
# libFuzzer ingest target. Clang only; see fuzz/CMakeLists.txt.
option(SIEM_FUZZ "Build the libFuzzer ingest target (Clang, ASan+UBSan)" OFF)

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/siem_warnings.cmake")
siem_apply_warning_flags()

# OpenSSL >= 3.0.0 and libpq >= 14. Floors and the failure text live in
# cmake/siem_dependency_versions.cmake. Server and client call the checks
# after they find the libraries; standalone configures include the same file.
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/siem_dependency_versions.cmake")

if(BUILD_SERVER)
    add_subdirectory(server)
endif()

if(BUILD_CLIENT)
    add_subdirectory(client)
endif()

if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(SIEM_FUZZ)
    add_subdirectory(fuzz)
endif()

message(STATUS "SecureSeaHorse superbuild: server=${BUILD_SERVER} client=${BUILD_CLIENT} tests=${BUILD_TESTS} werror=${SIEM_WERROR} fuzz=${SIEM_FUZZ}")
