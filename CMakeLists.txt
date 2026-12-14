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
# SIEM_SERVER_SOURCE selects the in-tree server/ directory or a pinned
# FetchContent checkout of SecureSeaHorseServer.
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

# intree -- server/ in this repository. Default, so an anonymous public clone
#            still configures and builds with no credentials.
# fetch  -- FetchContent of the private SecureSeaHorseServer repository at
#            SEAHORSE_SERVER_REF. Git must be able to read that repository.
set(SIEM_SERVER_SOURCE "intree" CACHE STRING
    "Analysis server source: intree (server/ in this repo) or fetch (pinned SecureSeaHorseServer)")
set_property(CACHE SIEM_SERVER_SOURCE PROPERTY STRINGS "intree" "fetch")
if(NOT SIEM_SERVER_SOURCE STREQUAL "intree" AND NOT SIEM_SERVER_SOURCE STREQUAL "fetch")
    message(FATAL_ERROR
        "SIEM_SERVER_SOURCE must be \"intree\" or \"fetch\" (got \"${SIEM_SERVER_SOURCE}\")")
endif()

# Full commit SHA. GIT_TAG when SIEM_SERVER_SOURCE=fetch.
# master of SecureSeaHorseServer (2026-12-10). The previous pin
# eb25d3540833b2b025781db33cd8f78a2840ba6c was the pre-rewrite head of
# pull request #2; that object is gone (git: unable to read tree) and #2
# closed without merging. Bump this after the next server commit on master.
set(SEAHORSE_SERVER_REF "ca255c4be8e9fb719b54230f8f5b0827f965d1e8")

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/siem_warnings.cmake")
siem_apply_warning_flags()

# OpenSSL >= 3.0.0 and libpq >= 14. Floors and the failure text live in
# cmake/siem_dependency_versions.cmake. Server and client call the checks
# after they find the libraries; standalone configures include the same file.
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/siem_dependency_versions.cmake")

# The fetched server registers its own ctest targets from inside
# FetchContent_MakeAvailable. enable_testing() has to run first so those
# tests are part of this build's ctest run.
if(BUILD_TESTS)
    enable_testing()
endif()

if(BUILD_SERVER)
    if(SIEM_SERVER_SOURCE STREQUAL "intree")
        add_subdirectory(server)
    else()
        # Full clone (no GIT_SHALLOW). A shallow clone would miss a pin that
        # is not the tip of the default branch.
        include(FetchContent)
        FetchContent_Declare(seahorseserver
            GIT_REPOSITORY https://github.com/FluffyHorizon1/SecureSeaHorseServer.git
            GIT_TAG        "${SEAHORSE_SERVER_REF}"
        )
        FetchContent_MakeAvailable(seahorseserver)
    endif()
endif()

if(BUILD_CLIENT)
    add_subdirectory(client)
endif()

# fetch mode uses the pinned repository's tests. This tree's tests/ compile
# the in-tree server headers and reuse those target names.
if(BUILD_TESTS AND SIEM_SERVER_SOURCE STREQUAL "intree")
    add_subdirectory(tests)
endif()

if(SIEM_FUZZ)
    add_subdirectory(fuzz)
endif()

message(STATUS "SecureSeaHorse superbuild: server=${BUILD_SERVER} client=${BUILD_CLIENT} tests=${BUILD_TESTS} werror=${SIEM_WERROR} fuzz=${SIEM_FUZZ} server_source=${SIEM_SERVER_SOURCE}")
if(BUILD_SERVER AND SIEM_SERVER_SOURCE STREQUAL "fetch")
    message(STATUS "SecureSeaHorse server pin: ${SEAHORSE_SERVER_REF}")
endif()
