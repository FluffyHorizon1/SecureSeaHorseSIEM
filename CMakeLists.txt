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
# has a single configure step. Compile logic stays in the server and client
# projects. SIEM_SERVER_SOURCE selects the in-tree server/ directory or a
# pinned FetchContent checkout of SecureSeaHorseServer.
# =============================================================================
project(SecureSeaHorseSIEM LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_SERVER "Build the SeaHorse analysis server" ON)
option(BUILD_CLIENT "Build the SeaHorse endpoint agent" ON)
option(BUILD_TESTS  "Build the test suite (Phase 29)" ON)
# Linux CI configures this superbuild with -DENABLE_WERROR=ON. The default
# stays OFF so a local build is not blocked. The option adds -Werror only for
# non-MSVC compilers. It does not turn on MSVC /WX: the Windows job still
# builds with /W3, and /WX has not been verified warning-clean.
option(ENABLE_WERROR "Treat warnings as errors on non-MSVC compilers" OFF)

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
# Pinned to the head of SecureSeaHorseServer pull request #2.
# Bump SEAHORSE_SERVER_REF to the merge commit once #2 merges.
set(SEAHORSE_SERVER_REF "eb25d3540833b2b025781db33cd8f78a2840ba6c")

if(ENABLE_WERROR AND NOT MSVC)
    add_compile_options(-Werror)
endif()

# The fetched server registers its own ctest targets from inside
# FetchContent_MakeAvailable. enable_testing() has to run first so those
# tests are part of this build's ctest run.
if(BUILD_TESTS AND SIEM_SERVER_SOURCE STREQUAL "fetch")
    enable_testing()
endif()

if(BUILD_SERVER)
    if(SIEM_SERVER_SOURCE STREQUAL "intree")
        add_subdirectory(server)
    else()
        # Full clone (no GIT_SHALLOW). The pin is a commit on an unmerged
        # pull-request branch; a depth-1 clone of the default branch would
        # not contain it.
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
    enable_testing()
    add_subdirectory(tests)
endif()

message(STATUS "SecureSeaHorse superbuild: server=${BUILD_SERVER} client=${BUILD_CLIENT} tests=${BUILD_TESTS} werror=${ENABLE_WERROR} server_source=${SIEM_SERVER_SOURCE}")
if(BUILD_SERVER AND SIEM_SERVER_SOURCE STREQUAL "fetch")
    message(STATUS "SecureSeaHorse server pin: ${SEAHORSE_SERVER_REF}")
endif()
