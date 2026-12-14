cmake_minimum_required(VERSION 3.15)

# Single source of truth for the version (../VERSION). Read before project().
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" SEAHORSE_VERSION)
string(STRIP "${SEAHORSE_VERSION}" SEAHORSE_VERSION)
project(SeaHorseServer VERSION ${SEAHORSE_VERSION} LANGUAGES CXX)

# ==============================================================================
# SecureSeaHorse SIEM -- SERVER (standalone build)
# Build:  mkdir build && cd build && cmake .. && cmake --build . --config Release
# ==============================================================================
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SRC "${CMAKE_CURRENT_SOURCE_DIR}/src")
set(CONFIG_DIR "${CMAKE_CURRENT_SOURCE_DIR}/config")

include("${CMAKE_CURRENT_SOURCE_DIR}/../cmake/siem_dependency_versions.cmake")

# ==============================================================================
# Dependencies: OpenSSL (required), PostgreSQL client (required for server)
# ==============================================================================
find_package(OpenSSL REQUIRED)
siem_require_openssl()

find_package(libpq CONFIG QUIET)
if(libpq_FOUND)
    message(STATUS "Found libpq via vcpkg config")
    set(PG_LIBS libpq::libpq)
    set(PG_INCLUDES "")
else()
    message(STATUS "Searching for system PostgreSQL...")
    find_package(PostgreSQL REQUIRED)
    set(PG_LIBS ${PostgreSQL_LIBRARIES})
    set(PG_INCLUDES ${PostgreSQL_INCLUDE_DIRS})
endif()

if(NOT PG_INCLUDES)
    find_path(PG_INCLUDE_DIR libpq-fe.h
        PATHS /usr/include /usr/include/postgresql /usr/local/include
        PATH_SUFFIXES postgresql
    )
    if(PG_INCLUDE_DIR)
        set(PG_INCLUDES ${PG_INCLUDE_DIR})
    endif()
endif()

siem_require_libpq()

# ==============================================================================
# Compiler flags
# ==============================================================================
# Standalone configure (cmake -S server) does not see the superbuild's
# option() call. -DSIEM_WERROR=ON still works; default stays lenient.
if(NOT DEFINED SIEM_WERROR)
    option(SIEM_WERROR "Treat warnings as errors (-Wall -Wextra -Werror, or /W4 /WX on MSVC)" OFF)
endif()
if(ENABLE_WERROR)
    set(SIEM_WERROR ON)
endif()

if(MSVC)
    add_compile_definitions(NOMINMAX _CRT_SECURE_NO_WARNINGS)
    # /W3 unless SIEM_WERROR, which asks for /W4 /WX. Adding both makes MSVC
    # keep the last /W level, so the lenient flag must not follow /W4.
    if(SIEM_WERROR)
        add_compile_options(/W4 /WX)
    else()
        add_compile_options(/W3)
    endif()
else()
    add_compile_options(-Wall -Wextra)
    if(SIEM_WERROR)
        add_compile_options(-Werror)
    endif()
endif()

# ==============================================================================
# Target
# ==============================================================================
file(GLOB SERVER_HEADERS "${SRC}/*.h")
add_executable(SeaHorseServer
    ${SRC}/server.cpp
    ${SERVER_HEADERS}
)

target_include_directories(SeaHorseServer PRIVATE ${SRC} ${PG_INCLUDES})
target_compile_definitions(SeaHorseServer PRIVATE SEAHORSE_VERSION="${SEAHORSE_VERSION}")
target_link_libraries(SeaHorseServer PRIVATE OpenSSL::SSL OpenSSL::Crypto ${PG_LIBS})
if(WIN32)
    target_link_libraries(SeaHorseServer PRIVATE ws2_32 wsock32)
endif()

# ==============================================================================
# Post-configure: stage runtime files next to the binary
# ==============================================================================
file(COPY "${CONFIG_DIR}/server.conf"        DESTINATION "${CMAKE_BINARY_DIR}")
file(COPY "${CONFIG_DIR}/rules.conf"         DESTINATION "${CMAKE_BINARY_DIR}")
file(COPY "${CONFIG_DIR}/usb_whitelist.csv"  DESTINATION "${CMAKE_BINARY_DIR}")
file(COPY "${CONFIG_DIR}/sigma"              DESTINATION "${CMAKE_BINARY_DIR}")

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/feeds")
    file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/feeds" DESTINATION "${CMAKE_BINARY_DIR}")
    message(STATUS "Copied threat intel feeds directory")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/updates")
    file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/updates" DESTINATION "${CMAKE_BINARY_DIR}")
endif()

message(STATUS "SeaHorseServer configuration complete. Version ${PROJECT_VERSION}")
