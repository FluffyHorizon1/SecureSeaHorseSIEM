cmake_minimum_required(VERSION 3.15)

# Single source of truth for the version (../VERSION). Read before project().
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" SEAHORSE_VERSION)
string(STRIP "${SEAHORSE_VERSION}" SEAHORSE_VERSION)
project(SeaHorseClient VERSION ${SEAHORSE_VERSION} LANGUAGES CXX)

# ==============================================================================
# SecureSeaHorse SIEM -- CLIENT AGENT (standalone build)
# Build:  mkdir build && cd build && cmake .. && cmake --build . --config Release
# No PostgreSQL dependency -- the agent only needs OpenSSL.
# ==============================================================================
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SRC "${CMAKE_CURRENT_SOURCE_DIR}/src")
set(CONFIG_DIR "${CMAKE_CURRENT_SOURCE_DIR}/config")

include("${CMAKE_CURRENT_SOURCE_DIR}/../cmake/siem_dependency_versions.cmake")

find_package(OpenSSL REQUIRED)
siem_require_openssl()

# Standalone configure (cmake -S client) does not see the superbuild's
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

file(GLOB CLIENT_HEADERS "${SRC}/*.h")
add_executable(SeaHorseClient
    ${SRC}/client.cpp
    ${CLIENT_HEADERS}
)

target_include_directories(SeaHorseClient PRIVATE ${SRC})
target_compile_definitions(SeaHorseClient PRIVATE SEAHORSE_VERSION="${SEAHORSE_VERSION}")
target_link_libraries(SeaHorseClient PRIVATE OpenSSL::SSL OpenSSL::Crypto)
if(WIN32)
    target_link_libraries(SeaHorseClient PRIVATE ws2_32 iphlpapi wevtapi wtsapi32 psapi)
endif()

file(COPY "${CONFIG_DIR}/client.conf" DESTINATION "${CMAKE_BINARY_DIR}")

message(STATUS "SeaHorseClient configuration complete. Version ${PROJECT_VERSION}")

# HAN-189: passive TLS metadata collector (Linux only). Receives copies of
# packets on an AF_PACKET socket; it never sends or changes traffic.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(scs-tls-meta ${SRC}/tls_meta_collector.cpp ${SRC}/tls_handshake.h)
    target_include_directories(scs-tls-meta PRIVATE ${SRC})
    target_link_libraries(scs-tls-meta PRIVATE OpenSSL::Crypto)
endif()
