# =============================================================================
# SecureSeaHorse SIEM -- test suite (Phase 29)
# Dependency-free C++17 tests. Enable with -DBUILD_TESTS=ON (default ON at the
# root), then run with `ctest --test-dir <build>` or `ctest` from the build dir.
#
# Each test is registered only if its .cpp exists. This lets feature branches
# add tests without editing the same lines of this file, so they merge in any
# order. Add new tests to the list below.
# =============================================================================
include("${CMAKE_SOURCE_DIR}/cmake/siem_dependency_versions.cmake")

set(SERVER_SRC "${CMAKE_SOURCE_DIR}/server/src")

set(CLIENT_SRC "${CMAKE_SOURCE_DIR}/client/src")

set(SEAHORSE_TESTS
    test_wire_parse
    test_deserializers
    test_config
    test_json_escape
    test_query_json
    test_hunt
    test_rate_limiter
    test_ml
    test_ir_playbooks
    test_auth_parsers
    test_auth_log_ingest
    test_auth_long_records
    test_fim_severity
    test_log_tail
    test_parsers
    test_conf_honest
    test_sigma
    test_sigma_ingest
    test_chimera_ingest
    test_chimera_ship_e2e
    test_rest_auth
    test_mtls_identity
    test_socket_io
    test_mtls_x509
    test_wire_auth
    test_wire_auth_log
    test_syslog_listener
    test_ir_guardrails
    test_blocklist_enforcer
    test_feed_rules
    test_traffic_classifier
    test_tls_metadata
)

foreach(t ${SEAHORSE_TESTS})
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${t}.cpp")
        continue()
    endif()
    add_executable(${t} ${t}.cpp)
    target_compile_features(${t} PRIVATE cxx_std_17)
    target_include_directories(${t} PRIVATE ${SERVER_SRC} ${CLIENT_SRC} ${CMAKE_CURRENT_SOURCE_DIR})
    if(MSVC)
        target_compile_definitions(${t} PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN)
        # /W3 must not follow /W4: MSVC keeps the last warning level.
        if(SIEM_WERROR)
            target_compile_options(${t} PRIVATE /W4 /WX)
        else()
            target_compile_options(${t} PRIVATE /W3)
        endif()
    else()
        target_compile_options(${t} PRIVATE -Wall -Wextra)
        if(SIEM_WERROR)
            target_compile_options(${t} PRIVATE -Werror)
        endif()
    endif()
    add_test(NAME ${t} COMMAND ${t})
endforeach()

# test_deserializers pulls in fim_common.h, which includes OpenSSL for the
# file hasher. Linking the imported target supplies the include path (vcpkg
# on Windows does not put those headers on the default search path).
# test_parsers and test_syslog_listener include syslog_ingestor.h, which
# includes OpenSSL for the TLS listener.
if(TARGET test_deserializers OR TARGET test_parsers OR TARGET test_syslog_listener)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
endif()
if(TARGET test_deserializers)
    target_link_libraries(test_deserializers PRIVATE OpenSSL::Crypto)
endif()
if(TARGET test_parsers)
    target_link_libraries(test_parsers PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
if(TARGET test_syslog_listener)
    target_link_libraries(test_syslog_listener PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(test_syslog_listener PRIVATE ws2_32)
    endif()
endif()

# test_wire_auth reads server.cpp and the shipped server.conf.
if(TARGET test_wire_auth)
    target_compile_definitions(test_wire_auth PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_wire_auth_log reads server.cpp and exercises getpeername.
if(TARGET test_wire_auth_log)
    target_compile_definitions(test_wire_auth_log PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

if(TARGET test_wire_auth_log AND WIN32)
    target_link_libraries(test_wire_auth_log PRIVATE ws2_32)
endif()

if(TARGET test_ir_playbooks)
    find_package(Threads REQUIRED)
    target_link_libraries(test_ir_playbooks PRIVATE Threads::Threads)
    if(WIN32)
        target_link_libraries(test_ir_playbooks PRIVATE ws2_32)
    endif()
endif()

# test_conf_honest opens the shipped conf files from the source tree.
if(TARGET test_conf_honest)
    target_compile_definitions(test_conf_honest PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_config reads the shipped server.conf through load_config.
if(TARGET test_config)
    target_compile_definitions(test_config PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# Peer-certificate parsing needs OpenSSL. The superbuild already found it for
# the server; require it here so a green CI run actually executes this test.
if(TARGET test_mtls_x509)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_mtls_x509 PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

# incident_response.h parses addresses with inet_pton and runs a worker thread.
if(TARGET test_ir_guardrails)
    find_package(Threads REQUIRED)
    target_link_libraries(test_ir_guardrails PRIVATE Threads::Threads)
    if(WIN32)
        target_link_libraries(test_ir_guardrails PRIVATE ws2_32)
    endif()
endif()

if(TARGET test_feed_rules AND WIN32)
    target_link_libraries(test_feed_rules PRIVATE ws2_32)
endif()

if(TARGET test_blocklist_enforcer)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_blocklist_enforcer PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(test_blocklist_enforcer PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
    if(WIN32)
        target_link_libraries(test_blocklist_enforcer PRIVATE ws2_32)
    endif()
endif()

if(TARGET test_socket_io AND WIN32)
    target_link_libraries(test_socket_io PRIVATE ws2_32)
endif()

# Runs each ingest case on a std::thread, as a server pool worker does.
if(TARGET test_auth_long_records)
    find_package(Threads REQUIRED)
    target_link_libraries(test_auth_long_records PRIVATE Threads::Threads)
endif()

# FimMonitor pulls in fim_common.h (OpenSSL headers); cases run on a std::thread.
if(TARGET test_fim_severity)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    target_link_libraries(test_fim_severity PRIVATE OpenSSL::Crypto Threads::Threads)
endif()

# test_sigma loads the sample packs from the source tree (cwd may be the build dir).
# |cidr parses addresses with inet_pton (ws2_32 on Windows).
if(TARGET test_sigma)
    target_compile_definitions(test_sigma PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
    if(WIN32)
        target_link_libraries(test_sigma PRIVATE ws2_32)
    endif()
endif()

# test_sigma_ingest checks that server.cpp calls the shared pipeline helper.
if(TARGET test_sigma_ingest)
    target_compile_definitions(test_sigma_ingest PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
    if(WIN32)
        target_link_libraries(test_sigma_ingest PRIVATE ws2_32)
    endif()
endif()

# Certificate issuance, CRL, and mTLS startup checks. OpenSSL CLI and bash.
if(UNIX AND TARGET SeaHorseServer AND TARGET SeaHorseClient
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_pki.sh")
    add_test(NAME test_pki
        COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_pki.sh"
                "$<TARGET_FILE:SeaHorseServer>"
                "$<TARGET_FILE:SeaHorseClient>")
    set_tests_properties(test_pki PROPERTIES TIMEOUT 180)
endif()

# A v5.1.1 agent still reports to the server built here (mTLS, protocol v2
# HMAC, device binding enforced). Builds the v5.1.1 agent from the tag unless
# SEAHORSE_V511_CLIENT points at one.
if(UNIX AND TARGET SeaHorseServer
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_compat_v511.sh")
    add_test(NAME test_compat_v511
        COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_compat_v511.sh"
                "$<TARGET_FILE:SeaHorseServer>")
    set_tests_properties(test_compat_v511 PROPERTIES TIMEOUT 300)
endif()

if(TARGET test_chimera_ingest)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_chimera_ingest PRIVATE OpenSSL::Crypto)
    target_compile_definitions(test_chimera_ingest PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

if(TARGET test_chimera_ship_e2e)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_chimera_ship_e2e PRIVATE OpenSSL::Crypto)
    target_compile_definitions(test_chimera_ship_e2e PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# Optional: full unread-key audit (lists every shipped key the code never
# conf.get-s). Skipped if Python is not on PATH or the script is absent.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_fetch_feeds.py")
    add_test(NAME test_fetch_feeds
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test_fetch_feeds.py")
endif()
if(Python3_Interpreter_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/check_conf_keys.py")
    add_test(NAME check_conf_keys
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/check_conf_keys.py"
                --root "${CMAKE_SOURCE_DIR}")
endif()

# HAN-189: TLS metadata tests parse handshakes (OpenSSL digests and X.509).
if(TARGET test_tls_metadata)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_tls_metadata PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(test_tls_metadata PRIVATE ws2_32 crypt32)
    endif()
endif()
