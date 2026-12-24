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
    test_telemetry_text
    test_log_batch_concurrent
    test_report_limits
    test_thread_pool
    test_report_frame
    test_json_escape
    test_query_json
    test_hunt
    test_rate_limiter
    test_ml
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
    test_syslog_hits
    test_rbac
    test_traffic_classifier
    test_classifier_false_alarms
    test_baseline
    test_ml_features
    test_rules_conf
    test_threat_intel
    test_correlation_rules
    test_ir_actions
    test_manual_examples
    test_network_inspector
    test_db_layer
    test_db_link
    test_db_queue
    test_rest_limits
    test_agent_backoff
    test_process_scan
    test_connection_scan
    test_agent_session
    test_log_collect
    test_delivery_ledger
    test_fim_scan
)

# db_layer.h needs the PostgreSQL client headers, which only a server build
# requires.
if(NOT BUILD_SERVER)
    list(REMOVE_ITEM SEAHORSE_TESTS test_db_layer test_db_link)
endif()

foreach(t ${SEAHORSE_TESTS})
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${t}.cpp")
        continue()
    endif()
    add_executable(${t} ${t}.cpp)
    target_compile_features(${t} PRIVATE cxx_std_17)
    target_include_directories(${t} PRIVATE ${SERVER_SRC} ${CLIENT_SRC} ${CMAKE_CURRENT_SOURCE_DIR})
    if(WIN32)
        # Many headers use sockets or inet_pton(), and only MSVC reads the
        # "pragma comment" that some of them have for this.
        target_link_libraries(${t} PRIVATE ws2_32)
    endif()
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

# test_syslog_hits includes syslog_ingestor.h (OpenSSL, sockets) and reads
# server.cpp.
if(TARGET test_syslog_hits)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_syslog_hits PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    if(WIN32)
        target_link_libraries(test_syslog_hits PRIVATE ws2_32)
    endif()
    target_compile_definitions(test_syslog_hits PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_telemetry_text reads server.cpp.
if(TARGET test_telemetry_text)
    target_compile_definitions(test_telemetry_text PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# Two agents' log batches are ingested on two std::threads.
if(TARGET test_log_batch_concurrent)
    find_package(Threads REQUIRED)
    target_link_libraries(test_log_batch_concurrent PRIVATE Threads::Threads)
endif()

# test_report_limits includes fim_common.h (OpenSSL), as test_deserializers does.
if(TARGET test_report_limits)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_report_limits PRIVATE OpenSSL::Crypto)
endif()

# DynamicThreadPool starts and joins worker threads.
if(TARGET test_thread_pool)
    find_package(Threads REQUIRED)
    target_link_libraries(test_thread_pool PRIVATE Threads::Threads)
endif()

# test_report_frame serializes FIM reports (fim_common.h, OpenSSL).
if(TARGET test_report_frame)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_report_frame PRIVATE OpenSSL::Crypto)
endif()

# client_protocol.h also holds the agent's logger, which runs a thread.
if(TARGET test_agent_backoff)
    find_package(Threads REQUIRED)
    target_link_libraries(test_agent_backoff PRIVATE Threads::Threads)
endif()

# test_agent_session runs real TLS sessions over a socketpair.
if(TARGET test_agent_session)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_agent_session PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()

# delivery_ledger.h takes the PONG layout from crypto_utils.h (OpenSSL).
if(TARGET test_delivery_ledger)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_delivery_ledger PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
endif()

# test_fim_scan hashes files (fim_common.h, OpenSSL) on a worker thread.
if(TARGET test_fim_scan)
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_fim_scan PRIVATE OpenSSL::Crypto Threads::Threads)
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

if(TARGET test_socket_io)
    find_package(Threads REQUIRED)
    target_link_libraries(test_socket_io PRIVATE Threads::Threads)
    if(WIN32)
        target_link_libraries(test_socket_io PRIVATE ws2_32)
    endif()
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

if(TARGET test_ml)
    find_package(Threads REQUIRED)
    target_link_libraries(test_ml PRIVATE Threads::Threads)
endif()

# test_ml_features reads server.cpp to check what process_report feeds the forest.
if(TARGET test_ml_features)
    target_compile_definitions(test_ml_features PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_rules_conf loads the examples shipped in server/config/rules.conf.
if(TARGET test_rules_conf)
    target_compile_definitions(test_rules_conf PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_threat_intel loads the sample feeds shipped in server/feeds.
if(TARGET test_threat_intel)
    target_compile_definitions(test_threat_intel PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_manual_examples loads the examples printed in docs/USER_MANUAL.md.
if(TARGET test_manual_examples)
    target_compile_definitions(test_manual_examples PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# test_sigma loads the sample packs from the source tree (cwd may be the build dir).
if(TARGET test_sigma)
    target_compile_definitions(test_sigma PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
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

# What the Linux installer leaves on a host, in a scratch directory.
if(UNIX AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_installer.sh")
    add_test(NAME test_installer
        COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/test_installer.sh")
    set_tests_properties(test_installer PROPERTIES TIMEOUT 180)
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

# test_rate_limiter races threads against one throttle key.
if(TARGET test_rate_limiter)
    find_package(Threads REQUIRED)
    target_link_libraries(test_rate_limiter PRIVATE Threads::Threads)
endif()

# test_rbac drives RbacManager, which hashes with PBKDF2 and signs with HMAC.
if(TARGET test_rbac)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_rbac PRIVATE OpenSSL::Crypto)
endif()

# test_correlation_rules runs the FIM monitor (fim_common.h includes OpenSSL)
# and reads server.cpp to check the correlator feeds.
if(TARGET test_correlation_rules)
    find_package(OpenSSL REQUIRED)
    siem_require_openssl()
    target_link_libraries(test_correlation_rules PRIVATE OpenSSL::Crypto)
    target_compile_definitions(test_correlation_rules PRIVATE
        "SEAHORSE_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\"")
endif()

# These compile db_layer.h and db_link.h against tests/fake_libpq.h: they need the
# libpq header the server build already requires, but neither the library nor a
# database.
if(TARGET test_db_layer)
    find_path(SEAHORSE_LIBPQ_INCLUDE_DIR libpq-fe.h
        HINTS ${PostgreSQL_INCLUDE_DIR}
        PATHS /usr/include /usr/local/include
        PATH_SUFFIXES postgresql)
    if(NOT SEAHORSE_LIBPQ_INCLUDE_DIR)
        message(FATAL_ERROR "test_db_layer needs libpq-fe.h (PostgreSQL client headers)")
    endif()
    find_package(Threads REQUIRED)
    foreach(t test_db_layer test_db_link)
        target_include_directories(${t} PRIVATE ${SEAHORSE_LIBPQ_INCLUDE_DIR})
        target_link_libraries(${t} PRIVATE Threads::Threads)
        # A thread that waits for ever is what these are about.
        set_tests_properties(${t} PROPERTIES TIMEOUT 180)
    endforeach()
endif()

# RestServer answers each request on its own thread.
if(TARGET test_rest_limits)
    find_package(Threads REQUIRED)
    target_link_libraries(test_rest_limits PRIVATE Threads::Threads)
endif()

# Optional: full unread-key audit (lists every shipped key the code never
# conf.get-s). Skipped if Python is not on PATH or the script is absent.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/check_conf_keys.py")
    add_test(NAME check_conf_keys
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/check_conf_keys.py"
                --root "${CMAKE_SOURCE_DIR}")
endif()

# Steps of the tag-only release workflow, run in a scratch directory.
if(UNIX AND Python3_Interpreter_FOUND
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_release_workflow.py")
    add_test(NAME test_release_workflow
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/test_release_workflow.py"
                --root "${CMAKE_SOURCE_DIR}")
endif()

# Optional: runs the script of the embedded dashboard page. Skipped if Node is
# not on PATH.
find_program(SEAHORSE_NODE NAMES node nodejs)
if(SEAHORSE_NODE AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_dashboard.js")
    add_test(NAME test_dashboard
        COMMAND ${SEAHORSE_NODE} "${CMAKE_CURRENT_SOURCE_DIR}/test_dashboard.js")
endif()

# Several tests use a folder with a fixed name in the temporary directory. Two
# test runs at the same time, of a Release and a sanitizer build for example,
# took each other's files away. So every build tree gets a temporary directory
# of its own. This has to stay below the last add_test().
set(SIEM_TEST_TMP "${CMAKE_CURRENT_BINARY_DIR}/tmp")
file(MAKE_DIRECTORY "${SIEM_TEST_TMP}")
get_property(SIEM_ALL_TESTS DIRECTORY PROPERTY TESTS)
set_property(TEST ${SIEM_ALL_TESTS} APPEND PROPERTY ENVIRONMENT
    "TMPDIR=${SIEM_TEST_TMP}" "TMP=${SIEM_TEST_TMP}" "TEMP=${SIEM_TEST_TMP}")
