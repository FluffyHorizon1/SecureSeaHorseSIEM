include_guard(GLOBAL)

# Minimum OpenSSL and libpq versions the build accepts.
#
# scripts/check_dependency_versions.py parses the two set() lines below.
# Keep each floor as its own single-line set(NAME "x.y.z") call.
#
# OpenSSL 3.0.0 is the floor because the TLS and digest code uses the
# OpenSSL 3 API (SSL_get1_peer_certificate, EVP). The 1.1.1 line is not a
# supported build.
#
# libpq 14.0.0 is the PostgreSQL 14 client. That is the same client floor
# the server docs already require. The endpoint agent does not link libpq.
set(SIEM_OPENSSL_MIN_VERSION "3.0.0")
set(SIEM_LIBPQ_MIN_VERSION "14.0.0")

# Leading numeric tuple. "1.1.1w" becomes "1.1.1". "16.16 (Ubuntu ...)"
# becomes "16.16".
function(_siem_normalize_version raw out_var ok_var)
    string(STRIP "${raw}" raw)
    string(REGEX MATCH "^[0-9]+(\\.[0-9]+)*" parsed "${raw}")
    if(parsed STREQUAL "")
        set(${ok_var} FALSE PARENT_SCOPE)
        set(${out_var} "" PARENT_SCOPE)
        return()
    endif()
    set(${ok_var} TRUE PARENT_SCOPE)
    set(${out_var} "${parsed}" PARENT_SCOPE)
endfunction()

# PG_VERSION_NUM from a pg_config.h next to the libpq headers CMake will use.
# Encoded the same way FindPostgreSQL formats PostgreSQL_VERSION_STRING.
function(_siem_libpq_version_from_headers out_var ok_var)
    set(candidates "")
    if(PostgreSQL_INCLUDE_DIR)
        list(APPEND candidates "${PostgreSQL_INCLUDE_DIR}/pg_config.h")
    endif()
    if(PG_INCLUDES)
        foreach(dir IN LISTS PG_INCLUDES)
            if(NOT dir MATCHES "^\\$<")
                list(APPEND candidates "${dir}/pg_config.h")
            endif()
        endforeach()
    endif()
    foreach(tgt PostgreSQL::PostgreSQL libpq::libpq)
        if(NOT TARGET ${tgt})
            continue()
        endif()
        get_target_property(incs ${tgt} INTERFACE_INCLUDE_DIRECTORIES)
        if(incs)
            foreach(dir IN LISTS incs)
                if(NOT dir MATCHES "^\\$<")
                    list(APPEND candidates "${dir}/pg_config.h")
                endif()
            endforeach()
        endif()
    endforeach()
    if(candidates)
        list(REMOVE_DUPLICATES candidates)
    endif()

    foreach(header IN LISTS candidates)
        if(NOT EXISTS "${header}")
            continue()
        endif()
        file(STRINGS "${header}" nums
             REGEX "^#[ \t]*define[ \t]+PG_VERSION_NUM[ \t]+[0-9]+")
        if(NOT nums)
            continue()
        endif()
        list(GET nums 0 nums)
        string(REGEX REPLACE ".*PG_VERSION_NUM[ \t]+([0-9]+).*" "\\1" num "${nums}")
        if(NOT num MATCHES "^[0-9]+$")
            continue()
        endif()
        if(num LESS 100000)
            math(EXPR major "${num} / 10000")
            math(EXPR minor "${num} % 10000 / 100")
            math(EXPR patch "${num} % 100")
            set(${out_var} "${major}.${minor}.${patch}" PARENT_SCOPE)
        else()
            math(EXPR major "${num} / 10000")
            math(EXPR minor "${num} % 10000")
            set(${out_var} "${major}.${minor}" PARENT_SCOPE)
        endif()
        set(${ok_var} TRUE PARENT_SCOPE)
        return()
    endforeach()

    set(${ok_var} FALSE PARENT_SCOPE)
    set(${out_var} "" PARENT_SCOPE)
endfunction()

# Call after find_package(OpenSSL). Reads OPENSSL_VERSION from FindOpenSSL.
function(siem_require_openssl)
    get_property(done GLOBAL PROPERTY SIEM_OPENSSL_FLOOR_CHECKED)
    if(done)
        return()
    endif()
    if(NOT DEFINED OPENSSL_VERSION OR OPENSSL_VERSION STREQUAL "")
        message(FATAL_ERROR
            "OpenSSL was found but its version could not be read. "
            "SecureSeaHorse requires OpenSSL >= ${SIEM_OPENSSL_MIN_VERSION}.")
    endif()
    _siem_normalize_version("${OPENSSL_VERSION}" found_num ok)
    if(NOT ok)
        message(FATAL_ERROR
            "OpenSSL version '${OPENSSL_VERSION}' is not a numeric version. "
            "SecureSeaHorse requires OpenSSL >= ${SIEM_OPENSSL_MIN_VERSION}.")
    endif()
    message(STATUS "OpenSSL found ${found_num} (minimum ${SIEM_OPENSSL_MIN_VERSION})")
    if(found_num VERSION_LESS "${SIEM_OPENSSL_MIN_VERSION}")
        message(FATAL_ERROR
            "OpenSSL ${found_num} is older than the minimum supported version "
            "${SIEM_OPENSSL_MIN_VERSION}. The TLS and digest code uses the "
            "OpenSSL 3 API. Install OpenSSL ${SIEM_OPENSSL_MIN_VERSION} or "
            "newer and reconfigure.")
    endif()
    message(STATUS "OpenSSL ${found_num} meets minimum ${SIEM_OPENSSL_MIN_VERSION}")
    set_property(GLOBAL PROPERTY SIEM_OPENSSL_FLOOR_CHECKED TRUE)
endfunction()

# Call after the server has located libpq (vcpkg config or FindPostgreSQL).
function(siem_require_libpq)
    get_property(done GLOBAL PROPERTY SIEM_LIBPQ_FLOOR_CHECKED)
    if(done)
        return()
    endif()

    set(raw "")
    set(source "")
    _siem_libpq_version_from_headers(from_header header_ok)
    if(header_ok)
        set(raw "${from_header}")
        set(source "pg_config.h")
    elseif(DEFINED PostgreSQL_VERSION_STRING AND NOT PostgreSQL_VERSION_STRING STREQUAL "")
        set(raw "${PostgreSQL_VERSION_STRING}")
        set(source "FindPostgreSQL")
    elseif(DEFINED libpq_VERSION AND NOT libpq_VERSION STREQUAL "")
        set(raw "${libpq_VERSION}")
        set(source "libpq package version")
    else()
        find_package(PkgConfig QUIET)
        if(PKG_CONFIG_FOUND)
            pkg_check_modules(_SIEM_PC_LIBPQ QUIET libpq)
            if(_SIEM_PC_LIBPQ_VERSION)
                set(raw "${_SIEM_PC_LIBPQ_VERSION}")
                set(source "pkg-config libpq")
            endif()
        endif()
    endif()
    if(raw STREQUAL "")
        find_program(_SIEM_PG_CONFIG NAMES pg_config)
        if(_SIEM_PG_CONFIG)
            execute_process(
                COMMAND "${_SIEM_PG_CONFIG}" --version
                OUTPUT_VARIABLE pg_out
                OUTPUT_STRIP_TRAILING_WHITESPACE
                ERROR_QUIET)
            if(pg_out)
                set(raw "${pg_out}")
                set(source "pg_config --version")
            endif()
        endif()
    endif()
    if(raw STREQUAL "")
        message(FATAL_ERROR
            "libpq was found but its version could not be read. "
            "SecureSeaHorse requires libpq from PostgreSQL >= ${SIEM_LIBPQ_MIN_VERSION}.")
    endif()

    _siem_normalize_version("${raw}" found_num ok)
    if(NOT ok)
        message(FATAL_ERROR
            "libpq version '${raw}' (from ${source}) is not a numeric version. "
            "SecureSeaHorse requires libpq from PostgreSQL >= ${SIEM_LIBPQ_MIN_VERSION}.")
    endif()

    if(header_ok AND DEFINED PostgreSQL_VERSION_STRING AND NOT PostgreSQL_VERSION_STRING STREQUAL "")
        _siem_normalize_version("${PostgreSQL_VERSION_STRING}" other other_ok)
        if(other_ok AND NOT found_num VERSION_EQUAL "${other}")
            message(FATAL_ERROR
                "libpq version from pg_config.h (${found_num}) does not match "
                "FindPostgreSQL (${other}). Refusing to configure.")
        endif()
    endif()

    message(STATUS
        "libpq found ${found_num} via ${source} "
        "(minimum ${SIEM_LIBPQ_MIN_VERSION}, PostgreSQL client)")
    if(found_num VERSION_LESS "${SIEM_LIBPQ_MIN_VERSION}")
        message(FATAL_ERROR
            "libpq ${found_num} is older than the minimum supported version "
            "${SIEM_LIBPQ_MIN_VERSION} (PostgreSQL ${SIEM_LIBPQ_MIN_VERSION} client). "
            "Install a newer libpq and reconfigure.")
    endif()
    message(STATUS "libpq ${found_num} meets minimum ${SIEM_LIBPQ_MIN_VERSION}")
    set_property(GLOBAL PROPERTY SIEM_LIBPQ_FLOOR_CHECKED TRUE)
endfunction()
