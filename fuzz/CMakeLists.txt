# libFuzzer target for the network ingest deserializers.
# Configure with Clang: -DSIEM_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++
# The sanitizers are part of this target so `fuzz_ingest` is always an
# ASan+UBSan build; CI runs it for a bounded time.

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR
        "SIEM_FUZZ requires Clang (libFuzzer). "
        "Reconfigure with -DCMAKE_CXX_COMPILER=clang++.")
endif()

include("${CMAKE_SOURCE_DIR}/cmake/siem_dependency_versions.cmake")

find_package(OpenSSL REQUIRED)
siem_require_openssl()

add_executable(fuzz_ingest fuzz_ingest.cpp)
target_compile_features(fuzz_ingest PRIVATE cxx_std_17)
target_include_directories(fuzz_ingest PRIVATE "${CMAKE_SOURCE_DIR}/server/src")
target_compile_options(fuzz_ingest PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-omit-frame-pointer
    -fno-sanitize-recover=undefined
)
target_link_options(fuzz_ingest PRIVATE
    -fsanitize=fuzzer,address,undefined
)
target_link_libraries(fuzz_ingest PRIVATE OpenSSL::SSL OpenSSL::Crypto)
