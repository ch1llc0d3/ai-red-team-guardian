cmake_minimum_required(VERSION 3.28)
project(airtg VERSION 0.1.0 LANGUAGES CXX)

# =============================================================================
# AI Red Team Guardian — Root CMakeLists.txt
# =============================================================================

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# --- Options -----------------------------------------------------------------
option(AIRTG_BUILD_TESTS     "Build unit tests"     ON)
option(AIRTG_BUILD_BENCHMARKS "Build benchmarks"     ON)
option(AIRTG_ENABLE_ASAN     "Enable AddressSanitizer" OFF)

# --- Compiler flags ----------------------------------------------------------
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(
        -Wall -Wextra -Wpedantic
        -Wconversion -Wsign-conversion
        -Wshadow -Wnon-virtual-dtor
        -Wold-style-cast -Wcast-align
        -Woverloaded-virtual
        -Wnull-dereference -Wdouble-promotion
        -Wformat=2
        -DNDEBUG
    )

    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        add_compile_options(-O3 -march=native -mtune=native)
    elseif(CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
        add_compile_options(-O2 -g -march=native)
    elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
        add_compile_options(-O0 -g3)
    endif()

    if(AIRTG_ENABLE_ASAN)
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
        add_link_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    endif()
endif()

# --- Dependencies via FetchContent (self-contained, no vcpkg needed) ---------
include(FetchContent)

# Google Test
FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG        v1.16.0
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

# Google Benchmark
FetchContent_Declare(
    googlebenchmark
    GIT_REPOSITORY https://github.com/google/benchmark.git
    GIT_TAG        v1.9.2
)
set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_ASSEMBLY_TESTS OFF CACHE BOOL "" FORCE)

if(AIRTG_BUILD_TESTS)
    FetchContent_MakeAvailable(googletest)
endif()
if(AIRTG_BUILD_BENCHMARKS)
    FetchContent_MakeAvailable(googlebenchmark)
endif()

# =============================================================================
# Core library: libairtg-core
# =============================================================================
add_library(airtg-core
    core/src/payloads/PayloadGenerator.cpp
    core/src/payloads/PayloadTemplate.cpp
    core/src/payloads/Mutator.cpp
    core/src/payloads/MutationPipeline.cpp
    core/src/engines/AttackEngine.cpp
    core/src/analysis/VulnDetector.cpp
    core/src/analysis/RiskScorer.cpp
)

target_include_directories(airtg-core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/core/include>
        $<INSTALL_INTERFACE:include>
)

target_compile_features(airtg-core PUBLIC cxx_std_20)

# No experimental libraries needed — all C++20 standard

# =============================================================================
# Tests
# =============================================================================
if(AIRTG_BUILD_TESTS)
    enable_testing()

    function(add_airtg_test TEST_NAME TEST_SOURCE)
        add_executable(${TEST_NAME} ${TEST_SOURCE})
        target_link_libraries(${TEST_NAME}
            PRIVATE
                airtg-core
                GTest::gtest
                GTest::gtest_main
        )
        add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
    endfunction()

    add_airtg_test(test_payload_generator   tests/test_payload_generator.cpp)
    add_airtg_test(test_mutation_pipeline   tests/test_mutation_pipeline.cpp)
    add_airtg_test(test_attack_engine       tests/test_attack_engine.cpp)
endif()

# =============================================================================
# Benchmarks
# =============================================================================
if(AIRTG_BUILD_BENCHMARKS)
    function(add_airtg_benchmark BM_NAME BM_SOURCE)
        add_executable(${BM_NAME} ${BM_SOURCE})
        target_link_libraries(${BM_NAME}
            PRIVATE
                airtg-core
                benchmark::benchmark
        )
    endfunction()

    add_airtg_benchmark(bm_mutation_pipeline benchmarks/bm_mutation_pipeline.cpp)
endif()

# =============================================================================
# Python bindings (staged for Sprint 2+)
# =============================================================================
# add_subdirectory(bindings)  # nanobind / pybind11 — coming in Sprint 2
