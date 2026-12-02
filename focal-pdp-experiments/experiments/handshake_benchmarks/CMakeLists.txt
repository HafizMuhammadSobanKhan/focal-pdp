cmake_minimum_required(VERSION 3.20)
project(pqc-handshake-bench-seastar CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Seastar ─────────────────────────────────────────────────────────────
set(SEASTAR_SRC "$ENV{HOME}/seastar" CACHE PATH "Seastar source root")
set(Seastar_DIR "${SEASTAR_SRC}/build/release" CACHE PATH "Seastar build dir")
list(APPEND CMAKE_PREFIX_PATH ${Seastar_DIR})
list(APPEND CMAKE_PREFIX_PATH "${SEASTAR_SRC}/build/release/_cooking/installed")
list(APPEND CMAKE_MODULE_PATH "${SEASTAR_SRC}/cmake")
find_package(Seastar REQUIRED)

# ── liboqs ──────────────────────────────────────────────────────────────
set(LIBOQS_ROOT "$ENV{HOME}/liboqs/build" CACHE PATH "liboqs install prefix")
set(LIBOQS_INC "${LIBOQS_ROOT}/include")
set(LIBOQS_LIB "${LIBOQS_ROOT}/lib")

# ── nlohmann/json (header-only) ────────────────────────────────────────
find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
    if(NOT EXISTS "/usr/include/nlohmann/json.hpp")
        message(FATAL_ERROR
            "nlohmann/json not found. Install: sudo apt install nlohmann-json3-dev")
    endif()
endif()

# ── Common flags ────────────────────────────────────────────────────────
add_compile_options(-O3 -march=native -Wall -Wextra)

# ── DPDK object (needed for PMD whole-archive linking) ──────────────────
if (TARGET dpdk)
    set(DPDK_OBJ $<TARGET_OBJECTS:dpdk>)
endif()

# ── Seastar handshake benchmark ─────────────────────────────────────────
add_executable(handshake_bench_seastar
    handshake_bench_seastar.cpp
    ${DPDK_OBJ}
)
target_include_directories(handshake_bench_seastar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../seastar-dpdk
    ${LIBOQS_INC}
)
target_link_libraries(handshake_bench_seastar
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)

add_executable(bench_server_seastar
    bench_server_seastar.cpp
    ${DPDK_OBJ}
)
target_include_directories(bench_server_seastar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../seastar-dpdk
    ${LIBOQS_INC}
)
target_link_libraries(bench_server_seastar
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)
