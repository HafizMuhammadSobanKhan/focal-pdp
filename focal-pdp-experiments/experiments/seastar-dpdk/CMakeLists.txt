cmake_minimum_required(VERSION 3.20)
project(pqc-seastar-dpdk CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Seastar ─────────────────────────────────────────────────────────────
# Point to the Seastar build directory and its cmake modules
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
    # Fallback: expect system header at /usr/include/nlohmann/json.hpp
    if(NOT EXISTS "/usr/include/nlohmann/json.hpp")
        message(FATAL_ERROR "nlohmann/json not found. Install: sudo apt install nlohmann-json3-dev")
    endif()
endif()

# ── Common flags ────────────────────────────────────────────────────────
add_compile_options(-O3 -march=native -Wall -Wextra)

# ── DPDK object (PMD drivers need --whole-archive; Finddpdk.cmake
#     creates dpdk.o but CMake doesn't propagate OBJECT IMPORTED libs
#     through transitive dependencies, so we add it explicitly) ────────
if (TARGET dpdk)
    set(DPDK_OBJ $<TARGET_OBJECTS:dpdk>)
endif()

# ── Server ──────────────────────────────────────────────────────────────
add_executable(server server.cpp ${DPDK_OBJ})
target_include_directories(server PRIVATE ${LIBOQS_INC})
target_link_libraries(server
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)

# ── Client ──────────────────────────────────────────────────────────────
add_executable(client client.cpp ${DPDK_OBJ})
target_include_directories(client PRIVATE ${LIBOQS_INC})
target_link_libraries(client
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)
