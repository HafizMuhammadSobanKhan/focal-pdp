cmake_minimum_required(VERSION 3.20)
project(message-timing-bench-seastar CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(SEASTAR_SRC "$ENV{HOME}/seastar" CACHE PATH "Seastar source root")
set(Seastar_DIR "${SEASTAR_SRC}/build/release" CACHE PATH "Seastar build dir")
list(APPEND CMAKE_PREFIX_PATH ${Seastar_DIR})
list(APPEND CMAKE_PREFIX_PATH "${SEASTAR_SRC}/build/release/_cooking/installed")
list(APPEND CMAKE_MODULE_PATH "${SEASTAR_SRC}/cmake")
find_package(Seastar REQUIRED)

set(LIBOQS_ROOT "$ENV{HOME}/liboqs/build" CACHE PATH "liboqs install prefix")
set(LIBOQS_INC "${LIBOQS_ROOT}/include")
set(LIBOQS_LIB "${LIBOQS_ROOT}/lib")

add_compile_options(-O3 -march=native -Wall -Wextra)

if (TARGET dpdk)
    set(DPDK_OBJ $<TARGET_OBJECTS:dpdk>)
endif()

add_executable(message_timing_bench_seastar
    message_timing_bench_seastar.cpp
    ${DPDK_OBJ}
)
target_include_directories(message_timing_bench_seastar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../seastar-dpdk
    ${LIBOQS_INC}
)
target_link_libraries(message_timing_bench_seastar
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)

add_executable(message_timing_server_seastar
    message_timing_server_seastar.cpp
    ${DPDK_OBJ}
)
target_include_directories(message_timing_server_seastar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../seastar-dpdk
    ${LIBOQS_INC}
)
target_link_libraries(message_timing_server_seastar
    Seastar::seastar
    -L${LIBOQS_LIB} -loqs
    -Wl,-rpath,${LIBOQS_LIB}
    ssl crypto
)