# PQC Handshake Benchmark — Makefile
#
# Targets:
#   make                         — build default-sockets benchmark
#   make handshake_bench         — default POSIX TCP benchmark
#   make bench_server            — default POSIX TCP benchmark server
#   make handshake_bench_fstack  — F-Stack + DPDK benchmark
#   make bench_server_fstack     — F-Stack + DPDK benchmark server
#   make handshake_bench_seastar — Seastar + DPDK benchmark (CMake/Ninja)
#   make bench_server_seastar    — Seastar + DPDK benchmark server (CMake/Ninja)
#   make handshake_bench_gazelle — Gazelle (lwIP + DPDK) benchmark (LD_PRELOAD)
#   make bench_server_gazelle    — Gazelle (lwIP + DPDK) benchmark server
#   make handshake_bench_tldk    — TLDK + DPDK benchmark
#   make bench_server_tldk       — TLDK + DPDK benchmark server
#   make all-modes               — build all available modes
#   make clean                   — remove build artefacts
#
# Dependencies (common):
#   sudo apt install g++ nlohmann-json3-dev libssl-dev
#   liboqs built at $LIBOQS_ROOT (default ~/liboqs/build)
#
# Additional dependencies per mode:
#   fstack:  F-Stack + DPDK  (set FSTACK_ROOT, needs pkg-config libdpdk)
#   seastar: Seastar + DPDK  (set SEASTAR_DIR, needs CMake + Ninja)
#   tldk:    TLDK + DPDK     (set TLDK_ROOT, needs pkg-config libdpdk)
#
# Every dependency path below is overridable from the environment or the
# make command line, e.g.:
#   make LIBOQS_ROOT=/opt/liboqs FSTACK_ROOT=/opt/f-stack handshake_bench_fstack
# See ../../testbed.env for the recommended way to set these once.

CXX      = g++
PKGCONF  = pkg-config

# ── Testbed identity (peer MACs, IPs, iface) ──────────────────────────────
# Turns testbed.env into -D flags ($(PQC_DEFS)). Without it the MAC constants
# in config.hpp keep their placeholder values and the kernel-bypass clients
# send to a nonexistent MAC. Build with:
#   set -a; . ../../testbed.env; set +a; make
include ../testbed.mk

# ── liboqs ────────────────────────────────────────────────────────────────

LIBOQS_ROOT  ?= $(HOME)/liboqs/build
LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

# ══════════════════════════════════════════════════════════════════════════
#  DEFAULT mode (POSIX TCP)
# ══════════════════════════════════════════════════════════════════════════

DEFAULT_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
                   -I$(LIBOQS_INC)

DEFAULT_LDFLAGS  = -L$(LIBOQS_LIB) -loqs \
                   -Wl,-rpath,$(LIBOQS_LIB) \
                   -lssl -lcrypto -lpthread

DEFAULT_HEADERS = bench_common.hpp \
                  ../default_sockets/config.hpp \
                  ../default_sockets/crypto.hpp \
                  ../default_sockets/protocol.hpp

# ══════════════════════════════════════════════════════════════════════════
#  F-STACK mode (F-Stack + DPDK)
# ══════════════════════════════════════════════════════════════════════════

FSTACK_ROOT  ?= /usr/local
FSTACK_INC    = $(FSTACK_ROOT)/include
FSTACK_LIB    = $(FSTACK_ROOT)/lib

DPDK_CFLAGS  := $(shell $(PKGCONF) --cflags libdpdk 2>/dev/null)
DPDK_LDFLAGS := $(shell $(PKGCONF) --libs   libdpdk 2>/dev/null)

FSTACK_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
                  $(DPDK_CFLAGS) \
                  -I$(FSTACK_INC) \
                  -I$(LIBOQS_INC) \
                  $(PQC_DEFS)

FSTACK_LDFLAGS = -L$(FSTACK_LIB) -lfstack \
                 $(DPDK_LDFLAGS) \
                 -lrte_net_bond \
                 -L$(LIBOQS_LIB) -loqs \
                 -Wl,-rpath,$(LIBOQS_LIB) \
                 -Wl,-rpath,$(FSTACK_LIB) \
                 -lssl -lcrypto \
                 -lpthread -lrt -lnuma -ldl -lcrypt

FSTACK_HEADERS = $(TESTBED_STAMP) \
                 bench_common.hpp \
                 ../fstack-dpdk/config.hpp \
                 ../fstack-dpdk/crypto.hpp \
                 ../fstack-dpdk/protocol.hpp \
                 ../fstack-dpdk/fstack_transport.hpp

# ══════════════════════════════════════════════════════════════════════════
#  SEASTAR mode (Seastar + DPDK, uses CMake/Ninja)
# ══════════════════════════════════════════════════════════════════════════

SEASTAR_BUILD_DIR = build_seastar
SEASTAR_DIR      ?= $(HOME)/seastar/build/release

# ══════════════════════════════════════════════════════════════════════════
#  GAZELLE mode (Gazelle lwIP + DPDK, standard POSIX API via LD_PRELOAD)
# ══════════════════════════════════════════════════════════════════════════

# Gazelle uses standard POSIX sockets — no special compile-time flags.
# Kernel bypass happens at runtime via LD_PRELOAD of liblstack.so.

GAZELLE_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
                   -I$(LIBOQS_INC)

GAZELLE_LDFLAGS  = -L$(LIBOQS_LIB) -loqs \
                   -Wl,-rpath,$(LIBOQS_LIB) \
                   -lssl -lcrypto -lpthread

GAZELLE_HEADERS = bench_common.hpp \
                  ../default_sockets/config.hpp \
                  ../default_sockets/crypto.hpp \
                  ../default_sockets/protocol.hpp

# ══════════════════════════════════════════════════════════════════════════
#  TLDK mode (TLDK + DPDK)
# ══════════════════════════════════════════════════════════════════════════

# Auto-detect TLDK install location
ifeq ($(origin TLDK_ROOT), undefined)
	ifneq ($(wildcard /usr/local/include/tle_ctx.h),)
		TLDK_ROOT := /usr/local
	else ifneq ($(wildcard $(HOME)/tldk/lib/build23/include/tle_ctx.h),)
		TLDK_ROOT := $(HOME)/tldk/lib/build23
	else ifneq ($(wildcard $(HOME)/tldk/lib/build/include/tle_ctx.h),)
		TLDK_ROOT := $(HOME)/tldk/lib/build
	else
		TLDK_ROOT := /usr/local
	endif
endif
TLDK_INC   = $(TLDK_ROOT)/include
TLDK_LIB   = $(TLDK_ROOT)/lib

TLDK_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
                $(DPDK_CFLAGS) \
                -I$(TLDK_INC) \
                -I$(LIBOQS_INC) \
                $(PQC_DEFS)

TLDK_LDFLAGS = -L$(TLDK_LIB) -ltle_l4p -ltle_timer -ltle_memtank -ltle_dring \
               $(DPDK_LDFLAGS) \
               -L$(LIBOQS_LIB) -loqs \
               -Wl,-rpath,$(LIBOQS_LIB) \
               -Wl,-rpath,$(TLDK_LIB) \
               -lssl -lcrypto \
               -lpthread -lrt -lnuma -ldl

TLDK_HEADERS = $(TESTBED_STAMP) \
               bench_common.hpp \
               ../tldk-dpdk/config.hpp \
               ../tldk-dpdk/crypto.hpp \
               ../tldk-dpdk/protocol.hpp \
               ../tldk-dpdk/tldk_transport.hpp

# ══════════════════════════════════════════════════════════════════════════
#  Targets
# ══════════════════════════════════════════════════════════════════════════

.PHONY: all all-modes clean help \
	handshake_bench_seastar bench_server_seastar seastar-configure \
	handshake_bench_gazelle bench_server_gazelle \
	handshake_bench_tldk bench_server_tldk

all: handshake_bench

# Default mode (POSIX TCP)
handshake_bench: handshake_bench.cpp $(DEFAULT_HEADERS)
	$(CXX) $(DEFAULT_CXXFLAGS) -o $@ handshake_bench.cpp $(DEFAULT_LDFLAGS)
	@echo "Built default benchmark: $@"

bench_server: bench_server.cpp $(DEFAULT_HEADERS)
	$(CXX) $(DEFAULT_CXXFLAGS) -o $@ bench_server.cpp $(DEFAULT_LDFLAGS)
	@echo "Built default benchmark server: $@"

# F-Stack mode
handshake_bench_fstack: handshake_bench_fstack.cpp $(FSTACK_HEADERS)
	$(CXX) $(FSTACK_CXXFLAGS) -o $@ handshake_bench_fstack.cpp $(FSTACK_LDFLAGS)
	@echo "Built F-Stack benchmark: $@"

bench_server_fstack: bench_server_fstack.cpp $(FSTACK_HEADERS)
	$(CXX) $(FSTACK_CXXFLAGS) -o $@ bench_server_fstack.cpp $(FSTACK_LDFLAGS)
	@echo "Built F-Stack benchmark server: $@"

# Seastar mode (CMake + Ninja)
seastar-configure:
	@mkdir -p $(SEASTAR_BUILD_DIR)
	@test -f "$(SEASTAR_DIR)/SeastarConfig.cmake" || \
		(echo "ERROR: Seastar not found at $(SEASTAR_DIR)"; \
		 echo "Hint: set SEASTAR_DIR=/path/to/seastar/build/release"; exit 1)
	@cd $(SEASTAR_BUILD_DIR) && cmake -G Ninja \
		-DSeastar_DIR=$(SEASTAR_DIR) \
		-DLIBOQS_ROOT=$(LIBOQS_ROOT) \
		-DCMAKE_BUILD_TYPE=Release \
		..

handshake_bench_seastar: seastar-configure
	@cd $(SEASTAR_BUILD_DIR) && ninja -j$$(nproc) handshake_bench_seastar
	@cp $(SEASTAR_BUILD_DIR)/handshake_bench_seastar . 2>/dev/null || true
	@echo "Built Seastar benchmark: $@"

bench_server_seastar: seastar-configure
	@cd $(SEASTAR_BUILD_DIR) && ninja -j$$(nproc) bench_server_seastar
	@cp $(SEASTAR_BUILD_DIR)/bench_server_seastar . 2>/dev/null || true
	@echo "Built Seastar benchmark server: $@"

# Gazelle mode (standard POSIX — kernel bypass via LD_PRELOAD at runtime)
handshake_bench_gazelle: handshake_bench_gazelle.cpp $(GAZELLE_HEADERS)
	$(CXX) $(GAZELLE_CXXFLAGS) -o $@ handshake_bench_gazelle.cpp $(GAZELLE_LDFLAGS)
	@echo "Built Gazelle benchmark: $@"
	@echo "  Run with: sudo ../gazelle/gazelle_launch.sh --conf ../gazelle/lstack_client.conf -- ./$@ --ip \$$SERVER_IP --port \$$SERVER_PORT -n 100"

bench_server_gazelle: bench_server_gazelle.cpp $(GAZELLE_HEADERS)
	$(CXX) $(GAZELLE_CXXFLAGS) -o $@ bench_server_gazelle.cpp $(GAZELLE_LDFLAGS)
	@echo "Built Gazelle benchmark server: $@"
	@echo "  Run with: sudo ../gazelle/gazelle_launch.sh --conf ../gazelle/lstack.conf -- ./$@"

# TLDK mode
handshake_bench_tldk: handshake_bench_tldk.cpp $(TLDK_HEADERS)
	$(CXX) $(TLDK_CXXFLAGS) -o $@ handshake_bench_tldk.cpp $(TLDK_LDFLAGS)
	@echo "Built TLDK benchmark: $@"

bench_server_tldk: bench_server_tldk.cpp $(TLDK_HEADERS)
	$(CXX) $(TLDK_CXXFLAGS) -o $@ bench_server_tldk.cpp $(TLDK_LDFLAGS)
	@echo "Built TLDK benchmark server: $@"

# Build all modes (skip modes whose dependencies are missing)
all-modes: handshake_bench bench_server
	@echo "--- Building F-Stack benchmark ---"
	-@$(MAKE) --no-print-directory handshake_bench_fstack 2>&1 || \
		echo "SKIP: F-Stack benchmark (missing dependencies)"
	-@$(MAKE) --no-print-directory bench_server_fstack 2>&1 || \
		echo "SKIP: F-Stack benchmark server (missing dependencies)"
	@echo "--- Building Seastar benchmark ---"
	-@$(MAKE) --no-print-directory handshake_bench_seastar 2>&1 || \
		echo "SKIP: Seastar benchmark (missing dependencies)"
	-@$(MAKE) --no-print-directory bench_server_seastar 2>&1 || \
		echo "SKIP: Seastar benchmark server (missing dependencies)"
	@echo "--- Building Gazelle benchmark ---"
	-@$(MAKE) --no-print-directory handshake_bench_gazelle 2>&1 || \
		echo "SKIP: Gazelle benchmark (missing dependencies)"
	-@$(MAKE) --no-print-directory bench_server_gazelle 2>&1 || \
		echo "SKIP: Gazelle benchmark server (missing dependencies)"
	@echo "--- Building TLDK benchmark ---"
	-@$(MAKE) --no-print-directory handshake_bench_tldk 2>&1 || \
		echo "SKIP: TLDK benchmark (missing dependencies)"
	-@$(MAKE) --no-print-directory bench_server_tldk 2>&1 || \
		echo "SKIP: TLDK benchmark server (missing dependencies)"
	@echo "--- Done ---"

clean:
	rm -f handshake_bench handshake_bench_fstack handshake_bench_seastar handshake_bench_gazelle handshake_bench_tldk
	rm -f bench_server bench_server_fstack bench_server_seastar bench_server_gazelle bench_server_tldk
	rm -rf $(SEASTAR_BUILD_DIR)

help:
	@echo "Targets:"
	@echo "  make                         Build default-sockets benchmark"
	@echo "  make handshake_bench         Default POSIX TCP benchmark"
	@echo "  make bench_server            Default POSIX TCP benchmark server"
	@echo "  make handshake_bench_fstack  F-Stack + DPDK benchmark"
	@echo "  make bench_server_fstack     F-Stack + DPDK benchmark server"
	@echo "  make handshake_bench_seastar Seastar + DPDK benchmark"
	@echo "  make bench_server_seastar    Seastar + DPDK benchmark server"
	@echo "  make handshake_bench_gazelle Gazelle (lwIP + DPDK) benchmark"
	@echo "  make bench_server_gazelle    Gazelle (lwIP + DPDK) benchmark server"
	@echo "  make handshake_bench_tldk    TLDK + DPDK benchmark"
	@echo "  make bench_server_tldk       TLDK + DPDK benchmark server"
	@echo "  make all-modes               Build all available modes"
	@echo "  make clean                   Remove build artefacts"
	@echo ""
	@echo "Environment variables (see ../../testbed.env):"
	@echo "  LIBOQS_ROOT   liboqs build directory   [default: ~/liboqs/build]"
	@echo "  FSTACK_ROOT   F-Stack install prefix   [default: /usr/local]"
	@echo "  SEASTAR_DIR   Seastar build directory  [default: ~/seastar/build/release]"
	@echo "  TLDK_ROOT     TLDK install prefix      [default: auto-detected]"
