# PQC Message Timing Benchmark — Makefile
#
# All dependency paths below are overridable from the environment or the make
# command line. See ../../testbed.env for the recommended way to set them once:
#   set -a; . ../../testbed.env; set +a; make all-modes

CXX      = g++
PKGCONF  = pkg-config

LIBOQS_ROOT  ?= $(HOME)/liboqs/build
LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

DEFAULT_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g -I$(LIBOQS_INC)
DEFAULT_LDFLAGS  = -L$(LIBOQS_LIB) -loqs -Wl,-rpath,$(LIBOQS_LIB) -lssl -lcrypto -lpthread

DPDK_CFLAGS  := $(shell $(PKGCONF) --cflags libdpdk 2>/dev/null)
DPDK_LDFLAGS := $(shell $(PKGCONF) --libs libdpdk 2>/dev/null)

FSTACK_ROOT  ?= /usr/local
FSTACK_INC    = $(FSTACK_ROOT)/include
FSTACK_LIB    = $(FSTACK_ROOT)/lib
FSTACK_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g $(DPDK_CFLAGS) -I$(FSTACK_INC) -I$(LIBOQS_INC)
FSTACK_LDFLAGS = -L$(FSTACK_LIB) -lfstack $(DPDK_LDFLAGS) -lrte_net_bond -L$(LIBOQS_LIB) -loqs -Wl,-rpath,$(LIBOQS_LIB) -Wl,-rpath,$(FSTACK_LIB) -lssl -lcrypto -lpthread -lrt -lnuma -ldl -lcrypt

SEASTAR_BUILD_DIR = build_seastar
SEASTAR_DIR      ?= $(HOME)/seastar/build/release

GAZELLE_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g -I$(LIBOQS_INC)
GAZELLE_LDFLAGS  = -L$(LIBOQS_LIB) -loqs -Wl,-rpath,$(LIBOQS_LIB) -lssl -lcrypto -lpthread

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
TLDK_CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g $(DPDK_CFLAGS) -I$(TLDK_INC) -I$(LIBOQS_INC)
TLDK_LDFLAGS = -L$(TLDK_LIB) -ltle_l4p -ltle_timer -ltle_memtank -ltle_dring $(DPDK_LDFLAGS) -L$(LIBOQS_LIB) -loqs -Wl,-rpath,$(LIBOQS_LIB) -Wl,-rpath,$(TLDK_LIB) -lssl -lcrypto -lpthread -lrt -lnuma -ldl

.PHONY: all clean all-modes seastar-configure

all: message_timing_bench message_timing_server

message_timing_bench: message_timing_bench.cpp message_timing_common.hpp
	$(CXX) $(DEFAULT_CXXFLAGS) -o $@ message_timing_bench.cpp $(DEFAULT_LDFLAGS)

message_timing_server: message_timing_server.cpp message_timing_common.hpp
	$(CXX) $(DEFAULT_CXXFLAGS) -o $@ message_timing_server.cpp $(DEFAULT_LDFLAGS)

message_timing_bench_fstack: message_timing_bench_fstack.cpp message_timing_common.hpp
	$(CXX) $(FSTACK_CXXFLAGS) -o $@ message_timing_bench_fstack.cpp $(FSTACK_LDFLAGS)

message_timing_server_fstack: message_timing_server_fstack.cpp message_timing_common.hpp
	$(CXX) $(FSTACK_CXXFLAGS) -o $@ message_timing_server_fstack.cpp $(FSTACK_LDFLAGS)

seastar-configure:
	@mkdir -p $(SEASTAR_BUILD_DIR)
	@test -f "$(SEASTAR_DIR)/SeastarConfig.cmake" || \
		(echo "ERROR: Seastar not found at $(SEASTAR_DIR)"; exit 1)
	@cd $(SEASTAR_BUILD_DIR) && cmake -G Ninja -DSeastar_DIR=$(SEASTAR_DIR) -DLIBOQS_ROOT=$(LIBOQS_ROOT) -DCMAKE_BUILD_TYPE=Release ..

message_timing_bench_seastar: seastar-configure
	@cd $(SEASTAR_BUILD_DIR) && ninja -j$$(nproc) message_timing_bench_seastar
	@cp $(SEASTAR_BUILD_DIR)/message_timing_bench_seastar . 2>/dev/null || true

message_timing_server_seastar: seastar-configure
	@cd $(SEASTAR_BUILD_DIR) && ninja -j$$(nproc) message_timing_server_seastar
	@cp $(SEASTAR_BUILD_DIR)/message_timing_server_seastar . 2>/dev/null || true

message_timing_bench_gazelle: message_timing_bench_gazelle.cpp message_timing_common.hpp
	$(CXX) $(GAZELLE_CXXFLAGS) -o $@ message_timing_bench_gazelle.cpp $(GAZELLE_LDFLAGS)
	@echo "Built Gazelle message timing benchmark: $@"

message_timing_server_gazelle: message_timing_server_gazelle.cpp message_timing_common.hpp
	$(CXX) $(GAZELLE_CXXFLAGS) -o $@ message_timing_server_gazelle.cpp $(GAZELLE_LDFLAGS)
	@echo "Built Gazelle message timing server: $@"

message_timing_bench_tldk: message_timing_bench_tldk.cpp message_timing_common.hpp
	$(CXX) $(TLDK_CXXFLAGS) -o $@ message_timing_bench_tldk.cpp $(TLDK_LDFLAGS)
	@echo "Built TLDK message timing benchmark: $@"

message_timing_server_tldk: message_timing_server_tldk.cpp message_timing_common.hpp
	$(CXX) $(TLDK_CXXFLAGS) -o $@ message_timing_server_tldk.cpp $(TLDK_LDFLAGS)
	@echo "Built TLDK message timing server: $@"

all-modes: all
	-@$(MAKE) --no-print-directory message_timing_bench_fstack
	-@$(MAKE) --no-print-directory message_timing_server_fstack
	-@$(MAKE) --no-print-directory message_timing_bench_seastar
	-@$(MAKE) --no-print-directory message_timing_server_seastar
	-@$(MAKE) --no-print-directory message_timing_bench_gazelle
	-@$(MAKE) --no-print-directory message_timing_server_gazelle
	-@$(MAKE) --no-print-directory message_timing_bench_tldk
	-@$(MAKE) --no-print-directory message_timing_server_tldk

clean:
	rm -f message_timing_bench message_timing_server
	rm -f message_timing_bench_fstack message_timing_server_fstack
	rm -f message_timing_bench_seastar message_timing_server_seastar
	rm -f message_timing_bench_gazelle message_timing_server_gazelle
	rm -f message_timing_bench_tldk message_timing_server_tldk
	rm -rf $(SEASTAR_BUILD_DIR)