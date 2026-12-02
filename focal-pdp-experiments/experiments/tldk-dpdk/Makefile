# TLDK + DPDK Kernel-Bypass PQC Experiment - Makefile
#
# Targets:
#   make             - build server and client
#   make server      - build PQC server (TLDK TCP/UDP + DPDK)
#   make client      - build PQC client (TLDK TCP/UDP + DPDK)
#   make clean       - remove build artefacts
#
# Dependencies:
#   - TLDK (https://github.com/FDio/tldk) built and installed
#   - DPDK (linked via pkg-config)
#   - liboqs (~/liboqs/build/)
#   - OpenSSL 3.x, nlohmann-json3-dev

# -- Toolchain -----------------------------------------------------------------

CXX      = g++
PKGCONF  = pkg-config

# -- TLDK paths (adjust if installed elsewhere) --------------------------------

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

TLDK_INC      = $(TLDK_ROOT)/include
TLDK_LIB      = $(TLDK_ROOT)/lib

# -- liboqs paths --------------------------------------------------------------

LIBOQS_ROOT   ?= $(HOME)/liboqs/build
LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

# -- DPDK flags ----------------------------------------------------------------

DPDK_CFLAGS  := $(shell $(PKGCONF) --cflags libdpdk 2>/dev/null)
DPDK_LDFLAGS := $(shell $(PKGCONF) --libs   libdpdk 2>/dev/null)

ifeq ($(DPDK_CFLAGS),)
  $(warning pkg-config --cflags libdpdk returned empty. Is DPDK installed?)
endif

# -- Compiler flags ------------------------------------------------------------

CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           $(DPDK_CFLAGS) \
           -I$(TLDK_INC) \
           -I$(LIBOQS_INC)

# -- Linker flags --------------------------------------------------------------
# TLDK libraries: libtle_l4p (TCP/UDP), libtle_timer, libtle_memtank, libtle_dring
# Must link TLDK before DPDK.

LDFLAGS = -L$(TLDK_LIB) \
          -ltle_l4p -ltle_timer -ltle_memtank -ltle_dring \
          $(DPDK_LDFLAGS) \
          -L$(LIBOQS_LIB) -loqs \
          -Wl,-rpath,$(LIBOQS_LIB) \
          -Wl,-rpath,$(TLDK_LIB) \
          -lssl -lcrypto \
          -lpthread -lrt -lnuma -ldl

# -- Header dependencies -------------------------------------------------------

HEADERS = config.hpp crypto.hpp protocol.hpp tldk_transport.hpp

# -- Targets -------------------------------------------------------------------

.PHONY: all clean help check-deps show-flags

all: check-deps server client

server: server.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(LDFLAGS)
	@echo "Built TLDK PQC server: $@"

client: client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(LDFLAGS)
	@echo "Built TLDK PQC client: $@"

check-deps:
	@$(PKGCONF) --exists libdpdk 2>/dev/null || \
		(echo "ERROR: libdpdk not found. Install DPDK first."; false)
	@test -f $(TLDK_INC)/tle_ctx.h || \
		(echo "ERROR: TLDK header tle_ctx.h not found at $(TLDK_INC)."; \
		 echo "Set TLDK_ROOT or install TLDK."; false)
	@test -f $(TLDK_INC)/tle_udp.h || \
		(echo "ERROR: TLDK header tle_udp.h not found at $(TLDK_INC)."; \
		 echo "TLDK UDP support required. Rebuild TLDK or set TLDK_ROOT."; false)
	@test -f $(TLDK_LIB)/libtle_l4p.a -o -f $(TLDK_LIB)/libtle_l4p.so || \
		(echo "ERROR: TLDK library libtle_l4p not found at $(TLDK_LIB)."; \
		 echo "Set TLDK_ROOT or install TLDK."; false)
	@test -f $(LIBOQS_LIB)/liboqs.so -o -f $(LIBOQS_LIB)/liboqs.a || \
		(echo "ERROR: liboqs not found at $(LIBOQS_LIB)."; false)

clean:
	rm -f server client

rebuild-tldk:
	@echo "Rebuilding TLDK against system DPDK..."
	@bash $(HOME)/tldk/lib/build_dpdk23.sh

show-flags:
	@echo "CXXFLAGS:  $(CXXFLAGS)"
	@echo "LDFLAGS:   $(LDFLAGS)"

help:
	@echo "═══════════════════════════════════════════════════════════"
	@echo "  TLDK + DPDK PQC Experiment"
	@echo "═══════════════════════════════════════════════════════════"
	@echo ""
	@echo "Targets:"
	@echo "  make             Build server and client"
	@echo "  make server      Build PQC server only"
	@echo "  make client      Build PQC client only"
	@echo "  make clean       Remove binaries"
	@echo "  make show-flags  Display compiler/linker flags"
	@echo ""
	@echo "Environment variables:"
	@echo "  TLDK_ROOT        TLDK install prefix (default: /usr/local)"
	@echo "  LIBOQS_ROOT      liboqs build directory"
	@echo ""
	@echo "Run:"
	@echo "  sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1"
	@echo "  sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1 --payload 1024"
	@echo ""
	@echo "  UDP mode:"
	@echo "  sudo ./server -l 0-1 -n 4 --allow=0000:02:00.1 --udp"
	@echo "  sudo ./client -l 0-1 -n 4 --allow=0000:02:00.1 --udp"
