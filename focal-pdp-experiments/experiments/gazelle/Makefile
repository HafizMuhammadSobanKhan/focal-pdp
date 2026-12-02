# Gazelle (lwIP + DPDK) Kernel-Bypass PQC Experiment - Makefile
#
# Gazelle uses standard POSIX sockets — the kernel bypass happens via
# LD_PRELOAD at runtime, NOT at link time.  Therefore, this Makefile
# is a standard g++ build with NO special stack libraries.
#
# Targets:
#   make             - build server and client
#   make server      - build PQC server
#   make client      - build PQC client
#   make clean       - remove build artefacts
#
# Dependencies:
#   - Gazelle (https://gitee.com/openeuler/gazelle) installed on the target
#   - liboqs (~/liboqs/build/)
#   - OpenSSL 3.x, nlohmann-json3-dev

# -- Toolchain -----------------------------------------------------------------

CXX      = g++
CC       = gcc

# -- liboqs paths --------------------------------------------------------------

LIBOQS_ROOT   ?= $(HOME)/liboqs/build
LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

# -- Compiler flags ------------------------------------------------------------
# Standard C++17 build — Gazelle does NOT require any special compile-time flags.
# The kernel bypass is entirely via LD_PRELOAD at runtime.

CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           -I$(LIBOQS_INC)

# -- Linker flags --------------------------------------------------------------
# NO Gazelle libraries needed at link time.
# Only link: liboqs + OpenSSL + standard system libs.

LDFLAGS = -L$(LIBOQS_LIB) -loqs \
          -Wl,-rpath,$(LIBOQS_LIB) \
          -lssl -lcrypto \
          -lpthread

# -- Header dependencies -------------------------------------------------------

HEADERS = config.hpp crypto.hpp protocol.hpp gazelle_transport.hpp
COMPAT_LIB = libgazelle_compat.so

# -- Targets -------------------------------------------------------------------

.PHONY: all clean help check-deps show-flags

all: check-deps $(COMPAT_LIB) server client

$(COMPAT_LIB): gazelle_compat_shim.c rss_shim.map
	$(CC) -shared -fPIC -O2 -Wall -Wextra \
	    -I/usr/include/dpdk -I/usr/include/x86_64-linux-gnu/dpdk \
	    -Wl,--version-script=rss_shim.map \
	    -ldl \
	    -o $@ gazelle_compat_shim.c
	@echo "Built Gazelle compatibility shim: $@"

server: server.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(LDFLAGS)
	@echo "Built Gazelle PQC server: $@"
	@echo "  Run with: sudo ./run_server.sh"

client: client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(LDFLAGS)
	@echo "Built Gazelle PQC client: $@"
	@echo "  Run with: sudo ./run_client.sh"

check-deps:
	@test -f $(LIBOQS_LIB)/liboqs.so -o -f $(LIBOQS_LIB)/liboqs.a || \
		(echo "ERROR: liboqs not found at $(LIBOQS_LIB)."; false)
	@pkg-config --exists openssl 2>/dev/null || \
		(echo "WARNING: openssl pkg-config not found, using system default.")

clean:
	rm -f server client $(COMPAT_LIB)

show-flags:
	@echo "CXXFLAGS:  $(CXXFLAGS)"
	@echo "LDFLAGS:   $(LDFLAGS)"

# -- Gazelle installation helper -----------------------------------------------

help:
	@echo "═══════════════════════════════════════════════════════════"
	@echo "  Gazelle PQC Experiment Build System"
	@echo "═══════════════════════════════════════════════════════════"
	@echo ""
	@echo "  Targets:"
	@echo "    make             Build server and client"
	@echo "    make server      Build PQC server only"
	@echo "    make client      Build PQC client only"
	@echo "    make clean       Remove build artefacts"
	@echo "    make show-flags  Show compiler/linker flags"
	@echo ""
	@echo "  Runtime (requires Gazelle installed):"
	@echo "    sudo ./run_server.sh"
	@echo "    sudo ./run_client.sh"
	@echo ""
	@echo "  Without Gazelle (standard kernel sockets):"
	@echo "    ./server --crypto on"
	@echo "    ./client --crypto on"
	@echo ""
	@echo "  NOTE: The binary is identical with or without Gazelle."
	@echo "  The launchers auto-detect liblstack.so and refuse silent fallback."
	@echo "═══════════════════════════════════════════════════════════"
