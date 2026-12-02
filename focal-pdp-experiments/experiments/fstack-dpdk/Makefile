# F-Stack + DPDK Kernel-Bypass PQC Experiment - Makefile
#
# Targets:
#   make             - build server and client
#   make server      - build PQC server (F-Stack TCP + DPDK)
#   make client      - build PQC client (F-Stack TCP + DPDK)
#   make clean       - remove build artefacts
#
# Dependencies:
#   - F-Stack (https://github.com/F-Stack/f-stack) built and installed
#   - DPDK (installed via F-Stack's build or separately)
#   - liboqs (~/liboqs/build/)
#   - OpenSSL 3.x, nlohmann-json3-dev

# -- Toolchain -----------------------------------------------------------------

CXX      = g++
PKGCONF  = pkg-config

# -- F-Stack paths (adjust if installed elsewhere) -----------------------------

FSTACK_ROOT  ?= /usr/local
FSTACK_INC    = $(FSTACK_ROOT)/include
FSTACK_LIB    = $(FSTACK_ROOT)/lib

# -- liboqs paths --------------------------------------------------------------

LIBOQS_ROOT  ?= $(HOME)/liboqs/build
LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

# -- DPDK flags (F-Stack uses DPDK internally) ---------------------------------

DPDK_CFLAGS  := $(shell $(PKGCONF) --cflags libdpdk 2>/dev/null)
DPDK_LDFLAGS := $(shell $(PKGCONF) --libs   libdpdk 2>/dev/null)

ifeq ($(DPDK_CFLAGS),)
  $(warning pkg-config --cflags libdpdk returned empty. Is DPDK installed?)
endif

# -- Compiler flags ------------------------------------------------------------

CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           $(DPDK_CFLAGS) \
           -I$(FSTACK_INC) \
           -I$(LIBOQS_INC)

# -- Linker flags --------------------------------------------------------------
# F-Stack requires linking against its library plus DPDK and FreeBSD compat libs.
# The order matters: fstack must come before dpdk libs.

LDFLAGS = -L$(FSTACK_LIB) -lfstack \
          $(DPDK_LDFLAGS) \
          -lrte_net_bond \
          -L$(LIBOQS_LIB) -loqs \
          -Wl,-rpath,$(LIBOQS_LIB) \
          -Wl,-rpath,$(FSTACK_LIB) \
          -lssl -lcrypto \
          -lpthread -lrt -lnuma -ldl -lcrypt

# -- Header dependencies -------------------------------------------------------

HEADERS = config.hpp crypto.hpp protocol.hpp fstack_transport.hpp

# -- Targets -------------------------------------------------------------------

.PHONY: all clean help check-deps show-flags install-fstack

all: check-deps server client

server: server.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(LDFLAGS)
	@echo "Built F-Stack PQC server: $@"

client: client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(LDFLAGS)
	@echo "Built F-Stack PQC client: $@"

check-deps:
	@$(PKGCONF) --exists libdpdk 2>/dev/null || \
		(echo "ERROR: libdpdk not found. Install DPDK first."; false)
	@test -d $(FSTACK_INC) || \
		(echo "ERROR: F-Stack headers not found at $(FSTACK_INC)."; \
		 echo "Set FSTACK_ROOT or run 'make install-fstack'."; false)
	@test -f $(LIBOQS_LIB)/liboqs.so -o -f $(LIBOQS_LIB)/liboqs.a || \
		(echo "ERROR: liboqs not found at $(LIBOQS_LIB)."; false)

clean:
	rm -f server client

show-flags:
	@echo "CXXFLAGS:  $(CXXFLAGS)"
	@echo "LDFLAGS:   $(LDFLAGS)"

# -- F-Stack installation helper -----------------------------------------------

install-fstack:
	@echo "═══════════════════════════════════════════════════════════"
	@echo "  F-Stack Installation Guide"
	@echo "═══════════════════════════════════════════════════════════"
	@echo ""
	@echo "1. Clone F-Stack:"
	@echo "   git clone https://github.com/F-Stack/f-stack.git"
	@echo "   cd f-stack"
	@echo ""
	@echo "2. Build DPDK (F-Stack ships its own):"
	@echo "   cd dpdk"
	@echo "   meson build"
	@echo "   cd build && ninja && sudo ninja install"
	@echo "   cd ../.."
	@echo ""
	@echo "3. Build F-Stack library:"
	@echo "   cd lib"
	@echo "   export FF_PATH=\$$(pwd)/.."
	@echo "   export PKG_CONFIG_PATH=/usr/local/lib/x86_64-linux-gnu/pkgconfig"
	@echo "   make"
	@echo "   sudo make install"
	@echo ""
	@echo "4. Verify installation:"
	@echo "   ls /usr/local/include/ff_api.h"
	@echo "   ls /usr/local/lib/libfstack.a"
	@echo ""
	@echo "5. Then build this project:"
	@echo "   make"
	@echo ""

# -- Run helpers ---------------------------------------------------------------

run-server:
	sudo ./server --conf config.ini --proc-type=primary --proc-id=0

run-client:
	sudo ./client --conf config.ini --proc-type=primary --proc-id=0

# -- Hugepages and NIC setup (shared with DPDK) --------------------------------

setup-hugepages:
	sudo sh -c 'echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages'
	@grep Huge /proc/meminfo

bind-nic:
ifndef PCI
	$(error Usage: make bind-nic PCI=0000:02:00.1)
endif
	sudo modprobe vfio-pci
	sudo dpdk-devbind.py -b vfio-pci $(PCI)

unbind-nic:
ifndef PCI
	$(error Usage: make unbind-nic PCI=0000:02:00.1 DRV=ice)
endif
ifndef DRV
	$(error Usage: make unbind-nic PCI=0000:02:00.1 DRV=ice)
endif
	sudo dpdk-devbind.py -b $(DRV) $(PCI)

help:
	@echo "F-Stack + DPDK Kernel-Bypass PQC Experiment"
	@echo ""
	@echo "Build targets:"
	@echo "  make              Build server and client"
	@echo "  make server       Build PQC server only"
	@echo "  make client       Build PQC client only"
	@echo "  make clean        Remove binaries"
	@echo ""
	@echo "Run targets:"
	@echo "  make run-server   Run server with default config"
	@echo "  make run-client   Run client with default config"
	@echo ""
	@echo "Setup targets:"
	@echo "  make install-fstack     Show F-Stack install guide"
	@echo "  make setup-hugepages    Allocate hugepages"
	@echo "  make bind-nic PCI=...   Bind NIC to DPDK driver"
	@echo "  make check-deps         Check build dependencies"
	@echo ""
	@echo "Server:  sudo ./server --conf config.ini"
	@echo "Client:  sudo ./client --conf config.ini"
