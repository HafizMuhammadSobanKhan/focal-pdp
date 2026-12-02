# DPDK Kernel-Bypass PQC Experiment - Makefile
#
# Targets:
#   make             - build server and client
#   make server      - build PQC server (direct DPDK)
#   make client      - build PQC client (direct DPDK)
#   make clean       - remove build artefacts
#
# Dependencies:
#   sudo apt install dpdk dpdk-dev libdpdk-dev pkg-config
#   sudo apt install g++ nlohmann-json3-dev libssl-dev
#   liboqs built at ~/liboqs/build/

# -- Toolchain -----------------------------------------------------------------

CC       = gcc
CXX      = g++
PKGCONF  = pkg-config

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

# Legacy C forwarder flags
CFLAGS   = -O3 -march=native -Wall -Wextra -g $(DPDK_CFLAGS)
C_LDFLAGS = $(DPDK_LDFLAGS) -lpthread -lrt -lnuma

# C++ server/client flags
CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           $(DPDK_CFLAGS) \
           -I$(LIBOQS_INC)

CXX_LDFLAGS = $(DPDK_LDFLAGS) \
              -L$(LIBOQS_LIB) -loqs \
              -Wl,-rpath,$(LIBOQS_LIB) \
              -lssl -lcrypto \
              -lpthread -lrt -lnuma

# -- Header dependencies ------------------------------------------------------

CPP_HEADERS = config.hpp crypto.hpp protocol.hpp dpdk_transport.hpp

# -- Targets -------------------------------------------------------------------

.PHONY: all clean install uninstall help check-dpdk show-flags \
        check-nics setup-hugepages

all: check-dpdk server client

# C++ PQC server (direct DPDK - no forwarder needed)
server: server.cpp $(CPP_HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(CXX_LDFLAGS)
	@echo "Built C++ PQC server: $@"

# C++ PQC client (direct DPDK - no forwarder needed)
client: client.cpp $(CPP_HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(CXX_LDFLAGS)
	@echo "Built C++ PQC client: $@"

check-dpdk:
	@$(PKGCONF) --exists libdpdk 2>/dev/null || \
(echo "ERROR: libdpdk not found."; false)

clean:
	rm -f server client

install: all
	install -m 755 server /usr/local/bin/dpdk-pqc-server
	install -m 755 client /usr/local/bin/dpdk-pqc-client

uninstall:
	rm -f /usr/local/bin/dpdk-pqc-server /usr/local/bin/dpdk-pqc-client

# -- Convenience ---------------------------------------------------------------

show-flags:
	@echo "C CFLAGS:      $(CFLAGS)"
	@echo "C LDFLAGS:     $(C_LDFLAGS)"
	@echo "CXX CXXFLAGS:  $(CXXFLAGS)"
	@echo "CXX LDFLAGS:   $(CXX_LDFLAGS)"

check-nics:
	@dpdk-devbind.py --status-dev net 2>/dev/null || \
echo "dpdk-devbind.py not found"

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
	@echo "DPDK Kernel-Bypass PQC Experiment"
	@echo ""
	@echo "C++ targets (direct DPDK, no forwarder):"
	@echo "  make server       Build PQC server"
	@echo "  make client       Build PQC client"
	@echo "  make cpp          Build both"
	@echo ""
	@echo "Legacy (Python experiments):"
	@echo ""
	@echo "Run C++ server:  sudo ./server -l 0 -n 4"
	@echo "Run C++ client:  sudo ./client -l 1 -n 4"
