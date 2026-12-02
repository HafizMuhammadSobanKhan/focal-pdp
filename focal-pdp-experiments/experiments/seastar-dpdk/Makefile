# Seastar + DPDK Kernel-Bypass PQC Experiment - Makefile
#
# Targets:
#   make             - build server and client
#   make server      - build PQC server (Seastar TCP + DPDK)
#   make client      - build PQC client (Seastar TCP + DPDK)
#   make clean       - remove build artefacts
#
# Dependencies:
#   - Seastar (~/seastar/build/release)
#   - DPDK (via Seastar's DPDK integration)
#   - liboqs (~/liboqs/build/)
#   - OpenSSL 3.x, nlohmann-json3-dev

# All paths and addresses below are overridable from the environment; they are
# picked up automatically from testbed.env at the repository root:
#     set -a; . ../../testbed.env; set +a; make
BUILD_DIR    = build
SEASTAR_DIR ?= $(HOME)/seastar/build/release
LIBOQS_ROOT ?= $(HOME)/liboqs/build
PAYLOAD     ?= 12
SERVER_IP   ?= 10.10.0.2
CLIENT_IP   ?= 10.10.0.1
NETMASK     ?= 255.255.255.0
CMAKE_FLAGS  = -DSeastar_DIR=$(SEASTAR_DIR) \
               -DLIBOQS_ROOT=$(LIBOQS_ROOT) \
               -DCMAKE_BUILD_TYPE=Release

.PHONY: all server client clean help configure run-server run-client setup-hugepages

all: configure
	@cd $(BUILD_DIR) && ninja -j$$(nproc) server client
	@cp $(BUILD_DIR)/server $(BUILD_DIR)/client . 2>/dev/null || true
	@echo "Built Seastar PQC server and client"

server: configure
	@cd $(BUILD_DIR) && ninja -j$$(nproc) server
	@cp $(BUILD_DIR)/server . 2>/dev/null || true
	@echo "Built Seastar PQC server"

client: configure
	@cd $(BUILD_DIR) && ninja -j$$(nproc) client
	@cp $(BUILD_DIR)/client . 2>/dev/null || true
	@echo "Built Seastar PQC client"

configure:
	@mkdir -p $(BUILD_DIR)
	@test -f "$(SEASTAR_DIR)/SeastarConfig.cmake" || (echo "ERROR: Seastar not found at $(SEASTAR_DIR)" && echo "Hint: build Seastar on this machine or pass SEASTAR_DIR=..." && exit 1)
	@test -d "$(LIBOQS_ROOT)/include" || (echo "ERROR: liboqs not found at $(LIBOQS_ROOT)" && echo "Hint: build liboqs on this machine or pass LIBOQS_ROOT=..." && exit 1)
	@cd $(BUILD_DIR) && cmake -G Ninja $(CMAKE_FLAGS) ..

clean:
	rm -rf $(BUILD_DIR) server client

# ── Run helpers ───────────────────────────────────────────────────────────
# Clean stale DPDK lock files before starting (left behind by unclean exits)
DPDK_CLEANUP = sudo rm -f /var/run/dpdk/rte/config /var/run/dpdk/rte/hugepage_info 2>/dev/null; true

# Server (run on server machine with NIC bound to DPDK):
run-server:
	@$(DPDK_CLEANUP)
	@BIN=""; \
	if [ -x ./build/server ]; then BIN=./build/server; \
	elif [ -x ./server ]; then BIN=./server; \
	else $(MAKE) server; BIN=./build/server; fi; \
	sudo $$BIN \
		--network-stack native \
		--dpdk-pmd \
		--host-ipv4-addr=$(SERVER_IP) \
		--netmask-ipv4-addr=$(NETMASK) \
		--gw-ipv4-addr=$(CLIENT_IP) \
		--dhcp 0 \
		-c 1

# Client (run on client machine with NIC bound to DPDK):
run-client:
	@$(DPDK_CLEANUP)
	@BIN=""; \
	if [ -x ./build/client ]; then BIN=./build/client; \
	elif [ -x ./client ]; then BIN=./client; \
	else $(MAKE) client; BIN=./build/client; fi; \
	sudo $$BIN \
		--payload $(PAYLOAD) \
		--network-stack native \
		--dpdk-pmd \
		--host-ipv4-addr=$(CLIENT_IP) \
		--netmask-ipv4-addr=$(NETMASK) \
		--gw-ipv4-addr=$(SERVER_IP) \
		--dhcp 0 \
		-c 1

# ── Hugepages and NIC setup ──────────────────────────────────────────────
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
	@echo "Seastar + DPDK Kernel-Bypass PQC Experiment"
	@echo ""
	@echo "Build targets:"
	@echo "  make              Build server and client"
	@echo "  make server       Build PQC server only"
	@echo "  make client       Build PQC client only"
	@echo "  make clean        Remove build artefacts"
	@echo ""
	@echo "Run targets:"
	@echo "  make run-server   Run server with DPDK native stack"
	@echo "  make run-client   Run client with DPDK native stack"
	@echo ""
	@echo "Setup targets:"
	@echo "  make setup-hugepages    Allocate hugepages"
	@echo "  make bind-nic PCI=...   Bind NIC to DPDK driver"
	@echo "  make unbind-nic PCI=... DRV=... Unbind NIC from DPDK"
	@echo ""
	@echo "Server: sudo ./server --network-stack native --dpdk-pmd \\"
	@echo "          --host-ipv4-addr=$(SERVER_IP) --netmask-ipv4-addr=$(NETMASK) \\"
	@echo "          --gw-ipv4-addr=$(CLIENT_IP) --dhcp 0 -c 1"
	@echo ""
	@echo "Client: sudo ./client --network-stack native --dpdk-pmd \\"
	@echo "          --payload $(PAYLOAD) --host-ipv4-addr=$(CLIENT_IP) --netmask-ipv4-addr=$(NETMASK) \\"
	@echo "          --gw-ipv4-addr=$(SERVER_IP) --dhcp 0 -c 1"
