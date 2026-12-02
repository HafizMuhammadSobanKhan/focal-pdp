# eBPF/XDP AF_XDP Kernel-Bypass Experiment — Makefile
#
# Targets:
#   make             — build xdp_loader + xdp_filter_kern.o
#   make bpf         — build only the XDP BPF object
#   make loader      — build only the userspace loader
#   make clean       — remove build artefacts
#   make install     — install binaries to /usr/local/bin
#
# Dependencies:
#   apt install clang llvm libbpf-dev libxdp-dev libelf-dev zlib1g-dev
#   (or yum/dnf equivalents)

# ── Toolchain ─────────────────────────────────────────────────────────────

CC      = gcc
CXX     = g++
CLANG   = clang
LLC     = llc
BPFTOOL = bpftool

LIBOQS_ROOT ?= $(HOME)/liboqs/build
LIBOQS_INC  = $(LIBOQS_ROOT)/include
LIBOQS_LIB  = $(LIBOQS_ROOT)/lib

# Host arch for BPF target
ARCH   := $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

# ── Flags ─────────────────────────────────────────────────────────────────

CFLAGS    = -O3 -march=native -Wall -Wextra -g
LDFLAGS   = -lbpf -lpthread -lrt -lelf -lz

CXXFLAGS   = -std=c++17 -O3 -march=native -Wall -Wextra -g \
			 -I$(LIBOQS_INC)
CXX_LDFLAGS = -L$(LIBOQS_LIB) -loqs \
			  -Wl,-rpath,$(LIBOQS_LIB) \
			  -lssl -lcrypto -lpthread -lrt

BPF_CFLAGS = -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) \
             -I/usr/include/x86_64-linux-gnu \
             -Wall -Wno-unused-value -Wno-pointer-sign \
             -Wno-compare-distinct-pointer-types

# ── Targets ───────────────────────────────────────────────────────────────

BPF_OBJ   = xdp_filter_kern.o
LOADER    = xdp_loader
LOADER_SRC = xdp_loader.c
CPP_SERVER = server
CPP_CLIENT = client
CPP_COMMON = ebpf_cpp_common.hpp

.PHONY: all bpf loader cpp clean install uninstall help

all: $(BPF_OBJ) $(LOADER) $(CPP_SERVER) $(CPP_CLIENT)

# Build the eBPF XDP program (runs in kernel)
bpf: $(BPF_OBJ)

$(BPF_OBJ): xdp_filter_kern.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@echo "Built BPF object: $@"

# Build the userspace AF_XDP loader (runs as root)
loader: $(LOADER)

$(LOADER): $(LOADER_SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	@echo "Built loader: $@"

# Build C++ raw AF_XDP server/client
cpp: $(CPP_SERVER) $(CPP_CLIENT)

$(CPP_SERVER): server.cpp $(CPP_COMMON)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(CXX_LDFLAGS)
	@echo "Built C++ eBPF server: $@"

$(CPP_CLIENT): client.cpp $(CPP_COMMON)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(CXX_LDFLAGS)
	@echo "Built C++ eBPF client: $@"

clean:
	rm -f $(BPF_OBJ) $(LOADER) $(CPP_SERVER) $(CPP_CLIENT)

install: all
	install -m 755 $(LOADER) /usr/local/bin/
	install -m 755 $(CPP_SERVER) /usr/local/bin/ebpf-xdp-cpp-server
	install -m 755 $(CPP_CLIENT) /usr/local/bin/ebpf-xdp-cpp-client
	install -m 644 $(BPF_OBJ) /usr/local/lib/bpf/
	@echo "Installed binaries to /usr/local/bin and BPF object to /usr/local/lib/bpf"

uninstall:
	rm -f /usr/local/bin/$(LOADER) \
	      /usr/local/bin/ebpf-xdp-cpp-server \
	      /usr/local/bin/ebpf-xdp-cpp-client \
	      /usr/local/lib/bpf/$(BPF_OBJ)

# ── Convenience ───────────────────────────────────────────────────────────

# Generate vmlinux.h from running kernel (needed only once)
vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
	@echo "Generated vmlinux.h"

# Verify BPF object sections
inspect: $(BPF_OBJ)
	@echo "=== BPF sections ==="
	llvm-objdump -h $(BPF_OBJ)
	@echo ""
	@echo "=== BPF maps ==="
	$(BPFTOOL) map list 2>/dev/null || true

help:
	@echo "Targets:"
	@echo "  all       — build everything (default)"
	@echo "  bpf       — build XDP BPF object only"
	@echo "  loader    — build userspace loader only"
	@echo "  cpp       — build C++ server/client only"
	@echo "  server    — build C++ eBPF server"
	@echo "  client    — build C++ eBPF client"
	@echo "  clean     — remove build artefacts"
	@echo "  install   — install to /usr/local"
	@echo "  vmlinux   — generate vmlinux.h from running kernel"
	@echo "  inspect   — show BPF object info"
	@echo ""
	@echo "Dependencies: clang llvm libbpf-dev libxdp-dev libelf-dev zlib1g-dev"
