# Default Sockets C++ PQC Experiment - Makefile
#
# Targets:
#   make           - build server and client
#   make server    - build C++ PQC server
#   make client    - build C++ PQC client
#   make clean     - remove build artefacts
#
# Dependencies:
#   sudo apt install g++ nlohmann-json3-dev libssl-dev
#   liboqs built at ~/liboqs/build/ or ~/_oqs

# -- Toolchain -----------------------------------------------------------------

CXX      = g++

# -- liboqs paths --------------------------------------------------------------

# Override with: make LIBOQS_ROOT=/path/to/liboqs
LIBOQS_ROOT   ?= $(HOME)/liboqs/build

# Fallback used by some local setups in this workspace.
ifeq ($(wildcard $(LIBOQS_ROOT)/include/oqs/oqs.h),)
	ifneq ($(wildcard $(HOME)/_oqs/include/oqs/oqs.h),)
		LIBOQS_ROOT := $(HOME)/_oqs
	endif
endif

LIBOQS_INC    = $(LIBOQS_ROOT)/include
LIBOQS_LIB    = $(LIBOQS_ROOT)/lib

# -- Compiler/linker flags -----------------------------------------------------

CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           -I$(LIBOQS_INC)

LDFLAGS  = -L$(LIBOQS_LIB) -loqs \
           -Wl,-rpath,$(LIBOQS_LIB) \
           -lssl -lcrypto \
           -lpthread

# -- Header dependencies -------------------------------------------------------

HEADERS = config.hpp crypto.hpp protocol.hpp

# -- Targets -------------------------------------------------------------------

.PHONY: all clean help

all: server client

server: server.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(LDFLAGS)
	@echo "Built PQC server: $@"

client: client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(LDFLAGS)
	@echo "Built PQC client: $@"

clean:
	rm -f server client
	@echo "Cleaned build artefacts"

help:
	@echo "Default Sockets C++ PQC Experiment"
	@echo ""
	@echo "Targets:"
	@echo "  make           Build server and client"
	@echo "  make server    Build PQC server only"
	@echo "  make client    Build PQC client only"
	@echo "  make clean     Remove build artefacts"
	@echo ""
	@echo "Usage (addresses come from ../../testbed.env):"
	@echo "  # Terminal 1 - Start server"
	@echo "  ./server --ip 0.0.0.0 --port \$$THROUGHPUT_PORT"
	@echo ""
	@echo "  # Terminal 2 - Start client(s)"
	@echo "  ./client --ip \$$SERVER_IP --port \$$THROUGHPUT_PORT --client-id client-1"
	@echo "  ./client --ip \$$SERVER_IP --port \$$THROUGHPUT_PORT --client-id client-2"
	@echo ""
	@echo "Dependencies:"
	@echo "  sudo apt install g++ nlohmann-json3-dev libssl-dev"
	@echo "  liboqs at \$$LIBOQS_ROOT (default ~/liboqs/build)"
	@echo "  Override path: make LIBOQS_ROOT=/path/to/liboqs"
