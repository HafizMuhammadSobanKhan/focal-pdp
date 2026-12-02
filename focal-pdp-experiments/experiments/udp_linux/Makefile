# Linux UDP baseline (C++)
#
# Targets:
#   make           - build server and client
#   make server    - build UDP baseline server
#   make client    - build UDP baseline client
#   make clean     - remove build artifacts

CXX = g++

LIBOQS_ROOT ?= $(HOME)/liboqs/build

ifeq ($(wildcard $(LIBOQS_ROOT)/include/oqs/oqs.h),)
	ifneq ($(wildcard $(HOME)/_oqs/include/oqs/oqs.h),)
		LIBOQS_ROOT := $(HOME)/_oqs
	endif
endif

LIBOQS_INC = $(LIBOQS_ROOT)/include
LIBOQS_LIB = $(LIBOQS_ROOT)/lib

CXXFLAGS = -std=c++17 -O3 -march=native -Wall -Wextra -g \
           -I$(LIBOQS_INC)

LDFLAGS = -L$(LIBOQS_LIB) -loqs \
          -Wl,-rpath,$(LIBOQS_LIB) \
          -lssl -lcrypto \
          -lpthread -lrt

HEADERS = config.hpp protocol.hpp

.PHONY: all clean help

all: server client

server: server.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ server.cpp $(LDFLAGS)
	@echo "Built Linux UDP baseline server: $@"

client: client.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $@ client.cpp $(LDFLAGS)
	@echo "Built Linux UDP baseline client: $@"

clean:
	rm -f server client
	@echo "Cleaned build artifacts"

help:
	@echo "Linux UDP baseline (C++)"
	@echo ""
	@echo "Targets:"
	@echo "  make         Build server and client"
	@echo "  make server  Build server only"
	@echo "  make client  Build client only"
	@echo "  make clean   Remove build artifacts"
