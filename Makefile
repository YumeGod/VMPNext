# Build from the repository root with GNU Make.
HOST := $(shell uname -s)
ifeq ($(HOST),Linux)
PLATFORM := lin
else ifeq ($(HOST),Darwin)
PLATFORM := mac
else
$(error Use build.bat on Windows, or GNU Make on Linux or macOS)
endif

BITS ?= 64
ifneq ($(BITS),32)
ifneq ($(BITS),64)
$(error BITS must be 32 or 64)
endif
endif

BIN_DIR := $(CURDIR)/bin/$(BITS)/Release
PYTHON ?= python3

.PHONY: all core invariant-core sdk console runtime gtest unit-tests runtime-tests test
all: console

invariant-core:
	$(MAKE) -C core/invariant -f $(PLATFORM)_invariant_core$(BITS).mak all

core: invariant-core
	$(MAKE) -C core -f $(PLATFORM)_core$(BITS).mak all

sdk:
	$(MAKE) -C sdk -f $(PLATFORM)_sdk$(BITS).mak all

console: core sdk
	$(MAKE) -C VMProtectCon -f $(PLATFORM)_console$(BITS).mak all

runtime: sdk
	$(MAKE) -C runtime -f $(PLATFORM)_runtime$(BITS).mak all

gtest:
	$(MAKE) -C third-party -f $(PLATFORM)_google$(BITS).Tests.mak all

unit-tests: core gtest sdk
	$(MAKE) -C unit-tests -f $(PLATFORM)_unit-tests$(BITS).mak all

runtime-tests: gtest sdk
	$(MAKE) -C win_runtime.Tests -f $(PLATFORM)_runtime$(BITS).Tests.mak all

test: console unit-tests runtime-tests
	$(PYTHON) unit-tests/run_tests.py "$(BIN_DIR)/vmprotect_con" "$(BIN_DIR)/unit.Tests" "$(BIN_DIR)/runtime.Tests"
