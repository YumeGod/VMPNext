SOURCES := core_tests.cc files_tests.cc intel_tests.cc il_tests.cc macfile_tests.cc pefile_tests.cc elffile_tests.cc regionvm_call_binding_tests.cc regionvm_config_tests.cc regionvm_frontend_tests.cc regionvm_interfaces_tests.cc regionvm_reference_tests.cc regionvm_regions_tests.cc regionvm_selection_tests.cc regionvm_source_ir_tests.cc test1.cc LzmaDecode.cc
vpath %.cc ../../third-party/lzma

PROJECT       := unit.Tests
TARGET        := $(PROJECT)
BIN_DIR       := ../../bin/$(ARCH_DIR)/Release
TMP_DIR       := ../../tmp/mac/$(PROJECT)/$(ARCH_DIR)/TESTS
PCH_DIR       := $(TMP_DIR)/$(PROJECT).gch
DEFINES       := -D TIXML_USE_STL -D _CONSOLE
LFLAGS        := -Wl,-rpath,@loader_path/../..
LIBS           = $(SDK_LIBS) -framework Security $(shell pkg-config --libs libffi)
OBJCOMP       := ../../bin/$(ARCH_DIR)/Release/gtests.a ../../bin/$(ARCH_DIR)/Release/core.a ../../bin/$(ARCH_DIR)/invariant_core.a
DYLIBS        := ../../bin/libVMProtectSDK$(ARCH_DIR).dylib
INCFLAGS      := -I ../../third-party/gmock/include/ -I ../../third-party/gtest/include/ -I ../../third-party/gmock/ -I ../../third-party/gtest/

INCFLAGS      += $(shell pkg-config --cflags libffi)

include ../../build/make/mac_common.mak
include ../../build/make/gnu_simple.mak
