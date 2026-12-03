SOURCES := console.cc main.cc

PROJECT       := vmprotect_con
TARGET        := $(PROJECT)
BIN_DIR       := ../bin/$(ARCH_DIR)/Release
TMP_ARCH_DIR  := ../tmp/mac/console/$(ARCH_DIR)
TMP_DIR       := $(TMP_ARCH_DIR)/Release/$(PROJECT)
DEFINES       := -DTIXML_USE_STL
LFLAGS        := -Wl,-rpath,@loader_path/../..
LIBS          := -framework CoreServices -framework Security $(shell pkg-config --libs libffi)
OBJCOMP       := ../bin/$(ARCH_DIR)/Release/core.a ../bin/$(ARCH_DIR)/invariant_core.a
DYLIBS        := ../bin/libVMProtectSDK$(ARCH_DIR).dylib
PCH_DIR       := $(TMP_DIR)

INCFLAGS      += $(shell pkg-config --cflags libffi)

include ../build/make/mac_common.mak
include ../build/make/gnu_simple.mak