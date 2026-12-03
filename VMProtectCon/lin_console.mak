SOURCES := console.cc main.cc

PROJECT       := vmprotect_con
TARGET        := $(PROJECT)
BIN_DIR       := ../bin/$(ARCH_DIR)/Release
TMP_ARCH_DIR  := ../tmp/lin/console/$(ARCH_DIR)
TMP_DIR       := $(TMP_ARCH_DIR)/Release/$(PROJECT)
DEFINES       := -DTIXML_USE_STL
LFLAGS        := -Wl,-rpath,'$$ORIGIN/../..'
LIBS          := -lpthread -ldl $(shell pkg-config --libs libffi libcrypto)
OBJCOMP       :=  ../bin/$(ARCH_DIR)/Release/core.a ../bin/$(ARCH_DIR)/invariant_core.a
DYLIBS        := ../bin/libVMProtectSDK$(ARCH_DIR).so

PCH_DIR       := $(TMP_DIR)

INCFLAGS      += $(shell pkg-config --cflags libffi libcrypto)

include ../build/make/lin_common.mak
include ../build/make/gnu_simple.mak