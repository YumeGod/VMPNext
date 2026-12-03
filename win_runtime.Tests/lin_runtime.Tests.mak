SOURCES := ../runtime/core.cc ../runtime/crypto.cc ../runtime/loader.cc ../runtime/licensing_manager.cc ../runtime/string_manager.cc ../runtime/hwid.cc ../runtime/objects.cc ../runtime/utils.cc core_tests.cc crypto_tests.cc main.cc ../third-party/lzma/LzmaDecode.cc

PROJECT       := runtime.Tests
TARGET        := $(PROJECT)
BIN_DIR       := ../bin/$(ARCH_DIR)/Release
TMP_DIR       := ../tmp/lin/$(PROJECT)/$(ARCH_DIR)/$(PROJECT)
PCH_DIR       := $(TMP_DIR)/$(PROJECT).gch
DEFINES       := -D TIXML_USE_STL -D _CONSOLE
LFLAGS        := -Wl,-rpath,'$$ORIGIN/../..'
LIBS           = $(SDK_LIBS) -lpthread $(shell pkg-config --libs libcurl) -ldl
OBJCOMP       := ../bin/$(ARCH_DIR)/Release/gtests.a
DYLIBS        := ../bin/libVMProtectSDK$(ARCH_DIR).so

INCFLAGS      := -I ../third-party/gmock/include/ -I ../third-party/gtest/include/ -I ../third-party/gmock/ -I ../third-party/gtest/

INCFLAGS      += $(shell pkg-config --cflags libcurl)

include ../lin_common.mak
include ../gnu_simple.mak
