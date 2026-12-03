SOURCES := core.cc crypto.cc loader.cc licensing_manager.cc string_manager.cc hwid.cc objects.cc utils.cc core_tests.cc crypto_tests.cc main.cc LzmaDecode.cc
vpath %.cc ../../runtime ../../third-party/lzma

PROJECT       := runtime.Tests
TARGET        := $(PROJECT)
BIN_DIR       := ../../bin/$(ARCH_DIR)/Release
TMP_DIR       := ../../tmp/lin/$(PROJECT)/$(ARCH_DIR)/$(PROJECT)
PCH_DIR       := $(TMP_DIR)/$(PROJECT).gch
DEFINES       := -D TIXML_USE_STL -D _CONSOLE
LFLAGS        := -Wl,-rpath,'$$ORIGIN/../..'
LIBS           = $(SDK_LIBS) -lpthread $(shell pkg-config --libs libcurl) -ldl
OBJCOMP       := ../../bin/$(ARCH_DIR)/Release/gtests.a
DYLIBS        := ../../bin/libVMProtectSDK$(ARCH_DIR).so

INCFLAGS      := -I ../../third-party/gmock/include/ -I ../../third-party/gtest/include/ -I ../../third-party/gmock/ -I ../../third-party/gtest/

INCFLAGS      += $(shell pkg-config --cflags libcurl)

include ../../build/make/lin_common.mak
include ../../build/make/gnu_simple.mak
