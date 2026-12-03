SOURCES := sdk.cc

TARGET        := libVMProtectSDK$(ARCH_DIR).so
BIN_DIR       := ../bin
TMP_DIR       := ../tmp/lin/sdk/$(ARCH_DIR)/SDK
PCH_DIR       := $(TMP_DIR)/sdk.gch
DEFINES       := 
LFLAGS        := -shared -fPIC -Wl,-soname,$(TARGET)
LIBS          := 
OBJCOMP       :=

include ../build/make/lin_common.mak
include ../build/make/gnu_simple.mak
