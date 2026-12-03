SOURCES := \
 $(addprefix ../../third-party/tinyxml/, \
    tinyxml.cpp \
    tinyxmlparser.cpp \
    tinyxmlerr.cpp)

SOURCES_C := \
 $(addprefix ../../third-party/demangle/, \
    cp-demangle.c \
    undname.c \
    unmangle.c) \
 $(addprefix ../../third-party/lzma/, \
    Alloc.c \
    LzFind.c \
    LzmaEnc.c) \
 $(addprefix ../../third-party/lua/, \
    lapi.c \
    lauxlib.c \
    lstate.c \
    ldebug.c \
    lzio.c \
    llex.c \
    lctype.c \
    lvm.c \
    ldump.c \
    ltm.c \
    lstring.c \
    lundump.c \
    lobject.c \
    lparser.c \
    lcode.c \
    lmem.c \
    ltable.c \
    ldo.c \
    lgc.c \
    lfunc.c \
    linit.c \
    lopcodes.c \
    loadlib.c \
    ltablib.c \
    lstrlib.c \
    liolib.c \
    lmathlib.c \
    loslib.c \
    lbaselib.c \
    lbitlib.c \
    lcorolib.c \
    ldblib.c)

PROJECT       := invariant_core
TARGET        := $(PROJECT).a
BIN_DIR       := ../../bin/$(ARCH_DIR)
TMP_DIR       := ../../tmp/lin/$(PROJECT)/$(ARCH_DIR)/ICORE
DEFINES       := -DTIXML_USE_STL -D_7ZIP_ST -DLUA_USE_MKSTEMP -DFFI_BUILDING -DLUA_USE_POSIX
CFLAGS        := -Wno-deprecated-declarations
LFLAGS        :=
LIBS          :=
OBJCOMP       :=

TMP_DIR_CORE_INVAR   := $(TMP_DIR)/CORE_INVAR
TMP_DIR_CORE_INVAR_C := $(TMP_DIR)/CORE_INVAR_C

OBJECTS_CORE_INVAR   := $(addsuffix .o, $(addprefix $(TMP_DIR_CORE_INVAR)/, $(SOURCES)))
OBJECTS_CORE_INVAR_C := $(addsuffix .o, $(addprefix $(TMP_DIR_CORE_INVAR_C)/, $(SOURCES_C)))

OBJECTS              := $(OBJECTS_CORE_INVAR) $(OBJECTS_CORE_INVAR_C)

PCH_DIR              := $(TMP_DIR_CORE_INVAR)

PCH_C                := $(TMP_DIR_CORE_INVAR_C)/precompiled_c.h.gch

include ../../build/make/lin_common.mak

$(PCH_C): precompiled_c.c precompiled_c.h $(filter-out %.d,$(MAKEFILE_LIST)) $(TMP_DIR_CORE_INVAR_C)/.sentinel
	$(CC) $(DEPFLAGS) $(CFLAGS) $(INCFLAGS) -x c-header -c precompiled_c.c -o $(PCH_C)

clean: 
	-$(DEL_FILE) $(abspath $(OBJECTS)) $(addsuffix .d,$(abspath $(OBJECTS)))
	-$(DEL_FILE) $(PCH_CPP) $(PCH_CPP).d $(PCH_C) $(PCH_C).d
	-$(DEL_FILE) $(BIN_TARGET)

$(TMP_DIR_CORE_INVAR)/%.o: % $(PCH_CPP) $(TMP_DIR_CORE_INVAR)/%/../.sentinel
	$(CXX) $(DEPFLAGS) -c -include-pch $(PCH_CPP) $(CXXFLAGS) $(INCFLAGS) -o $(abspath $@) $(abspath $<)

$(TMP_DIR_CORE_INVAR_C)/%.o: % $(PCH_C) $(TMP_DIR_CORE_INVAR_C)/%/../.sentinel
	$(CC) $(DEPFLAGS) -c -include-pch $(PCH_C) $(CFLAGS) $(INCFLAGS) -o $(abspath $@) $(abspath $<)

$(BIN_TARGET): $(OBJECTS) $(BIN_DIR)/.sentinel $(OBJCOMP) $(filter-out %.d,$(MAKEFILE_LIST))
	$(DEL_FILE) $(BIN_TARGET)
	ar $(SLIBFLAGS) $(BIN_TARGET) $(abspath $(OBJECTS)) $(OBJCOMP)

-include $(PCH_C).d

-include $(addsuffix .d,$(OBJECTS))
