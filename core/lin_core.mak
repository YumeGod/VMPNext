SOURCES := \
 $(addprefix ../core/, \
	core.cc \
	files.cc \
	inifile.cc \
	dotnetfile.cc \
	dwarf.cc \
	elffile.cc \
	intel.cc \
	il.cc \
	lang.cc \
	objc.cc \
	macfile.cc \
	objects.cc \
	osutils.cc \
	packer.cc \
	pefile.cc \
	processors.cc \
	regionvm_abi_win64.cc \
	regionvm_call_binding.cc \
	regionvm_config.cc \
	regionvm_encoding.cc \
	regionvm_frontend.cc \
	regionvm_host_win64.cc \
	regionvm_interface_evidence.cc \
	regionvm_interfaces.cc \
	regionvm_native.cc \
	regionvm_pe_artifact.cc \
	regionvm_predication.cc \
	regionvm_pdb_signature.cc \
	regionvm_private_object.cc \
	regionvm_product.cc \
	regionvm_project_xml.cc \
	regionvm_reference.cc \
	regionvm_regions.cc \
	regionvm_report.cc \
	regionvm_reviewed_contracts.cc \
	regionvm_rewrite.cc \
	regionvm_selection.cc \
	regionvm_source_ir.cc \
	regionvm_transition.cc \
	regionvm_verify.cc \
	script.cc \
	streams.cc) \
	../runtime/crypto.cc
    

PROJECT       := core
TARGET        := $(PROJECT).a
BIN_DIR       := ../bin/$(ARCH_DIR)/Release
TMP_DIR       := ../tmp/lin/$(PROJECT)/$(ARCH_DIR)/Release/$(PROJECT)
DEFINES       := -DTIXML_USE_STL
LFLAGS        :=
LIBS          :=
OBJCOMP       :=

OBJECTS       := $(addsuffix .o, $(addprefix $(TMP_DIR)/, $(SOURCES)))

PCH_DIR       := $(TMP_DIR)

INCFLAGS      += $(shell pkg-config --cflags libffi libcrypto)

include ../build/make/lin_common.mak

clean: 
	-$(DEL_FILE) $(abspath $(OBJECTS)) $(addsuffix .d,$(abspath $(OBJECTS)))
	-$(DEL_FILE) $(PCH_CPP) $(PCH_CPP).d
	-$(DEL_FILE) $(BIN_TARGET)

$(TMP_DIR)/%.o: % $(PCH_CPP) $(TMP_DIR)/%/../.sentinel
	$(CXX) $(DEPFLAGS) -c -include-pch $(PCH_CPP) $(CXXFLAGS) $(INCFLAGS) -o $(abspath $@) $(abspath $<)

$(BIN_TARGET): $(OBJECTS) $(BIN_DIR)/.sentinel $(LIBS) $(OBJCOMP)
	ar $(SLIBFLAGS) $(BIN_TARGET) $(abspath $(OBJECTS)) $(OBJCOMP)

-include $(addsuffix .d,$(OBJECTS))
