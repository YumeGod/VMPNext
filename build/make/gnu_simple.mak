OBJECTS:= $(addprefix $(TMP_DIR)/, $(SOURCES:.cc=.o))

clean: 
	-$(DEL_FILE) $(OBJECTS) $(addsuffix .d,$(OBJECTS))
	-$(DEL_FILE) $(PCH_CPP) $(PCH_CPP).d
	-$(DEL_FILE) $(BIN_TARGET)

$(BIN_TARGET): $(OBJECTS) $(BIN_DIR)/.sentinel $(OBJCOMP) $(DYLIBS)
	$(LINK) $(LFLAGS) -o $(BIN_TARGET) $(OBJECTS) $(OBJCOMP) $(LIBS) $(DYLIBS)

$(TMP_DIR)/%.o: %.cc $(PCH_CPP) $(TMP_DIR)/%/../.sentinel
	$(CXX) $(DEPFLAGS) -c -include-pch $(PCH_CPP) $(CXXFLAGS) $(INCFLAGS) -o $(abspath $@) $(abspath $<)

-include $(addsuffix .d,$(OBJECTS))
