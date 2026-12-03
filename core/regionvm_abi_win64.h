#ifndef REGIONVM_ABI_WIN64_H
#define REGIONVM_ABI_WIN64_H

#include "regionvm_call_binding.h"

namespace regionvm {

struct SourceRegionIR;

enum class Win64ValueOrigin {
	RegisterValue, IncomingRegister, SourceStackAddress, PublicCodeAddress, CallerAddress, NullAddress, IncomingStackValue
};

struct Win64ArgumentWitness {
	uint32_t definition_rva = 0;
	uint8_t machine_write_width = 0;
	Win64ValueOrigin origin = Win64ValueOrigin::RegisterValue;
	int64_t source_stack_offset = 0;
	uint32_t source_stack_extent = 0;
	uint32_t callback_entry_rva = 0;
	int64_t incoming_stack_offset = 0;
	uint8_t incoming_register = uint8_t(-1);
	bool may_be_null = false;
	bool integer_duplicate_proved = false;
	uint32_t integer_duplicate_definition_rva = 0;
};

struct Win64CallFrame {
	uint32_t entry_rva = 0;
	uint32_t call_rva = 0;
	std::string descriptor_id;
	int64_t stack_offset = 0;
	std::vector<uint32_t> original_path;
	std::vector<uint32_t> original_frame_rvas;
	std::vector<uint32_t> merge_rvas;
	std::vector<Win64ArgumentWitness> arguments;
};

bool ProveWin64CallFrames(const ProjectConfig &project, const SelectionPlan &selection, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings, std::vector<Win64CallFrame> &frames, ProjectError &error);
bool RejectWin64StackObservations(const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const std::vector<SourceRegionIR> &regions, ProjectError &error);

} // namespace regionvm

#endif
