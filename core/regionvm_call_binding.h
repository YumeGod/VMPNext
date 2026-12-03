#ifndef REGIONVM_CALL_BINDING_H
#define REGIONVM_CALL_BINDING_H

#include "regionvm_regions.h"
#include "regionvm_config.h"

namespace regionvm {

enum class Win64ArgumentLocation { IntegerRegister, VectorRegister, StackSlot };
enum class CallTransport { ImageRva, ImportSlot, ImportThunk };

struct Win64Argument {
	InterfaceType type = InterfaceType::Void;
	Win64ArgumentLocation location = Win64ArgumentLocation::IntegerRegister;
	uint8_t register_index = 0;
	uint8_t width = 0;
	uint32_t stack_offset = 0;
	bool duplicate_to_integer_register = false;
	bool hidden_return_buffer = false;
	std::string callback_descriptor_id;
};

struct Win64CallShape {
	std::vector<Win64Argument> arguments;
	InterfaceType returns = InterfaceType::Void;
	uint8_t return_width = 0;
	uint32_t outgoing_bytes = 32;
	uint32_t return_buffer_bytes = 0;
	bool variadic = false;
};

struct BoundCallback {
	std::string descriptor_id;
	std::string region_id;
	uint32_t entry_rva = 0;
	CallbackLifetime lifetime = CallbackLifetime::Unknown;
	Win64CallShape shape;
};

struct BoundCallTarget {
	std::string descriptor_id;
	CallTransport transport = CallTransport::ImageRva;
	uint32_t edge_target_rva = 0;
	uint32_t table_slot_rva = 0;
	bool has_table_slot = false;
	SourceImport import;
	Win64CallShape shape;
};

struct BoundCallSite {
	std::string region_id;
	uint32_t instruction_rva = 0;
	uint32_t continuation_rva = 0;
	bool has_continuation = false;
	std::vector<BoundCallTarget> targets;
};

struct InterfaceBindingPlan {
	bool matched = false;
	std::vector<BoundCallSite> sites;
	std::vector<BoundCallback> callbacks;
};

std::string NormalizeImportModule(std::string name);
bool NormalizeWin64Signature(const InterfaceSignature &signature, const CallSite *site,
	Win64CallShape &shape, ProjectError &error);
bool BindRegionInterfaces(const ProjectConfig &project, const SelectionPlan &selection, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, InterfaceBindingPlan &plan, ProjectError &error);

} // namespace regionvm

#endif
