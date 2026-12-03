#ifndef REGIONVM_REGIONS_H
#define REGIONVM_REGIONS_H

#include "regionvm_frontend.h"
#include <set>

namespace regionvm {

enum class RegionEdgeKind {
	Outside, UnresolvedOutside, PrivateControl, PrivateCall, PublicIngress, InterRegionCall,
	ExternalCall, ExternalJump, Return
};

struct OwnedSourceInstruction {
	std::string region_id;
	std::vector<uint32_t> member_rvas;
};

struct RegionControlEdge {
	SourceControlEdge source;
	RegionEdgeKind kind = RegionEdgeKind::Outside;
	std::string source_region;
	std::string target_region;
	bool within_cycle = false;
};

struct RegionEntry {
	std::string region_id;
	uint32_t rva = 0;
	std::vector<SourceRoot> sources;
	std::vector<uint32_t> outside_predecessors;
};

struct RegionCycle {
	std::string region_id;
	std::vector<uint32_t> instruction_rvas;
};

struct LocalSourceCatch {
	uint32_t function_rva = 0;
	uint32_t handler_rva = 0;
	uint32_t scope_rva = 0;
	uint32_t frame_bytes = 0;
	uint32_t first_cleanup_rva = 0;
	uint32_t callee_rva = 0;
	uint32_t callee_stack_bytes = 0;
};

struct PrivateUnwindCall {
	uint32_t caller_rva = 0;
	uint32_t callee_rva = 0;
	uint32_t continuation_rva = 0;
	uint32_t caller_frame_bytes = 0;
};

struct LocalSourceCleanup {
	uint32_t scope_rva = 0;
	uint32_t next_rva = 0;
	uint32_t frame_offset = 0;
	uint32_t value = 0;
	bool exceptional = false;
	bool last = false;
	SourceCleanupAccess access = SourceCleanupAccess::None;
	uint16_t width = 0;
	bool known_value = false;
};

struct RegionOwnershipPlan {
	bool accepted = false;
	std::map<uint32_t, OwnedSourceInstruction> instructions;
	std::vector<RegionControlEdge> edges;
	std::vector<RegionEntry> public_entries;
	std::vector<RegionCycle> cycles;
	std::vector<SourceDiagnostic> diagnostics;
	// Source-only transfer witness indexed by the protected original instruction.
	std::map<uint32_t, LocalSourceCatch> local_catches;
	std::set<uint32_t> callback_catch_sites;
	std::map<uint32_t, PrivateUnwindCall> private_unwind_calls;
	std::map<uint32_t, LocalSourceCleanup> local_cleanups;
};

bool BuildRegionOwnership(const SourceAnalysis &source, const SelectionPlan &selection,
	RegionOwnershipPlan &plan, ProjectError &error, SourceExceptionMode exceptions = SourceExceptionMode::MetadataOnly);
const char *RegionEdgeKindName(RegionEdgeKind kind);

} // namespace regionvm

#endif
