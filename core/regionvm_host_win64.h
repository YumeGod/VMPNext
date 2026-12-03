#ifndef REGIONVM_HOST_WIN64_H
#define REGIONVM_HOST_WIN64_H

#include "regionvm_protection_ir.h"

namespace regionvm {

struct RegionCandidate;
struct NativeRegionBundle;

struct Win64ReturnBoundary {
	SourceBlockId cut;
	uint32_t original_rva = 0;
	SourceEffectId effect;
	SourceEdgeId normal;
	SourceEdgeId fault;
	SourceEdgeId exit;
	std::array<LayoutId, 4> layouts;
	SourceValueId rax;
};

bool ProveWin64ReturnBoundaries(const SourceAnalysis &analysis, const SourceRegionIR &source,
	const RegionCandidate &candidate, std::vector<Win64ReturnBoundary> &boundaries, ProjectError &error);
bool HasWin64HostImports(const SourceAnalysis &analysis);

struct Win64ImageRel32 {
	uint32_t displacement_offset = 0;
	uint32_t target_rva = 0;
};

struct Win64HostUnwind {
	uint32_t begin_offset = 0;
	uint32_t end_offset = 0;
	std::vector<uint8_t> unwind_info;
};

struct Win64OriginalReturnPc {
	uint32_t instruction_offset = 0;
	uint32_t original_rva = 0;
	SourceEffectId effect;
	SourceEdgeId normal;
	SourceEdgeId fault;
};

enum class Win64HostPcKind : uint8_t {
	EntryCapture, EntryProjectionCall, EntryWipe, RegionCall, ReturnDispatch,
	ReturnProjection, RestoreCaller, ProtectionFailure, EntryProjectionCode, ReturnProjectionCode, RegionCode
};

struct Win64HostPcRange {
	Win64HostPcKind kind = Win64HostPcKind::EntryCapture;
	uint32_t begin = 0;
	uint32_t end = 0;
	LayoutId layout;
};

struct Win64ArenaRange {
	uint32_t offset = 0;
	uint32_t size = 0;
};

struct Win64FrameRange {
	int32_t rbp_offset = 0;
	uint32_t size = 0;
};

struct Win64HostInspection {
	std::vector<Win64HostPcRange> ranges;
	std::vector<Win64ArenaRange> arena_zeroes;
	std::vector<Win64FrameRange> cleared_volatile_slots;
	std::vector<Win64FrameRange> retained_abi_slots;
	int32_t saved_flags_rbp_offset = 0;
	uint32_t cleared_flags_mask = 0;
	int32_t arena_pointer_rbp_offset = 0;
	uint32_t region_call_target = 0;
	uint32_t arena_bytes = 0;
};

struct Win64HostRoutine {
	std::string region_id;
	uint32_t source_entry_rva = 0;
	uint32_t host_frame_bytes = 0;
	uint32_t arena_bytes = 0;
	uint32_t bundle_offset = 0;
	uint32_t bundle_size = 0;
	std::vector<uint8_t> code;
	std::vector<Win64ImageRel32> image_references;
	std::vector<Win64HostUnwind> unwind;
	std::vector<Win64OriginalReturnPc> returns;
	Win64HostInspection inspection;
};

bool EmitWin64HostRoutine(const SourceAnalysis &analysis, const SourceRegionIR &source, const RegionCandidate &candidate,
	const NativeRegionBundle &bundle, const std::vector<Win64ReturnBoundary> &boundaries, Win64HostRoutine &routine, ProjectError &error);

bool VerifyWin64HostInspection(const uint8_t *code, size_t size, const Win64HostInspection &inspection);

} // namespace regionvm

#endif
