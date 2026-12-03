#ifndef REGIONVM_PRIVATE_OBJECT_H
#define REGIONVM_PRIVATE_OBJECT_H

#include "regionvm_native.h"

namespace regionvm {

struct SourceAnalysis;
struct RegionOwnershipPlan;
enum class CircuitFamily : uint8_t;

enum class PrivateObjectAccessMode : uint8_t { Direct, Scan };

struct PrivateObjectAccess {
	SourceEffectId effect;
	uint32_t source_rva = 0;
	uint32_t fixed_offset = 0;
	uint8_t bytes = 0;
	bool dynamic_offset = false;
	bool write = false;
};

struct PrivateObjectPlan {
	uint32_t entry_rva = 0;
	uint32_t frame_bytes = 0;
	uint32_t capacity_bytes = 0;
	uint8_t logical_length_register = 0xff;
	uint8_t offset_register = 0xff;
	std::vector<PrivateObjectAccess> accesses;
	std::vector<uint32_t> range_guard_rvas;
};

bool ProvePrivateStackObject(const SourceAnalysis &image, const RegionOwnershipPlan &ownership,
	const SourceRegionIR &source, PrivateObjectPlan &plan, ProjectError &error);

struct PrivateObjectByteCode {
	TileCode low;
	TileCode high;
};

struct PrivateObjectFragment {
	NativeBooleanFragment code;
	PrivateObjectByteCode storage_code;
	uint32_t storage_bits = 0;
	uint32_t offset_bits = 0;
	uint32_t value_bits = 0;
};

// Each logical byte stores eight encoded value bits and eight encoded
// definedness bits. A proved original access calls the leaf with RCX on the
// selected byte (Direct) or the whole object (Scan). R9 supplies the offset
// bits for Scan and the encoded replacement bits for a write. RDX receives
// the updated backing or, for a read, its disjoint encoded result.
bool EmitPrivateObjectAccess(const PrivateObjectPlan &plan, SourceEffectId effect, PrivateObjectAccessMode mode,
	const PrivateObjectByteCode &code, PrivateObjectFragment &fragment, ProjectError &error);

bool VerifyPrivateObjectAccess(const PrivateObjectPlan &plan, SourceEffectId effect, PrivateObjectAccessMode mode,
	const PrivateObjectFragment &fragment, std::vector<NativeBooleanInstruction> &instructions, ProjectError &error);

struct Win64PrivateEffectBoundary {
	SourceEffectId effect;
	SourcePoint point;
	SourcePoint normal_resume;
	SourceEdgeId normal_edge;
	SourceEdgeId fault_edge;
	SourceExitId fault_exit;
	SourceValueId original_address;
	SourceValueId logical_length;
	SourceValueId byte_offset;
	SourceValueId store_value;
	SourceValueId load_result;
	uint32_t original_rva = 0;
	uint32_t fixed_offset = 0;
	uint8_t bytes = 0;
};

struct Win64PrivateEffectThunk {
	Win64PrivateEffectBoundary boundary;
	PrivateObjectAccessMode mode = PrivateObjectAccessMode::Direct;
	PrivateObjectFragment native;
};

struct Win64PrivateEffectProjection {
	NativeBooleanFragment native;
	uint32_t offset_bits = 0;
	uint32_t auxiliary_start = 0;
};

struct Win64PrivateResumePlan {
	const EncodingPlan *entry = nullptr;
	const EncodingPlan *resume = nullptr;
	SourcePoint point;
	uint32_t continuation = 0;
	SourceValueId rolling_input;
};

struct Win64PrivateEffectResume {
	LayoutRoll roll;
	NativeBooleanFragment native;
};

// The host proves the original stack extent remains eligible before calling
// a thunk. A native result resumes the exact post-effect SourcePoint, and an
// original memory fault belongs to the separately recorded source fault exit.
bool BuildWin64PrivateEffectThunk(const SourceRegionIR &source, const PrivateObjectPlan &plan, SourceEffectId effect,
	PrivateObjectAccessMode mode, const PrivateObjectByteCode &code, Win64PrivateEffectThunk &thunk, ProjectError &error);
bool VerifyWin64PrivateEffectThunk(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, ProjectError &error);
// Projection output contains only this effect's byte offset and encoded
// store operand. The offset prefix is staged for the Direct effective
// address, and auxiliary_start locates the R9 inputs of the access leaf.
bool BuildWin64PrivateEffectProjection(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, const EncodingPlan &entry, CircuitFamily family,
	Win64PrivateEffectProjection &projection, ProjectError &error);
bool VerifyWin64PrivateEffectProjection(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, const EncodingPlan &entry, CircuitFamily family,
	const Win64PrivateEffectProjection &projection, ProjectError &error);
// RCX holds the pre-effect layout, R9 the encoded load result when present.
// The single native publication in RDX is the verified post-effect layout.
bool BuildWin64PrivateEffectResume(const SourceRegionIR &source, const PrivateObjectPlan &object,
	const Win64PrivateEffectThunk &thunk, const Win64PrivateResumePlan &resume, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, CircuitFamily family, Win64PrivateEffectResume &result, ProjectError &error);
bool VerifyWin64PrivateEffectResume(const SourceRegionIR &source, const PrivateObjectPlan &object,
	const Win64PrivateEffectThunk &thunk, const Win64PrivateResumePlan &resume, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, CircuitFamily family, const Win64PrivateEffectResume &result, ProjectError &error);

} // namespace regionvm

#endif
