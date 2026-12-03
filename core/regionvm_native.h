#ifndef REGIONVM_NATIVE_H
#define REGIONVM_NATIVE_H

#include "regionvm_protection_ir.h"

namespace regionvm {

struct TransitionArmPlan;
struct RegionCandidate;
struct RegionTransition;

enum class NativeBooleanOperation {
	LoadInput, LoadAuxiliary, LoadFrame, SaveFrame, Constant, AndFrame, XorFrame, Publish, Return
};

struct NativeBooleanInstruction {
	NativeBooleanOperation operation = NativeBooleanOperation::Return;
	uint32_t offset = 0;
	uint32_t size = 0;
	uint32_t operand = 0;
};

struct NativeBooleanFragment {
	std::vector<uint8_t> bytes;
	uint32_t input_bits = 0;
	uint32_t auxiliary_bits = 0;
	uint32_t output_bits = 0;
	uint32_t frame_bytes = 0;
};

// Win64 leaf ABI: RCX points to the input bits, RDX to output bits, R8
// to private scratch. Each stored bit is one Boolean byte. Scratch is
// disjoint from input and output. No nonvolatile register is modified.
bool EmitNativeBooleanFragment(const BooleanNetwork &network, NativeBooleanFragment &fragment, ProjectError &error);
bool VerifyNativeBooleanFragment(const BooleanNetwork &network, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error);
bool EmitNativeBooleanFragment(const BooleanNetwork &network, uint32_t auxiliary_bits,
	NativeBooleanFragment &fragment, ProjectError &error);
bool VerifyNativeBooleanFragment(const BooleanNetwork &network, uint32_t auxiliary_bits, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error);

// The typed entry uses the same three buffers and returns the selected arm
// index in AL. The caller owns publication of the staged output to live state.
bool EmitNativeTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms,
	const TransitionNetwork &network, NativeBooleanFragment &fragment, ProjectError &error);
bool VerifyNativeTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms,
	const TransitionNetwork &network, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error);

struct NativeRegionTransitionView {
	const EncodingPlan *entry = nullptr;
	const std::vector<TransitionArmPlan> *arms = nullptr;
	const TransitionNetwork *network = nullptr;
	const std::vector<SourceEdgeId> *preceding_edges = nullptr;
	const RegionTransition *source_transition = nullptr;
};

struct NativeRegionHandoff {
	LayoutId layout;
	SourceBlockId cut;
	SourceEffectId effect;
};

struct NativeRegionBindings {
	const RegionCandidate *candidate = nullptr;
	std::array<uint8_t, 32> seed{};
	std::string input_sha256;
	std::vector<NativeRegionHandoff> return_handoffs;
};

struct NativeRegionSpan {
	LayoutId entry;
	uint32_t offset = 0;
	uint32_t size = 0;
	uint32_t body_bytes = 0;
	uint32_t input_bits = 0;
	uint32_t output_bits = 0;
	uint32_t scratch_bytes = 0;
	uint32_t selector_slot = 0;
};

struct NativeRegionBundle {
	std::vector<uint8_t> bytes;
	std::vector<NativeRegionSpan> spans;
	uint32_t state_bytes = 0;
	uint32_t scratch_bytes = 0;
};

struct VerifiedNativePcSpan {
	LayoutId entry;
	uint32_t offset = 0;
	uint32_t size = 0;
	uint32_t body_instructions = 0;
	uint32_t route_instructions = 0;
	uint32_t control_begin = 0;
	uint32_t control_end = 0;
	std::vector<uint32_t> control_erasures;
};

// Win64 internal ABI. Entry uses an initial RCX bit buffer, a private RDX
// state buffer and R8 scratch. Internal jumps feed staged state into RCX.
// A return leaves the encoded exit state in RDX and returns its layout ID.
bool EmitNativeRegionBundle(const SourceRegionIR &source, const std::vector<NativeRegionTransitionView> &transitions,
	NativeRegionBundle &bundle, ProjectError &error, const NativeRegionBindings *bindings = nullptr);
bool VerifyNativeRegionBundle(const SourceRegionIR &source, const std::vector<NativeRegionTransitionView> &transitions,
	const NativeRegionBundle &bundle, ProjectError &error, const NativeRegionBindings *bindings = nullptr,
	std::vector<VerifiedNativePcSpan> *verified_pcs = nullptr);
bool EmitCandidateNativeRegion(const SourceRegionIR &source, const NativeRegionBindings &bindings,
	NativeRegionBundle &bundle, ProjectError &error);
bool VerifyCandidateNativeRegion(const SourceRegionIR &source, const NativeRegionBindings &bindings,
	const NativeRegionBundle &bundle, ProjectError &error, std::vector<VerifiedNativePcSpan> *verified_pcs = nullptr);

} // namespace regionvm

#endif
