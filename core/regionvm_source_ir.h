#ifndef REGIONVM_SOURCE_IR_H
#define REGIONVM_SOURCE_IR_H

#include "regionvm_regions.h"

namespace regionvm {

template <typename Tag>
struct SourceId {
	SourceId() = default;
	explicit SourceId(uint32_t index) : index(index) {}
	bool valid() const { return index != uint32_t(-1); }
	bool operator==(SourceId other) const { return index == other.index; }
	bool operator!=(SourceId other) const { return !(*this == other); }
	bool operator<(SourceId other) const { return index < other.index; }
	uint32_t index = uint32_t(-1);
};

using SourceValueId = SourceId<struct SourceValueTag>;
using SourceBlockId = SourceId<struct SourceBlockTag>;
using SourceEdgeId = SourceId<struct SourceEdgeTag>;
using SourceEffectId = SourceId<struct SourceEffectTag>;
using SourceExitId = SourceId<struct SourceExitTag>;

enum class SourceValueKind { Bits, EffectToken };
enum class SourceFlag : uint8_t { Carry, Parity, Auxiliary, Zero, Sign, Overflow, Direction, Count };

enum class SourceOp : uint8_t {
	EntryValue, Phi, EffectResult, EffectToken, Constant, Undefined, ImageAddress,
	Slice, Insert, ZeroExtend, SignExtend, Add, Subtract, And, Or, Xor, Not,
	MulLow, MulHighUnsigned, MulHighSigned, SignedMultiplyOverflow,
	ShiftLeft, ShiftRight, ShiftArithmetic, Equal, Select, ArithmeticFlag, ShiftFlag,
	DivideValid, DivideQuotient, DivideRemainder, RotateLeft, RotateRight, RotateFlag, RestoredStackPointer
};

enum class SourceArithmetic : uint8_t { Add, Subtract, Logic };
enum class SourceDivision : uint8_t { Unsigned, Signed };

struct SourcePoint {
	SourceBlockId block;
	uint32_t position = 0;
};

struct SourceOrigin {
	uint32_t instruction_rva = 0;
	uint32_t substep = 0;
	uint32_t unwind_rva = 0;
	std::vector<uint32_t> member_rvas;
};

struct SourceValue {
	SourceValueKind kind = SourceValueKind::Bits;
	uint16_t bits = 0;
	SourceOp operation = SourceOp::Constant;
	std::vector<SourceValueId> operands;
	uint64_t immediate = 0;
	SourcePoint point;
};

struct SourceRuntimeBits {
	SourceRuntimeBits() = default;
	SourceRuntimeBits(uint16_t bits, uint64_t value, uint64_t defined_mask) : bits(bits), value(value), defined_mask(defined_mask) {}
	uint16_t bits = 0;
	uint64_t value = 0;
	uint64_t defined_mask = 0;
};

struct SourceXmmRegister {
	SourceValueId low;
	SourceValueId high;
};

struct SourceState {
	std::array<SourceValueId, 16> registers;
	std::array<SourceValueId, static_cast<size_t>(SourceFlag::Count)> flags;
	SourceValueId rflags_rest;
	SourceValueId token;
	std::array<SourceXmmRegister, 16> xmm;
};

constexpr bool IsWin64SourceNonvolatileGpr(size_t index)
{
	return index == 3 || (index >= 5 && index <= 7) || (index >= 12 && index < 16);
}

struct SourcePhiInput {
	SourceEdgeId edge;
	SourceValueId value;
};

struct SourcePhi {
	SourceValueId value;
	std::vector<SourcePhiInput> incoming;
};

enum class SourceEdgeRole { Entry, Direct, Taken, NotTaken, PrivateCall, PrivateReturn, EffectNormal, Fault, Exit, Unbound, LocalCatch, CleanupContinuation };
enum class SourceExitKind { Return, Fault, ExternalJump, ExternalCall, UnknownReturn };

struct SourceTarget {
	SourceBlockId block;
	SourceExitId exit;
	uint32_t position = 0;
};

struct SourceEdge {
	SourceEdgeId id;
	SourcePoint from;
	SourceTarget to;
	SourceEdgeRole role = SourceEdgeRole::Direct;
	SourceValueId guard;
	SourceEffectId effect;
};

enum class SourceEffectKind {
	Load, Store, AtomicExchange, AtomicAdd, AtomicCompareExchange, Fence, IntegerDivide, UnboundCall,
	AtomicSubtract, AtomicAnd, AtomicOr, AtomicXor
};
const char *SourceEffectName(SourceEffectKind kind);
// A binary RMW updates memory using this operation and returns the old value.
SourceOp SourceAtomicBinaryOp(SourceEffectKind kind);
enum class SourceMemoryOrder { ProgramOrder, Locked, LoadFence, StoreFence, FullFence };
enum class SourceOutcome { Normal, Fault, Unbound };
enum class SourceFaultKind { None, Memory, DivideError, External };

struct SourceEffectContract {
	uint16_t width = 0;
	uint16_t required_alignment = 1;
	SourceMemoryOrder order = SourceMemoryOrder::ProgramOrder;
	bool reads_memory = false;
	bool writes_memory = false;
	// A read can require write permission when it is the first step of a memory update.
	bool requires_write_access = false;
	bool conditional_byte_replacement = false;
	bool may_fault = false;
	bool may_reenter = false;
	SourceFaultKind fault = SourceFaultKind::None;
};

struct SourceEffectOutcome {
	SourceOutcome kind = SourceOutcome::Normal;
	SourceValueId token;
	SourceValueId condition;
	std::vector<SourceValueId> results;
	SourceEdgeId edge;
};

struct SourceEffect {
	SourceEffectId id;
	SourceEffectKind kind = SourceEffectKind::Load;
	SourceOrigin origin;
	SourcePoint point;
	SourceEffectContract contract;
	SourceValueId input_token;
	SourceValueId address;
	uint32_t binding_rva = 0;
	bool binding_is_iat = false;
	std::vector<uint32_t> binding_targets;
	SourceState call_state;
	std::vector<SourceValueId> arguments;
	std::vector<SourceEffectOutcome> outcomes;
};

struct SourceEntry {
	uint32_t rva = 0;
	SourceEdgeId edge;
	SourceState state;
};

struct SourceExit {
	SourceExitKind kind = SourceExitKind::Return;
	SourceOrigin origin;
	SourceState state;
	SourceValueId destination;
};

struct SourceBlock {
	SourceBlockId id;
	SourceOrigin origin;
	SourceState input;
	SourceState output;
	bool lift_attempted = false;
	std::vector<SourcePhi> phis;
	std::vector<SourceValueId> values;
	std::vector<SourceEffectId> effects;
	std::vector<SourceEdgeId> outgoing;
};

struct SourceCatchTransfer {
	LocalSourceCatch witness;
	SourceState state;
};

struct SourceRegionIR {
	std::string region_id;
	std::vector<SourceBlock> blocks;
	std::vector<SourceValue> values;
	std::vector<SourceEdge> edges;
	std::vector<SourceEffect> effects;
	std::vector<SourceEntry> entries;
	std::vector<SourceExit> exits;
	std::vector<SourceDiagnostic> diagnostics;
	bool tracks_xmm = false;
	std::map<SourceEdgeId, SourceCatchTransfer> local_catches;
	std::map<uint32_t, PrivateUnwindCall> private_unwind_calls;
	std::map<uint32_t, LocalSourceCleanup> local_cleanups;
};

enum class SourceLiftMode { Integer, ScalarXmm, SynchronousCallback };

bool IsLowXmmQwordToGpr(const SourceInstruction &instruction);

// Opt in only for consumers that can inspect XMM state or reject it before
// passing the source IR to an integer-only backend.
bool LiftSourceRegions(const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	std::vector<SourceRegionIR> &regions, ProjectError &error, SourceLiftMode mode = SourceLiftMode::Integer);

// Evaluates one pure node. Undefined choices are supplied by the caller once per
// dynamic execution of that node, independently of reads of its resulting SSA value.
bool EvaluateSourceValue(const SourceValue &node, const std::vector<SourceRuntimeBits> &operands,
	uint64_t dynamic_image_base, uint64_t undefined_choice, SourceRuntimeBits &result);

} // namespace regionvm

#endif
