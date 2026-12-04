#ifndef REGIONVM_REFERENCE_H
#define REGIONVM_REFERENCE_H

#include "regionvm_source_ir.h"

#include <functional>
#include <memory>

namespace regionvm {

struct InterfaceBindingPlan;
struct VerifiedInterfaceContract;
struct Win64CallFrame;

struct SourceRuntimeXmmRegister {
	SourceRuntimeBits low{64, 0, 0};
	SourceRuntimeBits high{64, 0, 0};
};

struct SourceMachineState {
	std::array<SourceRuntimeBits, 16> registers;
	std::array<SourceRuntimeBits, static_cast<size_t>(SourceFlag::Count)> flags;
	SourceRuntimeBits rflags_rest;
	std::array<SourceRuntimeXmmRegister, 16> xmm;
};

enum class SourceExecutionStatus {
	Returned, Fault, Unmodeled, UndefinedObservation, InvalidIR, InvalidEnvironment, StepLimit
};

using SourceStageQuery = std::function<SourceRuntimeBits(SourceValueId)>;
using SourceStageObserver = std::function<void(SourcePoint, SourceEdgeId, const SourceStageQuery &)>;

struct SourceExecutionInput {
	uint32_t entry_rva = 0;
	uint64_t image_base = 0;
	uint64_t undefined_seed = 0;
	size_t max_steps = 100000;
	size_t max_effects = 100000;
	const InterfaceBindingPlan *call_bindings = nullptr;
	const std::vector<VerifiedInterfaceContract> *verified_calls = nullptr;
	const std::vector<Win64CallFrame> *call_frames = nullptr;
	SourceMachineState state;
	// A source-stage query is valid only for the duration of the observer call.
	SourceStageObserver observe_stage;
};

struct SourceCallWindow {
	uint32_t argument = 0;
	uint64_t address = 0;
	uint32_t bytes = 0;
};

struct SourceExternalFault {
	uint32_t exception_code = 0;
	uint32_t callee_instruction_rva = 0;
	uint64_t address = 0;
};

enum class SourceMemoryAccess { Unknown, Read, Write };

struct SourceMemoryFault {
	SourceMemoryAccess access = SourceMemoryAccess::Unknown;
	bool has_address = false;
	uint64_t address = 0;
};

struct SourceEffectRequest {
	const SourceEffect *effect = nullptr;
	const VerifiedInterfaceContract *reviewed_call = nullptr;
	// The reviewed call's pre-state is borrowed only for the duration of the call request.
	const SourceMachineState *caller_state = nullptr;
	uint64_t input_token = 0;
	bool has_address = false;
	uint64_t address = 0;
	bool permits_normal = true;
	bool permits_fault = false;
	uint64_t caller_stack = 0;
	uint64_t callee_stack = 0;
	std::vector<SourceCallWindow> borrowed_windows;
	std::vector<SourceRuntimeBits> arguments;
};

struct SourceEffectReply {
	SourceOutcome outcome = SourceOutcome::Unbound;
	std::vector<SourceRuntimeBits> results;
	SourceExternalFault fault;
	// Only supply details observed by the environment on a memory fault.
	SourceMemoryFault memory_fault;
};

struct SourceImportMapping {
	uint64_t image_base = 0;
	std::string image_sha256;
};

class SourceEnvironment {
public:
	virtual ~SourceEnvironment() {}
	virtual SourceEffectReply Perform(const SourceEffectRequest &request) = 0;
	virtual bool InspectCallStack(uint64_t, uint16_t, SourceRuntimeBits &) const { return false; }
	// The environment supplies a mapping authenticated independently of the value read from the IAT.
	virtual bool InspectImportMapping(uint64_t, SourceImportMapping &) const { return false; }
};

struct SourceExecutionResult;

struct SourceBorrowedCalleeTrace {
	std::string descriptor_id;
	uint32_t entry_rva = 0;
	SourceImportMapping image;
	std::shared_ptr<const SourceExecutionResult> execution;
};

struct SourceCallbackTrace {
	uint32_t entry_rva = 0;
	uint32_t callee_call_rva = 0;
	uint32_t callee_continuation_rva = 0;
	uint64_t entry_stack = 0;
	std::vector<SourceRuntimeBits> arguments;
	SourceRuntimeBits result;
	std::shared_ptr<const SourceExecutionResult> body;
	std::shared_ptr<const SourceExecutionResult> wrapper;
	std::string fault_image_sha256;
	uint64_t fault_image_base = 0;
	std::string wrapper_image_sha256;
	uint64_t wrapper_image_base = 0;
	bool fault_unwound = false;
	std::vector<SourceCallWindow> borrowed_windows;
	bool reentered_entry = false;
	SourceBorrowedCalleeTrace borrowed_callee;
};

struct SourceTraceEffect {
	SourceOrigin origin;
	SourceEffectId id;
	SourceEffectKind kind = SourceEffectKind::Load;
	SourceEffectContract contract;
	SourceOutcome outcome = SourceOutcome::Unbound;
	uint64_t input_token = 0;
	uint64_t output_token = 0;
	bool has_address = false;
	uint64_t address = 0;
	std::string reviewed_contract;
	uint64_t caller_stack = 0;
	std::vector<SourceCallWindow> borrowed_windows;
	SourceExternalFault external_fault;
	std::vector<SourceRuntimeBits> arguments;
	SourceCallbackTrace callback;
	std::vector<SourceRuntimeBits> results;
	SourceMemoryFault memory_fault;
	uint32_t cleanup_scope_rva = 0;
	bool exceptional_cleanup = false;
};

struct SourceUnwoundFrame {
	uint32_t call_rva = 0;
	uint32_t continuation_rva = 0;
	uint32_t callee_rva = 0;
};

struct SourceCaughtFault {
	SourceOrigin origin;
	uint32_t handler_rva = 0;
	uint32_t scope_rva = 0;
	SourceFaultKind fault = SourceFaultKind::None;
	SourceMemoryFault memory_fault;
	uint32_t private_call_rva = 0;
	uint32_t private_continuation_rva = 0;
	std::vector<SourceUnwoundFrame> private_frames;
	uint32_t callback_call_rva = 0;
	std::string fault_image_sha256;
	uint64_t fault_image_base = 0;
};

struct SourceExecutionResult {
	SourceExecutionStatus status = SourceExecutionStatus::InvalidIR;
	std::string detail;
	SourceOrigin origin;
	SourceMachineState state;
	SourceRuntimeBits destination;
	SourceFaultKind fault = SourceFaultKind::None;
	SourceExternalFault external_fault;
	std::vector<SourceEdgeId> edges;
	std::vector<SourceTraceEffect> effects;
	SourceMemoryFault memory_fault;
	std::vector<SourceCaughtFault> caught_faults;
};

SourceExecutionResult ExecuteSourceRegion(const SourceRegionIR &region, const SourceExecutionInput &input,
	SourceEnvironment &environment);

enum class SourceDivisionFault { None, ZeroDivisor, QuotientOverflow };

// Refines an observed arithmetic fault from its recorded IntegerDivide operands.
SourceDivisionFault ClassifySourceDivideFault(const SourceExecutionResult &result);

} // namespace regionvm

#endif
