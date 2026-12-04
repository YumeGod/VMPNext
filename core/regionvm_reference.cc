#include "precompiled.h"
#include "regionvm_reference.h"
#include "regionvm_project_xml.h"
#include "regionvm_reviewed_contracts.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace regionvm {
namespace {

constexpr uint32_t win64_integer_divide_by_zero = 0xc0000094u;

uint64_t WidthMask(uint16_t bits)
{
	return bits == 64 ? ~uint64_t(0) : (uint64_t(1) << bits) - 1;
}

bool MatchesFixedStack(const SourceRuntimeBits &entry, const SourceRuntimeBits &current, uint32_t bytes)
{
	return entry.bits == 64 && current.bits == 64 && entry.defined_mask == WidthMask(64) && current.defined_mask == WidthMask(64) &&
		entry.value >= bytes && current.value == entry.value - bytes;
}

uint16_t ScalarXmmWidth(InterfaceType type)
{
	switch (type) {
	case InterfaceType::F32: return 32;
	case InterfaceType::F64: return 64;
	default: return 0;
	}
}

struct ExecutionError : public std::runtime_error {
	ExecutionError(SourceExecutionStatus status, const std::string &detail) : std::runtime_error(detail), status(status) {}
	SourceExecutionStatus status;
};

void Require(bool valid, const char *detail, SourceExecutionStatus status = SourceExecutionStatus::InvalidIR)
{
	if (!valid)
		throw ExecutionError(status, detail);
}

uint64_t Mix(uint64_t value)
{
	value += 0x9e3779b97f4a7c15ull;
	value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ull;
	value = (value ^ (value >> 27)) * 0x94d049bb133111ebull;
	return value ^ (value >> 31);
}

template <typename State, typename Action>
void ForState(State &state, bool tracks_xmm, Action action)
{
	for (auto &reg : state.registers)
		action(reg);
	for (auto &flag : state.flags)
		action(flag);
	action(state.rflags_rest);
	if (tracks_xmm) {
		for (auto &reg : state.xmm) {
			action(reg.low);
			action(reg.high);
		}
	}
}

struct RuntimeValue {
	SourceRuntimeBits bits;
	uint64_t token = 0;
	bool has_token = false;
};

struct ActiveFrame {
	ActiveFrame(uint32_t rva, SourceRuntimeBits stack, uint64_t destination = 0, SourceBlockId caller = {})
		: rva(rva), stack(stack), destination(destination), caller(caller) {}
	uint32_t rva;
	SourceRuntimeBits stack;
	uint64_t destination;
	SourceBlockId caller;
	std::unique_ptr<const SourceMachineState> unwind_caller;
};

struct ExecutionBudget {
	size_t steps_left;
	size_t effects_left;
};

class Execution;
class SynchronousWrapperEnvironment;

struct SourceCallActivation {
	std::unique_ptr<Execution> execution;
	std::function<SourceEffectReply(SourceExecutionResult, SourceCallbackTrace &)> complete;
};

// A trace can own as many callback results as fit in the source stack. Drain
// nested releases iteratively so disposing of it does not use that host depth.
struct OwnedSourceCallTrace final : SourceExecutionResult {
	explicit OwnedSourceCallTrace(SourceExecutionResult result) : SourceExecutionResult(std::move(result)) {}
	OwnedSourceCallTrace *next = nullptr;

	static void Release(OwnedSourceCallTrace *trace) noexcept
	{
		struct ReleaseQueue {
			OwnedSourceCallTrace *head = nullptr;
			bool draining = false;
		};
		static thread_local ReleaseQueue queue;
		trace->next = queue.head;
		queue.head = trace;
		if (queue.draining)
			return;
		queue.draining = true;
		while (queue.head) {
			auto *head = queue.head;
			queue.head = head->next;
			delete head;
		}
		queue.draining = false;
	}
};

std::shared_ptr<const SourceExecutionResult> OwnSourceCallTrace(SourceExecutionResult result)
{
	return std::shared_ptr<const SourceExecutionResult>(new OwnedSourceCallTrace(std::move(result)), OwnedSourceCallTrace::Release);
}

class Execution {
public:
	Execution(const SourceRegionIR &region, const SourceExecutionInput &input, SourceEnvironment &environment,
		ExecutionBudget &budget, SynchronousWrapperEnvironment *wrapper = nullptr)
		: region_(region), input_(input), environment_(environment), budget_(budget), wrapper_(wrapper),
		values_(region.values.size()), visits_(region.blocks.size()) {}
	void Advance();
	Execution *Child() const { return completed_call_ ? nullptr : pending_call_.execution.get(); }
	void Receive(SourceExecutionResult result) { completed_call_ = std::make_unique<SourceExecutionResult>(std::move(result)); }
	SourceExecutionResult TakeResult() { return std::move(result_); }

private:
	void InstallEntry(const SourceEntry &entry);
	void InstallPhi(const SourceBlock &block, SourceEdgeId incoming);
	const RuntimeValue &Read(SourceValueId value) const;
	void StoreBits(SourceValueId value, SourceRuntimeBits bits, SourceExecutionStatus on_error);
	void StoreToken(SourceValueId value, uint64_t token);
	void Compute(SourceValueId id, const SourceBlock &block);
	bool Predicate(SourceValueId id, const char *detail) const;
	SourceEdgeId Step(const SourceBlock &block, SourceEdgeId incoming);
	SourceEdgeId Perform(const SourceEffect &effect, const SourceBlock &block);
	void CheckReentryAccess(const SourceEffectRequest &request, const SourceBlock &block) const;
	void EnterLocalCatch(const SourceEffect &effect, const SourceEdge &edge);
	void UnwindPrivateFrames(const SourceCatchTransfer &transfer, const SourceBlock &fault, SourceCaughtFault &caught);
	SourceEdgeId PerformReviewedCall(const SourceEffect &effect);
	SourceMachineState ReadState(const SourceState &state) const;
	void ObserveTransition(const SourceEdge &edge);
	void Finish(const SourceExit &exit);

	const SourceRegionIR &region_;
	const SourceExecutionInput &input_;
	SourceEnvironment &environment_;
	ExecutionBudget &budget_;
	SynchronousWrapperEnvironment *wrapper_;
	const VerifiedInterfaceContract *reentry_ = nullptr;
	std::vector<RuntimeValue> values_;
	std::vector<uint64_t> visits_;
	std::vector<ActiveFrame> frames_;
	uint64_t effect_token_ = 0;
	bool external_fault_ = false;
	SourceCaughtFault pending_local_catch_;
	SourceExecutionResult result_;
	SourceEdgeId next_;
	SourceEffectId pending_effect_;
	SourceCallActivation pending_call_;
	std::unique_ptr<SourceExecutionResult> completed_call_;
};

const RuntimeValue &Execution::Read(SourceValueId id) const
{
	const auto &known = values_.at(id.index);
	const auto &node = region_.values.at(id.index);
	Require(node.kind == SourceValueKind::Bits ? known.bits.bits != 0 : known.has_token, "An SSA value was read before its definition");
	return known;
}

void Execution::StoreBits(SourceValueId id, SourceRuntimeBits bits, SourceExecutionStatus on_error)
{
	const auto &node = region_.values.at(id.index);
	Require(node.kind == SourceValueKind::Bits && node.bits && node.bits <= 64 && bits.bits == node.bits,
		"A source value was supplied at the wrong bit width", on_error);
	auto &value = values_.at(id.index);
	const auto mask = WidthMask(bits.bits);
	value.bits = {bits.bits, bits.value & mask, bits.defined_mask & mask};
}

void Execution::StoreToken(SourceValueId id, uint64_t token)
{
	const auto &node = region_.values.at(id.index);
	Require(node.kind == SourceValueKind::EffectToken && node.bits == 0, "Effect order refers to a non-token source value");
	auto &value = values_.at(id.index);
	value.token = token;
	value.has_token = true;
}

void Execution::InstallEntry(const SourceEntry &entry)
{
	std::vector<SourceRuntimeBits> initial;
	ForState(input_.state, region_.tracks_xmm, [&](const SourceRuntimeBits &value) { initial.push_back(value); });
	size_t index = 0;
	ForState(entry.state, region_.tracks_xmm, [&](SourceValueId value) {
		StoreBits(value, initial.at(index++), SourceExecutionStatus::InvalidEnvironment);
	});
	StoreToken(entry.state.token, 0);
}

void Execution::InstallPhi(const SourceBlock &block, SourceEdgeId incoming)
{
	std::vector<std::pair<SourceValueId, RuntimeValue>> updates;
	for (const auto &phi : block.phis) {
		const auto found = std::find_if(phi.incoming.begin(), phi.incoming.end(),
			[incoming](const SourcePhiInput &input) { return input.edge == incoming; });
		Require(found != phi.incoming.end(), "An incoming control edge lacks an SSA phi binding");
		Require(std::find_if(std::next(found), phi.incoming.end(),
			[incoming](const SourcePhiInput &input) { return input.edge == incoming; }) == phi.incoming.end(),
			"An incoming control edge binds the same SSA phi twice");
		const auto &value = Read(found->value);
		const auto &from = region_.values.at(found->value.index);
		const auto &to = region_.values.at(phi.value.index);
		Require(from.kind == to.kind && from.bits == to.bits && to.operation == SourceOp::Phi,
			"An edge binds incompatible source values");
		updates.emplace_back(phi.value, value);
	}
	for (const auto id : block.values)
		values_.at(id.index) = RuntimeValue();
	for (const auto id : block.effects) {
		const auto &effect = region_.effects.at(id.index);
		for (const auto &outcome : effect.outcomes) {
			values_.at(outcome.token.index) = RuntimeValue();
			for (const auto value : outcome.results)
				values_.at(value.index) = RuntimeValue();
			if (outcome.kind == SourceOutcome::Fault) {
				const auto caught = region_.local_catches.find(outcome.edge);
				if (caught != region_.local_catches.end() && caught->second.witness.callee_rva)
					values_.at(caught->second.state.registers[4].index) = RuntimeValue();
			}
		}
	}
	for (const auto &update : updates)
		values_.at(update.first.index) = update.second;
}

void Execution::Compute(SourceValueId id, const SourceBlock &block)
{
	const auto &node = region_.values.at(id.index);
	Require(node.point.block == block.id, "Scheduled source value belongs to a different block");
	std::vector<SourceRuntimeBits> operands;
	operands.reserve(node.operands.size());
	for (const auto operand : node.operands) {
		const auto bits = Read(operand).bits;
		Require(bits.bits != 0, "A pure operation used an effect token as an integer");
		operands.push_back(bits);
	}
	const uint64_t choice = Mix(input_.undefined_seed ^ Mix(id.index) ^ Mix(visits_.at(block.id.index)));
	SourceRuntimeBits calculated;
	Require(EvaluateSourceValue(node, operands, input_.image_base, choice, calculated),
		"Source operation cannot be evaluated at the specified width");
	StoreBits(id, calculated, SourceExecutionStatus::InvalidIR);
}

bool Execution::Predicate(SourceValueId id, const char *detail) const
{
	const auto &bits = Read(id).bits;
	Require(bits.bits == 1, "Source control predicate does not have one bit");
	Require(bits.defined_mask == 1, detail, SourceExecutionStatus::UndefinedObservation);
	return bits.value != 0;
}

SourceMachineState Execution::ReadState(const SourceState &state) const
{
	std::vector<SourceRuntimeBits> values;
	ForState(state, region_.tracks_xmm, [&](SourceValueId id) { values.push_back(Read(id).bits); });
	size_t index = 0;
	SourceMachineState result;
	ForState(result, region_.tracks_xmm, [&](SourceRuntimeBits &value) { value = values.at(index++); });
	return result;
}

uint64_t CheckedAddress(uint64_t base, uint64_t offset, const char *detail)
{
	Require(offset <= std::numeric_limits<uint64_t>::max() - base, detail, SourceExecutionStatus::InvalidEnvironment);
	return base + offset;
}

uint64_t BorrowAddress(uint64_t base, int64_t offset)
{
	if (offset >= 0)
		return CheckedAddress(base, static_cast<uint64_t>(offset), "A source borrowed address overflows");
	const uint64_t magnitude = static_cast<uint64_t>(-(offset + 1)) + 1;
	Require(magnitude <= base, "A source borrowed address underflows", SourceExecutionStatus::InvalidEnvironment);
	return base - magnitude;
}

void CheckMemoryFault(const SourceEffectRequest &request, const SourceEffectReply &reply)
{
	const auto &fault = reply.memory_fault;
	if (fault.access == SourceMemoryAccess::Unknown && !fault.has_address)
		return;
	const auto &contract = request.effect->contract;
	const auto invalid = SourceExecutionStatus::InvalidEnvironment;
	Require(reply.outcome == SourceOutcome::Fault && request.permits_fault && request.has_address &&
		contract.fault == SourceFaultKind::Memory && (contract.reads_memory || contract.writes_memory),
		"Memory fault details require a faulting source memory access", invalid);
	Require(fault.access == SourceMemoryAccess::Unknown ||
		(fault.access == SourceMemoryAccess::Read && contract.reads_memory) ||
		(fault.access == SourceMemoryAccess::Write && (contract.writes_memory || contract.requires_write_access)),
		"The reported memory fault direction does not match the source access", invalid);
	if (fault.has_address)
		Require(contract.width % 8 == 0 && fault.address >= request.address && fault.address - request.address < contract.width / 8,
			"The reported fault byte is outside the source memory access", invalid);
}

constexpr std::array<unsigned, 4> win64_integer_arguments{{1, 2, 8, 9}};
constexpr std::array<unsigned, 8> win64_nonvolatile_gprs{{3, 5, 6, 7, 12, 13, 14, 15}};

SourceExecutionInput SourceCallInput(const SourceExecutionInput &parent, uint64_t image_base, uint32_t entry,
	const Win64CallShape &shape, const SourceEffectRequest &request)
{
	Require(request.caller_state && !shape.variadic && !shape.return_buffer_bytes && shape.arguments.size() == request.arguments.size() &&
		shape.outgoing_bytes >= 32,
		"A synchronous source entry needs its fixed scalar ABI and call state", SourceExecutionStatus::Unmodeled);
	SourceExecutionInput input;
	input.entry_rva = entry;
	input.image_base = image_base;
	input.undefined_seed = parent.undefined_seed;
	for (auto &reg : input.state.registers)
		reg = {64, 0, 0};
	for (auto &flag : input.state.flags)
		flag = {1, 0, 0};
	input.state.rflags_rest = {64, 0, 0};
	input.state.flags[static_cast<size_t>(SourceFlag::Direction)] = {1, 0, 1};
	input.state.registers[4] = {64, request.callee_stack, UINT64_MAX};
	for (unsigned reg : win64_nonvolatile_gprs)
		input.state.registers[reg] = request.caller_state->registers[reg];
	for (size_t reg = 6; reg < input.state.xmm.size(); ++reg)
		input.state.xmm[reg] = request.caller_state->xmm[reg];
	for (size_t index = 0; index < shape.arguments.size(); ++index) {
		const auto &slot = shape.arguments[index];
		const auto &argument = request.arguments[index];
		// The original caller already wrote stack arguments to shared memory.
		if (slot.location == Win64ArgumentLocation::StackSlot)
			continue;
		const bool xmm = slot.location == Win64ArgumentLocation::VectorRegister;
		Require(slot.register_index < win64_integer_arguments.size() && slot.width == argument.bits &&
			(xmm ? slot.width == ScalarXmmWidth(slot.type) : slot.location == Win64ArgumentLocation::IntegerRegister),
			"A synchronous source argument has no matching Win64 register port", SourceExecutionStatus::Unmodeled);
		auto &destination = xmm ? input.state.xmm[slot.register_index].low : input.state.registers[win64_integer_arguments[slot.register_index]];
		const auto mask = WidthMask(slot.width);
		destination = {64, argument.value & mask, argument.defined_mask & mask};
	}
	return input;
}

void CheckSynchronousNonvolatile(const SourceExecutionInput &entry, const SourceMachineState &state)
{
	const auto preserved = [](const SourceRuntimeBits &before, const SourceRuntimeBits &after) {
		return after.bits == before.bits && after.defined_mask == before.defined_mask && !((after.value ^ before.value) & before.defined_mask);
	};
	for (unsigned reg : win64_nonvolatile_gprs) {
		Require(preserved(entry.state.registers[reg], state.registers[reg]),
			"The synchronous callee changed its nonvolatile Win64 register state", SourceExecutionStatus::Unmodeled);
	}
	for (size_t reg = 6; reg < entry.state.xmm.size(); ++reg) {
		const auto &before = entry.state.xmm[reg];
		const auto &after = state.xmm[reg];
		Require(preserved(before.low, after.low) && preserved(before.high, after.high),
			"The synchronous callee changed its nonvolatile Win64 XMM state", SourceExecutionStatus::Unmodeled);
	}
}

SourceRuntimeBits ScalarCallbackResult(const SourceExecutionInput &entry, const SourceExecutionResult &result,
	const Win64CallShape &shape, uint64_t destination)
{
	if (result.status == SourceExecutionStatus::StepLimit)
		throw ExecutionError(result.status, result.detail);
	Require(result.status != SourceExecutionStatus::Fault, "A synchronous callback fault needs modeled cross-frame propagation",
		SourceExecutionStatus::Unmodeled);
	Require(result.status == SourceExecutionStatus::Returned, "The synchronous callee did not return normally", result.status);
	Require(result.destination.bits == 64 && result.destination.defined_mask == UINT64_MAX && result.destination.value == destination,
		"The synchronous callee did not resume its native continuation", SourceExecutionStatus::Unmodeled);
	const auto &rsp = result.state.registers[4];
	const auto &df = result.state.flags[static_cast<size_t>(SourceFlag::Direction)];
	Require(rsp.bits == 64 && rsp.defined_mask == UINT64_MAX &&
		rsp.value == CheckedAddress(entry.state.registers[4].value, 8, "Callback stack return overflows") && df.defined_mask == 1 && !df.value,
		"The synchronous callee returned with a different Win64 stack or direction state", SourceExecutionStatus::Unmodeled);
	CheckSynchronousNonvolatile(entry, result.state);
	const auto &returned = ScalarXmmWidth(shape.returns) ? result.state.xmm[0].low : result.state.registers[0];
	const auto mask = WidthMask(shape.return_width);
	Require((returned.defined_mask & mask) == mask, "The synchronous callee returned undefined bits", SourceExecutionStatus::UndefinedObservation);
	return {shape.return_width, returned.value & mask, mask};
}

void CheckSynchronousUnwindFrame(const SourceExecutionInput &entry, const SourceMachineState &fault, uint32_t frame_bytes,
	SourceEnvironment &environment, uint64_t continuation)
{
	const auto &stack = entry.state.registers[4];
	Require(frame_bytes && MatchesFixedStack(stack, fault.registers[4], frame_bytes),
		"A reviewed callback unwind does not match the original fixed Win64 frame", SourceExecutionStatus::Unmodeled);
	CheckSynchronousNonvolatile(entry, fault);
	SourceRuntimeBits saved;
	// Return slot observations certify unwind. They are not extra source effects.
	Require(environment.InspectCallStack(stack.value, 64, saved) && saved.bits == 64 && saved.defined_mask == UINT64_MAX && saved.value == continuation,
		"A reviewed callback unwind cannot verify the saved original return continuation", SourceExecutionStatus::Unmodeled);
}

void CheckReentryStack(SourceEnvironment &environment, uint64_t entry, uint32_t frame_bytes)
{
	SourceRuntimeBits ignored;
	Require(entry >= frame_bytes && entry <= UINT64_MAX - 40 &&
		environment.InspectCallStack(entry - frame_bytes, 8, ignored) && environment.InspectCallStack(entry + 39, 8, ignored),
		"The synchronous source frame exceeds the replay stack backing", SourceExecutionStatus::StepLimit);
}

const SourceCallWindow *FindSynchronousWindow(const std::vector<SourceCallWindow> &windows, uint32_t argument)
{
	const auto it = std::find_if(windows.begin(), windows.end(), [argument](const auto &window) { return window.argument == argument; });
	return it == windows.end() ? nullptr : &*it;
}

class SynchronousStackEnvironment : public SourceEnvironment {
public:
	SynchronousStackEnvironment(SourceEnvironment &parent, const SynchronousBodyEvidence &body, uint64_t stack,
		const std::vector<SourceCallWindow> &windows)
		: parent_(parent), stack_(stack), windows_(windows), body_(body) {}
	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		if (!request.reviewed_call && !request.has_address && request.effect->kind == SourceEffectKind::IntegerDivide &&
			body_.unwind_divides.count(request.effect->id))
			return parent_.Perform(request);
		const auto borrowed = body_.borrowed_accesses.find(request.effect->id);
		if (borrowed != body_.borrowed_accesses.end()) {
			const auto &access = borrowed->second;
			const auto *window = FindSynchronousWindow(windows_, access.pointer.argument);
			Require(!request.reviewed_call && request.has_address && window &&
				request.effect->contract.width == access.bytes * 8 && uint64_t(access.pointer.offset) + access.bytes <= window->bytes &&
				request.address == CheckedAddress(window->address, access.pointer.offset, "Borrowed access address overflows"),
				"A synchronous memory access differs from its proved borrow window", SourceExecutionStatus::Unmodeled);
			return parent_.Perform(request);
		}
		const auto offset = body_.stack_offsets.find(request.effect->id);
		Require(!request.reviewed_call && request.has_address && offset != body_.stack_offsets.end() &&
			request.address == BorrowAddress(stack_, offset->second),
			"A synchronous source stack access differs from its proved frame slot", SourceExecutionStatus::Unmodeled);
		return parent_.Perform(request);
	}
protected:
	SourceEnvironment &parent_;
	uint64_t stack_;
	const std::vector<SourceCallWindow> &windows_;
private:
	const SynchronousBodyEvidence &body_;
};

class SynchronousWrapperEnvironment : public SynchronousStackEnvironment {
public:
	SynchronousWrapperEnvironment(SourceEnvironment &parent, const SourceRegionIR &region, const SourceExecutionInput &input,
		const VerifiedInterfaceContract &proof, const Win64CallShape &shape, uint64_t stack, uint64_t inner_return,
		const std::vector<SourceCallWindow> &windows, SourceCallbackTrace &trace, bool propagate_fault,
		ExecutionBudget &budget)
		: SynchronousStackEnvironment(parent, proof.synchronous_callee, stack, windows), region_(region), input_(input),
		proof_(proof), shape_(shape), inner_return_(inner_return), trace_(trace), propagate_fault_(propagate_fault),
		budget_(budget) {}
	bool InspectCallStack(uint64_t address, uint16_t width, SourceRuntimeBits &value) const override
	{
		const uint64_t caller_stack = BorrowAddress(stack_, proof_.synchronous_callee.stack_offset);
		if (address < caller_stack)
			return false;
		const uint64_t offset = address - caller_stack;
		const uint64_t position = offset / 8;
		if (position >= shape_.arguments.size())
			return false;
		const auto &slot = shape_.arguments[position];
		return slot.location == Win64ArgumentLocation::StackSlot && slot.stack_offset == offset && slot.width == width &&
			parent_.InspectCallStack(address, width, value);
	}
	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		const auto &known = proof_.synchronous_callee;
		if (!request.reviewed_call && request.effect->kind == SourceEffectKind::Store && request.effect->origin.instruction_rva == known.call_rva) {
			const uint64_t child_stack = BorrowAddress(stack_, known.stack_offset - 8);
			Require(request.address == child_stack && request.arguments.size() == 1 && request.arguments.front().bits == 64 &&
				request.arguments.front().defined_mask == UINT64_MAX && request.arguments.front().value == inner_return_,
				"The reviewed wrapper did not push the actual callback continuation", SourceExecutionStatus::Unmodeled);
			if (proof_.synchronous_reentry_frame_bytes)
				CheckReentryStack(parent_, child_stack, proof_.synchronous_reentry_frame_bytes);
		}
		return SynchronousStackEnvironment::Perform(request);
	}
	SourceCallActivation StartCallback(const SourceEffectRequest &request)
	{
		const auto &known = proof_.synchronous_callee;
		const uint64_t child_stack = BorrowAddress(stack_, known.stack_offset - 8);
		Require(!trace_.entry_rva && request.effect->id.index == known.effect && request.callee_stack == child_stack &&
			request.has_address && request.address == CheckedAddress(input_.image_base, proof_.callback_rva, "Callback address overflows"),
			"The wrapper call differs from the proved synchronous callback", SourceExecutionStatus::Unmodeled);
		for (const auto &borrow : known.callback_borrows) {
			const auto &pointer = borrow.second;
			const auto *window = FindSynchronousWindow(windows_, pointer.argument);
			Require(window && pointer.offset < window->bytes && borrow.first < request.arguments.size(),
				"The callback pointer has no proved live borrow window", SourceExecutionStatus::Unmodeled);
			const uint64_t address = CheckedAddress(window->address, pointer.offset, "Callback borrow address overflows");
			const auto &argument = request.arguments[borrow.first];
			Require(argument.bits == 64 && argument.defined_mask == UINT64_MAX && argument.value == address,
				"The callback pointer differs from its proved original borrow", SourceExecutionStatus::Unmodeled);
			trace_.borrowed_windows.push_back({borrow.first, address, window->bytes - pointer.offset});
		}
		struct CallbackFrame {
			SourceExecutionInput input;
			std::unique_ptr<SynchronousStackEnvironment> environment;
		};
		const auto child = std::make_shared<CallbackFrame>();
		child->input = SourceCallInput(input_, input_.image_base, proof_.callback_rva, shape_, request);
		trace_.entry_rva = proof_.callback_rva;
		trace_.callee_call_rva = known.call_rva;
		trace_.callee_continuation_rva = known.continuation_rva;
		trace_.entry_stack = child_stack;
		trace_.arguments = request.arguments;
		const auto complete = [this, child](SourceExecutionResult result, SourceCallbackTrace &) {
			return FinishCallback(child->input, std::move(result));
		};
		if (proof_.synchronous_reentry_frame_bytes) {
			child->input.call_bindings = input_.call_bindings;
			child->input.verified_calls = input_.verified_calls;
			child->input.call_frames = input_.call_frames;
			trace_.reentered_entry = true;
			return {std::make_unique<Execution>(region_, child->input, parent_, budget_), complete};
		}
		child->environment = std::make_unique<SynchronousStackEnvironment>(parent_, proof_.synchronous_body, child_stack, trace_.borrowed_windows);
		return {std::make_unique<Execution>(*proof_.synchronous_body.source, child->input, *child->environment, budget_), complete};
	}
private:
	SourceEffectReply FinishCallback(const SourceExecutionInput &child, SourceExecutionResult result)
	{
		trace_.body = OwnSourceCallTrace(std::move(result));
		if (trace_.body->status == SourceExecutionStatus::Fault && propagate_fault_) {
			trace_.fault_image_base = child.image_base;
			trace_.fault_image_sha256 = proof_.callback_image_sha256;
			const auto &body = *trace_.body;
			Require(!trace_.fault_image_sha256.empty() && body.fault == SourceFaultKind::DivideError && !body.effects.empty() &&
				proof_.synchronous_body.unwind_divides.count(body.effects.back().id) &&
				ClassifySourceDivideFault(body) == SourceDivisionFault::ZeroDivisor,
				"Only a witnessed synchronous callback divide-by-zero can reach this caller's C handler", SourceExecutionStatus::Unmodeled);
			CheckSynchronousUnwindFrame(child, body.state, proof_.synchronous_body.fixed_frame_bytes, parent_, inner_return_);
			SourceEffectReply reply;
			reply.outcome = SourceOutcome::Fault;
			reply.fault = {win64_integer_divide_by_zero, body.origin.instruction_rva, 0};
			return reply;
		}
		trace_.result = ScalarCallbackResult(child, *trace_.body, shape_, inner_return_);
		SourceEffectReply reply;
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(trace_.result);
		return reply;
	}
	const SourceRegionIR &region_;
	const SourceExecutionInput &input_;
	const VerifiedInterfaceContract &proof_;
	const Win64CallShape &shape_;
	uint64_t inner_return_;
	SourceCallbackTrace &trace_;
	bool propagate_fault_;
	ExecutionBudget &budget_;
};

SourceCallActivation StartSynchronousBorrow(const SourceEffectRequest &request, const SourceExecutionInput &input,
	SourceEnvironment &environment, uint64_t continuation, const Win64CallShape &shape, ExecutionBudget &budget)
{
	const auto &proof = *request.reviewed_call;
	const auto &known = proof.synchronous_callee;
	Require(proof.reviewed_effects && request.has_address && !request.borrowed_windows.empty() && !proof.callee_sha256.empty(),
		"The source callee lacks its reviewed synchronous borrow", SourceExecutionStatus::Unmodeled);
	const uint64_t slot = CheckedAddress(input.image_base, proof.iat_rva, "Borrowed callee IAT address overflows");
	SourceImportMapping mapping;
	Require(environment.InspectImportMapping(slot, mapping) && mapping.image_base && mapping.image_sha256 == proof.callee_sha256,
		"The current IAT target lacks the reviewed borrowed callee image mapping", SourceExecutionStatus::Unmodeled);
	const uint64_t target = proof.source_target_is_iat ? CheckedAddress(mapping.image_base, proof.callee_rva, "Borrowed callee export overflows") :
		CheckedAddress(input.image_base, proof.source_target_rva, "Borrowed callee thunk address overflows");
	Require(request.address == target, "The source call does not address the reviewed borrowed callee", SourceExecutionStatus::Unmodeled);

	struct BorrowedCalleeFrame {
		SourceExecutionInput input;
		std::vector<SourceCallWindow> windows;
		std::unique_ptr<SynchronousStackEnvironment> environment;
	};
	const auto activation = std::make_shared<BorrowedCalleeFrame>();
	activation->input = SourceCallInput(input, mapping.image_base, proof.callee_rva, shape, request);
	activation->windows = request.borrowed_windows;
	activation->environment = std::make_unique<SynchronousStackEnvironment>(environment, known, request.callee_stack, activation->windows);
	const auto complete = [activation, &proof, &shape, continuation, mapping](SourceExecutionResult result, SourceCallbackTrace &trace) {
		trace.borrowed_callee = {proof.descriptor_id, activation->input.entry_rva, mapping, OwnSourceCallTrace(std::move(result))};
		SourceEffectReply reply;
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(ScalarCallbackResult(activation->input, *trace.borrowed_callee.execution, shape, continuation));
		return reply;
	};
	return {std::make_unique<Execution>(*known.source, activation->input, *activation->environment, budget), complete};
}

SourceCallActivation StartSynchronousWrapper(const SourceEffectRequest &request, const InterfaceBindingPlan &original_bindings,
	const SourceRegionIR &region, const SourceExecutionInput &input, SourceEnvironment &environment, uint64_t continuation,
	const Win64CallShape &shape, ExecutionBudget &budget)
{
	const auto &proof = *request.reviewed_call;
	const auto &known = proof.synchronous_callee;
	const auto callback = std::find_if(original_bindings.callbacks.begin(), original_bindings.callbacks.end(), [&](const BoundCallback &bound) {
		return bound.descriptor_id == proof.callback_descriptor_id && bound.region_id == region.region_id &&
			bound.entry_rva == proof.callback_rva && bound.lifetime == CallbackLifetime::Call;
	});
	Require(callback != original_bindings.callbacks.end() && request.has_address && proof.source_target_is_iat &&
		proof.synchronous_callback && proof.reviewed_effects && (proof.synchronous_body.source ||
			(proof.synchronous_reentry_frame_bytes && input.entry_rva == proof.callback_rva)) && !proof.callee_sha256.empty(),
		"The source wrapper lacks its reviewed synchronous callback binding", SourceExecutionStatus::Unmodeled);
	const uint64_t slot = CheckedAddress(input.image_base, proof.iat_rva, "Callback wrapper IAT address overflows");
	SourceImportMapping mapping;
	Require(environment.InspectImportMapping(slot, mapping) && mapping.image_base && mapping.image_sha256 == proof.callee_sha256 &&
		request.address == CheckedAddress(mapping.image_base, proof.callee_rva, "Callback wrapper export address overflows"),
		"The current IAT target lacks the reviewed callback wrapper image mapping", SourceExecutionStatus::Unmodeled);
	const uint64_t callee_base = mapping.image_base;
	const uint64_t inner_return = CheckedAddress(callee_base, known.continuation_rva, "Callback continuation overflows");
	if (proof.synchronous_reentry_frame_bytes)
		CheckReentryStack(environment, request.callee_stack, known.fixed_frame_bytes);
	struct WrapperFrame {
		std::vector<VerifiedInterfaceContract> contracts;
		InterfaceBindingPlan bindings;
		std::vector<Win64CallFrame> frames;
		SourceExecutionInput input;
		SourceCallbackTrace trace;
		std::vector<SourceCallWindow> windows;
		std::unique_ptr<SynchronousWrapperEnvironment> environment;
	};
	const auto activation = std::make_shared<WrapperFrame>();
	VerifiedInterfaceContract inner;
	inner.id = proof.id;
	inner.descriptor_id = proof.callback_descriptor_id;
	inner.call_rva = known.call_rva;
	inner.source_region = known.source->region_id;
	inner.source_effect = known.effect;
	activation->contracts.push_back(inner);
	activation->bindings.matched = true;
	BoundCallTarget target;
	target.descriptor_id = inner.descriptor_id;
	target.shape = callback->shape;
	BoundCallSite site;
	site.region_id = inner.source_region;
	site.instruction_rva = known.call_rva;
	site.continuation_rva = known.continuation_rva;
	site.has_continuation = true;
	site.targets.push_back(std::move(target));
	activation->bindings.sites.push_back(std::move(site));
	Win64CallFrame frame;
	frame.descriptor_id = inner.descriptor_id;
	frame.call_rva = known.call_rva;
	frame.entry_rva = proof.callee_rva;
	frame.stack_offset = known.stack_offset;
	frame.arguments = known.call_arguments;
	activation->frames.push_back(std::move(frame));
	auto &wrapper = activation->input;
	wrapper = SourceCallInput(input, callee_base, proof.callee_rva, shape, request);
	wrapper.call_bindings = &activation->bindings;
	wrapper.verified_calls = &activation->contracts;
	wrapper.call_frames = &activation->frames;
	const bool propagate_fault = proof.synchronous_exception && request.effect->contract.fault == SourceFaultKind::External;
	activation->windows = request.borrowed_windows;
	activation->environment = std::make_unique<SynchronousWrapperEnvironment>(environment, region, input, proof, callback->shape,
		request.callee_stack, inner_return, activation->windows, activation->trace, propagate_fault, budget);
	const auto complete = [activation, &proof, &shape, &environment, continuation, mapping, propagate_fault]
		(SourceExecutionResult result, SourceCallbackTrace &trace) {
		const auto &known = proof.synchronous_callee;
		trace = std::move(activation->trace);
		trace.wrapper = OwnSourceCallTrace(std::move(result));
		SourceEffectReply reply;
		if (propagate_fault && trace.wrapper->status == SourceExecutionStatus::Fault && trace.wrapper->fault == SourceFaultKind::External) {
			trace.wrapper_image_base = mapping.image_base;
			trace.wrapper_image_sha256 = mapping.image_sha256;
			Require(trace.body && trace.wrapper->origin.instruction_rva == known.call_rva &&
				trace.wrapper->external_fault.callee_instruction_rva == trace.body->origin.instruction_rva,
				"The wrapper unwind does not carry its original callback fault", SourceExecutionStatus::Unmodeled);
			CheckSynchronousUnwindFrame(activation->input, trace.wrapper->state, known.fixed_frame_bytes, environment, continuation);
			trace.fault_unwound = true;
			reply.outcome = SourceOutcome::Fault;
			reply.fault = trace.wrapper->external_fault;
			return reply;
		}
		reply.outcome = SourceOutcome::Normal;
		reply.results.push_back(ScalarCallbackResult(activation->input, *trace.wrapper, shape, continuation));
		Require(trace.entry_rva == proof.callback_rva, "The original wrapper returned without calling the synchronous callback",
			SourceExecutionStatus::Unmodeled);
		return reply;
	};
	return {std::make_unique<Execution>(*known.source, wrapper, *activation->environment, budget, activation->environment.get()), complete};
}

SourceEdgeId Execution::PerformReviewedCall(const SourceEffect &effect)
{
	const auto unmodeled = SourceExecutionStatus::Unmodeled;
	Require(input_.verified_calls && input_.call_bindings && input_.call_bindings->matched && input_.call_frames,
		"Call boundary must be bound before source execution", unmodeled);
	uint32_t binding_rva = effect.binding_rva;
	if (!effect.binding_targets.empty()) {
		const auto &address = Read(effect.address).bits;
		Require(address.bits == 64 && address.defined_mask == WidthMask(64), "Call observes an undefined target address",
			SourceExecutionStatus::UndefinedObservation);
		Require(address.value >= input_.image_base && address.value - input_.image_base <= std::numeric_limits<uint32_t>::max(),
			"The source call target is outside its original image", unmodeled);
		binding_rva = static_cast<uint32_t>(address.value - input_.image_base);
		Require(std::find(effect.binding_targets.begin(), effect.binding_targets.end(), binding_rva) != effect.binding_targets.end(),
			"The source call target differs from its finite original target set", unmodeled);
	}
	const auto &proofs = *input_.verified_calls;
	const auto matches_proof = [&](const VerifiedInterfaceContract &proof) {
		return proof.source_region == region_.region_id && proof.source_effect == effect.id.index &&
			proof.call_rva == effect.origin.instruction_rva && proof.source_target_is_iat == effect.binding_is_iat &&
			proof.source_target_rva == binding_rva;
	};
	const auto proof = std::find_if(proofs.begin(), proofs.end(), matches_proof);
	Require(proof != proofs.end() && std::find_if(std::next(proof), proofs.end(), matches_proof) == proofs.end(),
		"No unique reviewed contract is linked to this original call effect", unmodeled);
	const auto &sites = input_.call_bindings->sites;
	const auto site = std::find_if(sites.begin(), sites.end(), [&](const BoundCallSite &item) {
		return item.region_id == region_.region_id && item.instruction_rva == effect.origin.instruction_rva;
	});
	Require(site != sites.end() && site->has_continuation, "No admitted caller continuation is attached to this ABI", unmodeled);
	const auto target = std::find_if(site->targets.begin(), site->targets.end(), [&](const BoundCallTarget &item) {
		return item.descriptor_id == proof->descriptor_id && item.edge_target_rva == binding_rva;
	});
	Require(target != site->targets.end(), "The reviewed call has no bound source target", unmodeled);
	const bool variadic = target->shape.variadic;
	const uint32_t sret_bytes = target->shape.return_buffer_bytes;
	Require(sret_bytes == proof->sret_bytes, "The source return buffer does not match the reviewed size", unmodeled);
	if (sret_bytes) {
		Require(!variadic && proof->id == "compiler-pdb/win64-sret" && proof->reviewed_effects && !proof->synchronous_callback &&
			target->shape.returns == InterfaceType::Pointer && target->shape.return_width == 64 && !target->shape.arguments.empty() &&
			proof->borrowed_stack.size() == 1 && proof->borrowed_stack.front().argument == 0 &&
			proof->borrowed_stack.front().bytes == sret_bytes,
			"The structure return needs a reviewed Win64 return buffer and one matching stack window", unmodeled);
		const auto &hidden = target->shape.arguments.front();
		Require(hidden.hidden_return_buffer && hidden.type == InterfaceType::Pointer && hidden.width == 64 &&
			hidden.location == Win64ArgumentLocation::IntegerRegister && hidden.register_index == 0,
			"The original Win64 structure return does not use its hidden RCX pointer", unmodeled);
	}
	Require(!variadic || proof->reviewed_effects || (!proof->synchronous_callback && proof->borrowed_stack.empty()),
		"The variadic source call has an unreviewed effect contract", unmodeled);
	const auto xmm_return_width = ScalarXmmWidth(target->shape.returns);
	Require(!xmm_return_width || (region_.tracks_xmm && target->shape.return_width == xmm_return_width),
		"The reviewed scalar floating-point return needs an unavailable source port", unmodeled);
	const auto &layouts = *input_.call_frames;
	const auto matches_layout = [&](const Win64CallFrame &candidate) {
		return candidate.call_rva == proof->call_rva && candidate.descriptor_id == proof->descriptor_id &&
			candidate.entry_rva == frames_.back().rva;
	};
	const auto layout = std::find_if(layouts.begin(), layouts.end(), matches_layout);
	Require(layout != layouts.end(), "The dynamic source frame does not correspond to the reviewed caller path", unmodeled);
	Require((!variadic && !sret_bytes) || (layout->arguments.size() == target->shape.arguments.size() &&
		std::find_if(std::next(layout), layouts.end(), matches_layout) == layouts.end()),
		"The source call has no unique and complete caller-frame argument proof", unmodeled);
	if (sret_bytes) {
		const auto &witness = layout->arguments.front();
		Require(witness.origin == Win64ValueOrigin::SourceStackAddress && witness.machine_write_width == 64 &&
			witness.source_stack_extent == sret_bytes && witness.source_stack_offset == proof->borrowed_stack.front().original_stack_offset,
			"The active caller frame does not prove the reviewed structure return buffer", unmodeled);
	}
	const auto caller = ReadState(effect.call_state);
	const auto &caller_sp = caller.registers[4];
	const auto &entry_sp = frames_.back().stack;
	const auto &direction = caller.flags[static_cast<size_t>(SourceFlag::Direction)];
	Require(caller_sp.defined_mask == WidthMask(64) && entry_sp.defined_mask == WidthMask(64) &&
		direction.defined_mask == 1 && direction.value == 0, "The reviewed ABI observes an undefined stack or direction state",
		SourceExecutionStatus::UndefinedObservation);
	Require(caller_sp.value >= 8 && (caller_sp.value & 15) == 0, "The original Win64 call stack is not aligned",
		SourceExecutionStatus::InvalidEnvironment);
	Require(BorrowAddress(entry_sp.value, layout->stack_offset) == caller_sp.value,
		"Runtime caller stack does not agree with the original proved instruction path", unmodeled);
	SourceEffectRequest request;
	request.effect = &effect;
	request.reviewed_call = &*proof;
	request.caller_state = &caller;
	request.caller_stack = caller_sp.value;
	request.callee_stack = caller_sp.value - 8;
	request.permits_fault = true;
	request.input_token = Read(effect.input_token).token;
	Require(request.input_token == effect_token_, "Reviewed call consumed a stale effect token");
	Require(!result_.effects.empty(), "A reviewed call did not write its return port");
	const auto &pushed = result_.effects.back();
	const uint64_t continuation = CheckedAddress(input_.image_base, site->continuation_rva, "A reviewed continuation overflows");
	Require(pushed.kind == SourceEffectKind::Store && pushed.origin.instruction_rva == effect.origin.instruction_rva &&
		pushed.outcome == SourceOutcome::Normal && pushed.has_address && pushed.address == request.callee_stack &&
		pushed.arguments.size() == 1 && pushed.arguments.front().bits == 64 &&
		pushed.arguments.front().defined_mask == WidthMask(64) && pushed.arguments.front().value == continuation,
		"A reviewed call did not push the original full-width continuation");
	if (effect.address.valid()) {
		const auto &address = Read(effect.address).bits;
		Require(address.bits == 64 && address.defined_mask == WidthMask(64), "Call observes an undefined target address",
			SourceExecutionStatus::UndefinedObservation);
		request.has_address = true;
		request.address = address.value;
	}
	size_t synchronous_callbacks = 0;
	for (const auto &argument : target->shape.arguments) {
		const bool xmm = argument.location == Win64ArgumentLocation::VectorRegister;
		const bool mirrored = variadic && xmm;
		Require(argument.width && argument.width <= 64 &&
			argument.hidden_return_buffer == (sret_bytes && request.arguments.empty()) &&
			argument.duplicate_to_integer_register == mirrored && (!mirrored || argument.type == InterfaceType::F64),
			"The reviewed argument needs an unavailable source port", unmodeled);
		if (variadic) {
			const auto &witness = layout->arguments[request.arguments.size()];
			const bool incoming_integer = argument.location == Win64ArgumentLocation::IntegerRegister &&
				!witness.machine_write_width && witness.origin == Win64ValueOrigin::IncomingRegister;
			Require((witness.machine_write_width == argument.width || incoming_integer) &&
				(!mirrored || witness.integer_duplicate_proved),
				"The variadic argument lacks the proved original width or integer-register copy", unmodeled);
		}
		SourceRuntimeBits bits;
		if (argument.location == Win64ArgumentLocation::StackSlot) {
			Require(argument.stack_offset >= 32 && (argument.stack_offset & 7) == 0 &&
				uint64_t(argument.stack_offset) + argument.width / 8 <= target->shape.outgoing_bytes,
				"A Win64 stack argument is outside the proved outgoing area");
			if (proof->id == "compiler-pdb/win64-synchronous-callback") {
				const auto index = request.arguments.size();
				Require(index < layout->arguments.size() &&
					layout->arguments[index].machine_write_width == argument.width,
					"The synchronous stack argument lacks an original write of its declared width", unmodeled);
			}
			const auto address = CheckedAddress(request.caller_stack, argument.stack_offset, "A Win64 stack argument address overflows");
			Require(environment_.InspectCallStack(address, argument.width, bits) && bits.bits == argument.width,
				"The environment cannot inspect the proved outgoing stack argument", unmodeled);
		} else {
			Require(argument.register_index < 4, "An argument selects an invalid Win64 register");
			Require(!xmm || (region_.tracks_xmm && argument.width == ScalarXmmWidth(argument.type)),
				"The reviewed scalar floating-point argument needs an unavailable source port", unmodeled);
			const auto &raw = xmm ? caller.xmm[argument.register_index].low : caller.registers[win64_integer_arguments[argument.register_index]];
			bits = {argument.width, raw.value & WidthMask(argument.width), raw.defined_mask & WidthMask(argument.width)};
		}
		Require(bits.defined_mask == WidthMask(argument.width), "A reviewed call observes undefined argument bits",
			SourceExecutionStatus::UndefinedObservation);
		if (mirrored) {
			const auto &copy = caller.registers[win64_integer_arguments[argument.register_index]];
			Require(copy.bits == 64 && copy.defined_mask == WidthMask(64),
				"A variadic call observes undefined integer-register copy bits", SourceExecutionStatus::UndefinedObservation);
			Require(copy.value == bits.value, "The variadic integer-register copy differs from its original XMM argument", unmodeled);
		}
		if (argument.type == InterfaceType::FunctionPointer && proof->synchronous_callback) {
			Require(request.arguments.size() == proof->callback_argument &&
				bits.value == CheckedAddress(input_.image_base, proof->callback_rva, "A callback address overflows"),
				"The source callback identity differs from the reviewed public entry", unmodeled);
			++synchronous_callbacks;
		}
		request.arguments.push_back(bits);
	}
	Require(!proof->synchronous_callback || synchronous_callbacks == 1,
		"The reviewed synchronous callback could not be identified at the call", unmodeled);
	for (const auto &borrow : proof->borrowed_stack) {
		const uint64_t address = BorrowAddress(entry_sp.value, borrow.original_stack_offset);
		Require(borrow.argument < request.arguments.size() && request.arguments[borrow.argument].bits == 64 &&
			request.arguments[borrow.argument].value == address && borrow.bytes &&
			borrow.bytes <= std::numeric_limits<uint64_t>::max() - address,
			"The original borrowed argument does not match its reviewed stack window", unmodeled);
		SourceCallWindow window;
		window.argument = borrow.argument;
		window.address = address;
		window.bytes = borrow.bytes;
		request.borrowed_windows.push_back(window);
	}

	const uint64_t return_buffer = sret_bytes ? request.borrowed_windows.front().address : 0;
	SourceCallbackTrace callback_trace;
	SourceEffectReply reply;
	try {
		if (completed_call_) {
			Require(effect.id == pending_effect_ && pending_call_.execution, "The completed source call does not match the suspended call effect");
			pending_effect_ = {};
			auto call = std::move(pending_call_);
			auto result = std::move(completed_call_);
			reply = call.complete(std::move(*result), callback_trace);
		} else if (proof->synchronous_callee.source || wrapper_) {
			if (wrapper_)
				pending_call_ = wrapper_->StartCallback(request);
			else if (proof->synchronous_callback)
				pending_call_ = StartSynchronousWrapper(request, *input_.call_bindings, region_, input_, environment_, continuation, target->shape, budget_);
			else
				pending_call_ = StartSynchronousBorrow(request, input_, environment_, continuation, target->shape, budget_);
			pending_effect_ = effect.id;
			return {};
		} else {
			reply = environment_.Perform(request);
		}
	} catch (const ExecutionError &) {
		if (callback_trace.wrapper || callback_trace.body || callback_trace.borrowed_callee.execution) {
			if (callback_trace.body && callback_trace.body->status == SourceExecutionStatus::Fault) {
				result_.state = caller;
				result_.origin = callback_trace.body->origin;
				result_.fault = callback_trace.body->fault;
				result_.memory_fault = callback_trace.body->memory_fault;
			}
			SourceTraceEffect attempted;
			attempted.origin = effect.origin;
			attempted.id = effect.id;
			attempted.kind = effect.kind;
			attempted.contract = effect.contract;
			attempted.input_token = attempted.output_token = effect_token_;
			attempted.has_address = request.has_address;
			attempted.address = request.address;
			attempted.reviewed_contract = proof->id;
			attempted.caller_stack = request.caller_stack;
			attempted.borrowed_windows = std::move(request.borrowed_windows);
			attempted.arguments = std::move(request.arguments);
			attempted.callback = std::move(callback_trace);
			result_.effects.push_back(std::move(attempted));
		}
		throw;
	}
	CheckMemoryFault(request, reply);
	Require(reply.outcome != SourceOutcome::Unbound, "The environment has no response for the reviewed call", unmodeled);
	SourceTraceEffect trace;
	trace.origin = effect.origin;
	trace.id = effect.id;
	trace.kind = effect.kind;
	trace.contract = effect.contract;
	trace.outcome = reply.outcome;
	trace.input_token = effect_token_;
	Require(effect_token_ < std::numeric_limits<uint64_t>::max(), "Source effect token range was exhausted", SourceExecutionStatus::StepLimit);
	trace.output_token = ++effect_token_;
	trace.has_address = request.has_address;
	trace.address = request.address;
	trace.reviewed_contract = proof->id;
	trace.caller_stack = request.caller_stack;
	trace.borrowed_windows = std::move(request.borrowed_windows);
	trace.external_fault = reply.fault;
	trace.arguments = std::move(request.arguments);
	trace.callback = std::move(callback_trace);
	trace.results = reply.results;
	result_.effects.push_back(std::move(trace));
	if (reply.outcome == SourceOutcome::Fault) {
		Require(reply.results.empty() && reply.fault.exception_code && reply.fault.callee_instruction_rva,
			"The environment supplied an incomplete external fault observation", SourceExecutionStatus::InvalidEnvironment);
		if (result_.effects.back().callback.fault_unwound) {
			const auto fault = std::find_if(effect.outcomes.begin(), effect.outcomes.end(), [](const SourceEffectOutcome &outcome) {
				return outcome.kind == SourceOutcome::Fault;
			});
			Require(proof->synchronous_exception && fault != effect.outcomes.end() &&
				region_.edges.at(fault->edge.index).role == SourceEdgeRole::LocalCatch,
				"A synchronous callback fault lacks its original caller C exception edge", unmodeled);
			StoreToken(fault->token, effect_token_);
			return fault->edge;
		}
		result_.state = caller;
		result_.external_fault = reply.fault;
		result_.status = SourceExecutionStatus::Fault;
		result_.fault = SourceFaultKind::External;
		external_fault_ = true;
		return {};
	}
	const auto width = target->shape.return_width;
	Require(width <= 64 && reply.results.size() == size_t(width != 0) && (!width || reply.results.front().bits == width),
		"The reviewed call reply does not match its return width", SourceExecutionStatus::InvalidEnvironment);
	Require(!sret_bytes || (reply.results.front().defined_mask == WidthMask(64) && reply.results.front().value == return_buffer),
		"A normal structure return must put the fully defined original buffer address in RAX", SourceExecutionStatus::InvalidEnvironment);
	SourceMachineState returned = caller;
	const unsigned volatile_registers[] = {0, 1, 2, 8, 9, 10, 11};
	for (unsigned reg : volatile_registers)
		returned.registers[reg] = {64, 0, 0};
	std::fill_n(returned.xmm.begin(), 6, SourceRuntimeXmmRegister());
	if (width) {
		const auto &raw = reply.results.front();
		auto &destination = xmm_return_width ? returned.xmm[0].low : returned.registers[0];
		destination = {64, raw.value & WidthMask(width), raw.defined_mask & WidthMask(width)};
	}
	for (size_t i = 0; i < static_cast<size_t>(SourceFlag::Direction); ++i)
		returned.flags[i] = {1, 0, 0};
	returned.rflags_rest = {64, 0, 0};
	const auto &pending = effect.outcomes.at(0);
	Require(effect.outcomes.size() == (effect.contract.fault == SourceFaultKind::External ? 2u : 1u) && pending.kind == SourceOutcome::Unbound,
		"A reviewed call must resolve the original pending outcome");
	StoreToken(pending.token, effect_token_);
	size_t result_index = 0;
	ForState(returned, region_.tracks_xmm, [&](const SourceRuntimeBits &value) {
		StoreBits(pending.results.at(result_index++), value, SourceExecutionStatus::InvalidIR);
	});
	Require(result_index == pending.results.size(), "A reviewed call has additional unbound state ports");
	const auto &edge = region_.edges.at(pending.edge.index);
	Require(edge.to.block.valid() && region_.blocks.at(edge.to.block.index).origin.instruction_rva == site->continuation_rva,
		"The reviewed call continuation differs from the original ABI binding", unmodeled);
	return pending.edge;
}

void Execution::ObserveTransition(const SourceEdge &edge)
{
	if (edge.role == SourceEdgeRole::CleanupContinuation) {
		const auto &block = region_.blocks.at(edge.from.block.index);
		const auto &cleanup = region_.local_cleanups.at(block.origin.instruction_rva);
		const auto &target = region_.blocks.at(edge.to.block.index);
		Require(cleanup.exceptional && cleanup.last && pending_local_catch_.handler_rva &&
			cleanup.next_rva == pending_local_catch_.handler_rva && target.origin.instruction_rva == cleanup.next_rva,
			"An exceptional C cleanup ran outside its original dispatch sequence");
		result_.caught_faults.push_back(pending_local_catch_);
		pending_local_catch_ = {};
	}
	if (edge.role != SourceEdgeRole::PrivateCall && edge.role != SourceEdgeRole::PrivateReturn)
		return;
	const auto &from = region_.blocks.at(edge.from.block.index);
	const auto &target = region_.blocks.at(edge.to.block.index);
	if (edge.role == SourceEdgeRole::PrivateCall) {
		const auto &stack = Read(from.output.registers[4]).bits;
		Require(stack.bits == 64 && stack.defined_mask == WidthMask(64) && !result_.effects.empty(),
			"Private call has no fully defined pushed source frame");
		const auto &push = result_.effects.back();
		Require(push.origin.instruction_rva == from.origin.instruction_rva && push.kind == SourceEffectKind::Store &&
			push.outcome == SourceOutcome::Normal && push.has_address && push.address == stack.value &&
			push.arguments.size() == 1 && push.arguments.front().bits == 64 && push.arguments.front().defined_mask == WidthMask(64),
			"A private continuation was not stored to the new source frame");
		frames_.emplace_back(target.origin.instruction_rva, stack, push.arguments.front().value, from.id);
		// Another activation can visit this same CALL and overwrite its SSA ports.
		if (region_.private_unwind_calls.count(from.origin.instruction_rva))
			frames_.back().unwind_caller = std::make_unique<const SourceMachineState>(ReadState(from.input));
	} else {
		Require(frames_.size() > 1 && CheckedAddress(input_.image_base, target.origin.instruction_rva,
			"A private return address overflows") == frames_.back().destination,
			"A private return does not resume the active caller frame", SourceExecutionStatus::Unmodeled);
		frames_.pop_back();
	}
}

void Execution::CheckReentryAccess(const SourceEffectRequest &request, const SourceBlock &block) const
{
	const auto &effect = *request.effect;
	const auto unmodeled = SourceExecutionStatus::Unmodeled;
	const bool load = effect.kind == SourceEffectKind::Load;
	const auto bytes = effect.contract.width / 8;
	Require(request.has_address && (load || effect.kind == SourceEffectKind::Store) && bytes && bytes <= 8 &&
		effect.contract.width % 8 == 0, "The reentered function needs an unsupported source effect", unmodeled);
	const uint64_t entry = input_.state.registers[4].value;
	const uint64_t base = entry - reentry_->synchronous_reentry_frame_bytes;
	const auto &stack = Read(block.input.registers[4]).bits;
	Require(stack.bits == 64 && stack.defined_mask == UINT64_MAX && stack.value >= base && stack.value <= entry,
		"The reentered function moved outside its proved fixed Win64 frame", unmodeled);
	const bool original_call = effect.origin.instruction_rva == reentry_->call_rva;
	if (original_call && bytes == 8 && stack.value == base) {
		if (load && request.address == CheckedAddress(input_.image_base, reentry_->iat_rva, "Reentry IAT address overflows"))
			return;
		if (!load) {
			SourceRuntimeBits ignored;
			Require(base >= 8 && environment_.InspectCallStack(base - 8, 64, ignored),
				"The synchronous source return slot exceeds the replay stack backing", SourceExecutionStatus::StepLimit);
		}
		if (!load && request.address == base - 8)
			return;
	}
	if (load && bytes == 8 && request.address == entry && stack.value == entry &&
		std::any_of(block.outgoing.begin(), block.outgoing.end(), [&](SourceEdgeId id) {
			const auto &edge = region_.edges.at(id.index);
			return edge.to.exit.valid() && region_.exits.at(edge.to.exit.index).kind == SourceExitKind::Return;
		}))
		return;
	const auto within = [&](uint64_t first, uint64_t end) {
		return request.address >= first && request.address < end && static_cast<uint64_t>(bytes) <= end - request.address;
	};
	Require(within(stack.value, entry) || within(entry + 8, entry + 40),
		"A reentered source access lies outside its active locals or Win64 home space", unmodeled);
}

SourceEdgeId Execution::Perform(const SourceEffect &effect, const SourceBlock &block)
{
	Require(budget_.effects_left != 0, "Source effect limit was reached", SourceExecutionStatus::StepLimit);
	--budget_.effects_left;
	Require(effect.point.block == block.id, "Scheduled effect belongs to a different source block");
	result_.origin = effect.origin;
	if (effect.kind == SourceEffectKind::UnboundCall)
		return PerformReviewedCall(effect);
	SourceEffectRequest request;
	request.effect = &effect;
	request.input_token = Read(effect.input_token).token;
	Require(request.input_token == effect_token_, "An effect consumed a stale or unrelated ordering token");
	if (effect.address.valid()) {
		const auto &address = Read(effect.address).bits;
		Require(address.bits == 64, "Effect uses a non-address bit width");
		Require(address.defined_mask == WidthMask(address.bits), "An effect observes undefined address bits",
			SourceExecutionStatus::UndefinedObservation);
		request.has_address = true;
		request.address = address.value;
	}
	request.permits_normal = false;
	const SourceEffectOutcome *normal = nullptr;
	const SourceEffectOutcome *fault = nullptr;
	for (const auto &branch : effect.outcomes) {
		if (branch.condition.valid() && !Predicate(branch.condition, "An effect observes an undefined outcome predicate"))
			continue;
		if (branch.kind == SourceOutcome::Normal) {
			Require(!normal, "An effect has overlapping normal outcomes");
			normal = &branch;
			request.permits_normal = true;
		}
		if (branch.kind == SourceOutcome::Fault) {
			Require(!fault && effect.contract.may_fault, "An effect has an invalid fault outcome");
			fault = &branch;
			request.permits_fault = true;
		}
	}
	Require(normal || fault, "Effect has no admissible normal or fault outcome");
	for (const auto id : effect.arguments) {
		const auto &argument = Read(id).bits;
		Require(argument.bits != 0, "An effect argument is not a bit-vector");
		request.arguments.push_back(argument);
	}
	if (reentry_)
		CheckReentryAccess(request, block);
	auto reply = environment_.Perform(request);
	CheckMemoryFault(request, reply);
	if (reply.outcome == SourceOutcome::Unbound)
		throw ExecutionError(SourceExecutionStatus::Unmodeled, "The environment has no response for a source effect");
	const auto *outcome = reply.outcome == SourceOutcome::Normal ? normal : fault;
	Require(outcome != nullptr, "The effect reply is outside the permitted outcomes", SourceExecutionStatus::InvalidEnvironment);
	std::vector<SourceRuntimeBits> outputs;
	size_t supplied = 0;
	for (const auto id : outcome->results) {
		const auto &node = region_.values.at(id.index);
		if (node.operation == SourceOp::EffectResult) {
			Require(supplied < reply.results.size(), "An effect reply left a source result unbound", SourceExecutionStatus::InvalidEnvironment);
			StoreBits(id, reply.results[supplied++], SourceExecutionStatus::InvalidEnvironment);
		} else {
			Require(effect.kind == SourceEffectKind::IntegerDivide && reply.outcome == SourceOutcome::Normal,
				"An effect outcome refers to a result outside its effect");
			Compute(id, block);
		}
		outputs.push_back(Read(id).bits);
	}
	Require(reply.results.size() == supplied, "An effect reply supplied extra source results", SourceExecutionStatus::InvalidEnvironment);
	Require(effect_token_ < std::numeric_limits<uint64_t>::max(), "Source effect token range was exhausted", SourceExecutionStatus::StepLimit);
	StoreToken(outcome->token, ++effect_token_);
	SourceTraceEffect trace;
	trace.origin = effect.origin;
	trace.id = effect.id;
	trace.kind = effect.kind;
	trace.contract = effect.contract;
	trace.outcome = reply.outcome;
	trace.input_token = request.input_token;
	trace.output_token = effect_token_;
	trace.has_address = request.has_address;
	trace.address = request.address;
	trace.arguments = std::move(request.arguments);
	trace.results = std::move(outputs);
	trace.memory_fault = reply.memory_fault;
	const auto cleanup = region_.local_cleanups.find(effect.origin.instruction_rva);
	if (cleanup != region_.local_cleanups.end()) {
		trace.cleanup_scope_rva = cleanup->second.scope_rva;
		trace.exceptional_cleanup = cleanup->second.exceptional;
	}
	result_.effects.push_back(std::move(trace));
	const auto &selected = region_.edges.at(outcome->edge.index);
	Require(selected.effect == effect.id && selected.from.block == block.id,
		"An effect outcome is connected to another source effect");
	return outcome->edge;
}

void Execution::UnwindPrivateFrames(const SourceCatchTransfer &transfer, const SourceBlock &fault, SourceCaughtFault &caught)
{
	const auto &witness = transfer.witness;
	Require(frames_.size() > 1 && frames_.front().rva == witness.function_rva && frames_.back().rva == witness.callee_rva,
		"The original private CALL chain is absent at its source fault", SourceExecutionStatus::Unmodeled);
	Require(MatchesFixedStack(frames_.back().stack, Read(fault.input.registers[4]).bits, witness.callee_stack_bytes),
		"The faulting callee stack pointer does not match its original fixed unwind frame", SourceExecutionStatus::Unmodeled);

	const auto preserve_port = [&](const SourceRuntimeBits &saved, SourceValueId actual) {
		const auto &observed = Read(actual).bits;
		Require(saved.bits == observed.bits && saved.defined_mask == observed.defined_mask && !((saved.value ^ observed.value) & saved.defined_mask),
			"Private Win64 unwind could not preserve an original nonvolatile machine port", SourceExecutionStatus::Unmodeled);
	};
	SourceRuntimeBits restored_stack;
	for (size_t i = frames_.size() - 1; i > 0; --i) {
		const auto &callee = frames_[i];
		const auto &parent = frames_[i - 1];
		Require(callee.caller.valid() && callee.unwind_caller, "The private unwind frame has no original CALL activation", SourceExecutionStatus::Unmodeled);
		const auto &caller = *callee.unwind_caller;
		const uint32_t call_site = region_.blocks.at(callee.caller.index).origin.instruction_rva;
		const auto call = region_.private_unwind_calls.find(call_site);
		Require(call != region_.private_unwind_calls.end() && call->second.caller_rva == parent.rva && call->second.callee_rva == callee.rva,
			"The active private CALL chain contains an unwitnessed frame transition", SourceExecutionStatus::Unmodeled);
		const auto &original = call->second;
		const auto expected_return = CheckedAddress(input_.image_base, original.continuation_rva, "The original private continuation overflows");
		Require(callee.destination == expected_return, "The active private CALL does not identify the original continuation",
			SourceExecutionStatus::Unmodeled);
		const auto &before_call = caller.registers[4];
		Require(MatchesFixedStack(before_call, callee.stack, 8) && MatchesFixedStack(parent.stack, before_call, original.caller_frame_bytes),
			"Private Win64 unwind could not restore the original caller stack pointer", SourceExecutionStatus::Unmodeled);
		SourceRuntimeBits saved_return;
		// Unwind evidence is outside the original instruction effect stream.
		if (!environment_.InspectCallStack(callee.stack.value, 64, saved_return) || saved_return.bits != 64 ||
			saved_return.defined_mask != WidthMask(64) || saved_return.value != expected_return)
			throw ExecutionError(SourceExecutionStatus::Unmodeled,
				"The private return slot is unreadable, undefined, or no longer matches the original CALL continuation at " +
				project_xml::FormatRva(call_site));
		for (size_t reg = 0; reg < caller.registers.size(); ++reg) {
			if (IsWin64SourceNonvolatileGpr(reg))
				preserve_port(caller.registers[reg], transfer.state.registers[reg]);
		}
		if (region_.tracks_xmm) {
			for (size_t reg = 6; reg < caller.xmm.size(); ++reg) {
				preserve_port(caller.xmm[reg].low, transfer.state.xmm[reg].low);
				preserve_port(caller.xmm[reg].high, transfer.state.xmm[reg].high);
			}
		}
		restored_stack = before_call;
		caught.private_frames.push_back({call_site, original.continuation_rva, callee.rva});
	}
	Require(MatchesFixedStack(frames_.front().stack, restored_stack, witness.frame_bytes),
		"The restored Win64 stack does not match the original C handler's fixed frame", SourceExecutionStatus::Unmodeled);
	const auto stack = transfer.state.registers[4];
	const auto &definition = region_.values.at(stack.index);
	Require(definition.operation == SourceOp::RestoredStackPointer && definition.point.block == fault.id,
		"Private unwind requires the restored stack definition of its original fault block");
	StoreBits(stack, restored_stack, SourceExecutionStatus::InvalidIR);
	caught.private_call_rva = caught.private_frames.back().call_rva;
	caught.private_continuation_rva = caught.private_frames.back().continuation_rva;
	frames_.erase(std::next(frames_.begin()), frames_.end());
}

void Execution::EnterLocalCatch(const SourceEffect &effect, const SourceEdge &edge)
{
	const auto &transfer = region_.local_catches.at(edge.id);
	const auto &witness = transfer.witness;
	const auto &trace = result_.effects.back();
	const auto &callback = trace.callback;
	const bool callback_fault = effect.kind == SourceEffectKind::UnboundCall && effect.contract.fault == SourceFaultKind::External &&
		callback.fault_unwound && callback.body && callback.wrapper;
	Require(effect.contract.fault == SourceFaultKind::Memory || effect.contract.fault == SourceFaultKind::DivideError || callback_fault,
		"Local C exception replay requires a modeled synchronous fault");
	const auto &block = region_.blocks.at(effect.point.block.index);
	result_.state = ReadState(block.input);
	if (callback_fault)
		result_.origin = callback.body->origin;
	result_.fault = callback_fault ? callback.body->fault : effect.contract.fault;
	result_.memory_fault = callback_fault ? callback.body->memory_fault : trace.memory_fault;
	const auto &target = region_.blocks.at(edge.to.block.index);
	const uint32_t target_rva = witness.first_cleanup_rva ? witness.first_cleanup_rva : witness.handler_rva;
	Require(target_rva == target.origin.instruction_rva && !target.origin.substep && !pending_local_catch_.handler_rva &&
		Read(transfer.state.token).token == effect_token_,
		"Local C exception transfer disagrees with the original handler, stack pointer or effect token");
	SourceCaughtFault caught;
	caught.origin = result_.origin;
	caught.handler_rva = witness.handler_rva;
	caught.scope_rva = witness.scope_rva;
	caught.fault = result_.fault;
	caught.memory_fault = result_.memory_fault;
	if (callback_fault) {
		caught.callback_call_rva = effect.origin.instruction_rva;
		caught.fault_image_sha256 = callback.fault_image_sha256;
		caught.fault_image_base = callback.fault_image_base;
	}
	if (witness.callee_rva) {
		UnwindPrivateFrames(transfer, block, caught);
	} else {
		const auto &current_stack = Read(transfer.state.registers[4]).bits;
		Require(frames_.size() == 1 && frames_.back().rva == witness.function_rva &&
			transfer.state.registers[4] == block.input.registers[4] &&
			MatchesFixedStack(frames_.front().stack, current_stack, witness.frame_bytes),
			"Local C exception replay has no witnessed unwind of the active fixed frame", SourceExecutionStatus::Unmodeled);
	}
	if (witness.first_cleanup_rva) {
		const auto &abnormal = Read(transfer.state.registers[1]).bits;
		Require(transfer.state.registers[2] == transfer.state.registers[4],
			"A C cleanup lacks its original establisher frame binding");
		Require(abnormal.bits == 64 && abnormal.defined_mask == 0xff && (abnormal.value & 0xff) == 1,
			"A C cleanup lacks its Win64 abnormal-termination BOOLEAN");
		pending_local_catch_ = caught;
	} else {
		result_.caught_faults.push_back(caught);
	}
	result_.fault = SourceFaultKind::None;
	result_.memory_fault = {};
}

SourceEdgeId Execution::Step(const SourceBlock &block, SourceEdgeId incoming)
{
	result_.origin = block.origin;
	const auto cleanup = region_.local_cleanups.find(block.origin.instruction_rva);
	if (cleanup != region_.local_cleanups.end() && cleanup->second.exceptional)
		Require(pending_local_catch_.handler_rva != 0, "An exceptional C cleanup lacks an active local dispatch");
	++visits_.at(block.id.index);
	InstallPhi(block, incoming);
	Require(Read(block.input.token).token == effect_token_, "Block input did not preserve the preceding effect token");

	uint32_t last_observed = uint32_t(-1);
	const auto inspect = [&](uint32_t position) {
		if (!input_.observe_stage || position == last_observed)
			return;
		last_observed = position;
		const SourceStageQuery query = [&](SourceValueId id) -> SourceRuntimeBits {
			return id.index < values_.size() ? values_[id.index].bits : SourceRuntimeBits();
		};
		input_.observe_stage({block.id, position}, incoming, query);
	};
	inspect(0);
	size_t value_index = 0, effect_index = 0;
	while (value_index < block.values.size() || effect_index < block.effects.size()) {
		const auto *value = value_index < block.values.size() ?
			&region_.values.at(block.values[value_index].index) : nullptr;
		const auto *effect = effect_index < block.effects.size() ?
			&region_.effects.at(block.effects[effect_index].index) : nullptr;
		if (value && (!effect || value->point.position < effect->point.position)) {
			inspect(value->point.position);
			Compute(block.values[value_index++], block);
		} else {
			inspect(effect->point.position);
			const auto selected = Perform(*effect, block);
			++effect_index;
			if (external_fault_ || pending_call_.execution)
				return {};
			const auto &edge = region_.edges.at(selected.index);
			if (edge.role == SourceEdgeRole::Unbound && effect->kind == SourceEffectKind::UnboundCall)
				return selected;
			if (edge.role == SourceEdgeRole::LocalCatch) {
				EnterLocalCatch(*effect, edge);
				return selected;
			}
			if (edge.role == SourceEdgeRole::Fault) {
				result_.fault = effect->contract.fault;
				result_.memory_fault = result_.effects.back().memory_fault;
				Require(!pending_local_catch_.handler_rva, "A second fault during exceptional C cleanup has no admitted continuation",
					SourceExecutionStatus::Unmodeled);
				return selected;
			}
			Require(edge.role == SourceEdgeRole::EffectNormal && edge.to.block == block.id &&
				edge.to.position == effect->point.position + 1, "Normal effect target is not the following source point");
			result_.edges.push_back(selected);
		}
	}

	SourceEdgeId selected;
	for (const auto id : block.outgoing) {
		const auto &edge = region_.edges.at(id.index);
		Require(edge.from.block == block.id, "Outgoing source edge belongs to a different block");
		if (edge.role == SourceEdgeRole::EffectNormal || edge.role == SourceEdgeRole::Fault || edge.role == SourceEdgeRole::LocalCatch)
			continue;
		if (edge.guard.valid() && !Predicate(edge.guard, "A control transfer observes an undefined predicate"))
			continue;
		Require(!selected.valid(), "Source control alternatives overlap");
		selected = id;
	}
	Require(selected.valid(), "Source control alternatives omit a reachable execution");
	inspect(region_.edges[selected.index].from.position);
	return selected;
}

void Execution::Finish(const SourceExit &exit)
{
	result_.origin = exit.origin;
	result_.state = ReadState(exit.state);
	if (exit.destination.valid())
		result_.destination = Read(exit.destination).bits;
	switch (exit.kind) {
	case SourceExitKind::Return:
		Require(frames_.size() == 1, "An active private frame cannot return directly to the host", SourceExecutionStatus::Unmodeled);
		Require(result_.destination.bits == 64 && result_.destination.defined_mask == WidthMask(64),
			"Return observes an undefined destination", SourceExecutionStatus::UndefinedObservation);
		result_.status = SourceExecutionStatus::Returned;
		break;
	case SourceExitKind::Fault:
		result_.status = SourceExecutionStatus::Fault;
		break;
	default:
		result_.status = SourceExecutionStatus::Unmodeled;
		result_.detail = "Source exit has no admitted runtime continuation";
		break;
	}
}

void Execution::Advance()
{
	try {
		if (completed_call_) {
			const auto &effect = region_.effects.at(pending_effect_.index);
			next_ = PerformReviewedCall(effect);
			if (external_fault_)
				return;
			const auto &edge = region_.edges.at(next_.index);
			if (edge.role == SourceEdgeRole::LocalCatch)
				EnterLocalCatch(effect, edge);
			else
				Require(edge.role == SourceEdgeRole::Unbound, "A suspended call must resume its original call continuation");
		} else {
			const auto entry = std::find_if(region_.entries.begin(), region_.entries.end(),
				[this](const SourceEntry &candidate) { return candidate.rva == input_.entry_rva; });
			Require(entry != region_.entries.end(), "Requested RVA is not a source entry", SourceExecutionStatus::InvalidEnvironment);
			Require(region_.edges.at(entry->edge.index).role == SourceEdgeRole::Entry, "Source entry does not name an entry edge");
			if (input_.verified_calls) {
				const auto found = std::find_if(input_.verified_calls->begin(), input_.verified_calls->end(), [&](const auto &contract) {
					return contract.synchronous_reentry_frame_bytes && contract.source_region == region_.region_id && contract.callback_rva == entry->rva;
				});
				if (found != input_.verified_calls->end()) {
					reentry_ = &*found;
					const auto &stack = input_.state.registers[4];
					Require(stack.bits == 64 && stack.defined_mask == UINT64_MAX,
						"The reentered source stack is undefined", SourceExecutionStatus::UndefinedObservation);
					CheckReentryStack(environment_, stack.value, reentry_->synchronous_reentry_frame_bytes);
				}
			}
			InstallEntry(*entry);
			frames_.emplace_back(entry->rva, input_.state.registers[4]);
			next_ = entry->edge;
		}
		for (;;) {
			const auto &edge = region_.edges.at(next_.index);
			Require(edge.id == next_ && edge.to.block.valid() != edge.to.exit.valid(), "Source edge must identify exactly one destination");
			result_.edges.push_back(next_);
			ObserveTransition(edge);
			if (edge.to.exit.valid()) {
				Finish(region_.exits.at(edge.to.exit.index));
				break;
			}
			Require(budget_.steps_left != 0, "Source block visit limit was reached", SourceExecutionStatus::StepLimit);
			--budget_.steps_left;
			next_ = Step(region_.blocks.at(edge.to.block.index), next_);
			if (external_fault_ || pending_call_.execution)
				break;
		}
	} catch (const ExecutionError &failure) {
		result_.status = failure.status;
		result_.detail = failure.what();
	} catch (const std::out_of_range &) {
		result_.status = SourceExecutionStatus::InvalidIR;
		result_.detail = "A source IR ID is out of range";
	}
}

} // namespace

SourceExecutionResult ExecuteSourceRegion(const SourceRegionIR &region, const SourceExecutionInput &input,
	SourceEnvironment &environment)
{
	ExecutionBudget budget{input.max_steps, input.max_effects};
	Execution root(region, input, environment, budget);
	std::vector<Execution *> active{&root};
	while (true) {
		auto &current = *active.back();
		current.Advance();
		if (auto *child = current.Child()) {
			active.push_back(child);
			continue;
		}
		active.pop_back();
		if (active.empty())
			return current.TakeResult();
		active.back()->Receive(current.TakeResult());
	}
}

SourceDivisionFault ClassifySourceDivideFault(const SourceExecutionResult &result)
{
	if (result.status != SourceExecutionStatus::Fault || result.fault != SourceFaultKind::DivideError || result.effects.empty())
		return SourceDivisionFault::None;
	const auto &effect = result.effects.back();
	if (effect.kind != SourceEffectKind::IntegerDivide || effect.outcome != SourceOutcome::Fault ||
		effect.origin.instruction_rva != result.origin.instruction_rva || effect.arguments.size() != 3)
		return SourceDivisionFault::None;
	const auto &divisor = effect.arguments.back();
	if (!divisor.bits || divisor.bits > 64 || divisor.bits != effect.contract.width ||
		divisor.defined_mask != WidthMask(divisor.bits))
		return SourceDivisionFault::None;
	// The checked divide predicate already established the arithmetic fault.
	return divisor.value ? SourceDivisionFault::QuotientOverflow : SourceDivisionFault::ZeroDivisor;
}

} // namespace regionvm
