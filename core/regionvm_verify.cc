#include "precompiled.h"
#include "regionvm_verify.h"
#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <iterator>
#include <set>
#include <stdexcept>
#include <utility>

namespace regionvm {
namespace {

class InvalidSource : public std::runtime_error {
public:
	InvalidSource(const char *reason, const std::string &detail) : std::runtime_error(detail), reason(reason) {}
	const char *reason;
};

void Require(bool valid, const char *reason, const char *detail)
{
	if (!valid)
		throw InvalidSource(reason, detail);
}

bool ScalarWidth(uint16_t width)
{
	return width == 8 || width == 16 || width == 32 || width == 64;
}

SourceEdgeRole CleanupControlRole(SourceEdgeKind kind)
{
	if (kind == SourceEdgeKind::BranchTaken)
		return SourceEdgeRole::Taken;
	if (kind == SourceEdgeKind::BranchNotTaken)
		return SourceEdgeRole::NotTaken;
	return SourceEdgeRole::Direct;
}

struct MachinePort {
	enum Kind { Register, Flag, RflagsRest, Token, XmmLow, XmmHigh };
	Kind kind;
	size_t index = 0;

	bool Nonvolatile() const
	{
		return (kind == Register && IsWin64SourceNonvolatileGpr(index)) || ((kind == XmmLow || kind == XmmHigh) && index >= 6);
	}

	SourceValueId Value(const SourceState &state) const
	{
		switch (kind) {
		case Register: return state.registers[index];
		case Flag: return state.flags[index];
		case RflagsRest: return state.rflags_rest;
		case Token: return state.token;
		case XmmLow: return state.xmm[index].low;
		case XmmHigh: return state.xmm[index].high;
		}
		return {};
	}

	std::string Name() const
	{
		static const char *const registers[] = {"RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
			"R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"};
		static const char *const flags[] = {"CF", "PF", "AF", "ZF", "SF", "OF", "DF"};
		switch (kind) {
		case Register: return registers[index];
		case Flag: return flags[index];
		case RflagsRest: return "RFLAGS remainder";
		case Token: return "effect token";
		case XmmLow: return "XMM" + std::to_string(index) + " low";
		case XmmHigh: return "XMM" + std::to_string(index) + " high";
		}
		return {};
	}
};

template <typename Action>
void ForMachinePort(const SourceState &state, bool tracks_xmm, Action action)
{
	for (size_t index = 0; index < state.registers.size(); ++index)
		action(MachinePort{MachinePort::Register, index});
	for (size_t index = 0; index < state.flags.size(); ++index)
		action(MachinePort{MachinePort::Flag, index});
	action(MachinePort{MachinePort::RflagsRest});
	action(MachinePort{MachinePort::Token});
	if (tracks_xmm) {
		for (size_t index = 0; index < state.xmm.size(); ++index) {
			action(MachinePort{MachinePort::XmmLow, index});
			action(MachinePort{MachinePort::XmmHigh, index});
		}
	}
}

struct Verification {
	const SourceRegionIR &ir;
	const RegionOwnershipPlan &ownership;
	const SourceAnalysis &source;
	SourceVerification result;
	std::map<SourceBlockId, std::set<SourceEdgeId>> predecessors;
	std::map<SourceEdgeId, const SourceState *> entry_states;
	std::map<uint32_t, std::set<uint32_t>> call_returns;
	std::set<uint32_t> catch_targets;
	std::map<uint32_t, std::vector<const RegionControlEdge *>> cleanup_control;
	std::set<SourceValueId> restored_stacks;
	bool unbound = false;

	Verification(const SourceRegionIR &ir, const RegionOwnershipPlan &ownership, const SourceAnalysis &source)
		: ir(ir), ownership(ownership), source(source) {}
	void Check();
	void CheckEdge(const SourceEdge &edge);
	void CheckEntries();
	void CheckBlock(const SourceBlock &block);
	void CheckScalarMoveMemory(const SourceBlock &block, const SourceInstruction &original) const;
	void CheckPhiBindings(const SourceBlock &block, const std::set<SourceEdgeId> &edges) const;
	const SourceState &IncomingState(const SourceEdge &edge) const;
	void CheckValue(const SourceValue &value, SourceValueId id) const;
	void CheckEffect(const SourceEffect &effect, const SourceBlock &block, SourceValueId &token);
	void CheckEffectContract(const SourceEffect &effect, const SourceBlock &block) const;
	void CheckLocalCatch(const SourceEffect &effect, const SourceEffectOutcome &outcome,
		const SourceBlock &block, const LocalSourceCatch &witness) const;
	void CheckLocalCleanup(const SourceBlock &block) const;
	void CheckIntegerDivide(const SourceEffect &effect) const;
	bool IsMemoryShiftLoad(const SourceEffect &effect, const SourceBlock &block) const;
	void CheckState(const SourceState &state, bool unwind = false) const;
	void CheckDominates(SourceValueId id, SourcePoint use, SourceValueKind kind, uint16_t width = 0) const;
	void CheckReturnEdge(const SourceEdge &edge) const;
	void CheckReachability() const;
	void CheckBlockCoverage();
	void CheckEffectCoverage();
};

void Verification::CheckDominates(SourceValueId id, SourcePoint use, SourceValueKind kind, uint16_t width) const
{
	const auto &value = ir.values.at(id.index);
	Require(value.operation != SourceOp::RestoredStackPointer, "source-unwind-value", "A restored stack pointer is defined only on its source fault edge");
	Require(value.kind == kind && (!width || value.bits == width), "source-value-width", "An operand has the wrong source type or width");
	Require(value.point.block == use.block &&
		(value.point.position < use.position || value.operation == SourceOp::Phi),
		"source-value-dominance", "An SSA operand does not dominate its source use");
}

void Verification::CheckState(const SourceState &state, bool unwind) const
{
	const auto same = [&](SourceValueId id, uint16_t bits) {
		const auto &value = ir.values.at(id.index);
		Require(unwind || value.operation != SourceOp::RestoredStackPointer, "source-unwind-value", "An ordinary machine state uses a fault-only stack pointer");
		Require(value.bits == bits && value.kind == (bits ? SourceValueKind::Bits : SourceValueKind::EffectToken),
			"source-state-width", "A machine register, flag or effect token has an invalid port width");
	};
	for (const auto reg : state.registers)
		same(reg, 64);
	for (const auto flag : state.flags)
		same(flag, 1);
	same(state.rflags_rest, 64);
	same(state.token, 0);
	for (const auto &reg : state.xmm) {
		Require(reg.low.valid() == ir.tracks_xmm && reg.high.valid() == ir.tracks_xmm,
			"source-xmm-state", "XMM state ports do not match the source region");
		if (ir.tracks_xmm) {
			same(reg.low, 64);
			same(reg.high, 64);
		}
	}
}

void Verification::CheckValue(const SourceValue &value, SourceValueId id) const
{
	Require(value.kind == SourceValueKind::Bits ? value.bits >= 1 && value.bits <= 64 : !value.bits,
		"source-value-width", "The source value type has an invalid width");
	for (const auto operand : value.operands) {
		Require(operand != id, "source-value-cycle", "A pure source value directly depends on itself");
		CheckDominates(operand, value.point, SourceValueKind::Bits);
	}
	const auto width = [&](size_t i) { return i < value.operands.size() ? ir.values.at(value.operands[i].index).bits : 0; };
	const auto count = value.operands.size();
	const auto same_width = [&](size_t i) { return width(i) == value.bits; };
	bool typed = false;
	switch (value.operation) {
	case SourceOp::EntryValue: case SourceOp::Phi: case SourceOp::EffectResult: case SourceOp::EffectToken:
	case SourceOp::Constant: case SourceOp::Undefined:
		typed = !count;
		break;
	case SourceOp::RestoredStackPointer:
		typed = !count && value.bits == 64 && restored_stacks.count(id) != 0;
		break;
	case SourceOp::ImageAddress:
		typed = !count && value.bits == 64;
		break;
	case SourceOp::Slice:
		typed = count == 1 && value.immediate <= width(0) && value.bits <= width(0) - value.immediate;
		break;
	case SourceOp::Insert:
		typed = count == 2 && same_width(0) && value.immediate <= value.bits && width(1) <= value.bits - value.immediate;
		break;
	case SourceOp::ZeroExtend: case SourceOp::SignExtend:
		typed = count == 1 && width(0) <= value.bits;
		break;
	case SourceOp::Not:
		typed = count == 1 && same_width(0);
		break;
	case SourceOp::Add: case SourceOp::Subtract:
		typed = (count == 2 || (count == 3 && width(2) == 1)) && same_width(0) && same_width(1);
		break;
	case SourceOp::And: case SourceOp::Or: case SourceOp::Xor:
	case SourceOp::MulLow: case SourceOp::MulHighSigned: case SourceOp::MulHighUnsigned:
		typed = count == 2 && same_width(0) && same_width(1);
		break;
	case SourceOp::SignedMultiplyOverflow: case SourceOp::Equal:
		typed = count == 2 && value.bits == 1 && width(0) == width(1);
		break;
	case SourceOp::ShiftLeft: case SourceOp::ShiftRight: case SourceOp::ShiftArithmetic:
		typed = count == 2 && same_width(0) && width(1) >= (value.bits == 64 ? 6 : 5);
		break;
	case SourceOp::RotateLeft: case SourceOp::RotateRight:
		typed = count == 2 && same_width(0) && ScalarWidth(value.bits) && width(1) >= (value.bits == 64 ? 6 : 5);
		break;
	case SourceOp::RotateFlag:
		typed = count == 3 && value.bits == 1 && ScalarWidth(width(0)) && width(2) == 1 &&
			width(1) >= (width(0) == 64 ? 6 : 5) &&
			((value.immediate >> 8) == static_cast<uint64_t>(SourceOp::RotateLeft) ||
			 (value.immediate >> 8) == static_cast<uint64_t>(SourceOp::RotateRight)) &&
			((value.immediate & 255) == static_cast<uint64_t>(SourceFlag::Carry) ||
			 (value.immediate & 255) == static_cast<uint64_t>(SourceFlag::Overflow));
		break;
	case SourceOp::Select:
		typed = count == 3 && width(0) == 1 && same_width(1) && same_width(2);
		break;
	case SourceOp::ArithmeticFlag:
		typed = count == 4 && value.bits == 1 && width(0) == width(1) && width(0) == width(2) && width(3) == 1 &&
			(value.immediate >> 8) <= static_cast<uint64_t>(SourceArithmetic::Logic) &&
			(value.immediate & 255) < static_cast<uint64_t>(SourceFlag::Direction);
		if (typed && (value.immediate >> 8) != static_cast<uint64_t>(SourceArithmetic::Logic)) {
			const auto formula = static_cast<SourceArithmetic>(value.immediate >> 8);
			const auto expected = formula == SourceArithmetic::Add ? SourceOp::Add : SourceOp::Subtract;
			const auto &output = ir.values.at(value.operands[2].index);
			const auto &inputs = output.operands;
			Require(output.operation == expected && (inputs.size() == 2 || inputs.size() == 3) &&
				inputs[0] == value.operands[0] && inputs[1] == value.operands[1],
				"source-arithmetic-flag", "An arithmetic flag must use the result of its own operation and operands");
			const auto &carry = ir.values.at(value.operands[3].index);
			// A two-operand arithmetic result has an implicit zero carry.
			Require(inputs.size() == 3 ? inputs[2] == value.operands[3] :
				carry.operation == SourceOp::Constant && (carry.immediate & 1) == 0,
				"source-arithmetic-flag", "An arithmetic flag must use the same carry input as its result");
		}
		break;
	case SourceOp::ShiftFlag:
		typed = count == 4 && value.bits == 1 && width(0) == width(2) && width(1) >= (width(0) == 64 ? 6 : 5) &&
			width(3) == 1 && (value.immediate >> 8) >= static_cast<uint64_t>(SourceOp::ShiftLeft) &&
			(value.immediate >> 8) <= static_cast<uint64_t>(SourceOp::ShiftArithmetic) &&
			(value.immediate & 255) < static_cast<uint64_t>(SourceFlag::Direction);
		break;
	case SourceOp::DivideValid: case SourceOp::DivideQuotient: case SourceOp::DivideRemainder:
		typed = count == 3 && width(0) == width(1) && width(0) == width(2) &&
			ScalarWidth(width(0)) && value.immediate <= static_cast<uint64_t>(SourceDivision::Signed) &&
			value.bits == (value.operation == SourceOp::DivideValid ? 1 : width(0));
		break;
	}
	Require(typed, "source-value-operator", "Source operation and operand widths do not agree");
}

void Verification::CheckReturnEdge(const SourceEdge &edge) const
{
	Require(edge.to.block.valid() && edge.guard.valid(), "source-private-return", "A private return has no guarded continuation");
	const auto &predicate = ir.values.at(edge.guard.index);
	Require(predicate.operation == SourceOp::Equal && predicate.operands.size() == 2, "source-private-return",
		"A private return guard must compare the saved return address");
	const auto &continuation = ir.blocks.at(edge.to.block.index);
	const auto is_destination = [&](SourceValueId operand) {
		const auto &value = ir.values.at(operand.index);
		return value.operation == SourceOp::ImageAddress && value.immediate == continuation.origin.instruction_rva;
	};
	Require(std::any_of(predicate.operands.begin(), predicate.operands.end(), is_destination),
		"source-private-return", "A return guard disagrees with the attached continuation");
	const auto &origin = ir.blocks.at(edge.from.block.index).origin;
	const auto &block = ir.blocks.at(edge.from.block.index);
	const auto saved_return = [&](SourceEffectId id) {
		const auto &effect = ir.effects.at(id.index);
		if (effect.kind != SourceEffectKind::Load || effect.address != block.input.registers[4] || effect.contract.width != 64)
			return false;
		for (const auto &outcome : effect.outcomes) {
			if (outcome.kind == SourceOutcome::Normal && outcome.results.size() == 1 &&
				std::find(predicate.operands.begin(), predicate.operands.end(), outcome.results.front()) != predicate.operands.end())
				return true;
		}
		return false;
	};
	Require(std::any_of(block.effects.begin(), block.effects.end(), saved_return),
		"source-private-return", "A return guard does not use the qword loaded from the original source stack pointer");
	const bool witnessed = std::any_of(origin.member_rvas.begin(), origin.member_rvas.end(), [&](uint32_t member) {
		const auto found = call_returns.find(member);
		return found != call_returns.end() && found->second.count(continuation.origin.instruction_rva);
	});
	Require(witnessed, "source-private-return", "The private return was not paired with an original caller continuation");
}

void Verification::CheckEdge(const SourceEdge &edge)
{
	const bool local_dispatch = edge.role == SourceEdgeRole::LocalCatch || edge.role == SourceEdgeRole::CleanupContinuation;
	Require(edge.to.block.valid() != edge.to.exit.valid(), "source-edge-target", "A source edge must have exactly one destination");
	if (edge.role == SourceEdgeRole::Entry) {
		Require(!edge.from.block.valid() && edge.to.block.valid() && !edge.to.position && !edge.effect.valid() && !edge.guard.valid(),
			"source-entry-edge", "A source entry was attached to a non-entry transfer");
	} else {
		const auto &from = ir.blocks.at(edge.from.block.index);
		result.rva = from.origin.instruction_rva;
		Require(std::count(from.outgoing.begin(), from.outgoing.end(), edge.id) == 1, "source-edge-origin",
			"A source edge is missing or duplicated at its original block");
		if (edge.guard.valid())
			CheckDominates(edge.guard, edge.from, SourceValueKind::Bits, 1);
	}
	if (edge.to.block.valid()) {
		const auto &target = ir.blocks.at(edge.to.block.index);
		const auto cleanup = ownership.local_cleanups.find(target.origin.instruction_rva);
		if (!edge.to.position) {
			const bool in_cleanup = cleanup != ownership.local_cleanups.end() && cleanup->second.exceptional;
			const bool enters_catch = catch_targets.count(target.origin.instruction_rva) != 0;
			if (in_cleanup && edge.role != SourceEdgeRole::LocalCatch) {
				const auto &from = ir.blocks.at(edge.from.block.index);
				const auto proved = cleanup_control.find(from.origin.instruction_rva);
				const auto matches = [&](const RegionControlEdge *witness) {
					const auto &source = witness->source;
					return source.target_rva == target.origin.instruction_rva && edge.role == CleanupControlRole(source.kind);
				};
				Require(proved != cleanup_control.end() && std::any_of(proved->second.begin(), proved->second.end(), matches),
					"source-cleanup-control", "A C cleanup block requires the original funclet's control edge");
			} else {
				Require((enters_catch || in_cleanup) == local_dispatch, "source-catch-entry",
					"A local cleanup or catch requires its witnessed dispatch edge");
			}
		}
		if (edge.role == SourceEdgeRole::EffectNormal) {
			Require(edge.effect.valid() && edge.to.block == edge.from.block && edge.to.position == edge.from.position + 1,
				"source-effect-continuation", "Normal effect continuation is not its next source point");
		} else {
			Require(edge.role != SourceEdgeRole::Fault && edge.role != SourceEdgeRole::Exit,
				"source-edge-target", "A fault or exit edge must terminate the source execution");
			Require(edge.to.position == 0, "source-edge-target", "A non-effect edge enters an instruction substep");
			predecessors[edge.to.block].insert(edge.id);
		}
	} else {
		Require(!local_dispatch, "source-catch-entry", "A local dispatch must enter an original handler or cleanup block");
		const auto &exit = ir.exits.at(edge.to.exit.index);
		Require((edge.role == SourceEdgeRole::Fault) == (exit.kind == SourceExitKind::Fault), "source-fault-target",
			"A fault edge and source exit disagree about the observed outcome");
		CheckState(exit.state);
	}
	if (edge.role == SourceEdgeRole::PrivateReturn)
		CheckReturnEdge(edge);
	if (edge.role == SourceEdgeRole::LocalCatch) {
		const auto &effect = ir.effects.at(edge.effect.index);
		Require(ir.local_catches.count(edge.id) && std::any_of(effect.outcomes.begin(), effect.outcomes.end(),
			[&](const SourceEffectOutcome &outcome) { return outcome.kind == SourceOutcome::Fault && outcome.edge == edge.id; }),
			"source-catch-outcome", "A local catch must come from the fault outcome of its original effect");
	}
	if (edge.role == SourceEdgeRole::CleanupContinuation) {
		const auto &from = ir.blocks.at(edge.from.block.index);
		const auto cleanup = ownership.local_cleanups.find(from.origin.instruction_rva);
		Require(cleanup != ownership.local_cleanups.end() && cleanup->second.exceptional && cleanup->second.last && !edge.effect.valid() &&
			!edge.guard.valid() && !from.origin.substep &&
			ir.blocks.at(edge.to.block.index).origin.instruction_rva == cleanup->second.next_rva,
			"source-cleanup-continuation", "A local cleanup must resume at its next original write or the enclosing catch");
	}
	if (edge.role == SourceEdgeRole::Unbound)
		unbound = true;
	++result.checked_edges;
}

bool Verification::IsMemoryShiftLoad(const SourceEffect &effect, const SourceBlock &block) const
{
	if (effect.kind != SourceEffectKind::Load || !effect.contract.reads_memory || effect.contract.writes_memory ||
		effect.contract.order != SourceMemoryOrder::ProgramOrder || effect.point.position == UINT32_MAX)
		return false;
	const auto current = std::find(block.effects.begin(), block.effects.end(), effect.id);
	if (current == block.effects.end())
		return false;
	const auto next = std::next(current);
	if (next == block.effects.end() || next->index >= ir.effects.size())
		return false;
	const auto &store = ir.effects[next->index];
	if (store.kind != SourceEffectKind::Store || store.address != effect.address || store.contract.width != effect.contract.width ||
		!store.contract.writes_memory || store.contract.reads_memory || store.contract.order != SourceMemoryOrder::ProgramOrder ||
		store.point.block != block.id || store.point.position <= effect.point.position ||
		store.origin.instruction_rva != effect.origin.instruction_rva || store.arguments.size() != 1 ||
		store.arguments.front().index >= ir.values.size())
		return false;
	const auto &value = ir.values[store.arguments.front().index];
	const auto normal = std::find_if(effect.outcomes.begin(), effect.outcomes.end(), [](const SourceEffectOutcome &outcome) {
		return outcome.kind == SourceOutcome::Normal;
	});
	if (normal == effect.outcomes.end() || store.input_token != normal->token || normal->results.size() != 1 ||
		value.bits != effect.contract.width || value.operands.size() != 2 || value.operands.front() != normal->results.front())
		return false;
	switch (value.operation) {
	case SourceOp::RotateLeft: case SourceOp::RotateRight:
	case SourceOp::ShiftLeft: case SourceOp::ShiftRight: case SourceOp::ShiftArithmetic:
		return true;
	default:
		return false;
	}
}

void Verification::CheckIntegerDivide(const SourceEffect &effect) const
{
	const auto &contract = effect.contract;
	const auto normal = std::find_if(effect.outcomes.begin(), effect.outcomes.end(), [](const SourceEffectOutcome &outcome) {
		return outcome.kind == SourceOutcome::Normal;
	});
	const auto fault = std::find_if(effect.outcomes.begin(), effect.outcomes.end(), [](const SourceEffectOutcome &outcome) {
		return outcome.kind == SourceOutcome::Fault;
	});
	Require(normal != effect.outcomes.end() && fault != effect.outcomes.end() && normal->results.size() == 2 &&
		normal->condition.index < ir.values.size() && fault->condition.index < ir.values.size() &&
		normal->results[0].index < ir.values.size() && normal->results[1].index < ir.values.size(),
		"source-divide-contract", "An integer divide must have its guarded quotient, remainder and complementary fault");
	const auto &guard = ir.values.at(normal->condition.index);
	const auto &failure = ir.values.at(fault->condition.index);
	const auto &quotient = ir.values.at(normal->results[0].index);
	const auto &remainder = ir.values.at(normal->results[1].index);
	Require(guard.operation == SourceOp::DivideValid && guard.bits == 1 && guard.operands == effect.arguments &&
		failure.operation == SourceOp::Not && failure.bits == 1 && failure.operands.size() == 1 &&
		failure.operands.front() == normal->condition && quotient.operation == SourceOp::DivideQuotient &&
		remainder.operation == SourceOp::DivideRemainder && quotient.immediate == guard.immediate &&
		remainder.immediate == guard.immediate && quotient.bits == contract.width && remainder.bits == contract.width &&
		quotient.operands == effect.arguments && remainder.operands == effect.arguments,
		"source-divide-contract", "The divide guard, quotient and remainder must use the same operands and signedness");
}

void Verification::CheckEffectContract(const SourceEffect &effect, const SourceBlock &block) const
{
	const auto &contract = effect.contract;
	const bool load = effect.kind == SourceEffectKind::Load;
	const bool store = effect.kind == SourceEffectKind::Store;
	const bool fence = effect.kind == SourceEffectKind::Fence;
	const bool divide = effect.kind == SourceEffectKind::IntegerDivide;
	const bool call = effect.kind == SourceEffectKind::UnboundCall;
	const bool compare_exchange = effect.kind == SourceEffectKind::AtomicCompareExchange;
	const bool atomic = effect.kind == SourceEffectKind::AtomicExchange || compare_exchange ||
		SourceAtomicBinaryOp(effect.kind) != SourceOp::Undefined;
	const bool reads = load || atomic;
	const bool writes = store || atomic;
	const bool memory = reads || writes;
	Require(memory || fence || divide || call, "source-effect-contract", "Unknown source effect kind");
	Require(contract.reads_memory == reads && contract.writes_memory == writes,
		"source-effect-contract", "The declared memory access direction must match the source effect kind");
	Require(effect.address.valid() == (memory || call) && (memory || divide ? ScalarWidth(contract.width) : contract.width == 0) &&
		contract.requires_write_access == (writes || (load && IsMemoryShiftLoad(effect, block))) && contract.may_reenter == call,
		"source-effect-contract", "The source effect has incompatible access, address, width or reentry information");
	Require((contract.order == SourceMemoryOrder::Locked) == atomic &&
		contract.conditional_byte_replacement == compare_exchange && (!atomic || block.effects.size() == 1),
		"source-atomic-contract", "A locked instruction requires one ordered read-modify-write effect with the specified replacement rule");
	const bool fence_order = contract.order == SourceMemoryOrder::LoadFence || contract.order == SourceMemoryOrder::StoreFence ||
		contract.order == SourceMemoryOrder::FullFence;
	Require(fence ? fence_order : atomic || contract.order == SourceMemoryOrder::ProgramOrder,
		"source-effect-contract", "The memory order must match the source effect kind");
	SourceFaultKind fault = SourceFaultKind::None;
	if (memory)
		fault = SourceFaultKind::Memory;
	else if (divide)
		fault = SourceFaultKind::DivideError;
	else if (call && effect.binding_is_iat && ownership.callback_catch_sites.count(effect.origin.instruction_rva))
		fault = SourceFaultKind::External;
	Require(contract.fault == fault && contract.may_fault == (fault != SourceFaultKind::None),
		"source-fault-contract", "The fault class and capability must match the source effect");

	size_t argument_count = store ? 1 : 0;
	const char *argument_diagnostic = "source-effect-contract";
	if (atomic) {
		argument_count = compare_exchange ? 2 : 1;
		argument_diagnostic = "source-atomic-contract";
	} else if (divide) {
		argument_count = 3;
		argument_diagnostic = "source-divide-contract";
	}
	Require(effect.arguments.size() == argument_count, argument_diagnostic,
		"The argument count must match the source effect kind");
	if (effect.address.valid())
		CheckDominates(effect.address, effect.point, SourceValueKind::Bits, 64);
	for (const auto id : effect.arguments)
		CheckDominates(id, effect.point, SourceValueKind::Bits, contract.width);
	if (divide)
		CheckIntegerDivide(effect);
}

void Verification::CheckEffect(const SourceEffect &effect, const SourceBlock &block, SourceValueId &token)
{
	const auto &contract = effect.contract;
	Require(effect.point.block == block.id && effect.origin.instruction_rva == block.origin.instruction_rva,
		"source-effect-provenance", "A source effect belongs to a different instruction");
	Require(effect.input_token == token, "source-effect-order", "The effect input token is not its predecessor's normal token");
	CheckDominates(token, effect.point, SourceValueKind::EffectToken);
	CheckEffectContract(effect, block);
	const bool divide = effect.kind == SourceEffectKind::IntegerDivide;
	const bool call = effect.kind == SourceEffectKind::UnboundCall;
	if (call) {
		CheckState(effect.call_state);
		for (const auto reg : effect.call_state.registers)
			CheckDominates(reg, effect.point, SourceValueKind::Bits, 64);
		for (const auto flag : effect.call_state.flags)
			CheckDominates(flag, effect.point, SourceValueKind::Bits, 1);
		CheckDominates(effect.call_state.rflags_rest, effect.point, SourceValueKind::Bits, 64);
		CheckDominates(effect.call_state.token, effect.point, SourceValueKind::EffectToken);
		if (ir.tracks_xmm) {
			for (const auto &reg : effect.call_state.xmm) {
				CheckDominates(reg.low, effect.point, SourceValueKind::Bits, 64);
				CheckDominates(reg.high, effect.point, SourceValueKind::Bits, 64);
			}
		}
	}
	std::set<SourceOutcome> outcomes;
	const auto check_result = [&](SourceValueId id, uint16_t width) {
		const auto &returned = ir.values.at(id.index);
		Require(returned.point.block == block.id && returned.kind == SourceValueKind::Bits && returned.bits == width &&
			(divide || (returned.operation == SourceOp::EffectResult && returned.point.position == effect.point.position)),
			"source-effect-result", "An effect result must have its originating effect and declared width");
	};
	SourceValueId next;
	for (const auto &outcome : effect.outcomes) {
		Require(outcomes.insert(outcome.kind).second, "source-effect-outcome", "A source effect has duplicate outcome classes");
		const auto &edge = ir.edges.at(outcome.edge.index);
		const auto &definition = ir.values.at(outcome.token.index);
		Require(edge.effect == effect.id && edge.from.block == block.id && edge.guard == outcome.condition &&
			definition.kind == SourceValueKind::EffectToken && definition.operation == SourceOp::EffectToken &&
			definition.point.block == block.id && outcome.token != token,
			"source-effect-outcome", "An effect has an invalid outcome edge or result token");
		if (outcome.kind == SourceOutcome::Fault) {
			const auto local = ownership.local_catches.find(block.origin.instruction_rva);
			const auto fault_role = local == ownership.local_catches.end() ? SourceEdgeRole::Fault : SourceEdgeRole::LocalCatch;
			Require(edge.role == fault_role && outcome.results.empty() && edge.from.position == effect.point.position,
				"source-fault-position", "A source fault is attached outside its exact effect position");
			if (edge.role == SourceEdgeRole::LocalCatch) {
				CheckLocalCatch(effect, outcome, block, local->second);
				continue;
			}
			const auto &exit = ir.exits.at(edge.to.exit.index);
			Require(exit.origin.instruction_rva == effect.origin.instruction_rva && exit.origin.substep == effect.origin.substep,
				"source-fault-position", "A fault exit lost the originating instruction or substep");
			// The block input already includes any completed REP iterations.
			ForMachinePort(block.input, ir.tracks_xmm, [&](MachinePort port) {
				const auto expected = port.kind == MachinePort::Token ? outcome.token : port.Value(block.input);
				const auto actual = port.Value(exit.state);
				if (actual != expected)
					throw InvalidSource("source-fault-state", "Fault edge " + std::to_string(edge.id.index) +
						" binds " + port.Name() + " to SSA value " + std::to_string(actual.index) +
						" instead of " + std::to_string(expected.index));
			});
			continue;
		}
		next = outcome.token;
		Require(outcome.kind == (call ? SourceOutcome::Unbound : SourceOutcome::Normal) &&
			edge.role == (call ? SourceEdgeRole::Unbound : SourceEdgeRole::EffectNormal),
			"source-effect-outcome", "Normal and unresolved effects have incompatible continuations");
		if (call) {
			size_t index = 0;
			std::set<SourceValueId> defined;
			ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
				if (port.kind == MachinePort::Token)
					return;
				const auto value = port.Value(block.output);
				Require(index < outcome.results.size() && outcome.results[index] == value && defined.insert(value).second,
					"source-effect-result", "A pending call must return one distinct result for each machine-state port");
				check_result(value, port.kind == MachinePort::Flag ? 1 : 64);
				++index;
			});
			Require(index == outcome.results.size(), "source-effect-result", "A pending call returns additional results");
		} else {
			Require(edge.from.position == effect.point.position, "source-effect-position", "Effect and normal continuation disagree on the source position");
			if (!divide) {
				const char *result_diagnostic = contract.order == SourceMemoryOrder::Locked ? "source-atomic-contract" : "source-effect-result";
				Require(outcome.results.size() == size_t(contract.reads_memory), result_diagnostic,
					"The result count must match the source effect kind");
			}
			for (const auto id : outcome.results)
				check_result(id, contract.width);
		}
	}
	Require(next.valid() && (outcomes.count(SourceOutcome::Fault) != 0) == contract.may_fault,
		"source-effect-outcome", "The effect is missing its normal or fault outcome");
	token = next;
	++result.checked_effects;
}

void Verification::CheckLocalCatch(const SourceEffect &effect, const SourceEffectOutcome &outcome,
	const SourceBlock &block, const LocalSourceCatch &witness) const
{
	const auto &edge = ir.edges.at(outcome.edge.index);
	const auto &record = ir.local_catches.at(outcome.edge);
	const auto &target = ir.blocks.at(edge.to.block.index);
	const uint32_t target_rva = witness.first_cleanup_rva ? witness.first_cleanup_rva : witness.handler_rva;
	const bool callback = effect.kind == SourceEffectKind::UnboundCall && effect.contract.fault == SourceFaultKind::External &&
		effect.binding_is_iat && ownership.callback_catch_sites.count(effect.origin.instruction_rva);
	Require(effect.contract.fault == SourceFaultKind::DivideError || effect.contract.fault == SourceFaultKind::Memory || callback,
		"source-catch-outcome", "A local catch can dispatch only a modeled synchronous source fault");
	Require(record.witness.function_rva == witness.function_rva && record.witness.handler_rva == witness.handler_rva &&
		record.witness.scope_rva == witness.scope_rva && record.witness.frame_bytes == witness.frame_bytes &&
		record.witness.first_cleanup_rva == witness.first_cleanup_rva && target.origin.instruction_rva == target_rva &&
		record.witness.callee_rva == witness.callee_rva && record.witness.callee_stack_bytes == witness.callee_stack_bytes &&
		!target.origin.substep && !block.origin.substep,
		"source-catch-witness", "The original source scope, fixed frame or landing block disagrees with its ownership witness");
	CheckState(record.state, witness.callee_rva != 0);
	const auto stack = record.state.registers[4];
	if (witness.callee_rva) {
		const auto &restore = ir.values.at(stack.index);
		Require(restore.operation == SourceOp::RestoredStackPointer && restore.point.block == block.id &&
			restore.point.position < effect.point.position,
			"source-catch-stack", "The private unwind must define its restored RSP on the original fault edge");
	} else {
		Require(stack == block.input.registers[4], "source-catch-stack", "A same-frame catch must preserve the original stack pointer");
	}
	std::set<SourceValueId> undefined;
	ForMachinePort(record.state, ir.tracks_xmm, [&](MachinePort port) {
		const auto value = port.Value(record.state);
		if (port.kind == MachinePort::Token)
			Require(value == outcome.token, "source-catch-token", "A local handler lacks the original fault outcome's effect token");
		else if (port.kind == MachinePort::Register && (port.index == 4 || (witness.first_cleanup_rva && port.index == 2)))
			Require(value == stack, "source-catch-stack", "Local dispatch must use the original establisher frame");
		else if ((witness.callee_rva || callback) && port.Nonvolatile())
			Require(value == port.Value(block.input), "source-catch-nonvolatile", "Private unwind must preserve the original nonvolatile ports");
		else if (port.kind == MachinePort::Register && port.index == 1 && witness.first_cleanup_rva) {
			const auto &insert = ir.values.at(value.index);
			Require(insert.operation == SourceOp::Insert && !insert.immediate && insert.operands.size() == 2,
				"source-cleanup-argument", "Win64 local C dispatch binds only the low byte of RCX");
			const auto &rest = ir.values.at(insert.operands[0].index);
			const auto &abnormal = ir.values.at(insert.operands[1].index);
			Require(rest.operation == SourceOp::Undefined && undefined.insert(insert.operands[0]).second &&
				abnormal.operation == SourceOp::Constant && abnormal.bits == 8 && abnormal.immediate == 1,
				"source-cleanup-argument", "Win64 local C unwind dispatch must pass a defined TRUE BOOLEAN in CL");
			CheckDominates(value, effect.point, SourceValueKind::Bits, 64);
		}
		else {
			Require(ir.values.at(value.index).operation == SourceOp::Undefined && undefined.insert(value).second &&
				std::count(block.values.begin(), block.values.end(), value) == 1,
				"source-catch-state", "A local handler defines a machine input outside the proved fixed stack frame");
			CheckDominates(value, effect.point, SourceValueKind::Bits);
		}
	});
}

void Verification::CheckLocalCleanup(const SourceBlock &block) const
{
	const auto witness = ownership.local_cleanups.find(block.origin.instruction_rva);
	const auto record = ir.local_cleanups.find(block.origin.instruction_rva);
	Require((witness == ownership.local_cleanups.end()) == (record == ir.local_cleanups.end()),
		"source-cleanup-witness", "A local cleanup block disagrees with original ownership");
	if (witness == ownership.local_cleanups.end())
		return;
	const auto &expected = witness->second;
	const auto &actual = record->second;
	Require(expected.scope_rva == actual.scope_rva && expected.exceptional == actual.exceptional && expected.last == actual.last &&
		expected.next_rva == actual.next_rva && expected.frame_offset == actual.frame_offset && expected.value == actual.value &&
		expected.access == actual.access && expected.width == actual.width && expected.known_value == actual.known_value &&
		!block.origin.substep && block.effects.size() == (actual.access == SourceCleanupAccess::None ? 0u : 1u),
		"source-cleanup-witness", "A local cleanup must match the original frame-relative effect");
	size_t effect_edges = 0;
	if (!block.effects.empty()) {
		const auto &effect = ir.effects.at(block.effects.front().index);
		const auto kind = actual.access == SourceCleanupAccess::Read ? SourceEffectKind::Load : SourceEffectKind::Store;
		Require(effect.kind == kind && effect.contract.width == actual.width,
			"source-cleanup-effect", "A local cleanup access must preserve its original width and direction");
		const auto &address = ir.values.at(effect.address.index);
		Require(address.operation == SourceOp::Add && address.operands.size() == 2 && address.operands[1] == block.input.registers[4],
			"source-cleanup-effect", "A local cleanup changed the original frame base");
		const auto &offset = ir.values.at(address.operands.front().index);
		Require(offset.operation == SourceOp::Constant && offset.immediate == actual.frame_offset,
			"source-cleanup-effect", "A local cleanup changed the original frame offset");
		if (actual.known_value) {
			const auto &value = ir.values.at(effect.arguments.at(0).index);
			Require(value.operation == SourceOp::Constant && static_cast<uint32_t>(value.immediate) == actual.value,
				"source-cleanup-effect", "A local cleanup changed the original immediate written to the frame");
		}
		effect_edges = effect.outcomes.size();
	}
	if (!actual.exceptional)
		return;
	ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
		if (port.Nonvolatile())
			Require(port.Value(block.output) == port.Value(block.input), "source-cleanup-state", "A C cleanup lost the parent's nonvolatile state");
	});
	if (!actual.last) {
		const auto proved = cleanup_control.find(block.origin.instruction_rva);
		Require(proved != cleanup_control.end() && block.outgoing.size() == effect_edges + proved->second.size(),
			"source-cleanup-control", "The C cleanup must preserve the original outgoing control alternatives");
		std::set<std::pair<uint32_t, SourceEdgeRole>> emitted;
		for (const auto id : block.outgoing) {
			const auto &edge = ir.edges.at(id.index);
			if (!edge.effect.valid() && edge.to.block.valid())
				emitted.emplace(ir.blocks.at(edge.to.block.index).origin.instruction_rva, edge.role);
		}
		for (const auto *edge : proved->second) {
			Require(emitted.erase({edge->source.target_rva, CleanupControlRole(edge->source.kind)}) == 1,
				"source-cleanup-control", "The C cleanup lost an original branch target or fallthrough");
		}
		Require(emitted.empty(), "source-cleanup-control", "The C cleanup introduced an extra control alternative");
		return;
	}
	Require(block.outgoing.size() == 1 && ir.edges.at(block.outgoing.front().index).role == SourceEdgeRole::CleanupContinuation,
		"source-cleanup-continuation", "The original cleanup must reach its enclosing catch exactly once");
	const auto dest = ir.edges.at(block.outgoing.front().index).from;
	std::set<SourceValueId> undefined;
	ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
		const auto id = port.Value(block.output);
		if (port.kind == MachinePort::Token || (port.kind == MachinePort::Register && port.index == 4) || port.Nonvolatile()) {
			Require(id == port.Value(block.input), "source-cleanup-state", "A local cleanup must carry its original stack and last effect token to the catch");
		} else {
			const auto &undef = ir.values.at(id.index);
			Require(undef.operation == SourceOp::Undefined && undefined.insert(id).second &&
				std::count(block.values.begin(), block.values.end(), id) == 1,
				"source-cleanup-state", "The dispatcher machine ports must be undefined at the enclosing catch");
			CheckDominates(id, dest, SourceValueKind::Bits);
		}
	});
}

void Verification::CheckEntries()
{
	std::set<uint32_t> admitted;
	for (const auto &entry : ownership.public_entries) {
		if (entry.region_id == ir.region_id)
			admitted.insert(entry.rva);
	}
	std::set<SourceValueId> bound;
	for (const auto &entry : ir.entries) {
		result.rva = entry.rva;
		const auto &edge = ir.edges.at(entry.edge.index);
		Require(edge.role == SourceEdgeRole::Entry, "source-entry-edge", "An admitted source state requires an entry edge");
		const auto &origin = ir.blocks.at(edge.to.block.index).origin;
		Require(origin.instruction_rva == entry.rva && origin.substep == 0 && admitted.erase(entry.rva) == 1,
			"source-entry-rva", "The source entry does not identify a distinct admitted instruction start");
		Require(entry_states.emplace(entry.edge, &entry.state).second, "source-entry-edge", "A source entry edge has duplicate entry states");
		CheckState(entry.state);
		ForMachinePort(entry.state, ir.tracks_xmm, [&](MachinePort port) {
			const auto id = port.Value(entry.state);
			const auto &value = ir.values.at(id.index);
			Require(value.operation == SourceOp::EntryValue && !value.point.block.valid() && !value.point.position && bound.insert(id).second,
				"source-entry-state", "Each admitted machine input port needs its own entry-state value");
		});
	}
	if (!admitted.empty()) {
		result.rva = *admitted.begin();
		throw InvalidSource("source-entry-rva", "An admitted instruction start has no source entry state");
	}
}

const SourceState &Verification::IncomingState(const SourceEdge &edge) const
{
	if (edge.role == SourceEdgeRole::Entry) {
		const auto entry = entry_states.find(edge.id);
		Require(entry != entry_states.end(), "source-entry-edge", "A source entry edge has no admitted entry state");
		return *entry->second;
	}
	if (edge.role == SourceEdgeRole::LocalCatch)
		return ir.local_catches.at(edge.id).state;
	return ir.blocks.at(edge.from.block.index).output;
}

void Verification::CheckPhiBindings(const SourceBlock &block, const std::set<SourceEdgeId> &edges) const
{
	std::map<SourceValueId, const SourcePhi *> phis;
	for (const auto &phi : block.phis) {
		const auto &definition = ir.values.at(phi.value.index);
		Require(phis.emplace(phi.value, &phi).second && definition.point.block == block.id && definition.operation == SourceOp::Phi,
			"source-phi-definition", "A source phi is missing or duplicated at its defining block");
	}
	std::vector<std::pair<MachinePort, const SourcePhi *>> bindings;
	bindings.reserve(phis.size());
	ForMachinePort(block.input, ir.tracks_xmm, [&](MachinePort port) {
		const auto phi = phis.find(port.Value(block.input));
		Require(phi != phis.end(), "source-phi-ports", "Each machine input port needs its own block phi definition");
		bindings.emplace_back(port, phi->second);
		phis.erase(phi);
	});
	Require(phis.empty(), "source-phi-ports", "A block phi defines no machine input port");
	for (const auto &binding : bindings) {
		const auto &port = binding.first;
		const auto &phi = *binding.second;
		const auto &definition = ir.values.at(phi.value.index);
		std::set<SourceEdgeId> incoming;
		for (const auto &operand : phi.incoming) {
			Require(edges.count(operand.edge) != 0, "source-phi-predecessors", "A phi input is not an incoming control edge");
			const auto &from = ir.edges.at(operand.edge.index);
			const auto &value = ir.values.at(operand.value.index);
			Require(incoming.insert(operand.edge).second && definition.bits == value.bits && definition.kind == value.kind,
				"source-phi-width", "A phi input has an incompatible width or a duplicate predecessor");
			const bool fault_result = from.role == SourceEdgeRole::LocalCatch &&
				(port.kind == MachinePort::Token || value.operation == SourceOp::RestoredStackPointer);
			if (from.role != SourceEdgeRole::Entry && !fault_result)
				CheckDominates(operand.value, from.from, definition.kind, definition.bits);
			const auto expected = port.Value(IncomingState(from));
			if (operand.value != expected)
				throw InvalidSource("source-phi-port-binding", "Incoming edge " + std::to_string(from.id.index) +
					" binds " + port.Name() + " to SSA value " + std::to_string(operand.value.index) +
					" instead of its source port value " + std::to_string(expected.index));
		}
		Require(incoming == edges, "source-phi-predecessors", "A phi does not exactly cover its incoming source edges");
	}
}

void Verification::CheckScalarMoveMemory(const SourceBlock &block, const SourceInstruction &original) const
{
	if ((original.opcode != cmMov && original.opcode != cmMovzx) || (original.options & roLockPrefix))
		return;

	const auto &destination = original.operands[0];
	const auto &input = original.operands[1];
	const auto integer_register = [](const SourceOperand &operand) {
		return operand.native_kind == otRegistr || operand.native_kind == otHiPartRegistr;
	};
	const bool load = integer_register(destination) && (input.native_kind & otMemory);
	const bool store = original.opcode == cmMov && (destination.native_kind & otMemory) &&
		(integer_register(input) || input.native_kind == otValue);
	const auto &memory = load ? input : destination;
	if ((!load && !store) || !ScalarWidth(memory.width))
		return;

	Require(!block.origin.substep && block.effects.size() == 1, "source-scalar-move-memory",
		"An original scalar memory move requires exactly one effect in its primary block");
	const auto &effect = ir.effects.at(block.effects.front().index);
	Require(effect.kind == (load ? SourceEffectKind::Load : SourceEffectKind::Store) &&
		effect.contract.width == memory.width && effect.contract.order == SourceMemoryOrder::ProgramOrder &&
		effect.contract.required_alignment == 1, "source-scalar-move-memory",
		"The scalar memory effect must match the original move direction and operand width, execute in program order and allow unaligned access");
}

void Verification::CheckBlock(const SourceBlock &block)
{
	result.rva = block.origin.instruction_rva;
	const auto owner = ownership.instructions.find(result.rva);
	Require(owner != ownership.instructions.end() && owner->second.region_id == ir.region_id &&
		owner->second.member_rvas == block.origin.member_rvas, "source-block-ownership", "Source block has inconsistent original ownership");
	const auto original = source.instructions.find(result.rva);
	Require(original != source.instructions.end(), "source-block-ownership", "Source block has no original decoded instruction");
	CheckState(block.input);
	CheckState(block.output);
	const auto proved_call = ir.private_unwind_calls.find(result.rva);
	if (proved_call != ir.private_unwind_calls.end()) {
		size_t calls = 0;
		for (const auto id : block.outgoing) {
			const auto &edge = ir.edges.at(id.index);
			if (edge.role == SourceEdgeRole::PrivateCall) {
				const auto &target = ir.blocks.at(edge.to.block.index);
				Require(target.origin.instruction_rva == proved_call->second.callee_rva && !target.origin.substep,
					"source-private-unwind-call", "An unwind CALL must enter its original private callee");
				++calls;
			}
		}
		Require(calls == 1, "source-private-unwind-call", "An unwind CALL must have one original private callee edge");
	}
	const auto unwind = ownership.local_catches.find(result.rva);
	if (unwind != ownership.local_catches.end() && unwind->second.callee_rva) {
		ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
			if (port.Nonvolatile() && port.Value(block.output) != port.Value(block.input))
				throw InvalidSource("source-private-unwind-nonvolatile", "The private callee changes " + port.Name() + " without an admitted unwind restore");
		});
	}
	const auto &edges = predecessors[block.id];
	Require(!edges.empty(), "source-block-predecessor", "A source block has no predecessor or admitted entry");
	CheckPhiBindings(block, edges);
	std::set<uint32_t> positions;
	for (const auto id : block.values) {
		const auto &value = ir.values.at(id.index);
		Require(value.operation != SourceOp::RestoredStackPointer, "source-unwind-value", "Ordinary code cannot schedule a restored stack pointer");
		Require(value.point.block == block.id && positions.insert(value.point.position).second,
			"source-value-schedule", "A scheduled source value has a duplicate position or different owner");
	}
	SourceValueId token = block.input.token;
	uint32_t previous = 0;
	bool has_effect = false;
	for (const auto id : block.effects) {
		const auto &effect = ir.effects.at(id.index);
		Require(positions.insert(effect.point.position).second && (!has_effect || previous < effect.point.position),
			"source-effect-order", "Source effects are duplicated or out of program order");
		CheckEffect(effect, block, token);
		has_effect = true;
		previous = effect.point.position;
	}
	Require(block.output.token == token, "source-output-token", "A block output bypasses its last effect token");
	CheckLocalCleanup(block);
	CheckScalarMoveMemory(block, original->second);
	++result.checked_blocks;
}

void Verification::CheckReachability() const
{
	std::set<SourceBlockId> reached;
	std::vector<SourceBlockId> pending;
	for (const auto &entry : ir.entries)
		pending.push_back(ir.edges.at(entry.edge.index).to.block);
	while (!pending.empty()) {
		const auto current = pending.back();
		pending.pop_back();
		if (!reached.insert(current).second)
			continue;
		for (const auto id : ir.blocks.at(current.index).outgoing) {
			const auto &edge = ir.edges.at(id.index);
			if (edge.to.block.valid() && edge.role != SourceEdgeRole::EffectNormal)
				pending.push_back(edge.to.block);
		}
	}
	Require(reached.size() == ir.blocks.size(), "source-reachability", "A source block cannot be reached from any admitted entry");
}

void Verification::CheckBlockCoverage()
{
	std::vector<uint32_t> primary_rvas;
	primary_rvas.reserve(ir.blocks.size());
	for (const auto &block : ir.blocks) {
		if (!block.origin.substep)
			primary_rvas.push_back(block.origin.instruction_rva);
	}
	if (!std::is_sorted(primary_rvas.begin(), primary_rvas.end()))
		std::sort(primary_rvas.begin(), primary_rvas.end());
	const auto duplicate = std::adjacent_find(primary_rvas.begin(), primary_rvas.end());
	if (duplicate != primary_rvas.end()) {
		result.rva = *duplicate;
		result.checked_instructions = std::distance(primary_rvas.begin(), std::unique(primary_rvas.begin(), primary_rvas.end()));
		throw InvalidSource("source-block-coverage", "An owned original instruction has multiple primary source blocks");
	}
	result.checked_instructions = primary_rvas.size();
	// CheckBlock has already established region ownership for every primary block.
	if (result.checked_instructions == result.owned_instructions)
		return;
	for (const auto &owned : ownership.instructions) {
		if (owned.second.region_id == ir.region_id && !std::binary_search(primary_rvas.begin(), primary_rvas.end(), owned.first)) {
			result.rva = owned.first;
			throw InvalidSource("source-block-coverage", "An owned original instruction has no primary source block");
		}
	}
}

void Verification::CheckEffectCoverage()
{
	// Position uniqueness and point ownership make each checked effect distinct.
	if (result.checked_effects == result.declared_effects)
		return;
	std::vector<bool> scheduled(ir.effects.size());
	for (const auto &block : ir.blocks) {
		for (const auto id : block.effects)
			scheduled[id.index] = true;
	}
	const auto missing = std::find(scheduled.begin(), scheduled.end(), false);
	result.rva = ir.effects.at(std::distance(scheduled.begin(), missing)).origin.instruction_rva;
	throw InvalidSource("source-effect-coverage", "A declared source effect is missing from the block schedule");
}

void Verification::Check()
{
	result.owned_instructions = std::count_if(ownership.instructions.begin(), ownership.instructions.end(), [&](const auto &owned) {
		return owned.second.region_id == ir.region_id;
	});
	result.declared_effects = ir.effects.size();
	Require(ownership.accepted && !ir.entries.empty() && !ir.blocks.empty(), "source-verification-input", "Ownership, source blocks and an entry are required");
	for (const auto &site : ownership.local_catches) {
		if (ownership.instructions.at(site.first).region_id == ir.region_id)
			catch_targets.insert(site.second.handler_rva);
	}
	for (const auto &record : ir.local_catches) {
		Require(ir.edges.at(record.first.index).role == SourceEdgeRole::LocalCatch,
			"source-catch-outcome", "A local catch state requires a local handler transfer");
		if (record.second.witness.callee_rva)
			Require(restored_stacks.insert(record.second.state.registers[4]).second,
				"source-unwind-value", "Independent fault edges cannot share a restored stack definition");
	}
	size_t expected_calls = 0;
	for (const auto &item : ownership.private_unwind_calls) {
		if (ownership.instructions.at(item.first).region_id != ir.region_id)
			continue;
		++expected_calls;
		const auto actual = ir.private_unwind_calls.find(item.first);
		Require(actual != ir.private_unwind_calls.end() && actual->second.caller_rva == item.second.caller_rva &&
			actual->second.callee_rva == item.second.callee_rva && actual->second.continuation_rva == item.second.continuation_rva &&
			actual->second.caller_frame_bytes == item.second.caller_frame_bytes,
			"source-private-unwind-call", "The unwind chain disagrees with an original private CALL or fixed frame");
	}
	Require(ir.private_unwind_calls.size() == expected_calls, "source-private-unwind-call", "The source region added an unproved unwind CALL");
	std::map<uint32_t, uint32_t> continuations;
	for (const auto &edge : ownership.edges) {
		const auto cleanup = ownership.local_cleanups.find(edge.source.from_rva);
		if (edge.source_region == ir.region_id && edge.kind == RegionEdgeKind::PrivateControl &&
			cleanup != ownership.local_cleanups.end() && cleanup->second.exceptional)
			cleanup_control[edge.source.from_rva].push_back(&edge);
		if (edge.source.kind == SourceEdgeKind::CallContinuation && edge.source_region == ir.region_id && edge.source.has_target)
			continuations.emplace(edge.source.from_rva, edge.source.target_rva);
	}
	for (const auto &edge : ownership.edges) {
		if (edge.kind == RegionEdgeKind::PrivateCall && edge.source_region == ir.region_id && edge.source.has_target)
			call_returns[edge.source.target_rva].insert(continuations.at(edge.source.from_rva));
	}
	for (size_t i = 0; i < ir.values.size(); ++i)
		CheckValue(ir.values[i], SourceValueId(static_cast<uint32_t>(i)));
	for (size_t i = 0; i < ir.edges.size(); ++i) {
		Require(ir.edges[i].id.index == i, "source-edge-id", "Source edge storage and IDs disagree");
		CheckEdge(ir.edges[i]);
	}
	for (size_t i = 0; i < ir.effects.size(); ++i)
		Require(ir.effects[i].id.index == i, "source-effect-id", "Source effect storage and IDs disagree");
	CheckEntries();
	for (size_t i = 0; i < ir.blocks.size(); ++i) {
		Require(ir.blocks[i].id.index == i, "source-block-id", "Source block storage and IDs disagree");
		CheckBlock(ir.blocks[i]);
	}
	CheckReachability();
	CheckBlockCoverage();
	CheckEffectCoverage();
	result.rva = 0;
	result.status = unbound ? SourceVerificationStatus::UnresolvedBoundary : SourceVerificationStatus::VerifiedStructure;
	if (unbound) {
		result.reason = "source-boundary-unresolved";
		result.detail = "An external effect or dynamic continuation still requires a proof";
	}
}

} // namespace

SourceVerification VerifySourceStructure(const SourceRegionIR &region, const RegionOwnershipPlan &ownership, const SourceAnalysis &source)
{
	Verification verification(region, ownership, source);
	try {
		verification.Check();
	} catch (const InvalidSource &invalid) {
		verification.result.reason = invalid.reason;
		verification.result.detail = invalid.what();
	} catch (const std::out_of_range &) {
		verification.result.reason = "source-id-range";
		verification.result.detail = "A source reference is outside its declared storage";
	}
	return std::move(verification.result);
}

} // namespace regionvm
