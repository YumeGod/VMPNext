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

// Each bit is either a literal or a bit of a particular source input. The
// transfer operations preserve both that bit and its definedness.
struct MoveBit {
	SourceValueId input;
	uint16_t index = 0;
	bool inverted = false;
	bool known = false;

	static MoveBit Constant(bool one) { return {{}, 0, one, true}; }
	static MoveBit From(SourceValueId id, uint16_t bit) { return {id, bit, false, true}; }
	bool IsConstant() const { return known && !input.valid(); }
	bool operator==(const MoveBit &other) const
	{
		return known == other.known && input == other.input && index == other.index && inverted == other.inverted;
	}
	MoveBit Invert() const { return {input, index, !inverted, known}; }
};

struct UnprovedMove {
	const char *detail;
};

uint64_t MoveMask(uint16_t width)
{
	return width == 64 ? UINT64_MAX : (uint64_t(1) << width) - 1;
}

struct MoveAddress {
	// GPR coefficients are indexed by architectural register, with the image
	// base as a separate symbol. Arithmetic is modulo the effective width.
	std::array<uint64_t, 17> coefficients{};
	uint64_t constant = 0;
	std::array<uint64_t, 16> required_bits{};

	void Add(const MoveAddress &other, uint64_t factor, uint16_t width)
	{
		const uint64_t mask = MoveMask(width);
		constant = (constant + factor * other.constant) & mask;
		for (size_t i = 0; i < coefficients.size(); ++i)
			coefficients[i] = (coefficients[i] + factor * other.coefficients[i]) & mask;
		for (size_t i = 0; i < required_bits.size(); ++i)
			required_bits[i] |= other.required_bits[i];
	}
};

class MoveValueProof {
public:
	using Bits = std::array<MoveBit, 64>;

	MoveValueProof(const SourceRegionIR &ir, const SourceBlock &block, const SourceEffect *effect, SourceValueId loaded);
	const Bits &Project(SourceValueId id);
	MoveAddress Address(SourceValueId id, uint16_t width);
	void MatchAddress(SourceValueId id, uint16_t width, const MoveAddress &expected, const char *reason, const char *detail);
	void MatchBits(SourceValueId id, uint16_t first, uint16_t end, const Bits &expected, const char *reason, const char *detail);

private:
	struct ConstantValue {
		uint64_t bits = 0;
		bool known = false;
	};

	ConstantValue Literal(SourceValueId id) const;
	const SourceRegionIR &ir_;
	const SourceBlock &block_;
	std::set<SourceValueId> inputs_;
	std::map<SourceValueId, Bits> projections_;
	std::map<std::pair<SourceValueId, uint16_t>, MoveAddress> addresses_;
};

MoveValueProof::MoveValueProof(const SourceRegionIR &ir, const SourceBlock &block, const SourceEffect *effect, SourceValueId loaded)
	: ir_(ir), block_(block)
{
	ForMachinePort(block.input, ir.tracks_xmm, [&](MachinePort port) { inputs_.insert(port.Value(block.input)); });
	if (loaded.valid())
		inputs_.insert(loaded);

	// Point dominance only validates declared positions. The definitions must
	// also be available to the source executor's actual value/effect schedule.
	auto scheduled = inputs_;
	uint32_t previous = 0;
	bool first = true;
	const auto bound = [&](SourceValueId id) {
		Require(scheduled.count(id) != 0, "source-scalar-move-schedule", "A scalar move uses an unbound SSA value");
	};
	for (const auto id : block.values) {
		const auto &value = ir.values.at(id.index);
		Require((first || previous < value.point.position) && value.operation != SourceOp::Phi &&
			value.operation != SourceOp::EntryValue && value.operation != SourceOp::EffectToken && value.operation != SourceOp::EffectResult,
			"source-scalar-move-schedule", "A scalar move has an invalid pure value schedule");
		for (const auto operand : value.operands)
			bound(operand);
		// Even a value with no consumers is evaluated by the source executor.
		if (value.operation == SourceOp::DivideQuotient || value.operation == SourceOp::DivideRemainder)
			throw UnprovedMove{"A scheduled quotient or remainder requires a proved divide outcome"};
		if (value.operation == SourceOp::ArithmeticFlag &&
			(value.immediate & 0xff) == static_cast<uint64_t>(SourceFlag::Auxiliary) &&
			(value.immediate >> 8) != static_cast<uint64_t>(SourceArithmetic::Logic))
			Require(ir.values.at(value.operands.front().index).bits >= 8, "source-scalar-move-schedule",
				"An arithmetic auxiliary flag requires at least a byte of input");
		scheduled.insert(id);
		previous = value.point.position;
		first = false;
	}
	if (effect) {
		bound(effect->address);
		for (const auto id : effect->arguments)
			bound(id);
		for (const auto &outcome : effect->outcomes) {
			if (outcome.condition.valid())
				bound(outcome.condition);
		}
	}
	ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
		if (port.kind != MachinePort::Token)
			bound(port.Value(block.output));
	});
}

MoveValueProof::ConstantValue MoveValueProof::Literal(SourceValueId id) const
{
	const auto &value = ir_.values.at(id.index);
	if (value.operation == SourceOp::Constant)
		return {value.immediate & MoveMask(value.bits), true};
	return {};
}

const MoveValueProof::Bits &MoveValueProof::Project(SourceValueId id)
{
	const auto cached = projections_.emplace(id, Bits{});
	auto &bits = cached.first->second;
	if (!cached.second)
		return bits;
	const auto &value = ir_.values.at(id.index);
	if (inputs_.count(id) || value.operation == SourceOp::Undefined || value.operation == SourceOp::ImageAddress) {
		for (uint16_t bit = 0; bit < value.bits; ++bit)
			bits[bit] = MoveBit::From(id, bit);
		return bits;
	}
	const auto literal = Literal(id);
	if (literal.known) {
		for (uint16_t bit = 0; bit < value.bits; ++bit)
			bits[bit] = MoveBit::Constant((literal.bits >> bit) & 1);
		return bits;
	}
	if (value.operands.empty())
		return bits;
	const auto &first = Project(value.operands.front());
	const auto first_width = ir_.values.at(value.operands.front().index).bits;
	switch (value.operation) {
	case SourceOp::Slice:
		std::copy_n(first.begin() + value.immediate, value.bits, bits.begin());
		break;
	case SourceOp::Insert: {
		const auto second = value.operands[1];
		bits = first;
		std::copy_n(Project(second).begin(), ir_.values.at(second.index).bits, bits.begin() + value.immediate);
		break;
	}
	case SourceOp::SignExtend:
	case SourceOp::ZeroExtend:
		std::copy_n(first.begin(), first_width, bits.begin());
		std::fill(bits.begin() + first_width, bits.begin() + value.bits,
			value.operation == SourceOp::SignExtend ? first[first_width - 1] : MoveBit::Constant(false));
		break;
	case SourceOp::ShiftLeft:
	case SourceOp::ShiftRight: {
		const auto count = Literal(value.operands[1]);
		if (count.known) {
			const int offset = static_cast<int>(count.bits & (value.bits == 64 ? 63 : 31));
			for (uint16_t bit = 0; bit < value.bits; ++bit) {
				const int from = value.operation == SourceOp::ShiftLeft ? bit - offset : bit + offset;
				bits[bit] = from >= 0 && from < value.bits ? first[from] : MoveBit::Constant(false);
			}
		}
		break;
	}
	case SourceOp::And: case SourceOp::Or: case SourceOp::Xor: {
		const auto &second = Project(value.operands[1]);
		for (uint16_t bit = 0; bit < value.bits; ++bit) {
			const auto a = first[bit];
			const auto b = second[bit];
			const auto gate = [&](MoveBit literal, MoveBit other) {
				if (value.operation == SourceOp::Xor)
					return literal.inverted ? other.Invert() : other;
				return literal.inverted == (value.operation == SourceOp::Or) ? literal : other;
			};
			if (a.IsConstant())
				bits[bit] = gate(a, b);
			else if (b.IsConstant())
				bits[bit] = gate(b, a);
			else if (value.operation != SourceOp::Xor && a == b)
				bits[bit] = a;
		}
		break;
	}
	case SourceOp::Not:
		std::transform(first.begin(), first.begin() + value.bits, bits.begin(), [](MoveBit bit) { return bit.Invert(); });
		break;
	default:
		break;
	}
	return bits;
}

MoveAddress MoveValueProof::Address(SourceValueId id, uint16_t width)
{
	if (!width)
		return {};
	const auto key = std::make_pair(id, width);
	const auto cached = addresses_.find(key);
	if (cached != addresses_.end())
		return cached->second;
	MoveAddress form;
	const auto &value = ir_.values.at(id.index);
	if (width > value.bits)
		throw UnprovedMove{"The scalar move address would require extending a narrower value"};
	const auto reg = std::find(block_.input.registers.begin(), block_.input.registers.end(), id);
	const auto argument = [&](size_t index) { return value.operands.at(index); };
	const auto literal = Literal(id);
	if (reg != block_.input.registers.end()) {
		const size_t index = std::distance(block_.input.registers.begin(), reg);
		form.coefficients[index] = 1;
		form.required_bits[index] = MoveMask(width);
	} else if (literal.known) {
		form.constant = literal.bits & MoveMask(width);
	} else if (value.operation == SourceOp::ImageAddress) {
		form.coefficients.back() = 1;
		form.constant = value.immediate & MoveMask(width);
	} else if ((value.operation == SourceOp::Slice && !value.immediate) ||
		((value.operation == SourceOp::ZeroExtend || value.operation == SourceOp::SignExtend) &&
			width <= ir_.values.at(argument(0).index).bits)) {
		form = Address(argument(0), width);
	} else if (value.operation == SourceOp::Add || value.operation == SourceOp::Subtract) {
		const uint64_t sign = value.operation == SourceOp::Add ? 1 : UINT64_MAX;
		form = Address(argument(0), width);
		form.Add(Address(argument(1), width), sign, width);
		if (value.operands.size() == 3) {
			const auto carry = Literal(argument(2));
			if (!carry.known)
				throw UnprovedMove{"The scalar move address uses a variable carry or borrow"};
			form.constant = (form.constant + sign * carry.bits) & MoveMask(width);
		}
	} else if (value.operation == SourceOp::ShiftLeft) {
		const auto count = Literal(argument(1));
		if (!count.known)
			throw UnprovedMove{"The scalar move uses a variable shift in its address"};
		const uint16_t shift = count.bits & (value.bits == 64 ? 63 : 31);
		if (shift < width)
			form.Add(Address(argument(0), width - shift), uint64_t(1) << shift, width);
	} else if (value.operation == SourceOp::MulLow) {
		const auto left = Literal(argument(0));
		const auto right = Literal(argument(1));
		if (!left.known && !right.known)
			throw UnprovedMove{"The scalar move uses a product of variable values in its address"};
		// The IR multiplication needs the full input even when only some low
		// input bits contribute to the concrete result.
		form.Add(Address(left.known ? argument(1) : argument(0), value.bits), left.known ? left.bits : right.bits, width);
	} else if (value.operation == SourceOp::And) {
		const auto left = Literal(argument(0));
		const auto right = Literal(argument(1));
		const uint64_t mask = MoveMask(width);
		const bool left_all = left.known && (left.bits & mask) == mask;
		const bool right_all = right.known && (right.bits & mask) == mask;
		if (left_all || right_all)
			form = Address(left_all ? argument(1) : argument(0), width);
		else if ((!left.known || (left.bits & mask)) && (!right.known || (right.bits & mask)))
			throw UnprovedMove{"The scalar move address has a non-affine mask"};
	} else {
		throw UnprovedMove{"The scalar move address does not have a local affine certificate"};
	}
	addresses_.emplace(key, form);
	return form;
}

void MoveValueProof::MatchAddress(SourceValueId id, uint16_t width, const MoveAddress &expected, const char *reason, const char *detail)
{
	const auto actual = Address(id, width);
	Require(actual.constant == expected.constant && actual.coefficients == expected.coefficients, reason, detail);
	for (size_t i = 0; i < actual.required_bits.size(); ++i) {
		uint64_t coefficient = expected.coefficients[i];
		uint64_t needed = MoveMask(width);
		while (coefficient && !(coefficient & 1)) {
			coefficient >>= 1;
			needed >>= 1;
		}
		if (actual.required_bits[i] & ~(coefficient ? needed : 0))
			throw UnprovedMove{"The scalar move address may depend on additional undefined register bits"};
	}
}

void MoveValueProof::MatchBits(SourceValueId id, uint16_t first, uint16_t end, const Bits &expected, const char *reason, const char *detail)
{
	if (first == end)
		return;
	const auto &actual = Project(id);
	bool complete = true;
	for (uint16_t bit = first; bit < end; ++bit) {
		if (actual[bit].known && expected[bit].known)
			Require(actual[bit] == expected[bit], reason, detail);
		else
			complete = false;
	}
	if (!complete)
		throw UnprovedMove{"The scalar move uses an SSA value without a local bit transfer certificate"};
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
	uint32_t unproved_move_rva = 0;
	const char *unproved_move = nullptr;

	Verification(const SourceRegionIR &ir, const RegionOwnershipPlan &ownership, const SourceAnalysis &source)
		: ir(ir), ownership(ownership), source(source) {}
	void Check();
	void CheckEdge(const SourceEdge &edge);
	void CheckEntries();
	void CheckBlock(const SourceBlock &block);
	void CheckScalarMove(const SourceBlock &block, const SourceInstruction &original);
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

void Verification::CheckScalarMove(const SourceBlock &block, const SourceInstruction &original)
{
	const bool sign_extend = original.opcode == cmMovsx || original.opcode == cmMovsxd;
	if ((original.opcode != cmMov && original.opcode != cmMovzx && !sign_extend) || (original.options & roLockPrefix))
		return;

	const auto &destination = original.operands[0];
	const auto &input = original.operands[1];
	const auto is_register = [](const SourceOperand &operand) {
		return operand.native_kind == otRegistr || operand.native_kind == otHiPartRegistr;
	};
	const auto high_byte = [](const SourceOperand &operand) { return operand.native_kind == otHiPartRegistr; };
	const bool load = is_register(destination) && (input.native_kind & otMemory);
	const bool store = original.opcode == cmMov && (destination.native_kind & otMemory) &&
		(is_register(input) || input.native_kind == otValue);
	const bool immediate = original.opcode == cmMov && input.native_kind == otValue;
	const bool has_memory = load || store;
	const auto &memory = load ? input : destination;
	if (!has_memory && (!is_register(destination) || (!is_register(input) && !immediate)))
		return;

	const SourceEffect *effect = nullptr;
	SourceValueId loaded;
	if (has_memory) {
		Require(!block.origin.substep && block.effects.size() == 1, "source-scalar-move-memory",
			"An original scalar memory move requires exactly one effect in its primary block");
		effect = &ir.effects.at(block.effects.front().index);
		Require(effect->kind == (load ? SourceEffectKind::Load : SourceEffectKind::Store) &&
			effect->contract.width == memory.width && effect->contract.order == SourceMemoryOrder::ProgramOrder &&
			effect->contract.required_alignment == 1, "source-scalar-move-memory",
			"The scalar memory effect must match the original move direction and operand width, execute in program order and allow unaligned access");
		if (load) {
			const auto normal = std::find_if(effect->outcomes.begin(), effect->outcomes.end(), [](const SourceEffectOutcome &outcome) {
				return outcome.kind == SourceOutcome::Normal;
			});
			loaded = normal->results.front();
		}
	} else {
		Require(!block.origin.substep && block.effects.empty(), "source-scalar-move-effect",
			"An original register or immediate move has no memory effect or instruction substep");
	}
	const auto cleanup = ownership.local_cleanups.find(original.rva);
	if (cleanup != ownership.local_cleanups.end() && cleanup->second.exceptional)
		return; // The funclet uses the separately witnessed parent frame mapping.

	try {
		const auto valid_register = [&](const SourceOperand &operand) {
			return !is_register(operand) || (operand.reg < block.input.registers.size() &&
				(!high_byte(operand) || (operand.reg < 4 && operand.width == 8)));
		};
		const uint16_t data_width = immediate ? destination.width : input.width;
		const bool valid_widths = ScalarWidth(destination.width) && data_width <= destination.width &&
			(original.opcode == cmMov ? data_width == destination.width :
				original.opcode == cmMovsxd ? data_width == (destination.width == 16 ? 16 : 32) :
				destination.width >= 16 && (data_width == 8 || data_width == 16));
		if (!valid_register(input) || !valid_register(destination) || !valid_widths)
			throw UnprovedMove{"The original scalar move has an unsupported operand encoding"};

		MoveValueProof proof(ir, block, effect, loaded);
		MoveValueProof::Bits zero;
		zero.fill(MoveBit::Constant(false));

		if (effect) {
			const uint16_t width = memory.address_width;
			const bool base = (memory.native_kind & otBaseRegistr) != 0;
			const bool index = (memory.native_kind & otRegistr) != 0;
			const bool displacement = (memory.native_kind & otValue) != 0;
			const uint16_t address_kinds = otMemory | otBaseRegistr | otRegistr | otValue;
			if ((width != 32 && width != 64) || (memory.native_kind & ~address_kinds) ||
				(base && memory.base_reg >= block.input.registers.size()) ||
				(index && (memory.reg >= block.input.registers.size() || memory.scale_shift > 3)) ||
				original.segment == segFS || original.segment == segGS)
				throw UnprovedMove{"The original scalar move has an unsupported effective address"};

			MoveAddress address;
			if (base)
				++address.coefficients[memory.base_reg];
			if (index)
				address.coefficients[memory.reg] += uint64_t(1) << memory.scale_shift;
			address.constant = displacement ? memory.value : 0;
			if (memory.has_absolute_address || memory.has_relocation) {
				if (base || index || !displacement ||
					(memory.has_relocation && (memory.has_absolute_address || memory.image_base_relocation_width != width ||
						memory.value_width != width)))
					throw UnprovedMove{"The original scalar move effective address has an unsupported relocation"};
				address.coefficients.back() = 1;
				address.constant -= source.preferred_image_base;
			}
			address.constant &= MoveMask(width);
			const char *reason = "source-scalar-move-address";
			proof.MatchAddress(effect->address, width, address, reason, "The scalar move uses a different effective address");
			proof.MatchBits(effect->address, width, 64, zero, reason, "The scalar move does not zero-extend its 32-bit effective address");

			MoveValueProof::Bits enabled{};
			enabled[0] = MoveBit::Constant(true);
			for (const auto &outcome : effect->outcomes) {
				if (outcome.condition.valid())
					proof.MatchBits(outcome.condition, 0, 1, enabled, "source-scalar-move-outcome",
						"The scalar move suppresses an original memory outcome");
			}
		}

		const uint16_t relocation = immediate && input.has_relocation ? input.image_base_relocation_width : 0;
		if (immediate && input.has_relocation &&
			((relocation != 32 && relocation != 64) || relocation != input.value_width || relocation > data_width))
			throw UnprovedMove{"The original scalar move immediate has an unsupported relocation"};
		uint64_t literal = input.value;
		if (immediate && input.value_width && input.value_width < data_width &&
			(literal & (uint64_t(1) << (input.value_width - 1))))
			literal |= ~MoveMask(input.value_width);
		const auto data_bit = [&](uint16_t bit) {
			if (immediate)
				return MoveBit::Constant((literal >> bit) & 1);
			if (load)
				return MoveBit::From(loaded, bit);
			return MoveBit::From(block.input.registers[input.reg], bit + (high_byte(input) ? 8 : 0));
		};
		const auto match_data = [&](SourceValueId id, uint16_t bits, MoveValueProof::Bits &expected, const char *reason, const char *detail) {
			if (relocation) {
				MoveAddress linked;
				linked.coefficients.back() = 1;
				linked.constant = (input.value - source.preferred_image_base) & MoveMask(relocation);
				proof.MatchAddress(id, relocation, linked, reason, detail);
				if (relocation < data_width) {
					const auto sign = proof.Project(id)[relocation - 1];
					std::fill(expected.begin() + relocation, expected.begin() + data_width, sign);
				}
			}
			proof.MatchBits(id, relocation, bits, expected, reason, detail);
		};
		if (store) {
			MoveValueProof::Bits expected{};
			for (uint16_t bit = 0; bit < data_width; ++bit)
				expected[bit] = data_bit(bit);
			match_data(effect->arguments.front(), data_width, expected, "source-scalar-move-store",
				"The scalar move writes a different value to memory");
		}
		ForMachinePort(block.output, ir.tracks_xmm, [&](MachinePort port) {
			if (port.kind == MachinePort::Token)
				return; // CheckEffect has already validated the normal token.
			const auto before = port.Value(block.input);
			const auto after = port.Value(block.output);
			const bool writes = !store && port.kind == MachinePort::Register && port.index == destination.reg;
			if (!writes) {
				if (after != before) {
					const auto detail = "The scalar move changes " + port.Name();
					proof.MatchBits(after, 0, ir.values.at(before.index).bits, proof.Project(before), "source-scalar-move-state", detail.c_str());
				}
				return;
			}
			const uint16_t low = high_byte(destination) ? 8 : 0;
			auto expected = destination.width >= 32 ? zero : proof.Project(before);
			for (uint16_t bit = 0; bit < data_width; ++bit)
				expected[low + bit] = data_bit(bit);
			if (data_width < destination.width)
				std::fill(expected.begin() + low + data_width, expected.begin() + low + destination.width,
					sign_extend ? data_bit(data_width - 1) : MoveBit::Constant(false));
			const auto detail = "The scalar move writes incorrect bits to " + port.Name();
			match_data(after, 64, expected, "source-scalar-move-result", detail.c_str());
		});
		result.checked_scalar_move_rvas.push_back(original.rva);
	} catch (const UnprovedMove &failure) {
		if (!unproved_move || original.rva < unproved_move_rva) {
			unproved_move = failure.detail;
			unproved_move_rva = original.rva;
		}
	}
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
	CheckScalarMove(block, original->second);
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
	result.rva = unproved_move_rva;
	if (unproved_move) {
		result.status = SourceVerificationStatus::UnprovedSemantics;
		result.reason = "source-scalar-move-unproved";
		result.detail = unproved_move;
	} else if (unbound) {
		result.status = SourceVerificationStatus::UnresolvedBoundary;
		result.reason = "source-boundary-unresolved";
		result.detail = "An external effect or dynamic continuation still requires a proof";
	} else {
		result.status = SourceVerificationStatus::VerifiedStructure;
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
	auto &moves = verification.result.checked_scalar_move_rvas;
	std::sort(moves.begin(), moves.end());
	moves.erase(std::unique(moves.begin(), moves.end()), moves.end());
	return std::move(verification.result);
}

} // namespace regionvm
