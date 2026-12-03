#include "precompiled.h"
#include "regionvm_rewrite.h"
#include "regionvm_project_xml.h"

#include <algorithm>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>

namespace regionvm {
namespace {

using Bit = uint32_t;
using Bits = std::vector<Bit>;
constexpr Bit missing_bit = uint32_t(-1);

struct BitState {
	Bits value;
	Bits defined;
};

std::vector<uint8_t> DataObservations(const SourceRegionIR &source);

class BitCircuit {
public:
	BitCircuit(size_t input_bits, CarryCircuit family) : input_bits_(static_cast<uint32_t>(input_bits)), family_(family) {}
	Bit Constant(bool bit) { return Gate(LocalExpressionKind::Constant, bit, 0); }
	Bit Not(Bit bit) { return Fold(LocalExpressionKind::Not, bit, 0); }
	Bit And(Bit left, Bit right) { return Fold(LocalExpressionKind::And, left, right); }
	Bit Xor(Bit left, Bit right) { return Fold(LocalExpressionKind::Xor, left, right); }
	Bit Or(Bit left, Bit right) { return Xor(Xor(left, right), And(left, right)); }
	Bit Choose(Bit select, Bit when_set, Bit when_clear) { return Xor(when_clear, And(select, Xor(when_set, when_clear))); }
	Bit All(const Bits &bits);
	Bit Any(const Bits &bits);
	Bits ConstantBits(size_t width, uint64_t value);
	Bits Add(const Bits &left, const Bits &right, Bit carry, Bit &last_carry);
	const std::vector<LayoutBitBinding> &computation() const { return computation_; }
private:
	Bit Gate(LocalExpressionKind kind, Bit left, Bit right);
	Bit Fold(LocalExpressionKind kind, Bit left, Bit right);
	int Known(Bit bit) const;
	Bits Ripple(const Bits &propagate, const Bits &generate, Bit carry, Bit &last_carry);
	Bits Grouped(const Bits &propagate, const Bits &generate, Bit carry, Bit &last_carry);
	const uint32_t input_bits_;
	const CarryCircuit family_;
	std::vector<LayoutBitBinding> computation_;
	std::map<std::tuple<LocalExpressionKind, Bit, Bit>, Bit> gates_;
};

Bit BitCircuit::Gate(LocalExpressionKind kind, Bit left, Bit right)
{
	const auto key = std::make_tuple(kind, left, right);
	const auto match = gates_.find(key);
	if (match != gates_.end())
		return match->second;
	if (computation_.size() >= std::numeric_limits<uint32_t>::max() - input_bits_)
		throw std::length_error("The source circuit exceeds the bit ID range");
	const Bit bit = input_bits_ + static_cast<uint32_t>(computation_.size());
	computation_.push_back({kind, left, right});
	gates_.emplace(key, bit);
	return bit;
}

int BitCircuit::Known(Bit bit) const
{
	if (bit >= input_bits_ && computation_.at(bit - input_bits_).kind == LocalExpressionKind::Constant)
		return static_cast<int>(computation_[bit - input_bits_].left);
	return -1;
}

Bit BitCircuit::Fold(LocalExpressionKind kind, Bit left, Bit right)
{
	const int a = Known(left);
	if (kind == LocalExpressionKind::Not)
		return a < 0 ? Gate(kind, left, 0) : Constant(!a);
	const int b = Known(right);
	if (kind == LocalExpressionKind::And) {
		if (a == 0 || b == 0)
			return Constant(false);
		if (a == 1 || left == right)
			return right;
		if (b == 1)
			return left;
	} else {
		if (left == right)
			return Constant(false);
		if (a == 0)
			return right;
		if (b == 0)
			return left;
		if (a == 1)
			return Not(right);
		if (b == 1)
			return Not(left);
	}
	if (right < left)
		std::swap(left, right);
	return Gate(kind, left, right);
}

Bit BitCircuit::All(const Bits &bits)
{
	Bit result = Constant(true);
	for (Bit bit : bits)
		result = And(result, bit);
	return result;
}

Bit BitCircuit::Any(const Bits &bits)
{
	Bit result = Constant(false);
	for (Bit bit : bits)
		result = Or(result, bit);
	return result;
}

Bits BitCircuit::ConstantBits(size_t width, uint64_t value)
{
	Bits bits(width);
	for (size_t bit = 0; bit < width; ++bit) {
		bits[bit] = Constant((value & 1) != 0);
		value >>= 1;
	}
	return bits;
}

Bits BitCircuit::Ripple(const Bits &propagate, const Bits &generate, Bit carry, Bit &last_carry)
{
	Bits sum;
	for (size_t bit = 0; bit < propagate.size(); ++bit) {
		sum.push_back(Xor(propagate[bit], carry));
		carry = Xor(generate[bit], And(propagate[bit], carry));
	}
	last_carry = carry;
	return sum;
}

Bits BitCircuit::Grouped(const Bits &propagate, const Bits &generate, Bit carry, Bit &last_carry)
{
	const size_t group_width = 4;
	const size_t groups = (propagate.size() + group_width - 1) / group_width;
	Bits group_propagate(groups);
	Bits group_generate(groups);
	for (size_t group = 0; group < groups; ++group) {
		Bit all = Constant(true);
		Bit generated = Constant(false);
		const size_t first = group * group_width;
		const size_t end = std::min(first + group_width, propagate.size());
		for (size_t bit = first; bit < end; ++bit) {
			all = And(all, propagate[bit]);
			generated = Xor(generate[bit], And(propagate[bit], generated));
		}
		group_propagate[group] = all;
		group_generate[group] = generated;
	}
	for (size_t distance = 1; distance < groups; distance *= 2) {
		for (size_t group = groups; group > distance;) {
			--group;
			group_generate[group] = Xor(group_generate[group], And(group_propagate[group], group_generate[group - distance]));
			group_propagate[group] = And(group_propagate[group], group_propagate[group - distance]);
		}
	}
	Bits sum;
	for (size_t group = 0; group < groups; ++group) {
		Bit incoming = group ? Xor(group_generate[group - 1], And(group_propagate[group - 1], carry)) : carry;
		const size_t first = group * group_width;
		const size_t end = std::min(first + group_width, propagate.size());
		for (size_t bit = first; bit < end; ++bit) {
			sum.push_back(Xor(propagate[bit], incoming));
			incoming = Xor(generate[bit], And(propagate[bit], incoming));
		}
	}
	last_carry = Xor(group_generate.back(), And(group_propagate.back(), carry));
	return sum;
}

Bits BitCircuit::Add(const Bits &left, const Bits &right, Bit carry, Bit &last_carry)
{
	if (left.empty() || left.size() != right.size())
		throw std::logic_error("The source operands have different arithmetic widths");
	Bits propagate, generate;
	for (size_t bit = 0; bit < left.size(); ++bit) {
		propagate.push_back(Xor(left[bit], right[bit]));
		generate.push_back(And(left[bit], right[bit]));
	}
	if (family_ == CarryCircuit::Grouped)
		return Grouped(propagate, generate, carry, last_carry);
	return Ripple(propagate, generate, carry, last_carry);
}

class WindowCompiler {
public:
	WindowCompiler(const SourceRegionIR &source, const RegionWindow &window, const EncodingPlan &entry, CarryCircuit family);
	const BitState &Value(SourceValueId id);
	Bit Guard(SourceValueId value);
	void CompileArm(const SourceEdge &edge, const EncodingPlan &exit, const LayoutRoll &roll, uint32_t continuation,
		OwnedTransitionArm &arm);
private:
	BitState Lower(const SourceValue &node, const std::vector<BitState> &args);
	BitState Bitwise(SourceOp operation, const BitState &left, const BitState &right);
	BitState Arithmetic(SourceOp operation, const std::vector<BitState> &args);
	BitState MultiplyLow(const BitState &left, const BitState &right);
	BitState Flag(const SourceValue &node, const std::vector<BitState> &args);
	BitState Shift(const SourceValue &node, const std::vector<BitState> &args);
	BitState ShiftFlag(const SourceValue &node, const std::vector<BitState> &args);
	BitState ResultFlag(SourceFlag flag, const BitState &result);
	SourceValueId Incoming(SourceBlockId block, SourceValueId value, SourceEdgeId edge) const;
	Bits Rolling(const SourceEdge &edge, const LayoutRoll &roll, SourceValueId &input);
	const SourceRegionIR &source_;
	const EncodingPlan &entry_;
	BitCircuit circuit_;
	std::map<SourceValueId, SourceValueId> aliases_;
	std::map<SourceValueId, BitState> values_;
	std::set<SourceValueId> visiting_;
};

WindowCompiler::WindowCompiler(const SourceRegionIR &source, const RegionWindow &window, const EncodingPlan &entry, CarryCircuit family)
	: source_(source), entry_(entry), circuit_(entry.logical_bits.size(), family)
{
	for (uint32_t index = 0; index < entry.logical_bits.size(); ++index) {
		const StateBit &bit = entry.logical_bits[index];
		if (bit.kind != StateBitKind::Value && bit.kind != StateBitKind::Definedness)
			continue;
		BitState &value = values_[bit.source];
		const size_t width = source.values.at(bit.source.index).bits;
		if (value.value.empty()) {
			value.value.resize(width, missing_bit);
			value.defined.resize(width, circuit_.Constant(true));
		}
		Bits &part = bit.kind == StateBitKind::Value ? value.value : value.defined;
		part.at(bit.bit) = index;
	}
	for (size_t index = 0; index < window.internal_edges.size(); ++index) {
		const SourceBlock &next = source.blocks.at(window.blocks.at(index + 1).index);
		for (const SourcePhi &phi : next.phis)
			aliases_.emplace(phi.value, Incoming(next.id, phi.value, window.internal_edges[index]));
	}
}

SourceValueId WindowCompiler::Incoming(SourceBlockId block, SourceValueId value, SourceEdgeId edge) const
{
	const auto &phis = source_.blocks.at(block.index).phis;
	const auto phi = std::find_if(phis.begin(), phis.end(), [value](const SourcePhi &row) { return row.value == value; });
	if (phi == phis.end())
		return value;
	for (const SourcePhiInput &input : phi->incoming) {
		if (input.edge == edge)
			return input.value;
	}
	throw std::logic_error("The source phi has no binding for this original edge");
}

const BitState &WindowCompiler::Value(SourceValueId id)
{
	const auto cached = values_.find(id);
	if (cached != values_.end())
		return cached->second;
	if (!visiting_.insert(id).second)
		throw std::logic_error("The source window has an uncut value cycle");
	const auto existing = aliases_.find(id);
	BitState result;
	if (existing != aliases_.end()) {
		result = Value(existing->second);
	} else {
		const SourceValue &node = source_.values.at(id.index);
		if (node.kind != SourceValueKind::Bits || !node.bits || node.bits > 64)
			throw std::logic_error("The source window contains a value without a supported scalar width");
		std::vector<BitState> operands;
		for (SourceValueId operand : node.operands)
			operands.push_back(Value(operand));
		result = Lower(node, operands);
		if (result.value.size() != node.bits || result.defined.size() != node.bits)
			throw std::logic_error("A circuit has a different width from the original SSA node");
	}
	visiting_.erase(id);
	return values_.emplace(id, std::move(result)).first->second;
}

BitState WindowCompiler::Bitwise(SourceOp operation, const BitState &left, const BitState &right)
{
	BitState result;
	for (size_t bit = 0; bit < left.value.size(); ++bit) {
		const Bit a = left.value[bit];
		const Bit b = right.value.at(bit);
		Bit known = circuit_.And(left.defined[bit], right.defined.at(bit));
		if (operation == SourceOp::Xor) {
			result.value.push_back(circuit_.Xor(a, b));
		} else {
			const bool and_operation = operation == SourceOp::And;
			result.value.push_back(and_operation ? circuit_.And(a, b) : circuit_.Or(a, b));
			const Bit known_a = circuit_.And(left.defined[bit], and_operation ? circuit_.Not(a) : a);
			const Bit known_b = circuit_.And(right.defined[bit], and_operation ? circuit_.Not(b) : b);
			known = circuit_.Or(known, circuit_.Or(known_a, known_b));
		}
		result.defined.push_back(known);
	}
	return result;
}

BitState WindowCompiler::Arithmetic(SourceOp operation, const std::vector<BitState> &args)
{
	const BitState &left = args.at(0);
	const BitState &right = args.at(1);
	Bit carry = args.size() > 2 ? args[2].value.at(0) : circuit_.Constant(false);
	Bit defined = args.size() > 2 ? args[2].defined.at(0) : circuit_.Constant(true);
	Bits operand = right.value;
	if (operation == SourceOp::Subtract) {
		for (Bit &bit : operand)
			bit = circuit_.Not(bit);
		carry = circuit_.Not(carry);
	}
	BitState result;
	Bit outgoing = missing_bit;
	result.value = circuit_.Add(left.value, operand, carry, outgoing);
	for (size_t bit = 0; bit < left.value.size(); ++bit) {
		defined = circuit_.And(defined, circuit_.And(left.defined[bit], right.defined.at(bit)));
		result.defined.push_back(defined);
	}
	return result;
}

BitState WindowCompiler::MultiplyLow(const BitState &left, const BitState &right)
{
	if (left.value.empty() || left.value.size() != right.value.size())
		throw std::logic_error("The original low product has unequal operand widths");
	const size_t width = left.value.size();
	const Bit zero = circuit_.Constant(false);
	Bits result(width, zero);
	for (size_t shift = 0; shift < width; ++shift) {
		const auto multiplier = right.value[shift];
		if (multiplier == zero)
			continue;
		Bits row(width, zero);
		for (size_t bit = shift; bit < width; ++bit)
			row[bit] = circuit_.And(multiplier, left.value[bit - shift]);
		Bit discarded = missing_bit;
		result = circuit_.Add(result, row, zero, discarded);
	}
	const auto defined = circuit_.And(circuit_.All(left.defined), circuit_.All(right.defined));
	return {std::move(result), Bits(width, defined)};
}

BitState WindowCompiler::ResultFlag(SourceFlag flag, const BitState &result)
{
	if (flag == SourceFlag::Sign)
		return {{result.value.back()}, {result.defined.back()}};
	if (flag == SourceFlag::Parity) {
		Bit parity = circuit_.Constant(true);
		Bit known = circuit_.Constant(true);
		for (size_t bit = 0; bit < std::min(size_t(8), result.value.size()); ++bit) {
			parity = circuit_.Xor(parity, result.value[bit]);
			known = circuit_.And(known, result.defined[bit]);
		}
		return {{parity}, {known}};
	}
	if (flag == SourceFlag::Zero) {
		Bit known_nonzero = circuit_.Constant(false);
		for (size_t bit = 0; bit < result.value.size(); ++bit)
			known_nonzero = circuit_.Or(known_nonzero, circuit_.And(result.value[bit], result.defined[bit]));
		return {{circuit_.Not(circuit_.Any(result.value))}, {circuit_.Or(known_nonzero, circuit_.All(result.defined))}};
	}
	throw std::logic_error("A result flag has no scalar transfer rule");
}

BitState WindowCompiler::Flag(const SourceValue &node, const std::vector<BitState> &args)
{
	const auto flag = static_cast<SourceFlag>(node.immediate & 255);
	const auto arithmetic = static_cast<SourceArithmetic>(node.immediate >> 8);
	const BitState &left = args.at(0);
	const BitState &right = args.at(1);
	const BitState &result = args.at(2);
	const BitState &carry = args.at(3);
	if (flag == SourceFlag::Parity || flag == SourceFlag::Sign || flag == SourceFlag::Zero)
		return ResultFlag(flag, result);
	if (arithmetic == SourceArithmetic::Logic)
		return {{circuit_.Constant(false)}, {circuit_.Constant(flag != SourceFlag::Auxiliary)}};
	const bool subtract = arithmetic == SourceArithmetic::Subtract;
	if (flag == SourceFlag::Overflow) {
		const Bit unequal = circuit_.Xor(left.value.back(), right.value.back());
		const Bit changed = circuit_.Xor(left.value.back(), result.value.back());
		const Bit defined = circuit_.And(result.defined.back(), circuit_.And(left.defined.back(), right.defined.back()));
		return {{circuit_.And(subtract ? unequal : circuit_.Not(unequal), changed)}, {defined}};
	}
	if (flag == SourceFlag::Auxiliary) {
		Bit known = carry.defined.at(0);
		for (size_t bit = 0; bit < 4; ++bit)
			known = circuit_.And(known, circuit_.And(left.defined.at(bit), right.defined.at(bit)));
		const Bit auxiliary = circuit_.Xor(circuit_.Xor(left.value.at(4), right.value.at(4)), result.value.at(4));
		return {{auxiliary}, {known}};
	}
	if (flag == SourceFlag::Carry) {
		Bits operand = right.value;
		Bit incoming = carry.value.at(0);
		if (subtract) {
			for (Bit &bit : operand)
				bit = circuit_.Not(bit);
			incoming = circuit_.Not(incoming);
		}
		Bit outgoing = missing_bit;
		circuit_.Add(left.value, operand, incoming, outgoing);
		const Bit defined = circuit_.And(carry.defined.at(0), circuit_.And(circuit_.All(left.defined), circuit_.All(right.defined)));
		return {{subtract ? circuit_.Not(outgoing) : outgoing}, {defined}};
	}
	throw std::logic_error("The arithmetic flag is not represented in the source circuit");
}

BitState WindowCompiler::Shift(const SourceValue &node, const std::vector<BitState> &args)
{
	BitState shifted = args.at(0);
	const BitState &count = args.at(1);
	const size_t width = shifted.value.size();
	const size_t count_width = width == 64 ? 6 : 5;
	const bool rotate = node.operation == SourceOp::RotateLeft || node.operation == SourceOp::RotateRight;
	const bool left = node.operation == SourceOp::ShiftLeft || node.operation == SourceOp::RotateLeft;
	const Bit zero = circuit_.Constant(false);
	const Bit one = circuit_.Constant(true);
	Bit count_defined = one;
	for (size_t index = 0; index < count_width; ++index) {
		const size_t distance = size_t(1) << index;
		if (rotate && distance >= width)
			break;
		const Bit choose = count.value.at(index);
		count_defined = circuit_.And(count_defined, count.defined.at(index));
		BitState next;
		for (size_t bit = 0; bit < width; ++bit) {
			size_t source = left ? (bit >= distance ? bit - distance : width) : bit + distance;
			if (rotate)
				source = left ? (bit + width - distance) % width : source % width;
			if (source >= width && node.operation == SourceOp::ShiftArithmetic)
				source = width - 1;
			const Bit value = source < width ? shifted.value[source] : zero;
			const Bit defined = source < width ? shifted.defined[source] : one;
			next.value.push_back(circuit_.Choose(choose, value, shifted.value[bit]));
			next.defined.push_back(circuit_.Choose(choose, defined, shifted.defined[bit]));
		}
		shifted = std::move(next);
	}
	for (Bit &bit : shifted.defined)
		bit = circuit_.And(bit, count_defined);
	return shifted;
}

BitState WindowCompiler::ShiftFlag(const SourceValue &node, const std::vector<BitState> &args)
{
	const auto flag = static_cast<SourceFlag>(node.immediate & 255);
	const auto operation = static_cast<SourceOp>(node.immediate >> 8);
	const bool rotate = node.operation == SourceOp::RotateFlag;
	const BitState &original = args.at(0);
	const BitState &count = args.at(1);
	const BitState &result = rotate ? original : args.at(2);
	const BitState &old = args.at(rotate ? 2 : 3);
	const size_t width = original.value.size();
	const size_t count_width = width == 64 ? 6 : 5;
	const Bit zero = circuit_.Constant(false);
	const Bit one = circuit_.Constant(true);
	const auto count_is = [&](size_t expected) {
		Bit equal = one;
		for (size_t bit = 0; bit < count_width; ++bit) {
			const Bit actual = count.value.at(bit);
			equal = circuit_.And(equal, (expected >> bit) & 1 ? actual : circuit_.Not(actual));
		}
		return equal;
	};
	Bit known_count = one;
	for (size_t bit = 0; bit < count_width; ++bit)
		known_count = circuit_.And(known_count, count.defined.at(bit));
	BitState next{{zero}, {zero}};
	if (flag == SourceFlag::Sign || flag == SourceFlag::Parity || flag == SourceFlag::Zero) {
		next = ResultFlag(flag, result);
	} else if (rotate) {
		const size_t carry_bit = operation == SourceOp::RotateLeft ? 0 : width - 1;
		if (flag == SourceFlag::Carry) {
			next = {{result.value[carry_bit]}, {result.defined[carry_bit]}};
		} else if (flag == SourceFlag::Overflow) {
			const size_t other = operation == SourceOp::RotateLeft ? carry_bit : width - 2;
			next.value.front() = circuit_.Xor(result.value.back(), result.value[other]);
			next.defined.front() = circuit_.And(count_is(1), circuit_.And(result.defined.back(), result.defined[other]));
		}
	} else if (flag == SourceFlag::Overflow) {
		Bit defined = count_is(1);
		Bit value = zero;
		if (operation == SourceOp::ShiftLeft) {
			value = circuit_.Xor(original.value.back(), result.value.back());
			defined = circuit_.And(defined, circuit_.And(original.defined.back(), result.defined.back()));
		} else if (operation == SourceOp::ShiftRight) {
			value = original.value.back();
			defined = circuit_.And(defined, original.defined.back());
		}
		next = {{value}, {defined}};
	} else if (flag == SourceFlag::Carry) {
		for (size_t amount = 1; amount < (size_t(1) << count_width); ++amount) {
			if (amount >= width && operation != SourceOp::ShiftArithmetic)
				continue;
			const size_t bit = operation == SourceOp::ShiftLeft ? width - amount : std::min(width, amount) - 1;
			const Bit used = count_is(amount);
			next.value.front() = circuit_.Or(next.value.front(), circuit_.And(used, original.value[bit]));
			next.defined.front() = circuit_.Or(next.defined.front(), circuit_.And(used, original.defined[bit]));
		}
	}
	const Bit unchanged = count_is(0);
	return {{circuit_.Choose(unchanged, old.value.at(0), next.value.front())},
		{circuit_.And(known_count, circuit_.Choose(unchanged, old.defined.at(0), next.defined.front()))}};
}

BitState WindowCompiler::Lower(const SourceValue &node, const std::vector<BitState> &args)
{
	switch (node.operation) {
	case SourceOp::Constant:
	case SourceOp::Undefined:
		return {circuit_.ConstantBits(node.bits, node.immediate),
			Bits(node.bits, circuit_.Constant(node.operation == SourceOp::Constant))};
	case SourceOp::ArithmeticFlag:
		return Flag(node, args);
	case SourceOp::ShiftFlag:
	case SourceOp::RotateFlag:
		return ShiftFlag(node, args);
	case SourceOp::Add:
	case SourceOp::Subtract:
		return Arithmetic(node.operation, args);
	case SourceOp::MulLow:
		return MultiplyLow(args.at(0), args.at(1));
	case SourceOp::And:
	case SourceOp::Or:
	case SourceOp::Xor:
		return Bitwise(node.operation, args.at(0), args.at(1));
	case SourceOp::ShiftLeft:
	case SourceOp::ShiftRight:
	case SourceOp::ShiftArithmetic:
	case SourceOp::RotateLeft:
	case SourceOp::RotateRight:
		return Shift(node, args);
	default: break;
	}
	if (args.empty())
		throw std::logic_error("An original image address or effect value needs a separately verified boundary input");
	const BitState &input = args.front();
	BitState result;
	switch (node.operation) {
	case SourceOp::Slice: {
		const size_t offset = static_cast<size_t>(node.immediate);
		if (offset > input.value.size() || node.bits > input.value.size() - offset)
			break;
		result.value.assign(input.value.begin() + offset, input.value.begin() + offset + node.bits);
		result.defined.assign(input.defined.begin() + offset, input.defined.begin() + offset + node.bits);
		return result;
	}
	case SourceOp::ZeroExtend:
	case SourceOp::SignExtend: {
		const bool sign = node.operation == SourceOp::SignExtend;
		result = input;
		result.value.resize(node.bits, sign ? input.value.back() : circuit_.Constant(false));
		result.defined.resize(node.bits, sign ? input.defined.back() : circuit_.Constant(true));
		return result;
	}
	case SourceOp::Insert: {
		const size_t offset = static_cast<size_t>(node.immediate);
		const BitState &part = args.at(1);
		if (offset > input.value.size() || part.value.size() > input.value.size() - offset)
			break;
		result = input;
		std::copy(part.value.begin(), part.value.end(), result.value.begin() + offset);
		std::copy(part.defined.begin(), part.defined.end(), result.defined.begin() + offset);
		return result;
	}
	case SourceOp::Not:
		result = input;
		for (Bit &bit : result.value)
			bit = circuit_.Not(bit);
		return result;
	case SourceOp::Equal: {
		const BitState differences = Bitwise(SourceOp::Xor, input, args.at(1));
		return ResultFlag(SourceFlag::Zero, differences);
	}
	case SourceOp::Select: {
		const Bit condition = input.value.at(0);
		const Bit known_condition = input.defined.at(0);
		const BitState &yes = args.at(1);
		const BitState &no = args.at(2);
		for (size_t bit = 0; bit < node.bits; ++bit) {
			const Bit yes_value = yes.value.at(bit);
			const Bit no_value = no.value.at(bit);
			const Bit equally_known = circuit_.And(circuit_.Not(circuit_.Xor(yes_value, no_value)),
				circuit_.And(yes.defined.at(bit), no.defined.at(bit)));
			result.value.push_back(circuit_.Choose(condition, yes_value, no_value));
			const Bit selected_known = circuit_.Choose(condition, yes.defined[bit], no.defined[bit]);
			result.defined.push_back(circuit_.Choose(known_condition, selected_known, equally_known));
		}
		return result;
	}
	default: break;
	}
	throw std::logic_error("The source operation has no verified scalar circuit");
}

Bit WindowCompiler::Guard(SourceValueId value)
{
	const BitState &predicate = Value(value);
	if (predicate.value.size() != 1)
		throw std::logic_error("A source branch does not have a one-bit original guard");
	return predicate.value.front();
}

Bits WindowCompiler::Rolling(const SourceEdge &edge, const LayoutRoll &roll, SourceValueId &input)
{
	Bits previous(32, missing_bit);
	for (uint32_t index = 0; index < entry_.logical_bits.size(); ++index) {
		const StateBit &bit = entry_.logical_bits[index];
		if (bit.kind == StateBitKind::Rolling)
			previous.at(bit.bit) = index;
	}
	if (std::find(previous.begin(), previous.end(), missing_bit) != previous.end())
		throw std::logic_error("The original phase does not carry the complete rolling word");
	Bit carry = missing_bit;
	const Bit zero = circuit_.Constant(false);
	const Bits sum = circuit_.Add(previous, circuit_.ConstantBits(32, roll.addend), zero, carry);
	Bits folded(32, zero);
	const SourceValueId accumulator = source_.blocks.at(edge.from.block.index).output.registers[0];
	const auto available = values_.find(edge.guard.valid() ? edge.guard : accumulator);
	if (available != values_.end()) {
		input = available->first;
		const BitState &data = available->second;
		const Bit defined = circuit_.All(data.defined);
		for (size_t bit = 0; bit < data.value.size(); ++bit)
			folded[bit % 32] = circuit_.Xor(folded[bit % 32], circuit_.And(data.value[bit], defined));
	}
	const Bits mask = circuit_.ConstantBits(32, roll.xor_mask);
	Bits next;
	for (size_t bit = 0; bit < 32; ++bit)
		next.push_back(circuit_.Xor(sum[(bit + 25) % 32], circuit_.Xor(folded[bit], mask[bit])));
	return next;
}

void RemoveUnusedComputations(uint32_t inputs, TransitionArmPlan &arm)
{
	const uint32_t original_predicate = arm.predicate_bit;
	std::vector<bool> live(arm.computations.size());
	const auto reference = [&](Bit bit) {
		if (bit >= inputs)
			live.at(bit - inputs) = true;
	};
	const auto use = [&](const LayoutBitBinding &binding) {
		if (binding.kind != LocalExpressionKind::Constant)
			reference(binding.left);
		if (binding.kind == LocalExpressionKind::And || binding.kind == LocalExpressionKind::Xor)
			reference(binding.right);
	};
	if (arm.trigger == TransitionTriggerKind::PurePredicate && original_predicate >= inputs) {
		// Both arms retain the same original predicate prefix.
		std::fill(live.begin(), live.begin() + (original_predicate - inputs + 1), true);
	}
	for (const LayoutBitBinding &binding : arm.bindings)
		use(binding);
	for (size_t index = live.size(); index > 0;) {
		--index;
		if (live[index])
			use(arm.computations[index]);
	}
	std::vector<Bit> new_ids(live.size(), missing_bit);
	std::vector<LayoutBitBinding> pruned;
	const auto replace = [&](Bit bit) { return bit < inputs ? bit : new_ids.at(bit - inputs); };
	const auto remap = [&](LayoutBitBinding binding) {
		if (binding.kind != LocalExpressionKind::Constant)
			binding.left = replace(binding.left);
		if (binding.kind == LocalExpressionKind::And || binding.kind == LocalExpressionKind::Xor)
			binding.right = replace(binding.right);
		return binding;
	};
	for (size_t index = 0; index < live.size(); ++index) {
		if (!live[index])
			continue;
		new_ids[index] = inputs + static_cast<uint32_t>(pruned.size());
		pruned.push_back(remap(arm.computations[index]));
	}
	for (LayoutBitBinding &binding : arm.bindings)
		binding = remap(binding);
	if (arm.trigger == TransitionTriggerKind::PurePredicate)
		arm.predicate_bit = replace(original_predicate);
	arm.computations = std::move(pruned);
}

void WindowCompiler::CompileArm(const SourceEdge &edge, const EncodingPlan &exit, const LayoutRoll &roll, uint32_t continuation,
	OwnedTransitionArm &arm)
{
	arm.logic.edge = edge.id;
	arm.target = exit.id;
	arm.witness.edge = edge.id;
	arm.witness.guard = edge.guard;
	arm.witness.rolling = roll;
	arm.logic.bindings.resize(exit.logical_bits.size());
	for (size_t index = 0; index < exit.logical_bits.size(); ++index) {
		const StateBit &bit = exit.logical_bits[index];
		if (bit.kind == StateBitKind::Value || bit.kind == StateBitKind::Definedness) {
			const SourceValueId source = edge.to.block.valid() ? Incoming(edge.to.block, bit.source, edge.id) : bit.source;
			const BitState &value = Value(source);
			const Bits &component = bit.kind == StateBitKind::Value ? value.value : value.defined;
			arm.logic.bindings[index] = {LocalExpressionKind::Input, component.at(bit.bit), 0};
		}
	}
	const Bits rolling = Rolling(edge, roll, arm.witness.rolling_input);
	for (size_t index = 0; index < exit.logical_bits.size(); ++index) {
		const StateBit &bit = exit.logical_bits[index];
		switch (bit.kind) {
		case StateBitKind::Rolling:
			arm.logic.bindings[index] = {LocalExpressionKind::Input, rolling.at(bit.bit), 0};
			break;
		case StateBitKind::Continuation:
			arm.logic.bindings[index] = {LocalExpressionKind::Constant, (continuation >> bit.bit) & 1u, 0};
			break;
		case StateBitKind::Phase:
			arm.logic.bindings[index] = {LocalExpressionKind::Constant, (uint32_t(exit.phase) >> bit.bit) & 1u, 0};
			break;
		default: break;
		}
	}
	arm.logic.computations = circuit_.computation();
	RemoveUnusedComputations(static_cast<uint32_t>(entry_.logical_bits.size()), arm.logic);
	const auto observed = DataObservations(source_);
	for (const auto &value : values_) {
		const auto &definition = source_.values[value.first.index];
		if (observed[value.first.index] && (definition.operation == SourceOp::Add || definition.operation == SourceOp::Subtract))
			arm.witness.data_arithmetic.push_back(value.first);
	}
}

bool Linear(const SourceRegionIR &source, const SourceBlock &block, const SourceEdge &edge)
{
	return block.effects.empty() && block.outgoing.size() == 1 && edge.role == SourceEdgeRole::Direct &&
		edge.from.block == block.id && edge.to.block.index < source.blocks.size() && edge.to.position == 0 &&
		!edge.guard.valid() && !edge.effect.valid() && source.blocks[edge.to.block.index].effects.empty() &&
		block.origin.unwind_rva == source.blocks[edge.to.block.index].origin.unwind_rva;
}

bool SourceBoundaries(const SourceRegionIR &source, std::vector<bool> &boundaries)
{
	std::vector<uint32_t> incoming(source.blocks.size());
	std::vector<bool> split(source.blocks.size(), false);
	for (size_t index = 0; index < source.edges.size(); ++index) {
		const SourceEdge &edge = source.edges[index];
		if (edge.id.index != index || (edge.from.block.valid() && edge.from.block.index >= source.blocks.size()) ||
			(edge.to.block.valid() && edge.to.block.index >= source.blocks.size()))
			return false;
		if (!edge.to.block.valid())
			continue;
		const SourceBlockId target = edge.to.block;
		++incoming[target.index];
		if (!edge.from.block.valid() || !Linear(source, source.blocks[edge.from.block.index], edge))
			split[target.index] = true;
	}
	for (size_t index = 0; index < source.blocks.size(); ++index) {
		const SourceBlock &block = source.blocks[index];
		if (block.id.index != index)
			return false;
		for (SourceEdgeId id : block.outgoing) {
			if (id.index >= source.edges.size() || source.edges[id.index].from.block != block.id)
				return false;
		}
		split[index] = split[index] || incoming[index] != 1 || !block.effects.empty();
	}
	boundaries = std::move(split);
	return true;
}

bool DataOperation(SourceOp operation)
{
	switch (operation) {
	case SourceOp::Add:
	case SourceOp::Subtract:
	case SourceOp::And:
	case SourceOp::Or:
	case SourceOp::Xor:
	case SourceOp::Not:
	case SourceOp::MulLow:
	case SourceOp::MulHighUnsigned:
	case SourceOp::MulHighSigned:
	case SourceOp::ShiftLeft:
	case SourceOp::ShiftRight:
	case SourceOp::ShiftArithmetic:
	case SourceOp::RotateLeft:
	case SourceOp::RotateRight:
	case SourceOp::Equal:
	case SourceOp::Select:
		return true;
	default: return false;
	}
}

bool ProducerOperation(SourceOp operation)
{
	return DataOperation(operation) || operation == SourceOp::ArithmeticFlag || operation == SourceOp::RotateFlag ||
		operation == SourceOp::ShiftFlag;
}

SourceValueId FindProducer(const SourceRegionIR &source, SourceBlockId block, SourceValueId value)
{
	std::vector<SourceValueId> pending{value};
	std::set<SourceValueId> visited;
	while (!pending.empty()) {
		const SourceValueId id = pending.back();
		pending.pop_back();
		if (id.index >= source.values.size() || !visited.insert(id).second)
			continue;
		const SourceValue &node = source.values[id.index];
		if (node.point.block != block)
			continue;
		if (ProducerOperation(node.operation))
			return id;
		pending.insert(pending.end(), node.operands.rbegin(), node.operands.rend());
	}
	return {};
}

bool FindConsumerCut(const SourceRegionIR &source, const SourceEdge &edge, SourceValueId consumer, CutConsumer kind, ConsumerCut &cut)
{
	const SourceBlock &target = source.blocks[edge.to.block.index];
	std::vector<SourceValueId> pending{consumer};
	std::set<SourceValueId> visited;
	while (!pending.empty()) {
		const SourceValueId id = pending.back();
		pending.pop_back();
		if (id.index >= source.values.size() || !visited.insert(id).second)
			continue;
		const SourceValue &node = source.values[id.index];
		if (node.point.block != target.id)
			continue;
		if (node.operation == SourceOp::Phi) {
			if (id == target.input.registers[4])
				continue;
			const auto phi = std::find_if(target.phis.begin(), target.phis.end(), [id](const SourcePhi &row) { return row.value == id; });
			if (phi == target.phis.end())
				continue;
			for (const SourcePhiInput &input : phi->incoming) {
				if (input.edge != edge.id)
					continue;
				const SourceValueId producer = FindProducer(source, edge.from.block, input.value);
				if (producer.valid()) {
					cut = {kind, edge.id, producer, input.value, consumer};
					return true;
				}
			}
		}
		pending.insert(pending.end(), node.operands.rbegin(), node.operands.rend());
	}
	return false;
}

std::vector<uint8_t> DataObservations(const SourceRegionIR &source)
{
	std::vector<std::pair<SourceValueId, uint8_t>> pending;
	std::vector<std::vector<SourceValueId>> phi_inputs(source.values.size());
	for (const SourceExit &exit : source.exits) {
		if (exit.kind == SourceExitKind::Return)
			pending.emplace_back(exit.state.registers[0], static_cast<uint8_t>(DataObservation::ReturnRax));
	}
	for (const SourceEffect &effect : source.effects) {
		pending.emplace_back(effect.address, static_cast<uint8_t>(DataObservation::EffectAddress));
		for (SourceValueId argument : effect.arguments)
			pending.emplace_back(argument, static_cast<uint8_t>(DataObservation::EffectArgument));
	}
	for (const SourceBlock &block : source.blocks) {
		for (const SourcePhi &phi : block.phis) {
			if (phi.value.index >= phi_inputs.size())
				continue;
			for (const SourcePhiInput &input : phi.incoming)
				phi_inputs[phi.value.index].push_back(input.value);
		}
	}
	std::vector<uint8_t> live(source.values.size());
	while (!pending.empty()) {
		const auto observation = pending.back();
		pending.pop_back();
		const SourceValueId id = observation.first;
		if (id.index >= live.size())
			continue;
		const uint8_t additional = observation.second & ~live[id.index];
		if (!additional)
			continue;
		live[id.index] |= additional;
		for (SourceValueId operand : source.values[id.index].operands)
			pending.emplace_back(operand, additional);
		for (SourceValueId incoming : phi_inputs[id.index])
			pending.emplace_back(incoming, additional);
	}
	return live;
}

std::vector<ConsumerCut> ConsumerBoundaries(const SourceRegionIR &source, const std::vector<bool> &required)
{
	std::vector<ConsumerCut> result;
	const std::vector<uint8_t> live = DataObservations(source);
	for (const SourceEdge &edge : source.edges) {
		if (!edge.from.block.valid() || !Linear(source, source.blocks[edge.from.block.index], edge) || required[edge.to.block.index])
			continue;
		const SourceBlock &block = source.blocks[edge.to.block.index];
		ConsumerCut cut;
		for (SourceValueId value : block.values) {
			if (value.index < live.size() && live[value.index] && source.values[value.index].bits > 1 &&
				DataOperation(source.values[value.index].operation) &&
				FindConsumerCut(source, edge, value, CutConsumer::Data, cut)) {
				cut.observation_roots = live[value.index];
				result.push_back(cut);
				break;
			}
		}
		for (SourceEdgeId outgoing : block.outgoing) {
			const SourceValueId guard = source.edges[outgoing.index].guard;
			if (FindConsumerCut(source, edge, guard, CutConsumer::Guard, cut)) {
				result.push_back(cut);
				break;
			}
		}
	}
	return result;
}

RegionWindow FormWindow(const SourceRegionIR &source, SourceBlockId start, size_t maximum,
	const std::vector<bool> &boundaries, std::vector<bool> &assigned)
{
	RegionWindow window;
	SourceBlockId current = start;
	for (;;) {
		const SourceBlock &block = source.blocks[current.index];
		assigned[current.index] = true;
		window.blocks.push_back(current);
		window.has_effects = window.has_effects || !block.effects.empty();
		if (window.blocks.size() >= maximum || block.outgoing.size() != 1)
			break;
		const SourceEdge &edge = source.edges[block.outgoing.front().index];
		if (!Linear(source, block, edge) || boundaries[edge.to.block.index] || assigned[edge.to.block.index])
			break;
		window.internal_edges.push_back(edge.id);
		current = edge.to.block;
	}
	window.outgoing = source.blocks[current.index].outgoing;
	return window;
}

std::vector<PredicationPlan> SourcePredications(const SourceRegionIR &source)
{
	std::vector<PredicationPlan> plans;
	for (const auto &block : source.blocks) {
		if (block.outgoing.size() != 2)
			continue;
		PredicationPlan plan;
		ProjectError unsupported;
		if (ProvePredication(source, block.id, plan, unsupported) &&
			!plan.arms[0].blocks.empty() && !plan.arms[1].blocks.empty())
			plans.push_back(std::move(plan));
	}
	return plans;
}

void MergePredications(const SourceRegionIR &source, const std::vector<PredicationPlan> &plans, RegionCandidate &candidate)
{
	constexpr size_t absent = size_t(-1);
	std::vector<size_t> by_block(source.blocks.size(), absent);
	std::vector<bool> removed(candidate.windows.size());
	for (size_t index = 0; index < candidate.windows.size(); ++index) {
		for (const auto block : candidate.windows[index].blocks)
			by_block[block.index] = index;
	}
	std::set<SourceBlockId> collapsed;
	for (const auto &plan : plans) {
		const size_t decision = by_block[plan.decision.index];
		const size_t join = by_block[plan.join.index];
		if (decision == absent || join == absent || removed[decision] || removed[join] ||
			candidate.windows[decision].predication.decision.valid() || candidate.windows[decision].blocks.back() != plan.decision ||
			candidate.windows[join].blocks.front() != plan.join)
			continue;
		std::set<SourceBlockId> arm_blocks;
		std::set<size_t> remove;
		for (const auto &arm : plan.arms) {
			for (const auto member : arm.blocks) {
				arm_blocks.insert(member);
				remove.insert(by_block[member.index]);
			}
		}
		const auto whole = [&](size_t index) {
			if (index == absent || index == decision || index == join || removed[index] ||
				candidate.windows[index].predication.decision.valid())
				return false;
			const auto &window = candidate.windows[index];
			return std::all_of(window.blocks.begin(), window.blocks.end(), [&](SourceBlockId block) { return arm_blocks.count(block) != 0; });
		};
		if (!std::all_of(remove.begin(), remove.end(), whole))
			continue;
		auto &origin = candidate.windows[decision];
		origin.predication = plan;
		origin.outgoing = {plan.arms[0].edges.back(), plan.arms[1].edges.back()};
		collapsed.insert(arm_blocks.begin(), arm_blocks.end());
		for (const auto index : remove)
			removed[index] = true;
	}
	std::vector<RegionWindow> merged;
	for (size_t index = 0; index < candidate.windows.size(); ++index) {
		if (!removed[index])
			merged.push_back(std::move(candidate.windows[index]));
	}
	candidate.windows = std::move(merged);
	auto &cuts = candidate.consumer_cuts;
	cuts.erase(std::remove_if(cuts.begin(), cuts.end(), [&](const ConsumerCut &cut) {
		return collapsed.count(source.edges[cut.edge.index].to.block) != 0;
	}), cuts.end());
}

bool VerifyWindows(const SourceRegionIR &source, const std::vector<RegionWindow> &windows)
{
	std::vector<bool> boundaries;
	if (!SourceBoundaries(source, boundaries))
		return false;
	std::vector<bool> covered(source.blocks.size());
	std::set<SourceBlockId> cuts;
	for (const RegionWindow &window : windows) {
		if (window.blocks.empty() || window.internal_edges.size() + 1 != window.blocks.size())
			return false;
		cuts.insert(window.blocks.front());
		bool effects = false;
		for (size_t index = 0; index < window.blocks.size(); ++index) {
			const SourceBlockId id = window.blocks[index];
			if (id.index >= covered.size() || covered[id.index] || (index && boundaries[id.index]))
				return false;
			covered[id.index] = true;
			const SourceBlock &block = source.blocks[id.index];
			effects = effects || !block.effects.empty();
			if (index + 1 != window.blocks.size()) {
				const SourceEdgeId edge = window.internal_edges[index];
				if (edge.index >= source.edges.size() || !Linear(source, block, source.edges[edge.index]) ||
					block.outgoing.front() != edge || source.edges[edge.index].to.block != window.blocks[index + 1])
					return false;
			} else if (!window.predication.decision.valid() && block.outgoing != window.outgoing) {
				return false;
			}
		}
		if (window.has_effects != effects)
			return false;
		if (window.predication.decision.valid()) {
			const auto &plan = window.predication;
			ProjectError invalid;
			if (effects || window.blocks.back() != plan.decision || !VerifyPredication(source, plan, invalid) ||
				window.outgoing != std::vector<SourceEdgeId>{plan.arms[0].edges.back(), plan.arms[1].edges.back()})
				return false;
			for (const auto &arm : plan.arms) {
				for (const auto id : arm.blocks) {
					if (covered[id.index])
						return false;
					covered[id.index] = true;
				}
			}
		}
	}
	for (const RegionWindow &window : windows) {
		for (SourceEdgeId id : window.outgoing) {
			const auto &edge = source.edges[id.index];
			if (edge.to.block.valid() && !cuts.count(edge.to.block))
				return false;
		}
	}
	return std::all_of(covered.begin(), covered.end(), [](bool present) { return present; });
}

bool VerifyCuts(const SourceRegionIR &source, const RegionCandidate &candidate)
{
	const std::vector<uint8_t> live = DataObservations(source);
	std::set<SourceBlockId> cuts;
	for (const RegionWindow &window : candidate.windows)
		cuts.insert(window.blocks.front());
	std::set<std::pair<SourceEdgeId, CutConsumer>> seen;
	for (const ConsumerCut &cut : candidate.consumer_cuts) {
		if (cut.edge.index >= source.edges.size() || !seen.emplace(cut.edge, cut.kind).second)
			return false;
		const SourceEdge &edge = source.edges[cut.edge.index];
		ConsumerCut expected;
		if (cut.consumer.index >= live.size() ||
			(cut.kind == CutConsumer::Data ? !live[cut.consumer.index] || cut.observation_roots != live[cut.consumer.index] : cut.observation_roots != 0) ||
			!edge.from.block.valid() || !Linear(source, source.blocks[edge.from.block.index], edge) || !cuts.count(edge.to.block) ||
			!FindConsumerCut(source, edge, cut.consumer, cut.kind, expected) ||
			cut.producer != expected.producer || cut.incoming != expected.incoming)
			return false;
		const SourceBlock &block = source.blocks[edge.to.block.index];
		switch (cut.kind) {
		case CutConsumer::Data:
			if (source.values[cut.consumer.index].bits <= 1 || !DataOperation(source.values[cut.consumer.index].operation))
				return false;
			break;
		case CutConsumer::Guard:
			if (std::none_of(block.outgoing.begin(), block.outgoing.end(), [&](SourceEdgeId id) { return source.edges[id.index].guard == cut.consumer; }))
				return false;
			break;
		default: return false;
		}
	}
	return true;
}

bool IsPureEdge(const SourceRegionIR &source, const SourceEdge &edge)
{
	if (edge.effect.valid() || edge.to.position)
		return false;
	switch (edge.role) {
	case SourceEdgeRole::Direct:
	case SourceEdgeRole::Taken:
	case SourceEdgeRole::NotTaken:
		return edge.to.block.index < source.blocks.size();
	case SourceEdgeRole::Exit:
		return edge.to.exit.index < source.exits.size() && source.exits[edge.to.exit.index].kind == SourceExitKind::Return;
	default: return false;
	}
}

bool IsNegation(const SourceRegionIR &source, SourceValueId value, SourceValueId other)
{
	if (value.index >= source.values.size() || other.index >= source.values.size())
		return false;
	const SourceValue &node = source.values[value.index];
	return node.operation == SourceOp::Not && node.operands.size() == 1 && node.operands.front() == other;
}

bool ConditionPlan(const SourceRegionIR &source, const RegionWindow &window, SourceValueId &predicate, bool &first_when_set)
{
	if (window.has_effects || window.outgoing.empty() || window.outgoing.size() > 2)
		return false;
	if (window.predication.decision.valid()) {
		predicate = window.predication.predicate;
		first_when_set = false;
		return true;
	}
	const SourceEdge &first = source.edges[window.outgoing.front().index];
	if (!IsPureEdge(source, first))
		return false;
	if (window.outgoing.size() == 1)
		return !first.guard.valid();
	const SourceEdge &second = source.edges[window.outgoing.back().index];
	if (!IsPureEdge(source, second))
		return false;
	if (IsNegation(source, second.guard, first.guard)) {
		predicate = first.guard;
		first_when_set = true;
		return true;
	}
	if (IsNegation(source, first.guard, second.guard)) {
		predicate = second.guard;
		first_when_set = false;
		return true;
	}
	return false;
}

bool DeriveWindowPhase(const SourceRegionIR &source, const RegionWindow &window, SourceValueId guard, bool first_when_set,
	const std::array<uint8_t, 32> &seed, const std::string &digest, const RegionCandidate &candidate, uint8_t phase,
	RegionTransition &transition, ProjectError &error)
{
	RegionTransition result;
	result.source = window.blocks.front();
	result.entry = LayoutId(result.source.index * 4 + phase);
	result.predication = window.predication;
	const EncodingPlan *entry = FindCandidateLayout(candidate, result.entry);
	if (!entry)
		return false;
	for (size_t index = 0; index < window.outgoing.size(); ++index) {
		const SourceEdge &edge = source.edges[window.outgoing[index].index];
		LayoutRoll roll;
		if (!BuildLayoutRoll(source, edge.id, phase, candidate.ordinal, seed, digest, roll, error))
			return false;
		const uint8_t target_phase = static_cast<uint8_t>((phase + roll.phase_step) % 4);
		const uint32_t target_index = edge.to.block.valid() ? edge.to.block.index : static_cast<uint32_t>(source.blocks.size()) + edge.to.exit.index;
		const EncodingPlan *target = FindCandidateLayout(candidate, LayoutId(target_index * 4 + target_phase));
		if (!target)
			return false;
		RegionWindow path = window;
		if (window.predication.decision.valid()) {
			const auto &selected = window.predication.arms.at(index);
			path.blocks.insert(path.blocks.end(), selected.blocks.begin(), selected.blocks.end());
			path.internal_edges.insert(path.internal_edges.end(), selected.edges.begin(), selected.edges.end() - 1);
		}
		WindowCompiler arm_compiler(source, path, *entry, candidate.carry_circuit);
		const Bit selection = guard.valid() ? arm_compiler.Guard(guard) : missing_bit;
		OwnedTransitionArm arm;
		arm.witness.preceding_edges = window.internal_edges;
		if (guard.valid()) {
			arm.logic.trigger = TransitionTriggerKind::PurePredicate;
			arm.logic.predicate_bit = selection;
			arm.logic.predicate_when_set = index == 0 ? first_when_set : !first_when_set;
		}
		arm_compiler.CompileArm(edge, *target, roll, target->cut.index, arm);
		if (window.predication.decision.valid())
			arm.witness.guard = source.edges[window.predication.arms[index].edges.front().index].guard;
		size_t scratch = 0;
		if (!CountTransitionTemporaryCodes(*entry, arm.logic, scratch) ||
			!BuildTransitionCodes(source, edge.id, phase, candidate.ordinal, seed, digest, scratch, arm.logic.temporary_codes, error))
			return false;
		result.arms.push_back(std::move(arm));
	}
	transition = std::move(result);
	return true;
}

bool LowerWindowPhase(const SourceRegionIR &source, const RegionWindow &window, SourceValueId guard, bool first_when_set,
	const std::array<uint8_t, 32> &seed, const std::string &digest, const RegionCandidate &candidate, uint8_t phase,
	RegionTransition &transition, ProjectError &error)
{
	RegionTransition result;
	if (!DeriveWindowPhase(source, window, guard, first_when_set, seed, digest, candidate, phase, result, error))
		return false;
	const EncodingPlan *entry = FindCandidateLayout(candidate, result.entry);
	std::vector<TransitionArmPlan> arms;
	if (!ResolveTransitionArms(candidate, result, arms))
		return false;
	TransitionFailure failure;
	if (!BuildTransitionNetwork(*entry, arms, candidate.local_circuit, result.network, &failure)) {
		const std::string check = failure.check ? failure.check : "unknown";
		return project_xml::Fail(error, SourceLocation(), "unproved-encoded-transition",
			"The " + check + " check failed at cut " + std::to_string(result.source.index) + ", phase " + std::to_string(phase) +
			(failure.index == uint32_t(-1) ? std::string() : ", index " + std::to_string(failure.index)), source.region_id);
	}
	transition = std::move(result);
	return true;
}

bool SameArm(const OwnedTransitionArm &first, const OwnedTransitionArm &second)
{
	const auto &a = first.witness;
	const auto &b = second.witness;
	if (first.target != second.target || a.edge != b.edge || a.guard != b.guard || a.preceding_edges != b.preceding_edges ||
		a.rolling_input != b.rolling_input || a.data_arithmetic != b.data_arithmetic || a.rolling.source_edge != b.rolling.source_edge ||
		a.rolling.phase_step != b.rolling.phase_step || a.rolling.addend != b.rolling.addend || a.rolling.xor_mask != b.rolling.xor_mask)
		return false;
	const TransitionArmPlan &x = first.logic;
	const TransitionArmPlan &y = second.logic;
	const auto same_bit = [](const LayoutBitBinding &left, const LayoutBitBinding &right) {
		return left.kind == right.kind && left.left == right.left && left.right == right.right;
	};
	return x.edge == y.edge && x.trigger == y.trigger && x.predicate_bit == y.predicate_bit &&
		x.predicate_when_set == y.predicate_when_set &&
		std::equal(x.bindings.begin(), x.bindings.end(), y.bindings.begin(), y.bindings.end(), same_bit) &&
		std::equal(x.computations.begin(), x.computations.end(), y.computations.begin(), y.computations.end(), same_bit) &&
		std::equal(x.temporary_codes.begin(), x.temporary_codes.end(), y.temporary_codes.begin(), y.temporary_codes.end(),
			[](const TileCode &left, const TileCode &right) { return left.forward == right.forward && left.inverse == right.inverse; });
}

bool RecordReachablePhases(const SourceRegionIR &source, const RegionCandidate &candidate, const std::array<uint8_t, 32> &seed,
	const std::string &digest, std::vector<uint8_t> &reachable, ProjectError &error)
{
	std::vector<const RegionWindow *> cuts(source.blocks.size());
	for (const RegionWindow &window : candidate.windows)
		cuts[window.blocks.front().index] = &window;
	std::vector<std::pair<SourceBlockId, uint8_t>> pending;
	for (const SourceEntry &entry : source.entries) {
		if (entry.edge.index >= source.edges.size())
			return false;
		const auto &edge = source.edges[entry.edge.index];
		if (edge.role != SourceEdgeRole::Entry || edge.to.position != 0)
			return false;
		pending.emplace_back(edge.to.block, 0);
	}
	if (pending.empty())
		return false;
	reachable.assign(source.blocks.size(), 0);
	while (!pending.empty()) {
		const auto item = pending.back();
		pending.pop_back();
		const SourceBlockId cut = item.first;
		if (cut.index >= cuts.size() || !cuts[cut.index])
			return false;
		const uint8_t bit = static_cast<uint8_t>(1u << item.second);
		if (reachable[cut.index] & bit)
			continue;
		reachable[cut.index] |= bit;
		const RegionWindow &window = *cuts[cut.index];
		for (SourceEdgeId id : window.outgoing) {
			const SourceEdge &edge = source.edges[id.index];
			if (!edge.to.block.valid() || edge.to.position)
				continue;
			LayoutRoll roll;
			if (!BuildLayoutRoll(source, id, item.second, candidate.ordinal, seed, digest, roll, error))
				return false;
			pending.emplace_back(edge.to.block, static_cast<uint8_t>((item.second + roll.phase_step) % 4));
		}
	}
	return true;
}

} // namespace

bool PlanRegionCandidates(const SourceRegionIR &source, std::vector<RegionCandidate> &candidates, ProjectError &error)
{
	if (!source.private_unwind_calls.empty())
		return project_xml::Fail(error, SourceLocation(), "unsupported-backend-private-unwind",
			"RegionVM output cannot restore an active private Win64 exception chain",
			"Region=" + source.region_id + ", RVA=" + project_xml::FormatRva(source.private_unwind_calls.begin()->first));
	std::vector<bool> required;
	if (source.blocks.empty() || !SourceBoundaries(source, required))
		return project_xml::Fail(error, SourceLocation(), "invalid-rewrite-source", "The frozen source graph has inconsistent original blocks or edges", source.region_id);
	const std::vector<ConsumerCut> derived = ConsumerBoundaries(source, required);
	const auto predications = SourcePredications(source);
	std::vector<RegionCandidate> planned;
	for (uint32_t ordinal = 0; ordinal < 8; ++ordinal) {
		const size_t maximum = 32;
		RegionCandidate candidate;
		candidate.ordinal = ordinal;
		candidate.carry_circuit = (ordinal & 1u) ? CarryCircuit::Grouped : CarryCircuit::Ripple;
		const uint32_t guard_family = predications.empty() ? 4u : 2u;
		candidate.local_circuit = (ordinal & guard_family) ? CircuitFamily::Shannon : CircuitFamily::AlgebraicNormalForm;
		candidate.predication_enabled = !predications.empty() && (ordinal & 4u);
		std::vector<bool> boundaries = required;
		for (const ConsumerCut &cut : derived) {
			const uint32_t family = cut.kind == CutConsumer::Data ? 2u : guard_family;
			if (ordinal & family) {
				boundaries[source.edges[cut.edge.index].to.block.index] = true;
				candidate.consumer_cuts.push_back(cut);
			}
		}
		std::vector<bool> assigned(source.blocks.size());
		for (size_t index = 0; index < source.blocks.size(); ++index) {
			if (boundaries[index])
				candidate.windows.push_back(FormWindow(source, source.blocks[index].id, maximum, boundaries, assigned));
		}
		for (size_t index = 0; index < source.blocks.size(); ++index) {
			if (!assigned[index])
				candidate.windows.push_back(FormWindow(source, source.blocks[index].id, maximum, boundaries, assigned));
		}
		std::sort(candidate.windows.begin(), candidate.windows.end(), [](const RegionWindow &left, const RegionWindow &right) {
			return left.blocks.front() < right.blocks.front();
		});
		if (candidate.predication_enabled)
			MergePredications(source, predications, candidate);
		if (!VerifyWindows(source, candidate.windows) || !VerifyCuts(source, candidate))
			return project_xml::Fail(error, SourceLocation(), "invalid-rewrite-window", "A candidate does not cover the complete original graph", source.region_id);
		planned.push_back(std::move(candidate));
	}
	candidates = std::move(planned);
	return true;
}

bool VerifyCandidatePlan(const SourceRegionIR &source, const RegionCandidate &candidate, ProjectError &error)
{
	std::vector<RegionCandidate> expected;
	if (!PlanRegionCandidates(source, expected, error))
		return false;
	const auto invalid = [&]() {
		return project_xml::Fail(error, SourceLocation(), "invalid-rewrite-candidate", "The candidate differs from the original window and consumer plan", source.region_id);
	};
	if (candidate.ordinal >= expected.size())
		return invalid();
	const RegionCandidate &plan = expected[candidate.ordinal];
	if (plan.carry_circuit != candidate.carry_circuit || plan.local_circuit != candidate.local_circuit ||
		plan.predication_enabled != candidate.predication_enabled ||
		!std::equal(plan.windows.begin(), plan.windows.end(), candidate.windows.begin(), candidate.windows.end(),
			[](const RegionWindow &a, const RegionWindow &b) {
				return a.blocks == b.blocks && a.internal_edges == b.internal_edges && a.outgoing == b.outgoing &&
					a.has_effects == b.has_effects && SamePredication(a.predication, b.predication);
			}) ||
		!std::equal(plan.consumer_cuts.begin(), plan.consumer_cuts.end(), candidate.consumer_cuts.begin(), candidate.consumer_cuts.end(),
			[](const ConsumerCut &a, const ConsumerCut &b) {
				return a.kind == b.kind && a.edge == b.edge && a.producer == b.producer && a.incoming == b.incoming &&
					a.consumer == b.consumer && a.observation_roots == b.observation_roots;
			}))
		return invalid();
	return true;
}

bool PreferRegionCandidate(const RegionCandidate &candidate, const RegionCandidate &incumbent)
{
	const auto evidence = [](const RegionCandidate &value) {
		bool data = false;
		bool guard = false;
		for (const ConsumerCut &cut : value.consumer_cuts) {
			data = data || cut.kind == CutConsumer::Data;
			guard = guard || cut.kind == CutConsumer::Guard;
		}
		const bool predicated = std::any_of(value.windows.begin(), value.windows.end(),
			[](const RegionWindow &window) { return window.predication.decision.valid(); });
		return std::make_tuple(value.result.native_verified, predicated, value.result.source_arithmetic_count, data, guard);
	};
	const auto left = evidence(candidate);
	const auto right = evidence(incumbent);
	if (left != right)
		return left > right;
	const auto shape = [](const RegionCandidate &value) {
		std::vector<std::tuple<std::vector<SourceBlockId>, std::vector<SourceEdgeId>, std::vector<SourceEdgeId>, bool>> result;
		for (const RegionWindow &window : value.windows)
			result.emplace_back(window.blocks, window.internal_edges, window.outgoing, window.has_effects);
		return result;
	};
	const auto candidate_shape = shape(candidate);
	const auto incumbent_shape = shape(incumbent);
	if (candidate_shape != incumbent_shape)
		return candidate_shape < incumbent_shape;
	return candidate.ordinal < incumbent.ordinal;
}

const EncodingPlan *FindCandidateLayout(const RegionCandidate &candidate, LayoutId layout)
{
	const auto found = std::lower_bound(candidate.layouts.begin(), candidate.layouts.end(), layout,
		[](const EncodingPlan &existing, LayoutId desired) { return existing.id < desired; });
	return found != candidate.layouts.end() && found->id == layout ? &*found : nullptr;
}

bool ResolveTransitionArms(const RegionCandidate &candidate, const RegionTransition &transition,
	std::vector<TransitionArmPlan> &arms)
{
	std::vector<TransitionArmPlan> result;
	for (const OwnedTransitionArm &owned : transition.arms) {
		TransitionArmPlan arm = owned.logic;
		arm.exit = FindCandidateLayout(candidate, owned.target);
		if (!arm.exit || arm.edge != owned.witness.edge)
			return false;
		result.push_back(std::move(arm));
	}
	arms = std::move(result);
	return true;
}

bool LowerRegionCandidate(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, RegionCandidate &candidate, ProjectError &error, PhaseCoverage coverage)
{
	if (!VerifyCandidatePlan(source, candidate, error))
		return false;
	std::vector<SourceBlockId> cuts;
	for (const RegionWindow &window : candidate.windows)
		cuts.push_back(window.blocks.front());
	if (!BuildRegionLayouts(source, cuts, seed, input_sha256, candidate.ordinal, candidate.layouts, error))
		return false;
	std::vector<uint8_t> phases(source.blocks.size(), 0x0f);
	if (coverage == PhaseCoverage::Reachable && !RecordReachablePhases(source, candidate, seed, input_sha256, phases, error)) {
		if (error.reason.empty())
			project_xml::Fail(error, SourceLocation(), "invalid-rewrite-ingress", "Cannot resolve the reachable phase layouts from the original entries", source.region_id);
		return false;
	}
	candidate.transitions.clear();
	candidate.pending_windows.clear();
	for (const RegionWindow &window : candidate.windows) {
		const uint8_t active = phases[window.blocks.front().index];
		if (!active)
			continue;
		SourceValueId guard;
		bool first_when_set = false;
		if (!ConditionPlan(source, window, guard, first_when_set)) {
			candidate.pending_windows.push_back({window.blocks.front(), window.has_effects ? "original-effect-bridge-required" : "original-control-bridge-required"});
			continue;
		}
		std::vector<RegionTransition> lowered;
		try {
			for (uint8_t phase = 0; phase < 4; ++phase) {
				if (!(active & (1u << phase)))
					continue;
				RegionTransition result;
				if (!LowerWindowPhase(source, window, guard, first_when_set, seed, input_sha256, candidate, phase, result, error)) {
					if (error.reason.empty())
						project_xml::Fail(error, SourceLocation(), "unproved-encoded-transition", "The original window has no verified encoded transition", source.region_id);
					return false;
				}
				lowered.push_back(std::move(result));
			}
		} catch (const std::logic_error &) {
			candidate.pending_windows.push_back({window.blocks.front(), "unrepresented-original-value"});
			continue;
		}
		candidate.transitions.insert(candidate.transitions.end(), std::make_move_iterator(lowered.begin()), std::make_move_iterator(lowered.end()));
	}
	return true;
}

bool VerifyCandidateSourceBinding(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, const RegionCandidate &candidate, const RegionTransition &transition, ProjectError &error)
{
	const auto invalid = [&]() {
		return project_xml::Fail(error, SourceLocation(), "unproved-source-transition",
			"The encoded transition differs from the source window, original guard, or edge binding", source.region_id);
	};
	if (!VerifyCandidatePlan(source, candidate, error))
		return false;
	std::vector<SourceBlockId> cuts;
	for (const RegionWindow &item : candidate.windows)
		cuts.push_back(item.blocks.front());
	std::vector<EncodingPlan> layouts;
	if (!BuildRegionLayouts(source, cuts, seed, input_sha256, candidate.ordinal, layouts, error) ||
		!std::equal(layouts.begin(), layouts.end(), candidate.layouts.begin(), candidate.layouts.end(), SameEncodingPlan))
		return invalid();
	const auto window = std::find_if(candidate.windows.begin(), candidate.windows.end(), [&](const RegionWindow &item) {
		return item.blocks.front() == transition.source;
	});
	const EncodingPlan *entry = FindCandidateLayout(candidate, transition.entry);
	SourceValueId guard;
	bool first_when_set = false;
	if (!entry || entry->cut != transition.source || window == candidate.windows.end() ||
		!ConditionPlan(source, *window, guard, first_when_set))
		return invalid();
	try {
		RegionTransition original;
		if (!DeriveWindowPhase(source, *window, guard, first_when_set, seed, input_sha256, candidate, entry->phase, original, error) ||
			original.entry != transition.entry ||
			!SamePredication(original.predication, transition.predication) ||
			!std::equal(original.arms.begin(), original.arms.end(), transition.arms.begin(), transition.arms.end(), SameArm))
			return invalid();
	} catch (const std::logic_error &) {
		return invalid();
	}
	return true;
}

bool VerifyCandidateTransition(const SourceRegionIR &source, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, const RegionCandidate &candidate, const RegionTransition &transition, ProjectError &error)
{
	if (!VerifyCandidateSourceBinding(source, seed, input_sha256, candidate, transition, error))
		return false;
	const EncodingPlan *entry = FindCandidateLayout(candidate, transition.entry);
	std::vector<TransitionArmPlan> arms;
	if (!entry || !ResolveTransitionArms(candidate, transition, arms) || !VerifyTransitionNetwork(*entry, arms, transition.network))
		return project_xml::Fail(error, SourceLocation(), "unproved-source-transition",
			"The encoded transition differs from the checked original window and transition graph", source.region_id);
	return true;
}

} // namespace regionvm
