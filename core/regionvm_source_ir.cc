#include "precompiled.h"
#include "regionvm_source_ir.h"
#include "regionvm_project_xml.h"
#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <set>
#include <utility>

namespace regionvm {
namespace {

bool IntegerWidth(uint16_t width)
{
	return width == 8 || width == 16 || width == 32 || width == 64;
}

uint64_t Mask(unsigned width)
{
	return width >= 64 ? ~uint64_t(0) : (uint64_t(1) << width) - 1;
}

uint64_t Sign(unsigned width)
{
	return uint64_t(1) << (width - 1);
}

bool FullyDefined(const SourceRuntimeBits &bits)
{
	return (bits.defined_mask & Mask(bits.bits)) == Mask(bits.bits);
}

uint64_t ExtendSigned(uint64_t value, unsigned width)
{
	value &= Mask(width);
	return value & Sign(width) ? value | ~Mask(width) : value;
}

bool Parity(uint64_t value)
{
	auto byte = static_cast<uint8_t>(value);
	byte = (byte ^ (byte >> 4)) & 15;
	return ((0x9669u >> byte) & 1) != 0;
}

SourceRuntimeBits Shift(SourceOp operation, const SourceRuntimeBits &a, const SourceRuntimeBits &b)
{
	const unsigned width = a.bits;
	const unsigned counter_bits = width == 64 ? 6 : 5;
	const unsigned count = static_cast<unsigned>(b.value & Mask(counter_bits));
	const uint64_t mask = Mask(width);
	const uint64_t input = a.value & mask;
	const uint64_t known = a.defined_mask & mask;
	uint64_t bits = input;
	uint64_t defined = known;
	if (count) {
		const unsigned fill = std::min(count, width);
		if (operation == SourceOp::ShiftLeft) {
			bits = count < width ? (input << count) & mask : 0;
			defined = (count < width ? (known << count) & mask : 0) | Mask(fill);
		} else {
			const uint64_t high = mask ^ Mask(width - fill);
			bits = count < width ? input >> count : 0;
			defined = count < width ? known >> count : 0;
			if (operation == SourceOp::ShiftRight) {
				defined |= high;
			} else {
				if (input & Sign(width))
					bits |= high;
				if (known & Sign(width))
					defined |= high;
			}
		}
	}
	if ((b.defined_mask & Mask(counter_bits)) != Mask(counter_bits))
		defined = 0;
	return {a.bits, bits, defined};
}

SourceRuntimeBits Rotate(SourceOp operation, const SourceRuntimeBits &a, const SourceRuntimeBits &b)
{
	const unsigned width = a.bits;
	const uint64_t mask = Mask(width);
	const uint64_t count_mask = width - 1;
	const unsigned count = static_cast<unsigned>(b.value & count_mask);
	const auto apply = [&](uint64_t value) {
		value &= mask;
		if (!count)
			return value;
		const unsigned left = operation == SourceOp::RotateLeft ? count : width - count;
		return ((value << left) | (value >> (width - left))) & mask;
	};
	const uint64_t known = ((b.defined_mask & count_mask) == count_mask) ? apply(a.defined_mask) : 0;
	return {a.bits, apply(a.value), known};
}

bool RotateFlag(const SourceValue &node, const std::vector<SourceRuntimeBits> &args, uint64_t choice, SourceRuntimeBits &result)
{
	if (node.bits != 1 || args.size() != 3 || args[2].bits != 1 || !IntegerWidth(args[0].bits))
		return false;
	const unsigned width = args[0].bits;
	// The value rotates modulo its width. CF and OF use the architectural count mask before that reduction.
	const uint64_t count_mask = Mask(width == 64 ? 6 : 5);
	const unsigned count = static_cast<unsigned>(args[1].value & count_mask);
	const bool known = (args[1].defined_mask & count_mask) == count_mask;
	const bool left = static_cast<SourceOp>(node.immediate >> 8) == SourceOp::RotateLeft;
	if (!count) {
		result = {1, args[2].value & 1, known ? args[2].defined_mask & 1 : 0};
		return true;
	}
	const unsigned carry_bit = left ? 0 : width - 1;
	const auto &rotated = args[0];
	if (static_cast<SourceFlag>(node.immediate & 255) == SourceFlag::Carry) {
		result = {1, (rotated.value >> carry_bit) & 1, known ? (rotated.defined_mask >> carry_bit) & 1 : 0};
	} else if (count == 1) {
		const unsigned other_bit = left ? carry_bit : width - 2;
		const uint64_t required = Sign(width) | (uint64_t(1) << other_bit);
		result = {1, ((rotated.value >> (width - 1)) ^ (rotated.value >> other_bit)) & 1,
			known && (rotated.defined_mask & required) == required};
	} else {
		result = {1, choice & 1, 0};
	}
	return true;
}

SourceRuntimeBits ResultFlag(SourceFlag flag, const SourceRuntimeBits &result)
{
	const uint64_t mask = Mask(result.bits);
	const uint64_t value = result.value & mask;
	switch (flag) {
	case SourceFlag::Parity: {
		const uint64_t low = mask & 0xff;
		return {1, Parity(value), (result.defined_mask & low) == low};
	}
	case SourceFlag::Zero:
		return {1, value == 0, FullyDefined(result) || (value & result.defined_mask) != 0};
	case SourceFlag::Sign:
		return {1, (value & Sign(result.bits)) != 0, (result.defined_mask & Sign(result.bits)) != 0};
	default:
		return {};
	}
}

bool RepeatedArithmeticOperand(const SourceValue &node)
{
	return node.operands.size() >= 2 && node.operands[0].valid() && node.operands[0] == node.operands[1];
}

unsigned BitPossibilities(const SourceRuntimeBits &value, uint64_t bit)
{
	return value.defined_mask & bit ? 1u << ((value.value & bit) != 0) : 3u;
}

bool SingleBitPossibility(unsigned possibilities)
{
	return possibilities == 1 || possibilities == 2;
}

struct ArithmeticDefinedness {
	uint64_t result_mask = 0;
	unsigned flag_mask = 0;
};

ArithmeticDefinedness AnalyzeArithmetic(bool subtract, const SourceRuntimeBits &a, const SourceRuntimeBits &b,
	const SourceRuntimeBits &carry, bool repeated_operand)
{
	ArithmeticDefinedness defined;
	const auto record_flag = [&](SourceFlag flag, unsigned possibilities) {
		if (SingleBitPossibility(possibilities))
			defined.flag_mask |= 1u << static_cast<unsigned>(flag);
	};
	unsigned incoming = BitPossibilities(carry, 1);
	// Keep zero prefixes and low-byte parity grouped by their carry or borrow.
	unsigned zero_prefix = incoming;
	bool nonzero_possible = false;
	std::array<unsigned, 2> parity{{incoming & 1, incoming >> 1}};
	for (unsigned index = 0; index < a.bits; ++index) {
		const uint64_t bit = uint64_t(1) << index;
		const unsigned left = BitPossibilities(a, bit);
		const unsigned right = BitPossibilities(b, bit);
		unsigned outgoing = 0;
		unsigned next_zero_prefix = 0;
		std::array<unsigned, 2> next_parity{};
		unsigned result_bit = 0;
		unsigned overflow = 0;
		for (int lhs = 0; lhs < 2; ++lhs) {
			if (!(left & (1u << lhs)))
				continue;
			for (int rhs = 0; rhs < 2; ++rhs) {
				if (!(right & (1u << rhs)) || (repeated_operand && lhs != rhs))
					continue;
				for (int in = 0; in < 2; ++in) {
					if (!(incoming & (1u << in)))
						continue;
					const int digit = subtract ? lhs - rhs - in : lhs + rhs + in;
					const unsigned result = static_cast<unsigned>(digit) & 1;
					const unsigned out = subtract ? digit < 0 : digit >= 2;
					outgoing |= 1u << out;
					result_bit |= 1u << result;
					if (result == 0)
						next_zero_prefix |= (zero_prefix >> in & 1u) << out;
					if (index < 8) {
						const unsigned prefix_parity = parity[in];
						next_parity[out] |= result ? ((prefix_parity & 1u) << 1) | (prefix_parity >> 1) : prefix_parity;
					}
					// At the sign bit, differing input and output carries (or borrows) mean signed overflow.
					overflow |= 1u << (in ^ out);
				}
			}
		}
		if (SingleBitPossibility(result_bit))
			defined.result_mask |= bit;
		nonzero_possible |= (result_bit & 2u) != 0;
		incoming = outgoing;
		zero_prefix = next_zero_prefix;
		parity = next_parity;
		if (index == 3)
			record_flag(SourceFlag::Auxiliary, outgoing);
		if (index + 1 == std::min<unsigned>(8, a.bits))
			record_flag(SourceFlag::Parity, parity[0] | parity[1]);
		if (index + 1 == a.bits) {
			record_flag(SourceFlag::Sign, result_bit);
			record_flag(SourceFlag::Overflow, overflow);
		}
	}
	record_flag(SourceFlag::Carry, incoming);
	if (!nonzero_possible || !zero_prefix)
		defined.flag_mask |= 1u << static_cast<unsigned>(SourceFlag::Zero);
	return defined;
}

bool ArithmeticFlag(const SourceValue &node, const std::vector<SourceRuntimeBits> &args, uint64_t choice, SourceRuntimeBits &res)
{
	if (args.size() != 4 || args[0].bits != args[1].bits || args[0].bits != args[2].bits || args[3].bits != 1)
		return false;
	const auto flag = static_cast<SourceFlag>(node.immediate & 0xff);
	const auto formula = static_cast<SourceArithmetic>(node.immediate >> 8);
	res = ResultFlag(flag, args[2]);
	if (res.bits && (res.defined_mask || formula == SourceArithmetic::Logic))
		return true;
	const unsigned width = args[0].bits;
	const uint64_t mask = Mask(width);
	const uint64_t lhs = args[0].value & mask;
	const uint64_t rhs = args[1].value & mask;
	const uint64_t output = args[2].value & mask;
	const bool carry = (args[3].value & 1) != 0;
	const uint64_t known = args[0].defined_mask & args[1].defined_mask;
	const bool subtract = formula == SourceArithmetic::Subtract;
	if (formula == SourceArithmetic::Logic) {
		if (flag == SourceFlag::Auxiliary)
			res = {1, choice & 1, 0};
		else if (flag == SourceFlag::Carry || flag == SourceFlag::Overflow)
			res = {1, 0, 1};
		else
			return false;
		return true;
	}
	if (!res.bits) {
		switch (flag) {
		case SourceFlag::Carry:
			res = {1, subtract ? (lhs < rhs || (carry && lhs == rhs)) : (lhs > mask - rhs || (carry && lhs == mask - rhs)),
				(known & mask) == mask && FullyDefined(args[3])};
			break;
		case SourceFlag::Auxiliary:
			if (width < 8)
				return false;
			res = {1, ((lhs ^ rhs ^ output) & 0x10) != 0, (known & 0xf) == 0xf && FullyDefined(args[3])};
			break;
		case SourceFlag::Overflow: {
			const uint64_t unequal = lhs ^ rhs;
			res = {1, (((subtract ? unequal : ~unequal) & (lhs ^ output)) & Sign(width)) != 0,
				(known & Sign(width)) != 0 && (args[2].defined_mask & Sign(width)) != 0};
			break;
		}
		default:
			return false;
		}
	}
	if (!res.defined_mask) {
		const auto defined = AnalyzeArithmetic(subtract, args[0], args[1], args[3], RepeatedArithmeticOperand(node));
		res.defined_mask = (defined.flag_mask >> static_cast<unsigned>(flag)) & 1u;
	}
	return true;
}

bool ShiftFlag(const SourceValue &node, const std::vector<SourceRuntimeBits> &args, uint64_t choice, SourceRuntimeBits &res)
{
	if (args.size() != 4 || args[0].bits != args[2].bits || args[3].bits != 1)
		return false;
	const auto flag = static_cast<SourceFlag>(node.immediate & 0xff);
	const auto shift = static_cast<SourceOp>(node.immediate >> 8);
	const unsigned width = args[0].bits;
	const unsigned counter_bits = width == 64 ? 6 : 5;
	const unsigned count = static_cast<unsigned>(args[1].value & Mask(counter_bits));
	const bool known_count = (args[1].defined_mask & Mask(counter_bits)) == Mask(counter_bits);
	if (!count) {
		res = {1, args[3].value & 1, known_count ? args[3].defined_mask & 1 : 0};
		return true;
	}
	res = ResultFlag(flag, args[2]);
	if (res.bits) {
		if (!known_count)
			res.defined_mask = 0;
		return true;
	}
	if (flag == SourceFlag::Auxiliary || (flag == SourceFlag::Overflow && count != 1) ||
		(flag == SourceFlag::Carry && shift != SourceOp::ShiftArithmetic && count >= width)) {
		res = {1, choice & 1, 0};
		return true;
	}
	const uint64_t original = args[0].value & Mask(width);
	const uint64_t known = args[0].defined_mask;
	if (flag == SourceFlag::Carry) {
		const unsigned bit = shift == SourceOp::ShiftLeft ? width - count : std::min(width, count) - 1;
		res = {1, (original >> bit) & 1, known_count ? (known >> bit) & 1 : 0};
		return true;
	}
	if (flag == SourceFlag::Overflow) {
		const uint64_t sign = Sign(width);
		if (shift == SourceOp::ShiftArithmetic)
			res = {1, 0, known_count};
		else if (shift == SourceOp::ShiftRight)
			res = {1, (original & sign) != 0, known_count && (known & sign) != 0};
		else
			res = {1, ((original ^ args[2].value) & sign) != 0,
				known_count && (known & sign) && (args[2].defined_mask & sign)};
		return true;
	}
	return false;
}

bool DivideValue(const SourceValue &node, const std::vector<SourceRuntimeBits> &args, SourceRuntimeBits &result)
{
	if (args.size() != 3 || !IntegerWidth(args[0].bits) || args[0].bits != args[1].bits || args[0].bits != args[2].bits ||
		node.immediate > static_cast<uint64_t>(SourceDivision::Signed))
		return false;
	const unsigned width = args[0].bits;
	const bool guard = node.operation == SourceOp::DivideValid;
	if (node.bits != (guard ? 1 : width))
		return false;
	const uint64_t mask = Mask(width);
	const uint64_t sign = Sign(width);
	const bool signed_divide = node.immediate == static_cast<uint64_t>(SourceDivision::Signed);
	uint64_t low = args[0].value & mask;
	uint64_t remainder = args[1].value & mask;
	uint64_t divisor = args[2].value & mask;
	const bool negative_dividend = signed_divide && (remainder & sign);
	const bool negative_divisor = signed_divide && (divisor & sign);
	const bool negative_quotient = negative_dividend != negative_divisor;
	if (negative_dividend) {
		// Negate the double-width dividend as two words, including the most negative dividend.
		low = -low & mask;
		remainder = (~remainder + (low == 0)) & mask;
	}
	if (negative_divisor)
		divisor = -divisor & mask;
	bool succeeds = divisor && remainder < divisor;
	const bool defined = FullyDefined(args[0]) && FullyDefined(args[1]) && FullyDefined(args[2]);
	uint64_t quotient = 0;
	if (succeeds && (signed_divide || !guard)) {
		for (unsigned i = width; i-- > 0;) {
			const bool overflow = (remainder & sign) != 0;
			remainder = ((remainder << 1) | ((low >> i) & 1)) & mask;
			if (overflow || remainder >= divisor) {
				remainder = (remainder - divisor) & mask;
				quotient |= uint64_t(1) << i;
			}
		}
		if (signed_divide)
			succeeds = quotient <= (negative_quotient ? sign : sign - 1);
	}
	if (guard) {
		const bool known_zero_divisor = !divisor && FullyDefined(args[2]);
		const bool guard_defined = known_zero_divisor ||
			(signed_divide ? defined : FullyDefined(args[1]) && FullyDefined(args[2]));
		result = {1, succeeds, guard_defined};
		return true;
	}
	if (!succeeds)
		return false;
	if (negative_quotient)
		quotient = -quotient & mask;
	if (negative_dividend)
		remainder = -remainder & mask;
	result = {node.bits, node.operation == SourceOp::DivideQuotient ? quotient : remainder, defined ? mask : 0};
	return true;
}

uint64_t MultiplyHigh(uint64_t lhs, uint64_t rhs, unsigned width)
{
	const uint64_t mask = Mask(width);
	lhs &= mask;
	rhs &= mask;
	if (width < 64)
		return (lhs * rhs) >> width;
	const uint64_t low = uint64_t(static_cast<uint32_t>(lhs)) * static_cast<uint32_t>(rhs);
	const uint64_t cross_a = uint64_t(static_cast<uint32_t>(lhs)) * (rhs >> 32);
	const uint64_t cross_b = (lhs >> 32) * static_cast<uint32_t>(rhs);
	const uint64_t carry = (low >> 32) + static_cast<uint32_t>(cross_a) + static_cast<uint32_t>(cross_b);
	return (lhs >> 32) * (rhs >> 32) + (cross_a >> 32) + (cross_b >> 32) + (carry >> 32);
}

} // namespace

const char *SourceEffectName(SourceEffectKind kind)
{
	switch (kind) {
	case SourceEffectKind::Load: return "load";
	case SourceEffectKind::Store: return "store";
	case SourceEffectKind::AtomicExchange: return "atomic-exchange";
	case SourceEffectKind::AtomicAdd: return "atomic-add";
	case SourceEffectKind::AtomicSubtract: return "atomic-subtract";
	case SourceEffectKind::AtomicAnd: return "atomic-and";
	case SourceEffectKind::AtomicOr: return "atomic-or";
	case SourceEffectKind::AtomicXor: return "atomic-xor";
	case SourceEffectKind::AtomicCompareExchange: return "atomic-compare-exchange";
	case SourceEffectKind::Fence: return "fence";
	case SourceEffectKind::IntegerDivide: return "integer-divide";
	case SourceEffectKind::UnboundCall: return "unbound-call";
	}
	return "unknown";
}

SourceOp SourceAtomicBinaryOp(SourceEffectKind kind)
{
	switch (kind) {
	case SourceEffectKind::AtomicAdd: return SourceOp::Add;
	case SourceEffectKind::AtomicSubtract: return SourceOp::Subtract;
	case SourceEffectKind::AtomicAnd: return SourceOp::And;
	case SourceEffectKind::AtomicOr: return SourceOp::Or;
	case SourceEffectKind::AtomicXor: return SourceOp::Xor;
	default: return SourceOp::Undefined;
	}
}

bool EvaluateSourceValue(const SourceValue &node, const std::vector<SourceRuntimeBits> &args,
	uint64_t dynamic_image_base, uint64_t undefined_choice, SourceRuntimeBits &result)
{
	if (node.kind != SourceValueKind::Bits || !node.bits || node.bits > 64 ||
		std::any_of(args.begin(), args.end(), [](const SourceRuntimeBits &value) { return !value.bits || value.bits > 64; }))
		return false;
	const uint64_t mask = Mask(node.bits);
	const auto done = [&](uint64_t value, uint64_t known) {
		result = {node.bits, value & mask, known & mask};
		return true;
	};
	switch (node.operation) {
	case SourceOp::Constant: return args.empty() && done(node.immediate, mask);
	case SourceOp::Undefined: return args.empty() && done(undefined_choice, 0);
	case SourceOp::ImageAddress: return args.empty() && node.bits == 64 && done(dynamic_image_base + node.immediate, mask);
	case SourceOp::EntryValue:
	case SourceOp::Phi:
	case SourceOp::RestoredStackPointer:
	case SourceOp::EffectResult:
	case SourceOp::EffectToken:
		return false;
	default:
		break;
	}
	if (args.empty())
		return false;
	const auto &a = args[0];
	if (node.operation == SourceOp::ArithmeticFlag)
		return node.bits == 1 && ArithmeticFlag(node, args, undefined_choice, result);
	if (node.operation == SourceOp::ShiftFlag)
		return node.bits == 1 && ShiftFlag(node, args, undefined_choice, result);
	if (node.operation == SourceOp::RotateFlag)
		return RotateFlag(node, args, undefined_choice, result);
	if (node.operation == SourceOp::DivideValid || node.operation == SourceOp::DivideQuotient || node.operation == SourceOp::DivideRemainder)
		return DivideValue(node, args, result);
	if (node.operation == SourceOp::Slice)
		return args.size() == 1 && node.immediate <= a.bits && node.bits <= a.bits - node.immediate &&
			done(a.value >> node.immediate, a.defined_mask >> node.immediate);
	if (node.operation == SourceOp::ZeroExtend || node.operation == SourceOp::SignExtend) {
		if (args.size() != 1 || a.bits > node.bits)
			return false;
		const uint64_t upper = mask ^ Mask(a.bits);
		const uint64_t defined = a.defined_mask & Mask(a.bits);
		const uint64_t low = a.value & Mask(a.bits);
		if (node.operation == SourceOp::ZeroExtend)
			return done(low, defined | upper);
		return done(ExtendSigned(low, a.bits), defined | ((defined & Sign(a.bits)) ? upper : 0));
	}
	if (node.operation == SourceOp::Not)
		return args.size() == 1 && a.bits == node.bits && done(~a.value, a.defined_mask);
	if (args.size() < 2)
		return false;
	const auto &b = args[1];
	if (node.operation == SourceOp::Insert) {
		if (args.size() != 2 || a.bits != node.bits || node.immediate > a.bits || b.bits > a.bits - node.immediate)
			return false;
		const uint64_t position = Mask(b.bits) << node.immediate;
		return done((a.value & ~position) | ((b.value << node.immediate) & position),
			(a.defined_mask & ~position) | ((b.defined_mask << node.immediate) & position));
	}
	if (node.operation == SourceOp::Select) {
		if (args.size() != 3 || a.bits != 1 || b.bits != node.bits || args[2].bits != node.bits)
			return false;
		const auto &c = args[2];
		const auto &selected = a.value & 1 ? b : c;
		const uint64_t known = a.defined_mask & 1 ? selected.defined_mask : b.defined_mask & c.defined_mask & ~(b.value ^ c.value);
		return done(selected.value, known);
	}
	if (node.operation == SourceOp::ShiftLeft || node.operation == SourceOp::ShiftRight || node.operation == SourceOp::ShiftArithmetic) {
		if (args.size() != 2 || a.bits != node.bits)
			return false;
		result = Shift(node.operation, a, b);
		return true;
	}
	if (node.operation == SourceOp::RotateLeft || node.operation == SourceOp::RotateRight) {
		if (args.size() != 2 || a.bits != node.bits || !IntegerWidth(node.bits))
			return false;
		result = Rotate(node.operation, a, b);
		return true;
	}
	if (a.bits != b.bits)
		return false;
	const uint64_t both = a.defined_mask & b.defined_mask & Mask(a.bits);
	if (node.operation == SourceOp::SignedMultiplyOverflow) {
		if (args.size() != 2 || node.bits != 1)
			return false;
		const uint64_t width_mask = Mask(a.bits);
		const uint64_t sign = Sign(a.bits);
		const bool a_negative = (a.value & sign) != 0;
		const bool b_negative = (b.value & sign) != 0;
		const uint64_t magnitude_a = (a_negative ? uint64_t(0) - a.value : a.value) & width_mask;
		const uint64_t magnitude_b = (b_negative ? uint64_t(0) - b.value : b.value) & width_mask;
		const uint64_t limit = a_negative != b_negative ? sign : sign - 1;
		return done(magnitude_b && magnitude_a > limit / magnitude_b, both == width_mask);
	}
	if (node.operation == SourceOp::Equal)
		return args.size() == 2 && node.bits == 1 && done(((a.value ^ b.value) & Mask(a.bits)) == 0,
			both == Mask(a.bits) || ((a.value ^ b.value) & both) != 0);
	if (a.bits != node.bits || (args.size() != 2 && args.size() != 3))
		return false;
	switch (node.operation) {
	case SourceOp::Add:
	case SourceOp::Subtract: {
		if (args.size() == 3 && args[2].bits != 1)
			return false;
		const auto carry = args.size() == 3 ? args[2] : SourceRuntimeBits(1, 0, 1);
		const uint64_t carry_bit = carry.value & 1;
		const bool subtract = node.operation == SourceOp::Subtract;
		const uint64_t value = subtract ? a.value - b.value - carry_bit : a.value + b.value + carry_bit;
		const uint64_t known = both == mask && FullyDefined(carry) ? mask :
			AnalyzeArithmetic(subtract, a, b, carry, RepeatedArithmeticOperand(node)).result_mask;
		return done(value, known);
	}
	case SourceOp::And: return args.size() == 2 && done(a.value & b.value, both | (a.defined_mask & ~a.value) | (b.defined_mask & ~b.value));
	case SourceOp::Or: return args.size() == 2 && done(a.value | b.value, both | (a.defined_mask & a.value) | (b.defined_mask & b.value));
	case SourceOp::Xor: return args.size() == 2 && done(a.value ^ b.value, both);
	case SourceOp::MulLow: return args.size() == 2 && done(a.value * b.value, both == mask ? mask : 0);
	case SourceOp::MulHighUnsigned:
	case SourceOp::MulHighSigned: {
		if (args.size() != 2)
			return false;
		uint64_t upper = MultiplyHigh(a.value, b.value, node.bits);
		if (node.operation == SourceOp::MulHighSigned) {
			if (a.value & Sign(node.bits))
				upper -= b.value;
			if (b.value & Sign(node.bits))
				upper -= a.value;
		}
		return done(upper, both == mask ? mask : 0);
	}
	default: return false;
	}
}

bool IsLowXmmQwordToGpr(const SourceInstruction &instruction)
{
	const auto &destination = instruction.operands[0];
	const auto &source = instruction.operands[1];
	// The decoder represents legacy 66 REX.W 0F 7E /r as cmMovd.
	return instruction.opcode == cmMovd && !(instruction.options & roVexPrefix) &&
		destination.native_kind == otRegistr && destination.reg < 16 && destination.width == 64 &&
		source.native_kind == otXMMRegistr && source.reg < 16;
}

namespace {

constexpr size_t arithmetic_flag_count = static_cast<size_t>(SourceFlag::Direction);

bool IsRepeatedMove(const SourceInstruction &instruction)
{
	return instruction.prefix == cmRep && (instruction.opcode == cmMovs || instruction.opcode == cmStos);
}

template <typename Id, typename Item>
Id NextId(const std::vector<Item> &items)
{
	if (items.size() >= uint32_t(-1))
		throw std::overflow_error("Source IR exceeds the ID range");
	return Id(static_cast<uint32_t>(items.size()));
}

struct LiftError : public std::runtime_error {
	explicit LiftError(const char *message) : std::runtime_error(message) {}
};

void RequireLift(bool condition, const char *detail)
{
	if (!condition)
		throw LiftError(detail);
}

struct RegisterView {
	RegisterView(uint8_t reg, uint16_t width, uint8_t low_bit = 0) : reg(reg), width(width), low_bit(low_bit) {}
	uint8_t reg;
	uint16_t width;
	uint8_t low_bit;
};

RegisterView RegisterOperand(const SourceOperand &operand)
{
	RequireLift((operand.native_kind == otRegistr || operand.native_kind == otHiPartRegistr) &&
		operand.reg < 16 && IntegerWidth(operand.width), "Operand is outside the modeled x64 integer registers");
	if (operand.native_kind & otHiPartRegistr) {
		RequireLift(operand.reg < 4 && operand.width == 8, "Unsupported high-byte register encoding");
		return {operand.reg, 8, 8};
	}
	return {operand.reg, operand.width};
}

class LiftBuilder {
public:
	LiftBuilder(const SourceAnalysis &source, const RegionOwnershipPlan &ownership, const std::string &region_id,
		SourceRegionIR &region, SourceLiftMode mode);
	bool Build(ProjectError &error);
private:
	SourceValueId Value(SourceOp op, uint16_t width, std::vector<SourceValueId> args = {}, uint64_t immediate = 0,
		SourceValueKind kind = SourceValueKind::Bits, bool scheduled = true);
	SourceValueId Constant(uint16_t width, uint64_t value) { return Value(SourceOp::Constant, width, {}, value); }
	SourceValueId ImageAddress(uint64_t rva) { return Value(SourceOp::ImageAddress, 64, {}, rva); }
	uint16_t Width(SourceValueId value) const { return region_.values.at(value.index).bits; }
	SourceValueId Resize(SourceValueId value, uint16_t width, bool sign = false);
	SourceValueId ReadRegister(RegisterView view);
	void WriteRegister(RegisterView view, SourceValueId value);
	SourceValueId ReadOperand(const SourceOperand &operand, uint16_t width = 0);
	SourceValueId ReadShiftDestination(const SourceOperand &operand, SourceValueId &address);
	void WriteOperand(const SourceOperand &operand, SourceValueId result, SourceValueId address = {});
	SourceValueId Address(const SourceOperand &operand);
	SourceValueId EmitMemory(SourceEffectKind kind, uint16_t width, SourceValueId location, std::vector<SourceValueId> args = {},
		bool requires_write_access = false);
	SourceValueId Effect(SourceEffectKind kind, const SourceEffectContract &contract, SourceValueId address,
		std::vector<SourceValueId> args = {}, SourceValueId normal_condition = {});
	SourceState NewState(SourceOp op);
	SourceState LocalCatchState(const LocalSourceCatch *fault, bool callback = false);
	SourceEdgeId AddCatch(const SourceEffect &effect, const SourceEffectOutcome &fault, const LocalSourceCatch &witness, SourceState state);
	void AppendInputs(SourceBlock &block, SourceEdgeId edge, const SourceState &state);
	void BeginBlocks();
	void BuildEntries();
	void BindTerminator();
	void AddControl(SourceBlockId target, SourceEdgeRole role, SourceValueId guard = {});
	SourceEdgeId AddEdge(SourcePoint from, SourceTarget to, SourceEdgeRole role, SourceValueId guard = {}, SourceEffectId effect = {});
	SourceEdgeId AddExit(SourceExitKind kind, SourcePoint point, SourceState state, SourceValueId destination,
		SourceEdgeRole role, SourceValueId guard = {}, SourceEffectId effect = {});
	SourcePoint Point() const;
	SourceValueId Condition();
	void LiftInstruction();
	void Arithmetic(IntelCommandType opcode);
	void ShiftInstruction(IntelCommandType opcode);
	void RotateInstruction(IntelCommandType opcode);
	void Atomic(IntelCommandType opcode);
	void Divide(IntelCommandType opcode);
	void Multiply(IntelCommandType opcode);
	void BitScanReverse();
	void ScalarXmmMove(uint16_t width);
	void SetArithmeticFlags(SourceArithmetic formula, SourceValueId lhs, SourceValueId rhs, SourceValueId output,
		SourceValueId carry, bool preserve_carry = false);
	void Push(SourceValueId value, uint16_t width);
	SourceValueId Pop(uint16_t width);
	void LiftCall();
	void LiftReturn();
	void StringMove(bool repeat);
	bool Unsupported(ProjectError &error, const char *detail);

	const SourceAnalysis &source_;
	const RegionOwnershipPlan &ownership_;
	SourceRegionIR &region_;
	SourceLiftMode mode_;
	std::map<uint32_t, SourceBlockId> blocks_;
	std::map<uint32_t, SourceBlockId> repeat_bodies_;
	std::map<uint32_t, std::vector<const RegionControlEdge *>> outgoing_;
	std::map<uint32_t, uint32_t> call_continuations_;
	std::map<uint32_t, std::set<uint32_t>> caller_returns_;
	std::set<uint32_t> public_roots_;
	SourceBlock *block_ = nullptr;
	SourceState state_;
	const SourceInstruction *instruction_ = nullptr;
	SourceValueId branch_;
	SourceValueId return_address_;
	SourceEffectId unbound_call_;
	uint32_t position_ = 0;
};

LiftBuilder::LiftBuilder(const SourceAnalysis &source, const RegionOwnershipPlan &ownership, const std::string &region_id,
	SourceRegionIR &region, SourceLiftMode mode)
	: source_(source), ownership_(ownership), region_(region), mode_(mode)
{
	region_.region_id = region_id;
}

SourcePoint LiftBuilder::Point() const
{
	SourcePoint point;
	if (block_) {
		point.block = block_->id;
		point.position = position_;
	}
	return point;
}

SourceValueId LiftBuilder::Value(SourceOp op, uint16_t width, std::vector<SourceValueId> args, uint64_t immediate,
	SourceValueKind kind, bool scheduled)
{
	const auto id = NextId<SourceValueId>(region_.values);
	SourceValue value;
	value.kind = kind;
	value.bits = width;
	value.operation = op;
	value.operands = std::move(args);
	value.immediate = immediate;
	value.point = Point();
	region_.values.push_back(std::move(value));
	if (block_ && scheduled) {
		block_->values.push_back(id);
		++position_;
	}
	return id;
}

SourceState LiftBuilder::NewState(SourceOp op)
{
	SourceState result;
	const auto define = [&](uint16_t width) {
		const auto value = Value(op, width, {}, 0, width ? SourceValueKind::Bits : SourceValueKind::EffectToken, false);
		if (op == SourceOp::Phi) {
			SourcePhi phi;
			phi.value = value;
			block_->phis.push_back(std::move(phi));
		}
		return value;
	};
	for (auto &reg : result.registers)
		reg = define(64);
	for (auto &flag : result.flags)
		flag = define(1);
	result.rflags_rest = define(64);
	if (region_.tracks_xmm) {
		for (auto &reg : result.xmm) {
			reg.low = define(64);
			reg.high = define(64);
		}
	}
	result.token = define(0);
	return result;
}

SourceState LiftBuilder::LocalCatchState(const LocalSourceCatch *fault, bool callback)
{
	SourceState state;
	const bool enters_cleanup = fault && fault->first_cleanup_rva;
	const bool crosses_frame = fault && fault->callee_rva;
	const bool preserve_nonvolatile = !fault || crosses_frame || callback;
	const auto rsp = block_->input.registers[regESP];
	// Private unwind materializes this value only after checking the active chain.
	const auto parent_stack = crosses_frame ? Value(SourceOp::RestoredStackPointer, 64, {}, 0, SourceValueKind::Bits, false) : rsp;
	for (size_t i = 0; i < state.registers.size(); ++i) {
		if (i == regESP || (enters_cleanup && i == regEDX)) {
			state.registers[i] = parent_stack;
		} else if (preserve_nonvolatile && IsWin64SourceNonvolatileGpr(i)) {
			state.registers[i] = block_->input.registers[i];
		} else {
			const auto unknown = Value(SourceOp::Undefined, 64);
			// PTERMINATION_HANDLER takes a BOOLEAN in CL and the establisher
			// frame in RDX. C dispatch invokes this funclet with TRUE.
			state.registers[i] = enters_cleanup && i == regECX ? Value(SourceOp::Insert, 64, {unknown, Constant(8, 1)}) : unknown;
		}
	}
	for (auto &flag : state.flags)
		flag = Value(SourceOp::Undefined, 1);
	state.rflags_rest = Value(SourceOp::Undefined, 64);
	if (region_.tracks_xmm) {
		for (size_t i = 0; i < state.xmm.size(); ++i) {
			if (preserve_nonvolatile && i >= 6)
				state.xmm[i] = block_->input.xmm[i];
			else
				state.xmm[i] = {Value(SourceOp::Undefined, 64), Value(SourceOp::Undefined, 64)};
		}
	}
	return state;
}

SourceValueId LiftBuilder::Resize(SourceValueId value, uint16_t width, bool sign)
{
	const uint16_t old = Width(value);
	if (old == width)
		return value;
	const SourceOp operation = old > width ? SourceOp::Slice : (sign ? SourceOp::SignExtend : SourceOp::ZeroExtend);
	return Value(operation, width, {value});
}

SourceValueId LiftBuilder::ReadRegister(RegisterView view)
{
	const auto value = state_.registers.at(view.reg);
	return view.width == 64 ? value : Value(SourceOp::Slice, view.width, {value}, view.low_bit);
}

void LiftBuilder::WriteRegister(RegisterView view, SourceValueId value)
{
	auto &whole = state_.registers.at(view.reg);
	value = Resize(value, view.width);
	if (view.width >= 32)
		whole = Resize(value, 64);
	else
		whole = Value(SourceOp::Insert, 64, {whole, value}, view.low_bit);
}

SourceValueId LiftBuilder::Address(const SourceOperand &operand)
{
	const uint16_t valid_kinds = otMemory | otValue | otRegistr | otBaseRegistr;
	RequireLift((operand.native_kind & otMemory) && !(operand.native_kind & ~valid_kinds) &&
		instruction_->segment != segFS && instruction_->segment != segGS, "Unsupported memory address or segment");
	const uint16_t width = operand.address_width;
	RequireLift(width == 32 || width == 64, "Unsupported AMD64 effective-address width");
	const bool index = (operand.native_kind & otRegistr) != 0;
	const bool base = (operand.native_kind & otBaseRegistr) != 0;
	if (operand.has_absolute_address || operand.has_relocation) {
		RequireLift(!index && !base && (operand.native_kind & otValue) &&
			(!operand.has_relocation || (!operand.has_absolute_address && operand.image_base_relocation_width == width &&
				operand.value_width == width)),
			"Unsupported relocation in the effective address");
		return Resize(Resize(ImageAddress(operand.value - source_.preferred_image_base), width), 64);
	}
	auto value = Constant(width, operand.native_kind & otValue ? operand.value : 0);
	const auto cleanup = region_.local_cleanups.find(instruction_->rva);
	const auto frame_register = [&](uint8_t reg) -> uint8_t {
		// The proved funclet setup copies the establisher frame into physical RBP.
		// Keep the caller's virtual RBP intact while addressing that frame.
		if (reg == regEBP && cleanup != region_.local_cleanups.end() && cleanup->second.exceptional)
			return regESP;
		return reg;
	};
	// Doubling one register discards its highest bit before the address is used.
	const bool doubled = base && index && !operand.scale_shift && frame_register(operand.base_reg) == frame_register(operand.reg);
	if (base && !doubled)
		value = Value(SourceOp::Add, width, {value, ReadRegister({frame_register(operand.base_reg), width})});
	if (index) {
		RequireLift(operand.scale_shift <= 3, "Unsupported effective-address scale");
		auto reg = ReadRegister({frame_register(operand.reg), width});
		const unsigned scale = doubled ? 1 : operand.scale_shift;
		if (scale)
			reg = Value(SourceOp::ShiftLeft, width, {reg, Constant(width, scale)});
		value = Value(SourceOp::Add, width, {value, reg});
	}
	return Resize(value, 64);
}

SourceValueId LiftBuilder::ReadOperand(const SourceOperand &operand, uint16_t width)
{
	if (!width)
		width = operand.width;
	RequireLift(IntegerWidth(width), "Operand width is outside the integer lifting scope");
	if (operand.native_kind == otValue) {
		if (operand.has_relocation) {
			const uint16_t relocated = operand.image_base_relocation_width;
			RequireLift(relocated == operand.value_width && relocated <= width && (relocated == 32 || relocated == 64),
				"Unsupported relocation in the immediate");
			const auto value = Resize(ImageAddress(operand.value - source_.preferred_image_base), relocated);
			return Resize(value, width, true);
		}
		const uint64_t value = operand.value_width && operand.value_width < width ?
			ExtendSigned(operand.value, operand.value_width) : operand.value;
		return Constant(width, value);
	}
	if (operand.native_kind & otMemory) {
		RequireLift(IntegerWidth(operand.width), "Unsupported load width");
		return Resize(EmitMemory(SourceEffectKind::Load, operand.width, Address(operand)), width);
	}
	return Resize(ReadRegister(RegisterOperand(operand)), width);
}

void LiftBuilder::WriteOperand(const SourceOperand &operand, SourceValueId result, SourceValueId address)
{
	if (operand.native_kind & otMemory) {
		RequireLift(IntegerWidth(operand.width), "Unsupported store width");
		if (!address.valid())
			address = Address(operand);
		EmitMemory(SourceEffectKind::Store, operand.width, address, {Resize(result, operand.width)});
	} else {
		WriteRegister(RegisterOperand(operand), result);
	}
}

SourceEdgeId LiftBuilder::AddEdge(SourcePoint from, SourceTarget to, SourceEdgeRole role, SourceValueId guard, SourceEffectId effect)
{
	SourceEdge edge;
	edge.id = NextId<SourceEdgeId>(region_.edges);
	edge.from = from;
	edge.to = to;
	edge.role = role;
	edge.guard = guard;
	edge.effect = effect;
	region_.edges.push_back(edge);
	if (block_)
		block_->outgoing.push_back(edge.id);
	return edge.id;
}

SourceEdgeId LiftBuilder::AddExit(SourceExitKind kind, SourcePoint point, SourceState state, SourceValueId destination,
	SourceEdgeRole role, SourceValueId guard, SourceEffectId effect)
{
	SourceExit exit;
	exit.kind = kind;
	exit.origin = block_->origin;
	exit.origin.substep = point.position;
	exit.state = state;
	exit.destination = destination;
	SourceTarget target;
	target.exit = NextId<SourceExitId>(region_.exits);
	region_.exits.push_back(std::move(exit));
	return AddEdge(point, target, role, guard, effect);
}

SourceEdgeId LiftBuilder::AddCatch(const SourceEffect &effect, const SourceEffectOutcome &fault,
	const LocalSourceCatch &witness, SourceState state)
{
	SourceTarget target;
	target.block = blocks_.at(witness.first_cleanup_rva ? witness.first_cleanup_rva : witness.handler_rva);
	state.token = fault.token;
	const auto edge = AddEdge(effect.point, target, SourceEdgeRole::LocalCatch, fault.condition, effect.id);
	AppendInputs(region_.blocks.at(target.block.index), edge, state);
	region_.local_catches.emplace(edge, SourceCatchTransfer{witness, state});
	return edge;
}

SourceValueId LiftBuilder::Effect(SourceEffectKind kind, const SourceEffectContract &contract, SourceValueId address,
	std::vector<SourceValueId> args, SourceValueId normal_condition)
{
	const auto local = ownership_.local_catches.find(block_->origin.instruction_rva);
	const bool has_local_catch = contract.may_fault && local != ownership_.local_catches.end();
	SourceState catch_state;
	if (has_local_catch) {
		RequireLift(!IsRepeatedMove(*instruction_), "Local C exception replay cannot dispatch a fault during a repeated string instruction");
		catch_state = LocalCatchState(&local->second);
	}
	const auto fault_condition = normal_condition.valid() ? Value(SourceOp::Not, 1, {normal_condition}) : SourceValueId();
	SourceEffect effect;
	effect.id = NextId<SourceEffectId>(region_.effects);
	effect.kind = kind;
	effect.point = Point();
	effect.origin = block_->origin;
	effect.origin.substep = position_;
	effect.contract = contract;
	effect.input_token = state_.token;
	effect.address = address;
	effect.arguments = std::move(args);

	SourceEffectOutcome normal;
	normal.condition = normal_condition;
	normal.token = Value(SourceOp::EffectToken, 0, {}, 0, SourceValueKind::EffectToken, false);
	SourceValueId result;
	if (contract.reads_memory) {
		result = Value(SourceOp::EffectResult, contract.width, {}, 0, SourceValueKind::Bits, false);
		normal.results.push_back(result);
	}
	++position_;
	SourceTarget resume;
	resume.block = block_->id;
	resume.position = position_;
	normal.edge = AddEdge(effect.point, resume, SourceEdgeRole::EffectNormal, normal.condition, effect.id);
	state_.token = normal.token;
	effect.outcomes.push_back(std::move(normal));

	if (contract.may_fault) {
		SourceEffectOutcome fault;
		fault.kind = SourceOutcome::Fault;
		fault.condition = fault_condition;
		fault.token = Value(SourceOp::EffectToken, 0, {}, 0, SourceValueKind::EffectToken, false);
		if (has_local_catch) {
			fault.edge = AddCatch(effect, fault, local->second, catch_state);
		} else {
			SourceState restored = block_->input;
			restored.token = fault.token;
			fault.edge = AddExit(SourceExitKind::Fault, effect.point, restored, {}, SourceEdgeRole::Fault, fault.condition, effect.id);
		}
		effect.outcomes.push_back(std::move(fault));
	}
	block_->effects.push_back(effect.id);
	region_.effects.push_back(std::move(effect));
	return result;
}

SourceValueId LiftBuilder::EmitMemory(SourceEffectKind kind, uint16_t width, SourceValueId location,
	std::vector<SourceValueId> args, bool requires_write_access)
{
	RequireLift(IntegerWidth(width) && Width(location) == 64, "Unsupported memory effect width");
	SourceEffectContract contract;
	contract.width = width;
	contract.reads_memory = kind != SourceEffectKind::Store;
	contract.writes_memory = kind != SourceEffectKind::Load;
	contract.requires_write_access = requires_write_access || contract.writes_memory;
	contract.conditional_byte_replacement = kind == SourceEffectKind::AtomicCompareExchange;
	contract.order = contract.reads_memory && contract.writes_memory ? SourceMemoryOrder::Locked : SourceMemoryOrder::ProgramOrder;
	contract.may_fault = true;
	contract.fault = SourceFaultKind::Memory;
	return Effect(kind, contract, location, std::move(args));
}

void LiftBuilder::AppendInputs(SourceBlock &block, SourceEdgeId edge, const SourceState &state)
{
	size_t index = 0;
	const auto append = [&](SourceValueId value) {
		SourcePhiInput input;
		input.edge = edge;
		input.value = value;
		block.phis.at(index++).incoming.push_back(input);
	};
	for (const auto reg : state.registers)
		append(reg);
	for (const auto flag : state.flags)
		append(flag);
	append(state.rflags_rest);
	if (region_.tracks_xmm) {
		for (const auto &reg : state.xmm) {
			append(reg.low);
			append(reg.high);
		}
	}
	append(state.token);
}

void LiftBuilder::AddControl(SourceBlockId block, SourceEdgeRole role, SourceValueId guard)
{
	SourceTarget target;
	target.block = block;
	const auto edge = AddEdge(Point(), target, role, guard);
	AppendInputs(region_.blocks.at(block.index), edge, state_);
}

void LiftBuilder::BeginBlocks()
{
	for (const auto &call : ownership_.private_unwind_calls) {
		if (ownership_.instructions.at(call.first).region_id == region_.region_id)
			region_.private_unwind_calls.emplace(call);
	}
	for (const auto &owned : ownership_.instructions) {
		if (owned.second.region_id != region_.region_id)
			continue;
		SourceBlock block;
		block.id = NextId<SourceBlockId>(region_.blocks);
		block.origin.instruction_rva = owned.first;
		block.origin.member_rvas = owned.second.member_rvas;
		const auto range = std::upper_bound(source_.function_ranges.begin(), source_.function_ranges.end(), owned.first,
			[](uint32_t rva, const SourceFunctionRange &function) { return rva < function.begin_rva; });
		if (range != source_.function_ranges.begin() && owned.first < std::prev(range)->end_rva)
			block.origin.unwind_rva = std::prev(range)->unwind_rva;
		blocks_.emplace(owned.first, block.id);
		const auto cleanup = ownership_.local_cleanups.find(owned.first);
		if (cleanup != ownership_.local_cleanups.end())
			region_.local_cleanups.emplace(*cleanup);
		const auto &instruction = source_.instructions.at(owned.first);
		if (mode_ == SourceLiftMode::SynchronousCallback || (mode_ == SourceLiftMode::ScalarXmm &&
			(instruction.opcode == cmMovss || instruction.opcode == cmMovsd || IsLowXmmQwordToGpr(instruction))))
			region_.tracks_xmm = true;
		const bool repeat = IsRepeatedMove(instruction);
		region_.blocks.push_back(std::move(block));
		if (repeat) {
			SourceBlock body;
			body.id = NextId<SourceBlockId>(region_.blocks);
			body.origin = region_.blocks.back().origin;
			body.origin.substep = 1;
			repeat_bodies_.emplace(owned.first, body.id);
			region_.blocks.push_back(std::move(body));
		}
	}
	for (auto &block : region_.blocks) {
		block_ = &block;
		block.input = NewState(SourceOp::Phi);
	}
	block_ = nullptr;
	for (const auto &edge : ownership_.edges) {
		if (edge.source_region != region_.region_id)
			continue;
		outgoing_[edge.source.from_rva].push_back(&edge);
		if (edge.source.kind == SourceEdgeKind::CallContinuation)
			call_continuations_.emplace(edge.source.from_rva, edge.source.target_rva);
	}
	for (const auto &site : outgoing_) {
		for (const auto *edge : site.second) {
			if (edge->kind == RegionEdgeKind::PrivateCall && call_continuations_.count(site.first))
				caller_returns_[edge->source.target_rva].insert(call_continuations_.at(site.first));
		}
	}
}

void LiftBuilder::BuildEntries()
{
	for (const auto &entry : ownership_.public_entries) {
		if (entry.region_id != region_.region_id)
			continue;
		SourceEntry result;
		result.rva = entry.rva;
		result.state = NewState(SourceOp::EntryValue);
		SourceTarget target;
		target.block = blocks_.at(entry.rva);
		result.edge = AddEdge({}, target, SourceEdgeRole::Entry);
		AppendInputs(region_.blocks.at(target.block.index), result.edge, result.state);
		public_roots_.insert(entry.rva);
		region_.entries.push_back(std::move(result));
	}
	RequireLift(!region_.entries.empty(), "The region has no proved input-state entry");
}

void LiftBuilder::SetArithmeticFlags(SourceArithmetic formula, SourceValueId lhs, SourceValueId rhs, SourceValueId output,
	SourceValueId carry, bool preserve_carry)
{
	for (size_t i = preserve_carry ? 1 : 0; i < arithmetic_flag_count; ++i)
		state_.flags[i] = Value(SourceOp::ArithmeticFlag, 1, {lhs, rhs, output, carry}, (static_cast<uint64_t>(formula) << 8) | i);
}

SourceEffectKind LockedArithmeticEffect(IntelCommandType opcode)
{
	switch (opcode) {
	case cmAdd: case cmInc: return SourceEffectKind::AtomicAdd;
	case cmSub: case cmDec: return SourceEffectKind::AtomicSubtract;
	case cmAnd: return SourceEffectKind::AtomicAnd;
	case cmOr: return SourceEffectKind::AtomicOr;
	case cmXor: return SourceEffectKind::AtomicXor;
	default: return SourceEffectKind::Load;
	}
}

void LiftBuilder::Arithmetic(IntelCommandType opcode)
{
	const auto &destination = instruction_->operands[0];
	const auto &operand = instruction_->operands[1];
	const uint16_t width = destination.width;
	RequireLift(IntegerWidth(width), "Unsupported arithmetic operand width");
	const bool locked = (instruction_->options & roLockPrefix) != 0;
	const bool write = opcode != cmCmp && opcode != cmTest;
	const bool memory = (destination.native_kind & otMemory) != 0;
	RequireLift(!locked || (memory && !(operand.native_kind & otMemory)), "LOCK arithmetic requires a single memory destination");
	const auto address = memory ? Address(destination) : SourceValueId();
	SourceValueId lhs;
	if (!locked)
		lhs = memory ? EmitMemory(SourceEffectKind::Load, width, address) : ReadOperand(destination);
	auto rhs = operand.native_kind ? ReadOperand(operand, width) : Constant(width, 1);
	if (locked)
		lhs = EmitMemory(LockedArithmeticEffect(opcode), width, address, {rhs});
	auto carry = Constant(1, 0);
	SourceArithmetic formula = SourceArithmetic::Add;
	SourceOp operation = SourceOp::Add;
	switch (opcode) {
	case cmSbb:
		carry = state_.flags[static_cast<size_t>(SourceFlag::Carry)];
		// fall through
	case cmCmp:
	case cmSub:
	case cmDec:
	case cmNeg:
		operation = SourceOp::Subtract;
		formula = SourceArithmetic::Subtract;
		break;
	case cmAdc:
		carry = state_.flags[static_cast<size_t>(SourceFlag::Carry)];
		break;
	case cmTest:
	case cmAnd:
		operation = SourceOp::And;
		formula = SourceArithmetic::Logic;
		break;
	case cmOr:
		operation = SourceOp::Or;
		formula = SourceArithmetic::Logic;
		break;
	case cmXor:
		operation = SourceOp::Xor;
		formula = SourceArithmetic::Logic;
		break;
	default:
		break;
	}
	if (opcode == cmNeg) {
		rhs = lhs;
		lhs = Constant(width, 0);
	}
	const bool same_register = destination.native_kind == operand.native_kind &&
		(destination.native_kind == otRegistr || destination.native_kind == otHiPartRegistr) &&
		destination.width == operand.width && destination.reg == operand.reg;
	if ((opcode == cmSub || opcode == cmCmp) && same_register)
		rhs = lhs = Constant(width, 0);
	else if (same_register && (opcode == cmAdd || opcode == cmAdc || opcode == cmSbb))
		rhs = lhs;
	SourceValueId result;
	if (formula == SourceArithmetic::Logic)
		result = opcode == cmXor && same_register ? Constant(width, 0) : Value(operation, width, {lhs, rhs});
	else
		result = Value(operation, width, {lhs, rhs, carry});
	SetArithmeticFlags(formula, lhs, rhs, result, carry, opcode == cmInc || opcode == cmDec);
	if (write && !locked)
		WriteOperand(destination, result, address);
}

SourceValueId LiftBuilder::ReadShiftDestination(const SourceOperand &operand, SourceValueId &address)
{
	RequireLift(IntegerWidth(operand.width), "Unsupported shift or rotate operand width");
	RequireLift(!(instruction_->options & roLockPrefix), "LOCK is invalid on a shift or rotate");
	if (!(operand.native_kind & otMemory))
		return ReadOperand(operand);
	address = Address(operand);
	// Memory forms require write permission and write the operand back even when the masked count is zero.
	return EmitMemory(SourceEffectKind::Load, operand.width, address, {}, true);
}

void LiftBuilder::ShiftInstruction(IntelCommandType opcode)
{
	const auto &destination = instruction_->operands[0];
	SourceValueId address;
	const uint16_t width = destination.width;
	const auto operand = ReadShiftDestination(destination, address);
	const auto count = ReadOperand(instruction_->operands[1], 8);
	const SourceOp operation = (opcode == cmShl || opcode == cmSal) ? SourceOp::ShiftLeft :
		(opcode == cmShr ? SourceOp::ShiftRight : SourceOp::ShiftArithmetic);
	const auto result = Value(operation, width, {operand, count});
	for (size_t i = 0; i < arithmetic_flag_count; ++i) {
		state_.flags[i] = Value(SourceOp::ShiftFlag, 1, {operand, count, result, state_.flags[i]},
			(static_cast<uint64_t>(operation) << 8) | i);
	}
	WriteOperand(destination, result, address);
}

void LiftBuilder::RotateInstruction(IntelCommandType opcode)
{
	const auto &destination = instruction_->operands[0];
	SourceValueId address;
	const auto current = ReadShiftDestination(destination, address);
	const auto count = ReadOperand(instruction_->operands[1], 8);
	const SourceOp operation = opcode == cmRol ? SourceOp::RotateLeft : SourceOp::RotateRight;
	const auto rotated = Value(operation, destination.width, {current, count});
	for (const auto flag : {SourceFlag::Carry, SourceFlag::Overflow}) {
		auto &state = state_.flags[static_cast<size_t>(flag)];
		state = Value(SourceOp::RotateFlag, 1, {rotated, count, state},
			(static_cast<uint64_t>(operation) << 8) | static_cast<uint64_t>(flag));
	}
	WriteOperand(destination, rotated, address);
}

void LiftBuilder::Atomic(IntelCommandType opcode)
{
	const auto &a = instruction_->operands[0];
	const auto &b = instruction_->operands[1];
	const uint16_t width = a.width;
	if (opcode == cmXchg && !(a.native_kind & otMemory) && !(b.native_kind & otMemory)) {
		const auto first = ReadOperand(a);
		const auto second = ReadOperand(b);
		WriteOperand(a, second);
		WriteOperand(b, first);
		return;
	}
	RequireLift(opcode == cmXchg || (instruction_->options & roLockPrefix), "Read-modify-write form lacks the required atomic semantics");
	const auto &memory = (a.native_kind & otMemory) ? a : b;
	const auto &reg = (a.native_kind & otMemory) ? b : a;
	RequireLift((memory.native_kind & otMemory) && !(reg.native_kind & otMemory) && IntegerWidth(width),
		"Unsupported atomic operand form");
	const auto address = Address(memory);
	const auto replacement = ReadOperand(reg, width);
	if (opcode == cmXchg) {
		WriteOperand(reg, EmitMemory(SourceEffectKind::AtomicExchange, width, address, {replacement}));
		return;
	}
	if (opcode == cmXadd) {
		const auto old = EmitMemory(SourceEffectKind::AtomicAdd, width, address, {replacement});
		SetArithmeticFlags(SourceArithmetic::Add, old, replacement, Value(SourceOp::Add, width, {old, replacement}), Constant(1, 0));
		WriteOperand(reg, old);
		return;
	}
	const auto expected = ReadRegister({regEAX, width});
	const auto old = EmitMemory(SourceEffectKind::AtomicCompareExchange, width, address, {expected, replacement});
	const auto difference = Value(SourceOp::Subtract, width, {expected, old});
	SetArithmeticFlags(SourceArithmetic::Subtract, expected, old, difference, Constant(1, 0));
	const auto equal = Value(SourceOp::Equal, 1, {expected, old});
	const auto accumulator = state_.registers[regEAX];
	WriteRegister({regEAX, width}, old);
	state_.registers[regEAX] = Value(SourceOp::Select, 64, {equal, accumulator, state_.registers[regEAX]});
}

void LiftBuilder::Divide(IntelCommandType opcode)
{
	const auto &operand = instruction_->operands[0];
	const uint16_t width = operand.width;
	const auto divisor = ReadOperand(operand);
	const RegisterView low(regEAX, width);
	const RegisterView high(width == 8 ? regEAX : regEDX, width, width == 8 ? 8 : 0);
	const std::vector<SourceValueId> args{ReadRegister(low), ReadRegister(high), divisor};
	const auto interpretation = static_cast<uint64_t>(opcode == cmIdiv ? SourceDivision::Signed : SourceDivision::Unsigned);
	const auto valid = Value(SourceOp::DivideValid, 1, args, interpretation);
	SourceEffectContract contract;
	contract.width = width;
	contract.may_fault = true;
	contract.fault = SourceFaultKind::DivideError;
	Effect(SourceEffectKind::IntegerDivide, contract, {}, args, valid);
	const auto quotient = Value(SourceOp::DivideQuotient, width, args, interpretation);
	const auto remainder = Value(SourceOp::DivideRemainder, width, args, interpretation);
	region_.effects.back().outcomes.front().results = {quotient, remainder};
	WriteRegister(low, quotient);
	WriteRegister(high, remainder);
	for (size_t i = 0; i < arithmetic_flag_count; ++i)
		state_.flags[i] = Value(SourceOp::Undefined, 1);
}

void LiftBuilder::Multiply(IntelCommandType opcode)
{
	const auto &a = instruction_->operands[0];
	const auto &b = instruction_->operands[1];
	const auto &c = instruction_->operands[2];
	const bool implicit = b.native_kind == otNone;
	const bool is_signed = opcode == cmImul;
	const uint16_t width = a.width;
	RequireLift(IntegerWidth(width) && (implicit || (is_signed && a.native_kind == otRegistr)),
		"Invalid full-width or explicit multiply operand form");
	const RegisterView accumulator(regEAX, width);
	const auto lhs = implicit ? ReadRegister(accumulator) : ReadOperand(c.native_kind ? b : a, width);
	const auto rhs = ReadOperand(implicit ? a : (c.native_kind ? c : b), width);
	const auto low = Value(SourceOp::MulLow, width, {lhs, rhs});
	SourceValueId high;
	if (implicit)
		high = Value(is_signed ? SourceOp::MulHighSigned : SourceOp::MulHighUnsigned, width, {lhs, rhs});
	const auto overflow = is_signed ? Value(SourceOp::SignedMultiplyOverflow, 1, {lhs, rhs}) :
		Value(SourceOp::Not, 1, {Value(SourceOp::Equal, 1, {high, Constant(width, 0)})});
	for (size_t i = 0; i < arithmetic_flag_count; ++i) {
		const auto flag = static_cast<SourceFlag>(i);
		state_.flags[i] = flag == SourceFlag::Carry || flag == SourceFlag::Overflow ? overflow : Value(SourceOp::Undefined, 1);
	}
	if (implicit) {
		WriteRegister(accumulator, low);
		WriteRegister({static_cast<uint8_t>(width == 8 ? regEAX : regEDX), width, static_cast<uint8_t>(width == 8 ? 8 : 0)}, high);
	} else {
		WriteOperand(a, low);
	}
}
void LiftBuilder::BitScanReverse()
{
	const auto &destination = instruction_->operands[0];
	const auto &source = instruction_->operands[1];
	const uint16_t width = destination.width;
	RequireLift(destination.native_kind == otRegistr && (source.native_kind == otRegistr || (source.native_kind & otMemory)) &&
		source.width == width && (width == 16 || width == 32 || width == 64) && instruction_->operands[2].native_kind == otNone,
		"Invalid BSR operand form");
	auto search = ReadOperand(source, width);
	const auto zero = Value(SourceOp::Equal, 1, {search, Constant(width, 0)});
	auto index = Constant(width, 0);
	unsigned index_bit = width == 64 ? 6 : (width == 32 ? 5 : 4);
	for (uint16_t half = width / 2; half; half /= 2) {
		const auto upper = Value(SourceOp::Slice, half, {search}, half);
		const auto upper_zero = Value(SourceOp::Equal, 1, {upper, Constant(half, 0)});
		const auto in_upper = Value(SourceOp::Not, 1, {upper_zero});
		index = Value(SourceOp::Insert, width, {index, in_upper}, --index_bit);
		if (half > 1)
			search = Value(SourceOp::Select, half, {upper_zero, Value(SourceOp::Slice, half, {search}), upper});
	}

	auto view = RegisterOperand(destination);
	auto on_zero = ReadRegister(view);
	if (width == 32) {
		// Intel and AMD preserve the low dword. Older Intel CPUs can clear the whole high dword.
		const auto clear_high_dword = Value(SourceOp::Undefined, 1);
		view.width = 64;
		on_zero = Value(SourceOp::Select, 64, {clear_high_dword, Resize(on_zero, 64), ReadRegister(view)});
	}
	WriteRegister(view, Value(SourceOp::Select, view.width, {zero, on_zero, Resize(index, view.width)}));
	// ZF is the common arithmetic flag result across the supported processor families.
	for (size_t i = 0; i < arithmetic_flag_count; ++i)
		state_.flags[i] = i == static_cast<size_t>(SourceFlag::Zero) ? zero : Value(SourceOp::Undefined, 1);
}

SourceValueId LiftBuilder::Condition()
{
	const auto bit = [&](SourceFlag flag) { return state_.flags[static_cast<size_t>(flag)]; };
	const auto &bytes = instruction_->bytes;
	const size_t pos = instruction_->opcode_offset;
	RequireLift(pos < bytes.size(), "Missing native condition byte");
	const uint8_t command = bytes[pos] == 0x0f && pos + 1 < bytes.size() ? bytes[pos + 1] : bytes[pos];
	const uint8_t code = command & 15;
	SourceValueId predicate;
	switch (code >> 1) {
	case 0: predicate = bit(SourceFlag::Overflow); break;
	case 1: predicate = bit(SourceFlag::Carry); break;
	case 2: predicate = bit(SourceFlag::Zero); break;
	case 3: predicate = Value(SourceOp::Or, 1, {bit(SourceFlag::Carry), bit(SourceFlag::Zero)}); break;
	case 4: predicate = bit(SourceFlag::Sign); break;
	case 5: predicate = bit(SourceFlag::Parity); break;
	case 6: predicate = Value(SourceOp::Xor, 1, {bit(SourceFlag::Sign), bit(SourceFlag::Overflow)}); break;
	case 7: {
		const auto difference = Value(SourceOp::Xor, 1, {bit(SourceFlag::Sign), bit(SourceFlag::Overflow)});
		predicate = Value(SourceOp::Or, 1, {bit(SourceFlag::Zero), difference});
		break;
	}
	}
	return (code & 1) ? Value(SourceOp::Not, 1, {predicate}) : predicate;
}

bool HasPrefix(const SourceInstruction &instruction, uint8_t prefix)
{
	const auto end = instruction.bytes.begin() + std::min<size_t>(instruction.bytes.size(), instruction.opcode_offset);
	return std::find(instruction.bytes.begin(), end, prefix) != end;
}

void LiftBuilder::Push(SourceValueId value, uint16_t width)
{
	const auto next = Value(SourceOp::Subtract, 64, {state_.registers[regESP], Constant(64, width / 8)});
	EmitMemory(SourceEffectKind::Store, width, next, {Resize(value, width)});
	state_.registers[regESP] = next;
}

SourceValueId LiftBuilder::Pop(uint16_t width)
{
	const auto address = state_.registers[regESP];
	const auto value = EmitMemory(SourceEffectKind::Load, width, address);
	state_.registers[regESP] = Value(SourceOp::Add, 64, {address, Constant(64, width / 8)});
	return value;
}

void LiftBuilder::LiftCall()
{
	const auto &edges = outgoing_[instruction_->rva];
	const auto target = std::find_if(edges.begin(), edges.end(), [](const RegionControlEdge *edge) {
		return edge->kind == RegionEdgeKind::PrivateCall || edge->kind == RegionEdgeKind::ExternalCall ||
			edge->kind == RegionEdgeKind::InterRegionCall;
	});
	const bool callback = mode_ == SourceLiftMode::SynchronousCallback && target != edges.end() &&
		(*target)->kind == RegionEdgeKind::ExternalCall && (*target)->source.kind == SourceEdgeKind::IndirectCall &&
		!(*target)->source.has_target && instruction_->operands[0].width == 64 &&
		(instruction_->operands[0].native_kind == otRegistr || (instruction_->operands[0].native_kind & otMemory));
	RequireLift(target != edges.end() && ((*target)->source.has_target || callback) && call_continuations_.count(instruction_->rva),
		"The call has no resolved source target and continuation");
	const bool local = (*target)->kind == RegionEdgeKind::PrivateCall;
	const bool iat = (*target)->source.kind == SourceEdgeKind::ImportCall;
	const bool finite = (*target)->source.kind == SourceEdgeKind::IndirectCall && (*target)->source.has_target;
	std::vector<uint32_t> binding_targets;
	if (finite) {
		std::set<uint32_t> seen_targets;
		for (const auto *edge : edges) {
			if (edge->source.kind == SourceEdgeKind::CallContinuation)
				continue;
			RequireLift(edge->kind == RegionEdgeKind::ExternalCall && edge->source.has_target && edge->source.has_table_slot,
				"The finite call must have only independently bound external targets");
			if (seen_targets.insert(edge->source.target_rva).second)
				binding_targets.push_back(edge->source.target_rva);
		}
	}
	const uint32_t target_rva = finite ? 0 : (*target)->source.target_rva;
	const SourceValueId destination = iat || callback || finite ? ReadOperand(instruction_->operands[0]) : ImageAddress(target_rva);
	const SourceState call_state = state_;
	Push(ImageAddress(call_continuations_.at(instruction_->rva)), 64);
	if (local)
		return;
	const bool callback_catch = iat && ownership_.callback_catch_sites.count(instruction_->rva);
	const auto *witness = callback_catch ? &ownership_.local_catches.at(instruction_->rva) : nullptr;
	const auto catch_state = witness ? LocalCatchState(witness, true) : SourceState();

	SourceEffect effect;
	effect.id = NextId<SourceEffectId>(region_.effects);
	effect.kind = SourceEffectKind::UnboundCall;
	effect.origin = block_->origin;
	effect.origin.substep = position_;
	effect.point = Point();
	effect.input_token = state_.token;
	effect.address = destination;
	effect.binding_rva = target_rva;
	effect.binding_is_iat = iat;
	effect.binding_targets = std::move(binding_targets);
	effect.call_state = call_state;
	effect.contract.may_reenter = true;
	if (witness) {
		effect.contract.may_fault = true;
		effect.contract.fault = SourceFaultKind::External;
	}
	SourceEffectOutcome pending;
	pending.kind = SourceOutcome::Unbound;
	pending.token = Value(SourceOp::EffectToken, 0, {}, 0, SourceValueKind::EffectToken, false);
	state_.token = pending.token;
	for (auto &reg : state_.registers) {
		reg = Value(SourceOp::EffectResult, 64, {}, 0, SourceValueKind::Bits, false);
		pending.results.push_back(reg);
	}
	for (auto &flag : state_.flags) {
		flag = Value(SourceOp::EffectResult, 1, {}, 0, SourceValueKind::Bits, false);
		pending.results.push_back(flag);
	}
	state_.rflags_rest = Value(SourceOp::EffectResult, 64, {}, 0, SourceValueKind::Bits, false);
	pending.results.push_back(state_.rflags_rest);
	if (region_.tracks_xmm) {
		for (auto &reg : state_.xmm) {
			reg.low = Value(SourceOp::EffectResult, 64, {}, 0, SourceValueKind::Bits, false);
			reg.high = Value(SourceOp::EffectResult, 64, {}, 0, SourceValueKind::Bits, false);
			pending.results.push_back(reg.low);
			pending.results.push_back(reg.high);
		}
	}
	effect.outcomes.push_back(std::move(pending));
	if (witness) {
		SourceEffectOutcome fault;
		fault.kind = SourceOutcome::Fault;
		fault.token = Value(SourceOp::EffectToken, 0, {}, 0, SourceValueKind::EffectToken, false);
		fault.edge = AddCatch(effect, fault, *witness, catch_state);
		effect.outcomes.push_back(std::move(fault));
	}
	unbound_call_ = effect.id;
	block_->effects.push_back(effect.id);
	region_.effects.push_back(std::move(effect));
	++position_;
}

void LiftBuilder::LiftReturn()
{
	RequireLift(!(instruction_->options & roFar) && !HasPrefix(*instruction_, 0x66), "Unsupported AMD64 return form");
	return_address_ = Pop(64);
	const auto &adjustment = instruction_->operands[0];
	if (adjustment.native_kind == otValue && adjustment.value) {
		state_.registers[regESP] = Value(SourceOp::Add, 64, {state_.registers[regESP], Constant(64, adjustment.value & 0xffff)});
	}
}

void LiftBuilder::StringMove(bool repeat)
{
	const bool copies = instruction_->opcode == cmMovs;
	const uint16_t width = instruction_->operands[0].width;
	RequireLift(IntegerWidth(width) && (!copies || (instruction_->segment != segFS && instruction_->segment != segGS)),
		"A string move uses an unsupported element width or source segment");
	const uint16_t address_width = HasPrefix(*instruction_, 0x67) ? 32 : 64;
	const RegisterView source(regESI, address_width);
	const RegisterView destination(regEDI, address_width);
	const auto old_destination = ReadRegister(destination);
	SourceValueId old_source, value;
	if (copies) {
		old_source = ReadRegister(source);
		value = EmitMemory(SourceEffectKind::Load, width, Resize(old_source, 64));
	} else {
		value = ReadRegister({regEAX, width});
	}
	EmitMemory(SourceEffectKind::Store, width, Resize(old_destination, 64), {value});
	const auto direction = state_.flags[static_cast<size_t>(SourceFlag::Direction)];
	const auto step = Value(SourceOp::Select, address_width, {direction,
		Constant(address_width, uint64_t(0) - width / 8), Constant(address_width, width / 8)});
	WriteRegister(destination, Value(SourceOp::Add, address_width, {old_destination, step}));
	if (copies)
		WriteRegister(source, Value(SourceOp::Add, address_width, {old_source, step}));
	if (repeat) {
		const RegisterView count(regECX, address_width);
		WriteRegister(count, Value(SourceOp::Subtract, address_width, {ReadRegister(count), Constant(address_width, 1)}));
	}
}

void LiftBuilder::ScalarXmmMove(uint16_t width)
{
	RequireLift(region_.tracks_xmm, "Scalar XMM moves require XMM source state");
	RequireLift(!(instruction_->options & roVexPrefix), "Only legacy scalar XMM moves are modeled");
	const auto &destination = instruction_->operands[0];
	const auto &source = instruction_->operands[1];
	const auto is_xmm = [](const SourceOperand &operand) {
		return operand.native_kind == otXMMRegistr && operand.reg < 16;
	};
	const bool source_memory = (source.native_kind & otMemory) != 0;
	if (destination.native_kind & otMemory) {
		RequireLift(destination.width == width && is_xmm(source), "Invalid scalar XMM store operands");
		const auto value = Resize(state_.xmm[source.reg].low, width);
		EmitMemory(SourceEffectKind::Store, width, Address(destination), {value});
		return;
	}
	RequireLift(is_xmm(destination) && (source_memory ? source.width == width : is_xmm(source)),
		"Invalid scalar XMM move operands");
	auto &reg = state_.xmm[destination.reg];
	if (source_memory) {
		const auto value = EmitMemory(SourceEffectKind::Load, width, Address(source));
		reg.low = Resize(value, 64);
		reg.high = Constant(64, 0);
	} else {
		const auto value = Resize(state_.xmm[source.reg].low, width);
		reg.low = width == 64 ? value : Value(SourceOp::Insert, 64, {reg.low, value});
	}
}

void LiftBuilder::LiftInstruction()
{
	const auto opcode = static_cast<IntelCommandType>(instruction_->opcode);
	const auto &a = instruction_->operands[0];
	const auto &b = instruction_->operands[1];
	const uint16_t stack_width = HasPrefix(*instruction_, 0x66) ? 16 : 64;
	if (IsRepeatedMove(*instruction_)) {
		if (block_->id == repeat_bodies_.at(instruction_->rva)) {
			StringMove(true);
		} else {
			const uint16_t width = HasPrefix(*instruction_, 0x67) ? 32 : 64;
			const auto zero = Value(SourceOp::Equal, 1, {ReadRegister({regECX, width}), Constant(width, 0)});
			branch_ = Value(SourceOp::Not, 1, {zero});
		}
		return;
	}
	RequireLift(instruction_->prefix != cmRep && instruction_->prefix != cmRepe && instruction_->prefix != cmRepne,
		"Repeated instructions require an explicit partial-commit model");
	RequireLift(!(instruction_->options & roLockPrefix) || opcode == cmXchg || opcode == cmXadd || opcode == cmCmpxchg ||
		LockedArithmeticEffect(opcode) != SourceEffectKind::Load,
		"LOCK opcode has no matching atomic contract");
	switch (opcode) {
	case cmNop:
	case cmJmp:
		return;
	case cmMovs:
	case cmStos:
		StringMove(false);
		return;
	case cmMovss:
	case cmMovsd:
		ScalarXmmMove(opcode == cmMovss ? 32 : 64);
		return;
	case cmMovd:
		RequireLift(region_.tracks_xmm && IsLowXmmQwordToGpr(*instruction_), "Unsupported XMM to integer register transfer");
		WriteRegister(RegisterOperand(a), state_.xmm[b.reg].low);
		return;
	case cmMov:
	case cmMovzx:
	case cmMovsx:
	case cmMovsxd: {
		const auto data = ReadOperand(b, b.native_kind == otValue ? a.width : b.width);
		WriteOperand(a, Resize(data, a.width, opcode == cmMovsx || opcode == cmMovsxd));
		return;
	}
	case cmCbw: case cmCwde: case cmCdqe: {
		const uint16_t width = opcode == cmCbw ? 16 : (opcode == cmCwde ? 32 : 64);
		const auto low = ReadRegister({regEAX, static_cast<uint16_t>(width / 2)});
		WriteRegister({regEAX, width}, Resize(low, width, true));
		return;
	}
	case cmCwd: case cmCdq: case cmCqo: {
		const uint16_t width = opcode == cmCwd ? 16 : (opcode == cmCdq ? 32 : 64);
		const auto sign = ReadRegister({regEAX, 1, static_cast<uint8_t>(width - 1)});
		WriteRegister({regEDX, width}, Resize(sign, width, true));
		return;
	}
	case cmLea:
		WriteRegister(RegisterOperand(a), Address(b));
		return;
	case cmAdd: case cmAdc: case cmSub: case cmSbb: case cmCmp:
	case cmAnd: case cmOr: case cmXor: case cmTest: case cmInc: case cmDec: case cmNeg:
		Arithmetic(opcode);
		return;
	case cmNot: {
		const auto value = ReadOperand(a);
		WriteOperand(a, Value(SourceOp::Not, a.width, {value}));
		return;
	}
	case cmShl: case cmShr: case cmSar: case cmSal:
		ShiftInstruction(opcode);
		return;
	case cmRol: case cmRor:
		RotateInstruction(opcode);
		return;
	case cmXchg: case cmXadd: case cmCmpxchg:
		Atomic(opcode);
		return;
	case cmDiv: case cmIdiv:
		Divide(opcode);
		return;
	case cmImul:
	case cmMul:
		Multiply(opcode);
		return;
	case cmBsr:
		BitScanReverse();
		return;
	case cmJmpWithFlag:
		branch_ = Condition();
		return;
	case cmSetXX:
		WriteOperand(a, Resize(Condition(), 8));
		return;
	case cmCmov: {
		const auto old = ReadOperand(a);
		const auto alternative = ReadOperand(b);
		const auto view = RegisterOperand(a);
		const auto condition = Condition();
		WriteRegister(view, Value(SourceOp::Select, view.width, {condition, alternative, old}));
		return;
	}
	case cmCall:
		LiftCall();
		return;
	case cmRet:
		LiftReturn();
		return;
	case cmPush:
		Push(ReadOperand(a, stack_width), stack_width);
		return;
	case cmPop:
		WriteOperand(a, Pop(stack_width));
		return;
	case cmLahf:
	case cmSahf:
	case cmPushf: {
		const uint8_t rflags_positions[] = {0, 2, 4, 6, 7, 11, 10};
		if (opcode == cmSahf) {
			const auto high = ReadRegister({regEAX, 8, 8});
			for (size_t i = 0; i <= static_cast<size_t>(SourceFlag::Sign); ++i)
				state_.flags[i] = Value(SourceOp::Slice, 1, {high}, rflags_positions[i]);
			return;
		}
		const uint16_t width = opcode == cmLahf ? 8 : stack_width;
		auto packed = Constant(width, 2);
		if (opcode == cmPushf) {
			const auto rest = Value(SourceOp::And, width, {Resize(state_.rflags_rest, width), Constant(width, 0x3c7300)});
			packed = Value(SourceOp::Or, width, {packed, rest});
		}
		const size_t flags = opcode == cmLahf ? static_cast<size_t>(SourceFlag::Sign) + 1 : state_.flags.size();
		for (size_t i = 0; i < flags; ++i)
			packed = Value(SourceOp::Insert, width, {packed, state_.flags[i]}, rflags_positions[i]);
		if (opcode == cmLahf)
			WriteRegister({regEAX, 8, 8}, packed);
		else
			Push(packed, width);
		return;
	}
	case cmClc: case cmStc: case cmCmc: {
		auto &carry = state_.flags[static_cast<size_t>(SourceFlag::Carry)];
		carry = opcode == cmCmc ? Value(SourceOp::Not, 1, {carry}) : Constant(1, opcode == cmStc);
		return;
	}
	case cmCld: case cmStd:
		state_.flags[static_cast<size_t>(SourceFlag::Direction)] = Constant(1, opcode == cmStd);
		return;
	case cmLoop: case cmLoope: case cmLoopne: case cmJCXZ: {
		const RegisterView counter(regECX, HasPrefix(*instruction_, 0x67) ? 32 : 64);
		auto count = ReadRegister(counter);
		if (opcode != cmJCXZ) {
			count = Value(SourceOp::Subtract, counter.width, {count, Constant(counter.width, 1)});
			WriteRegister(counter, count);
		}
		branch_ = Value(SourceOp::Equal, 1, {count, Constant(counter.width, 0)});
		if (opcode != cmJCXZ)
			branch_ = Value(SourceOp::Not, 1, {branch_});
		if (opcode == cmLoope || opcode == cmLoopne) {
			const auto zero = state_.flags[static_cast<size_t>(SourceFlag::Zero)];
			branch_ = Value(SourceOp::And, 1, {branch_, opcode == cmLoope ? zero : Value(SourceOp::Not, 1, {zero})});
		}
		return;
	}
	case cmLfence: case cmSfence: case cmMfence: {
		SourceEffectContract contract;
		contract.order = opcode == cmLfence ? SourceMemoryOrder::LoadFence :
			(opcode == cmSfence ? SourceMemoryOrder::StoreFence : SourceMemoryOrder::FullFence);
		Effect(SourceEffectKind::Fence, contract, {});
		return;
	}
	default:
		throw LiftError("No source semantics for the native opcode and operand form");
	}
}

void LiftBuilder::BindTerminator()
{
	const uint32_t rva = instruction_->rva;
	const auto cleanup = region_.local_cleanups.find(rva);
	if (cleanup != region_.local_cleanups.end() && cleanup->second.last) {
		const auto token = state_.token;
		state_ = LocalCatchState(nullptr);
		state_.token = token;
		AddControl(blocks_.at(cleanup->second.next_rva), SourceEdgeRole::CleanupContinuation);
		return;
	}
	const auto opcode = static_cast<IntelCommandType>(instruction_->opcode);
	const auto &outgoing = outgoing_[rva];
	RequireLift(!outgoing.empty(), "No verified source transfer leaves the instruction");
	const auto repeat = repeat_bodies_.find(rva);
	if (repeat != repeat_bodies_.end()) {
		if (block_->id == repeat->second) {
			AddControl(blocks_.at(rva), SourceEdgeRole::Direct);
		} else {
			RequireLift(outgoing.size() == 1 && outgoing.front()->kind == RegionEdgeKind::PrivateControl &&
				outgoing.front()->source.kind == SourceEdgeKind::Fallthrough && outgoing.front()->source.has_target,
				"A repeated move must have one exact native fallthrough after completion");
			AddControl(repeat->second, SourceEdgeRole::Taken, branch_);
			const auto done = Value(SourceOp::Not, 1, {branch_});
			AddControl(blocks_.at(outgoing.front()->source.target_rva), SourceEdgeRole::NotTaken, done);
		}
		return;
	}
	if (unbound_call_.valid()) {
		SourceTarget target;
		target.block = blocks_.at(call_continuations_.at(rva));
		const auto edge = AddEdge(Point(), target, SourceEdgeRole::Unbound, {}, unbound_call_);
		region_.effects.at(unbound_call_.index).outcomes.front().edge = edge;
		AppendInputs(region_.blocks.at(target.block.index), edge, state_);
		return;
	}
	if (opcode == cmRet) {
		auto claimed = Constant(1, 0);
		bool may_return_outside = false;
		std::set<uint32_t> possible_returns;
		for (uint32_t member : block_->origin.member_rvas) {
			const auto found = caller_returns_.find(member);
			if (found != caller_returns_.end())
				possible_returns.insert(found->second.begin(), found->second.end());
			may_return_outside = may_return_outside || public_roots_.count(member);
		}
		for (uint32_t target : possible_returns) {
			const auto guard = Value(SourceOp::Equal, 1, {return_address_, ImageAddress(target)});
			AddControl(blocks_.at(target), SourceEdgeRole::PrivateReturn, guard);
			claimed = Value(SourceOp::Or, 1, {claimed, guard});
		}
		const auto remainder = Value(SourceOp::Not, 1, {claimed});
		AddExit(may_return_outside ? SourceExitKind::Return : SourceExitKind::UnknownReturn, Point(), state_, return_address_,
			may_return_outside ? SourceEdgeRole::Exit : SourceEdgeRole::Unbound, remainder);
		return;
	}
	const auto table = std::find_if(source_.complete_target_sets.begin(), source_.complete_target_sets.end(),
		[rva](const SourceTargetSet &set) { return set.dispatch_rva == rva; });
	if (table != source_.complete_target_sets.end()) {
		const auto &memory = instruction_->operands[0];
		const auto target_value = ReadOperand(memory);
		const auto index = ReadRegister({memory.reg, 64});
		auto claimed = Constant(1, 0);
		for (size_t slot = 0; slot < table->targets.size(); ++slot) {
			const auto matches_index = Value(SourceOp::Equal, 1, {index, Constant(64, slot)});
			const auto matches_rva = Value(SourceOp::Equal, 1, {target_value, ImageAddress(table->targets[slot])});
			const auto guard = Value(SourceOp::And, 1, {matches_index, matches_rva});
			AddControl(blocks_.at(table->targets[slot]), SourceEdgeRole::Taken, guard);
			claimed = Value(SourceOp::Or, 1, {claimed, guard});
		}
		const auto remainder = Value(SourceOp::Not, 1, {claimed});
		AddExit(SourceExitKind::ExternalJump, Point(), state_, target_value, SourceEdgeRole::Unbound, remainder);
		return;
	}

	for (const auto *edge : outgoing) {
		const auto &control = edge->source;
		if (opcode == cmCall && control.kind == SourceEdgeKind::CallContinuation)
			continue;
		RequireLift(control.has_target && blocks_.count(control.target_rva) &&
			(edge->kind == RegionEdgeKind::PrivateCall || edge->kind == RegionEdgeKind::PrivateControl),
			"Transfer needs an independently bound source ABI or finite target set");
		SourceValueId guard;
		SourceEdgeRole role = edge->kind == RegionEdgeKind::PrivateCall ? SourceEdgeRole::PrivateCall : SourceEdgeRole::Direct;
		if (control.kind == SourceEdgeKind::BranchTaken || control.kind == SourceEdgeKind::BranchNotTaken) {
			RequireLift(branch_.valid(), "A conditional source transfer has no lifted predicate");
			if (control.kind == SourceEdgeKind::BranchTaken) {
				guard = branch_;
				role = SourceEdgeRole::Taken;
			} else {
				guard = Value(SourceOp::Not, 1, {branch_});
				role = SourceEdgeRole::NotTaken;
			}
		}
		AddControl(blocks_.at(control.target_rva), role, guard);
	}
}

bool LiftBuilder::Unsupported(ProjectError &error, const char *detail)
{
	SourceDiagnostic diagnostic;
	diagnostic.reason = "unsupported-source-lift";
	diagnostic.detail = detail;
	if (block_) {
		diagnostic.source_rva = block_->origin.instruction_rva;
		diagnostic.has_source_rva = true;
		error.source.SetSite(region_.region_id, diagnostic.source_rva);
	}
	region_.diagnostics.push_back(diagnostic);
	const std::string selector = diagnostic.has_source_rva ? "RVA=" + project_xml::FormatRva(diagnostic.source_rva) : region_.region_id;
	return project_xml::Fail(error, SourceLocation(), diagnostic.reason, diagnostic.detail, selector);
}

bool LiftBuilder::Build(ProjectError &error)
{
	try {
		BeginBlocks();
		BuildEntries();
		for (auto &block : region_.blocks) {
			block_ = &block;
			block.lift_attempted = true;
			position_ = 0;
			state_ = block.input;
			branch_ = {};
			return_address_ = {};
			unbound_call_ = {};
			instruction_ = &source_.instructions.at(block.origin.instruction_rva);
			const auto cleanup = region_.local_cleanups.find(block.origin.instruction_rva);
			if (cleanup == region_.local_cleanups.end() || !cleanup->second.last)
				LiftInstruction();
			BindTerminator();
			block.output = state_;
		}
	} catch (const LiftError &failure) {
		return Unsupported(error, failure.what());
	} catch (const std::exception &) {
		return Unsupported(error, "Incomplete source control graph or exhausted source IR limits");
	}
	return true;
}

} // namespace

bool LiftSourceRegions(const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	std::vector<SourceRegionIR> &regions, ProjectError &error, SourceLiftMode mode)
{
	regions.clear();
	if (!ownership.accepted)
		return project_xml::Fail(error, SourceLocation(), "source-ownership-unproved", "A verified source ownership plan is required");
	std::set<std::string> region_ids;
	for (const auto &instruction : ownership.instructions)
		region_ids.insert(instruction.second.region_id);
	if (region_ids.empty())
		return project_xml::Fail(error, SourceLocation(), "source-ownership-empty", "No original instruction was assigned to a region");
	bool complete = true;
	for (const auto &id : region_ids) {
		regions.emplace_back();
		ProjectError issue;
		LiftBuilder builder(source, ownership, id, regions.back(), mode);
		if (!builder.Build(issue)) {
			if (complete)
				error = std::move(issue);
			complete = false;
		}
	}
	return complete;
}

} // namespace regionvm
