#include "../../core/regionvm_source_ir.h"
#include "../../core/regionvm_reference.h"
#include "../../core/regionvm_verify.h"
#include "../../core/regionvm_project_xml.h"
#include "../../runtime/common.h"
#include "../../runtime/crypto.h"
#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/intel.h"

#include <algorithm>
#include <iterator>

namespace {

using namespace regionvm;

SourceRuntimeBits Evaluate(SourceOp op, uint16_t width, uint64_t immediate, std::vector<SourceRuntimeBits> arguments = {},
	uint64_t choice = 0)
{
	SourceValue value;
	value.operation = op;
	value.bits = width;
	value.immediate = immediate;
	SourceRuntimeBits result;
	EXPECT_TRUE(EvaluateSourceValue(value, arguments, 0x180000000, choice, result));
	return result;
}

uint64_t FlagCode(SourceArithmetic op, SourceFlag flag)
{
	return (static_cast<uint64_t>(op) << 8) | static_cast<uint64_t>(flag);
}

TEST(RegionVMSourceIRTest, PartialRegisterMasksAndDefinedLogicalBits)
{
	const SourceRuntimeBits whole(64, 0x8877665544332211, 0xffffffffffffffffull);
	const SourceRuntimeBits byte(8, 0xfe, 0xff);
	const auto ah = Evaluate(SourceOp::Insert, 64, 8, {whole, byte});
	EXPECT_EQ(0x887766554433fe11ull, ah.value);
	const auto al = Evaluate(SourceOp::Insert, 64, 0, {whole, byte});
	EXPECT_EQ(0x88776655443322feull, al.value);
	const auto ax = Evaluate(SourceOp::Insert, 64, 0, {whole, {16, 0xbeef, 0xffff}});
	EXPECT_EQ(0x887766554433beefull, ax.value);
	const auto eax = Evaluate(SourceOp::ZeroExtend, 64, 0, {{32, 0xa1b2c3d4, 0xffffffff}});
	EXPECT_EQ(0xa1b2c3d4u, eax.value);
	EXPECT_EQ(0xffffffffffffffffull, eax.defined_mask);
	const auto known = Evaluate(SourceOp::And, 8, 0, {{8, 0xee, 0}, {8, 0, 0xff}});
	EXPECT_EQ(0u, known.value);
	EXPECT_EQ(0xffu, known.defined_mask);
}

TEST(RegionVMSourceIRTest, CarryBorrowAndUndefinedLogicalAuxiliary)
{
	const auto result = Evaluate(SourceOp::Add, 8, 0, {{8, 0x7f, 0xff}, {8, 0, 0xff}, {1, 1, 1}});
	EXPECT_EQ(0x80u, result.value);
	const std::vector<SourceRuntimeBits> add{{8, 0x7f, 0xff}, {8, 0, 0xff}, result, {1, 1, 1}};
	EXPECT_EQ(1u, Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(SourceArithmetic::Add, SourceFlag::Overflow), add).value);
	EXPECT_EQ(1u, Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(SourceArithmetic::Add, SourceFlag::Auxiliary), add).value);
	EXPECT_EQ(0u, Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(SourceArithmetic::Add, SourceFlag::Carry), add).value);
	const auto subtract = Evaluate(SourceOp::Subtract, 64, 0, {{64, 0, ~0ull}, {64, 0, ~0ull}, {1, 1, 1}});
	EXPECT_EQ(~0ull, subtract.value);
	const std::vector<SourceRuntimeBits> sub{{64, 0, ~0ull}, {64, 0, ~0ull}, subtract, {1, 1, 1}};
	EXPECT_EQ(1u, Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(SourceArithmetic::Subtract, SourceFlag::Carry), sub).value);
	const auto undefined = Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(SourceArithmetic::Logic, SourceFlag::Auxiliary), add, 1);
	EXPECT_EQ(0u, undefined.defined_mask);
	EXPECT_EQ(1u, undefined.value);
}

struct ConcreteArithmetic {
	uint64_t value;
	std::array<bool, static_cast<size_t>(SourceFlag::Direction)> flags;
};

ConcreteArithmetic ArithmeticOracle(uint16_t width, SourceOp operation, uint64_t lhs, uint64_t rhs, uint64_t carry)
{
	const bool subtract = operation == SourceOp::Subtract;
	const auto calculate = [&](int64_t left, int64_t right, int64_t input) {
		return subtract ? left - right - input : left + right + input;
	};
	// Half-width digits leave room for the exact mathematical signed and unsigned sums in int64_t.
	const unsigned half = width / 2;
	const int64_t base = int64_t(1) << half;
	const uint64_t digit_mask = base - 1;
	const int64_t low = calculate(lhs & digit_mask, rhs & digit_mask, carry);
	const int64_t high_adjustment = int64_t(low >= base) - int64_t(low < 0);
	const int64_t high = calculate(lhs >> half, rhs >> half, 0) + high_adjustment;
	const auto signed_high = [&](uint64_t word) {
		const auto digit = static_cast<int64_t>(word >> half);
		return digit >= base / 2 ? digit - base : digit;
	};
	const int64_t high_signed = calculate(signed_high(lhs), signed_high(rhs), 0) + high_adjustment;
	const uint64_t value = ((uint64_t(high) & digit_mask) << half) | (uint64_t(low) & digit_mask);
	const int64_t nibble = calculate(lhs & 15, rhs & 15, carry);
	unsigned low_byte_ones = 0;
	for (unsigned bit = 0; bit < 8; ++bit)
		low_byte_ones += (value >> bit) & 1;
	return {value, {{high < 0 || high >= base, low_byte_ones % 2 == 0, nibble < 0 || nibble >= 16,
		value == 0, (value >> (width - 1)) != 0, high_signed < -base / 2 || high_signed >= base / 2}}};
}

std::vector<uint64_t> ArithmeticCompletions(const SourceRuntimeBits &input)
{
	const uint64_t mask = ~uint64_t(0) >> (64 - input.bits);
	const uint64_t free_bits = mask & ~input.defined_mask;
	std::vector<uint64_t> completions;
	for (uint64_t choice = free_bits;; choice = (choice - 1) & free_bits) {
		completions.push_back((input.value & input.defined_mask & mask) | choice);
		if (!choice)
			return completions;
	}
}

TEST(RegionVMSourceIRTest, ArithmeticDefinednessMatchesConcreteCompletions)
{
	for (const uint16_t width : {8, 16, 32, 64}) {
		const uint64_t sign = uint64_t(1) << (width - 1);
		const uint64_t mask = sign | (sign - 1);
		const auto word = [&](uint64_t value, uint64_t unknown = 0) { return SourceRuntimeBits(width, value, mask ^ unknown); };
		const std::array<SourceRuntimeBits, 3> cases[] = {
			{word(0), word(0), {1, 0, 0}},
			{word(1), word(0), {1, 1, 0}}, // ADD produces 1 or 2 with the same parity and nonzero result.
			{word(mask), word(0), {1, 1, 0}},
			{word(sign - 1), word(0), {1, 0, 0}},
			{word(sign), word(0), {1, 1, 0}},
			{word(6, 1), word(1), {1, 0, 1}}, // A carry can vary across bit 3 and settle at a later bit.
			{word(15, 1), word(1), {1, 0, 1}},
			{word(15, 32), word(1, 64), {1, 0, 1}},
			{word(sign, sign), word(2), {1, 0, 1}},
			{word(sign, sign | 15), word(sign, sign | 9), {1, 1, 0}},
			{word(1, 1), word(1, 1), {1, 0, 1}}, // Matching representatives and masks still have independent choices.
			{word(sign - 1), word(1), {1, 0, 1}},
			{word(sign), word(1), {1, 1, 1}},
		};
		for (const auto operation : {SourceOp::Add, SourceOp::Subtract}) {
			const auto formula = operation == SourceOp::Add ? SourceArithmetic::Add : SourceArithmetic::Subtract;
			for (size_t i = 0; i < std::size(cases); ++i) {
				SCOPED_TRACE(::testing::Message() << "width=" << width << " operation=" << static_cast<int>(operation) << " case=" << i);
				const auto &input = cases[i];
				const auto concrete = ArithmeticOracle(width, operation, input[0].value, input[1].value, input[2].value);
				uint64_t known_result = mask;
				auto known_flags = concrete.flags;
				known_flags.fill(true);
				for (const auto lhs : ArithmeticCompletions(input[0])) {
					for (const auto rhs : ArithmeticCompletions(input[1])) {
						for (const auto carry : ArithmeticCompletions(input[2])) {
							const auto witness = ArithmeticOracle(width, operation, lhs, rhs, carry);
							known_result &= ~(concrete.value ^ witness.value);
							for (size_t j = 0; j < known_flags.size(); ++j)
								known_flags[j] &= concrete.flags[j] == witness.flags[j];
						}
					}
				}
				std::vector<SourceRuntimeBits> operands{input[0], input[1]};
				if (input[2].value || !input[2].defined_mask)
					operands.push_back(input[2]);
				const auto result = Evaluate(operation, width, 0, operands);
				EXPECT_EQ(concrete.value, result.value);
				EXPECT_EQ(known_result, result.defined_mask);
				for (size_t j = 0; j < known_flags.size(); ++j) {
					SCOPED_TRACE(j);
					const auto flag = Evaluate(SourceOp::ArithmeticFlag, 1, FlagCode(formula, static_cast<SourceFlag>(j)),
						{input[0], input[1], result, input[2]});
					EXPECT_EQ(uint64_t(concrete.flags[j]), flag.value);
					EXPECT_EQ(uint64_t(known_flags[j]), flag.defined_mask);
				}
			}
		}
	}
}

TEST(RegionVMSourceIRTest, LiftedArithmeticSharesOnlyIdenticalRegisterOperands)
{
	constexpr uint32_t entry = 0x1000;
	constexpr uint64_t stack = 0x5000;
	constexpr uint64_t full_mask = ~uint64_t(0);
	struct ReturnStack : SourceEnvironment {
		SourceEffectReply Perform(const SourceEffectRequest &request) override
		{
			EXPECT_EQ(SourceEffectKind::Load, request.effect->kind);
			EXPECT_EQ(0x5000u, request.address);
			SourceEffectReply reply;
			reply.outcome = SourceOutcome::Normal;
			reply.results.emplace_back(64, 0x2000, ~uint64_t(0));
			return reply;
		}
	} environment;
	struct Form {
		IntelCommandType opcode;
		uint8_t encoding;
		uint16_t width;
	};
	const Form forms[] = {{cmAdd, 0x01, 16}, {cmAdc, 0x11, 32}, {cmSbb, 0x19, 32}};
	for (const auto &form : forms) {
		for (bool same_register : {true, false}) {
			SCOPED_TRACE(::testing::Message() << "opcode=" << form.opcode << " same register=" << same_register);
			SourceInstruction cmp;
			cmp.rva = entry;
			cmp.opcode = cmCmp;
			cmp.bytes = {0x39, 0xd1};
			cmp.operands[0].native_kind = cmp.operands[1].native_kind = otRegistr;
			cmp.operands[0].width = cmp.operands[1].width = 32;
			cmp.operands[0].reg = regECX;
			cmp.operands[1].reg = regEDX;
			SourceInstruction arithmetic;
			arithmetic.rva = entry + static_cast<uint32_t>(cmp.bytes.size());
			arithmetic.opcode = form.opcode;
			arithmetic.bytes = {form.encoding, same_register ? uint8_t(0xc0) : uint8_t(0xd8)};
			if (form.width == 16) {
				arithmetic.bytes.insert(arithmetic.bytes.begin(), 0x66);
				arithmetic.opcode_offset = 1;
			}
			arithmetic.operands[0].native_kind = arithmetic.operands[1].native_kind = otRegistr;
			arithmetic.operands[0].width = arithmetic.operands[1].width = form.width;
			arithmetic.operands[0].reg = regEAX;
			arithmetic.operands[1].reg = same_register ? regEAX : regEBX;
			SourceInstruction ret;
			ret.rva = arithmetic.rva + static_cast<uint32_t>(arithmetic.bytes.size());
			ret.opcode = cmRet;
			ret.bytes = {0xc3};
			SourceAnalysis source;
			RegionOwnershipPlan ownership;
			ownership.accepted = true;
			for (const auto *instruction : {&cmp, &arithmetic, &ret}) {
				source.instructions.emplace(instruction->rva, *instruction);
				ownership.instructions.emplace(instruction->rva, OwnedSourceInstruction{"arithmetic", {entry}});
			}
			ownership.public_entries.push_back({"arithmetic", entry});
			ownership.edges.push_back({{cmp.rva, arithmetic.rva, true, SourceEdgeKind::Fallthrough},
				RegionEdgeKind::PrivateControl, "arithmetic", "arithmetic"});
			ownership.edges.push_back({{arithmetic.rva, ret.rva, true, SourceEdgeKind::Fallthrough},
				RegionEdgeKind::PrivateControl, "arithmetic", "arithmetic"});
			ownership.edges.push_back({{ret.rva, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "arithmetic", {}});
			ProjectError error;
			std::vector<SourceRegionIR> regions;
			ASSERT_TRUE(LiftSourceRegions(source, ownership, regions, error)) << error.detail;
			ASSERT_EQ(1u, regions.size());
			const auto &region = regions.front();
			ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, ownership, source).status);
			SourceExecutionInput input;
			input.entry_rva = entry;
			input.state.registers.fill({64, 0, full_mask});
			input.state.flags.fill({1, 0, 1});
			input.state.rflags_rest = {64, 0x202, full_mask};
			input.state.registers[regESP].value = stack;
			input.state.registers[regEDX].value = 1;
			input.state.registers[regEAX] = input.state.registers[regEBX] = {64, 1, 0};
			const uint64_t mask = full_mask >> (64 - form.width);
			const bool subtract = form.opcode == cmSbb;
			const uint64_t expected = subtract ? mask : form.opcode == cmAdc ? 3 : 2;
			const uint64_t upper_defined = form.width == 32 ? ~mask : 0;
			const uint64_t lower_defined = same_register ? (subtract ? mask : 1) : 0;
			const auto execution = ExecuteSourceRegion(region, input, environment);
			ASSERT_EQ(SourceExecutionStatus::Returned, execution.status) << execution.detail;
			const auto &rax = execution.state.registers[regEAX];
			EXPECT_EQ(expected, rax.value);
			EXPECT_EQ(upper_defined | lower_defined, rax.defined_mask);
			if (subtract) {
				const auto check_sbb_flags = [&](const SourceExecutionResult &result, bool known_carry) {
					const auto witness = ArithmeticOracle(form.width, SourceOp::Subtract, 1, 1, 1);
					for (size_t i = 0; i < witness.flags.size(); ++i) {
						const auto flag = static_cast<SourceFlag>(i);
						const bool defined = same_register && (known_carry || flag == SourceFlag::Parity || flag == SourceFlag::Overflow);
						SCOPED_TRACE(i);
						EXPECT_EQ(uint64_t(witness.flags[i]), result.state.flags[i].value);
						EXPECT_EQ(uint64_t(defined), result.state.flags[i].defined_mask);
					}
				};
				check_sbb_flags(execution, true);
				input.state.registers[regECX].defined_mask &= ~uint64_t(1);
				const auto uncertain = ExecuteSourceRegion(region, input, environment);
				ASSERT_EQ(SourceExecutionStatus::Returned, uncertain.status) << uncertain.detail;
				EXPECT_EQ(mask, uncertain.state.registers[regEAX].value);
				EXPECT_EQ(upper_defined, uncertain.state.registers[regEAX].defined_mask);
				check_sbb_flags(uncertain, false);
			}
		}
	}
}

TEST(RegionVMSourceIRTest, MaskedShiftsPreserveFlagsAtZeroAndMarkUndefinedAtWideCounts)
{
	const auto value = SourceRuntimeBits(32, 0x80000001, 0xffffffff);
	const auto count = SourceRuntimeBits(8, 32, 0xff);
	const auto zero_count = Evaluate(SourceOp::ShiftLeft, 32, 0, {value, count});
	EXPECT_EQ(0x80000001u, zero_count.value);
	const uint64_t overflow = (static_cast<uint64_t>(SourceOp::ShiftLeft) << 8) | static_cast<uint64_t>(SourceFlag::Overflow);
	auto flag = Evaluate(SourceOp::ShiftFlag, 1, overflow, {value, count, zero_count, {1, 1, 1}});
	EXPECT_EQ(1u, flag.value);
	EXPECT_EQ(1u, flag.defined_mask);
	const auto large = Evaluate(SourceOp::ShiftLeft, 8, 0, {{8, 0x81, 0xff}, {8, 8, 0xff}});
	EXPECT_EQ(0u, large.value);
	const uint64_t carry = (static_cast<uint64_t>(SourceOp::ShiftLeft) << 8) | static_cast<uint64_t>(SourceFlag::Carry);
	flag = Evaluate(SourceOp::ShiftFlag, 1, carry, {{8, 0x81, 0xff}, {8, 8, 0xff}, large, {1, 1, 1}});
	EXPECT_EQ(0u, flag.defined_mask);
}

TEST(RegionVMSourceIRTest, NarrowRotatesDistinguishValueWrapFromTheArchitecturalFlagCount)
{
	for (const uint16_t width : {8, 16}) {
		const uint64_t mask = (uint64_t(1) << width) - 1;
		const uint64_t high = uint64_t(1) << (width - 1);
		const SourceRuntimeBits value(width, high | 1, mask);
		for (const auto operation : {SourceOp::RotateLeft, SourceOp::RotateRight}) {
			const auto flag = [&](SourceFlag kind, const SourceRuntimeBits &result, const SourceRuntimeBits &count) {
				const auto immediate = (static_cast<uint64_t>(operation) << 8) | static_cast<uint64_t>(kind);
				return Evaluate(SourceOp::RotateFlag, 1, immediate, {result, count, {1, 0, 1}});
			};
			const uint64_t once = operation == SourceOp::RotateLeft ? 3 : high | (high >> 1);
			for (const uint64_t count : {0ull, 1ull, uint64_t(width), uint64_t(width) + 1, 32ull, 33ull}) {
				const auto result = Evaluate(operation, width, 0, {value, {8, count, 0xff}});
				EXPECT_EQ((count & 1) ? once : value.value, result.value);
				EXPECT_EQ(mask, result.defined_mask);
				const auto carry = flag(SourceFlag::Carry, result, {8, count, 0xff});
				const auto overflow = flag(SourceFlag::Overflow, result, {8, count, 0xff});
				EXPECT_EQ(uint64_t((count & 31) != 0), carry.value);
				EXPECT_EQ(1u, carry.defined_mask);
				EXPECT_EQ(uint64_t((count & 31) <= 1), overflow.defined_mask);
				if ((count & 31) <= 1)
					EXPECT_EQ(uint64_t((count & 31) == 1 && operation == SourceOp::RotateLeft), overflow.value);
			}
			const SourceRuntimeBits partial_count(8, width, width - 1);
			const auto stable_data = Evaluate(operation, width, 0, {value, partial_count});
			EXPECT_EQ(value.value, stable_data.value);
			EXPECT_EQ(mask, stable_data.defined_mask);
			EXPECT_EQ(0u, flag(SourceFlag::Carry, stable_data, partial_count).defined_mask);
			EXPECT_EQ(0u, flag(SourceFlag::Overflow, stable_data, partial_count).defined_mask);
		}
	}
}

TEST(RegionVMSourceIRTest, UnsignedDivideChecksZeroAndOverflowBeforeComputingResults)
{
	const std::vector<SourceRuntimeBits> valid{{64, 0, ~0ull}, {64, 1, ~0ull}, {64, 3, ~0ull}};
	EXPECT_EQ(1u, Evaluate(SourceOp::DivideValid, 1, 0, valid).value);
	EXPECT_EQ(0x5555555555555555ull, Evaluate(SourceOp::DivideQuotient, 64, 0, valid).value);
	EXPECT_EQ(1u, Evaluate(SourceOp::DivideRemainder, 64, 0, valid).value);
	EXPECT_EQ(0u, Evaluate(SourceOp::DivideValid, 1, 0, {{64, 0, ~0ull}, {64, 1, ~0ull}, {64, 1, ~0ull}}).value);
	EXPECT_EQ(0u, Evaluate(SourceOp::DivideValid, 1, 0, {{64, 4, ~0ull}, {64, 0, ~0ull}, {64, 0, ~0ull}}).value);
}

TEST(RegionVMSourceIRTest, SignedDivideRespectsFullDividendAndAsymmetricQuotientRange)
{
	const auto signed_form = static_cast<uint64_t>(SourceDivision::Signed);
	for (uint16_t width : {8, 16, 32, 64}) {
		SCOPED_TRACE(width);
		const uint64_t sign = uint64_t(1) << (width - 1);
		const uint64_t mask = sign | (sign - 1);
		const auto word = [&](uint64_t value) { return SourceRuntimeBits(width, value & mask, mask); };
		const std::vector<SourceRuntimeBits> negative{word(-uint64_t(17)), word(mask), word(5)};
		EXPECT_EQ(1u, Evaluate(SourceOp::DivideValid, 1, signed_form, negative).value);
		EXPECT_EQ(mask - 2, Evaluate(SourceOp::DivideQuotient, width, signed_form, negative).value);
		EXPECT_EQ(mask - 1, Evaluate(SourceOp::DivideRemainder, width, signed_form, negative).value);
		const std::vector<SourceRuntimeBits> min_quotient{word(0), word(sign >> 1), word(sign)};
		EXPECT_EQ(1u, Evaluate(SourceOp::DivideValid, 1, signed_form, min_quotient).value);
		EXPECT_EQ(sign, Evaluate(SourceOp::DivideQuotient, width, signed_form, min_quotient).value);
		EXPECT_EQ(0u, Evaluate(SourceOp::DivideRemainder, width, signed_form, min_quotient).value);
		EXPECT_EQ(0u, Evaluate(SourceOp::DivideValid, 1, signed_form, {word(sign), word(mask), word(mask)}).value);
		EXPECT_EQ(0u, Evaluate(SourceOp::DivideValid, 1, signed_form, {word(0), word(0), word(0)}).value);
		const auto unknown_low = Evaluate(SourceOp::DivideValid, 1, signed_form, {{width, 0, 0}, word(0), word(1)});
		EXPECT_EQ(0u, unknown_low.defined_mask);
	}
}

TEST(RegionVMSourceIRTest, SignedDivideVerificationBindsBothOutputsAndTheGuardToTheSameInputs)
{
	SourceAnalysis source;
	SourceInstruction division;
	division.rva = 0x1000;
	division.opcode = cmIdiv;
	division.bytes = {0x48, 0xf7, 0xf9};
	division.operands[0].native_kind = otRegistr;
	division.operands[0].width = 64;
	division.operands[0].reg = regECX;
	source.instructions.emplace(division.rva, division);
	SourceInstruction ret;
	ret.rva = 0x1003;
	ret.opcode = cmRet;
	ret.bytes = {0xc3};
	source.instructions.emplace(ret.rva, ret);
	RegionOwnershipPlan ownership;
	ownership.accepted = true;
	const OwnedSourceInstruction owner{"signed-divide", {division.rva}};
	ownership.instructions.emplace(division.rva, owner);
	ownership.instructions.emplace(ret.rva, owner);
	ownership.public_entries.push_back({"signed-divide", division.rva});
	ownership.edges.push_back({{division.rva, ret.rva, true, SourceEdgeKind::Fallthrough}, RegionEdgeKind::PrivateControl,
		"signed-divide", "signed-divide"});
	ownership.edges.push_back({{ret.rva, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "signed-divide", {}});
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(source, ownership, regions, error)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	const auto &region = regions.front();
	const auto &effect = region.effects.front();
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, ownership, source).status);
	const auto &normal = effect.outcomes.at(0);
	const auto &failed = region.edges.at(effect.outcomes.at(1).edge.index);
	const auto &fault_input = region.exits.at(failed.to.exit.index).state;
	EXPECT_EQ(region.blocks.front().input.registers, fault_input.registers);
	EXPECT_EQ(region.blocks.front().input.flags, fault_input.flags);
	const std::pair<const char *, SourceValueId> checked[] = {
		{"guard", normal.condition}, {"quotient", normal.results.at(0)}, {"remainder", normal.results.at(1)}
	};
	for (const auto &node : checked) {
		auto wrong = region;
		wrong.values.at(node.second.index).immediate = static_cast<uint64_t>(SourceDivision::Unsigned);
		const auto mode = VerifySourceStructure(wrong, ownership, source);
		EXPECT_EQ("source-divide-contract", mode.reason);
		RecordProperty(std::string(node.first) + "_unsigned", mode.reason);
		wrong = region;
		wrong.values.at(node.second.index).operands[0] = effect.arguments.at(1);
		const auto operand = VerifySourceStructure(wrong, ownership, source);
		EXPECT_EQ("source-divide-contract", operand.reason);
		RecordProperty(std::string(node.first) + "_changed_operand", operand.reason);
	}
}

TEST(RegionVMSourceIRTest, ComputesBothMultiplyHalvesAndSignedOverflow)
{
	const std::vector<SourceRuntimeBits> unsigned_max{{64, ~0ull, ~0ull}, {64, ~0ull, ~0ull}};
	EXPECT_EQ(1u, Evaluate(SourceOp::MulLow, 64, 0, unsigned_max).value);
	EXPECT_EQ(0xfffffffffffffffeull, Evaluate(SourceOp::MulHighUnsigned, 64, 0, unsigned_max).value);
	const std::vector<SourceRuntimeBits> signed_overflow{{64, 0x8000000000000000ull, ~0ull}, {64, ~0ull, ~0ull}};
	EXPECT_EQ(0x8000000000000000ull, Evaluate(SourceOp::MulLow, 64, 0, signed_overflow).value);
	EXPECT_EQ(0u, Evaluate(SourceOp::MulHighSigned, 64, 0, signed_overflow).value);
	EXPECT_EQ(1u, Evaluate(SourceOp::SignedMultiplyOverflow, 1, 0, signed_overflow).value);
	const std::vector<SourceRuntimeBits> signed_fit{{32, 0xfffffffbu, 0xffffffffu}, {32, 3, 0xffffffffu}};
	EXPECT_EQ(0xfffffff1u, Evaluate(SourceOp::MulLow, 32, 0, signed_fit).value);
	EXPECT_EQ(0xffffffffu, Evaluate(SourceOp::MulHighSigned, 32, 0, signed_fit).value);
	EXPECT_EQ(0u, Evaluate(SourceOp::SignedMultiplyOverflow, 1, 0, signed_fit).value);
}

TEST(RegionVMSourceIRTest, BitScanReversePreservesWidthsAndOnlyDefinesTheArchitecturalFlags)
{
	const uint64_t old_rax = 0x1122334455667788ull;
	for (const uint16_t width : {16, 32, 64}) {
		SCOPED_TRACE(width);
		SourceInstruction scan;
		scan.rva = 0x1000;
		scan.opcode = cmBsr;
		scan.bytes = {0x0f, 0xbd, 0xc2};
		if (width != 32) {
			scan.bytes.insert(scan.bytes.begin(), width == 16 ? 0x66 : 0x48);
			scan.opcode_offset = 1;
		}
		scan.operands[0].native_kind = scan.operands[1].native_kind = otRegistr;
		scan.operands[0].width = scan.operands[1].width = width;
		scan.operands[0].reg = regEAX;
		scan.operands[1].reg = regEDX;
		SourceInstruction ret;
		ret.rva = scan.rva + static_cast<uint32_t>(scan.bytes.size());
		ret.opcode = cmRet;
		ret.bytes = {0xc3};
		SourceAnalysis source;
		source.instructions.emplace(scan.rva, scan);
		source.instructions.emplace(ret.rva, ret);
		RegionOwnershipPlan ownership;
		ownership.accepted = true;
		const OwnedSourceInstruction owner{"bsr", {scan.rva}};
		ownership.instructions.emplace(scan.rva, owner);
		ownership.instructions.emplace(ret.rva, owner);
		ownership.edges.push_back({{scan.rva, ret.rva, true, SourceEdgeKind::Fallthrough}, RegionEdgeKind::PrivateControl, "bsr", "bsr"});
		ownership.edges.push_back({{ret.rva, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "bsr", {}});
		ownership.public_entries.push_back({"bsr", scan.rva});
		ProjectError error;
		std::vector<SourceRegionIR> regions;
		ASSERT_TRUE(LiftSourceRegions(source, ownership, regions, error)) << error.detail;
		ASSERT_EQ(1u, regions.size());
		const auto &region = regions.front();
		EXPECT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, ownership, source).status);
		const auto &block = region.blocks.front();
		const size_t zf = static_cast<size_t>(SourceFlag::Zero);
		const size_t df = static_cast<size_t>(SourceFlag::Direction);
		const uint64_t source_mask = ~uint64_t(0) >> (64 - width);
		const uint64_t preserved_rax = width == 16 ? old_rax & ~source_mask : 0;
		const auto evaluate = [&](uint64_t operand, uint64_t operand_mask, uint64_t choice = 0) {
			std::vector<SourceRuntimeBits> values(region.values.size());
			values[block.input.registers[regEAX].index] = {64, old_rax, ~uint64_t(0)};
			values[block.input.registers[regEDX].index] = {64, operand, operand_mask};
			for (const auto flag : block.input.flags)
				values[flag.index] = {1, 1, 1};
			for (const auto id : block.values) {
				const auto &node = region.values.at(id.index);
				std::vector<SourceRuntimeBits> operands;
				for (const auto input : node.operands)
					operands.push_back(values.at(input.index));
				EXPECT_TRUE(EvaluateSourceValue(node, operands, 0, choice, values[id.index]));
			}
			for (size_t i = 0; i < block.output.flags.size(); ++i) {
				if (i != zf)
					EXPECT_EQ(i == df ? 1u : 0u, values[block.output.flags[i].index].defined_mask);
			}
			EXPECT_EQ(1u, values[block.output.flags[df].index].value);
			return std::make_pair(values[block.output.registers[regEAX].index], values[block.output.flags[zf].index]);
		};
		for (unsigned bit = 0; bit < width; ++bit) {
			const auto result = evaluate(~source_mask | (uint64_t(1) << bit) | ((uint64_t(1) << bit) - 1), ~uint64_t(0));
			EXPECT_EQ(preserved_rax | bit, result.first.value);
			EXPECT_EQ(~uint64_t(0), result.first.defined_mask);
			EXPECT_EQ(0u, result.second.value);
			EXPECT_EQ(1u, result.second.defined_mask);
		}
		const uint64_t zero_result_mask = width == 32 ? ~(old_rax & ~source_mask) : ~uint64_t(0);
		const auto zero = evaluate(~source_mask, ~uint64_t(0));
		EXPECT_EQ(old_rax, zero.first.value);
		EXPECT_EQ(zero_result_mask, zero.first.defined_mask);
		EXPECT_EQ(1u, zero.second.value);
		EXPECT_EQ(1u, zero.second.defined_mask);
		const auto zero_with_clear = evaluate(~source_mask, ~uint64_t(0), 1);
		EXPECT_EQ(width == 32 ? old_rax & source_mask : old_rax, zero_with_clear.first.value);
		EXPECT_EQ(zero_result_mask, zero_with_clear.first.defined_mask);
		const uint64_t highest = uint64_t(1) << (width - 1);
		const auto known_high = evaluate(highest | 1, highest);
		EXPECT_EQ(preserved_rax | (width - 1), known_high.first.value);
		EXPECT_EQ(~uint64_t(0), known_high.first.defined_mask);
		EXPECT_EQ(0u, known_high.second.value);
		EXPECT_EQ(1u, known_high.second.defined_mask);
		const auto possibly_zero = evaluate(1, ~uint64_t(1));
		const uint64_t possibly_zero_result_mask = width == 16 ? ~(old_rax & source_mask) : ~old_rax;
		EXPECT_EQ(possibly_zero_result_mask, possibly_zero.first.defined_mask);
		EXPECT_EQ(0u, possibly_zero.second.defined_mask);
	}
}

TEST(RegionVMSourceIRTest, CompareExchangeAlwaysRequiresWriteAccessAndHasDistinctOutcomes)
{
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	ownership.accepted = true;

	SourceInstruction instruction;
	instruction.rva = 0x1000;
	instruction.opcode = cmCmpxchg;
	instruction.options = roLockPrefix;
	instruction.bytes = {0xf0, 0x44, 0x0f, 0xb1, 0x01};
	instruction.opcode_offset = 2;
	instruction.operands[0].native_kind = otMemory | otRegistr;
	instruction.operands[0].width = 32;
	instruction.operands[0].address_width = 64;
	instruction.operands[0].reg = regECX;
	instruction.operands[1].native_kind = otRegistr;
	instruction.operands[1].width = 32;
	instruction.operands[1].reg = regR8;
	source.instructions.emplace(instruction.rva, instruction);

	SourceInstruction ret;
	ret.rva = 0x1005;
	ret.opcode = cmRet;
	ret.bytes = {0xc3};
	source.instructions.emplace(ret.rva, ret);

	OwnedSourceInstruction owner;
	owner.region_id = "atomic";
	owner.member_rvas = {instruction.rva};
	ownership.instructions.emplace(instruction.rva, owner);
	ownership.instructions.emplace(ret.rva, owner);
	RegionEntry entry;
	entry.region_id = owner.region_id;
	entry.rva = instruction.rva;
	ownership.public_entries.push_back(entry);

	RegionControlEdge edge;
	edge.kind = RegionEdgeKind::PrivateControl;
	edge.source_region = edge.target_region = owner.region_id;
	edge.source.from_rva = instruction.rva;
	edge.source.target_rva = ret.rva;
	edge.source.has_target = true;
	ownership.edges.push_back(edge);
	edge.kind = RegionEdgeKind::Return;
	edge.source.from_rva = ret.rva;
	edge.source.kind = SourceEdgeKind::Return;
	edge.source.has_target = false;
	ownership.edges.push_back(edge);

	std::vector<SourceRegionIR> result;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(source, ownership, result, error)) << error.reason << ' ' << error.detail;
	ASSERT_EQ(1u, result.size());
	const auto &region = result.front();
	ASSERT_EQ(2u, region.effects.size());
	const auto &effect = region.effects.front();
	EXPECT_EQ(SourceEffectKind::AtomicCompareExchange, effect.kind);
	EXPECT_EQ(32u, effect.contract.width);
	EXPECT_EQ(SourceMemoryOrder::Locked, effect.contract.order);
	EXPECT_TRUE(effect.contract.reads_memory);
	EXPECT_TRUE(effect.contract.writes_memory);
	EXPECT_TRUE(effect.contract.requires_write_access);
	EXPECT_TRUE(effect.contract.conditional_byte_replacement);
	EXPECT_EQ(SourceFaultKind::Memory, effect.contract.fault);
	ASSERT_EQ(2u, effect.outcomes.size());
	EXPECT_EQ(SourceOutcome::Normal, effect.outcomes[0].kind);
	EXPECT_EQ(SourceOutcome::Fault, effect.outcomes[1].kind);
	EXPECT_NE(effect.outcomes[0].token, effect.outcomes[1].token);

	const auto &block = region.blocks.front();
	const auto &rax = region.values.at(block.output.registers[regEAX].index);
	ASSERT_EQ(SourceOp::Select, rax.operation);
	EXPECT_EQ(block.input.registers[regEAX], rax.operands.at(1));
	EXPECT_EQ(SourceOp::ZeroExtend, region.values.at(rax.operands.at(2).index).operation);
	const auto &second = region.blocks.at(1);
	ASSERT_EQ(1u, second.phis.front().incoming.size());
	EXPECT_EQ(block.output.registers[regEAX], second.phis.front().incoming.front().value);
}

TEST(RegionVMSourceIRTest, MemoryShiftsCheckWritePermissionBeforeOrderedWriteback)
{
	constexpr uint32_t shift_rva = 0x1000;
	constexpr uint32_t ret_rva = shift_rva + 3;
	SourceAnalysis source;
	SourceInstruction ret;
	ret.rva = ret_rva;
	ret.opcode = cmRet;
	ret.bytes = {0xc3};
	source.instructions.emplace(ret_rva, ret);
	RegionOwnershipPlan ownership;
	ownership.accepted = true;
	ownership.instructions.emplace(shift_rva, OwnedSourceInstruction{"shift-memory", {shift_rva}});
	ownership.instructions.emplace(ret_rva, OwnedSourceInstruction{"shift-memory", {shift_rva}});
	ownership.edges.push_back({{shift_rva, ret_rva, true, SourceEdgeKind::Fallthrough}, RegionEdgeKind::PrivateControl,
		"shift-memory", "shift-memory"});
	ownership.edges.push_back({{ret_rva, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "shift-memory", {}});
	ownership.public_entries.push_back({"shift-memory", shift_rva});

	struct Case {
		IntelCommandType opcode;
		uint8_t modrm;
		SourceOp operation;
	};
	const Case cases[] = {
		{cmRol, 0x01, SourceOp::RotateLeft}, {cmRor, 0x09, SourceOp::RotateRight}, {cmShl, 0x21, SourceOp::ShiftLeft},
		{cmShr, 0x29, SourceOp::ShiftRight}, {cmSar, 0x39, SourceOp::ShiftArithmetic}
	};
	for (const Case &form : cases) {
		SCOPED_TRACE(form.opcode);
		SourceInstruction instruction;
		instruction.rva = shift_rva;
		instruction.opcode = form.opcode;
		instruction.bytes = {0xc1, form.modrm, 32}; // A masked-zero count still performs a writable memory access.
		instruction.operands[0].native_kind = otMemory | otRegistr;
		instruction.operands[0].width = 32;
		instruction.operands[0].address_width = 64;
		instruction.operands[0].reg = regECX;
		instruction.operands[1].native_kind = otValue;
		instruction.operands[1].width = 8;
		instruction.operands[1].value = 32;
		source.instructions[shift_rva] = instruction;
		std::vector<SourceRegionIR> result;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(source, ownership, result, error)) << error.detail;
		ASSERT_EQ(1u, result.size());
		const auto &region = result.front();
		EXPECT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, ownership, source).status);
		const auto &block = region.blocks.front();
		ASSERT_EQ(2u, block.effects.size());
		const auto &load = region.effects.at(block.effects[0].index);
		const auto &store = region.effects.at(block.effects[1].index);
		EXPECT_EQ(SourceEffectKind::Load, load.kind);
		EXPECT_EQ(SourceEffectKind::Store, store.kind);
		EXPECT_FALSE(load.contract.writes_memory);
		EXPECT_TRUE(load.contract.reads_memory);
		EXPECT_TRUE(load.contract.requires_write_access);
		EXPECT_EQ(SourceMemoryOrder::ProgramOrder, load.contract.order);
		EXPECT_EQ(SourceMemoryOrder::ProgramOrder, store.contract.order);
		EXPECT_EQ(32u, load.contract.width);
		EXPECT_EQ(load.contract.width, store.contract.width);
		EXPECT_EQ(load.address, store.address);
		EXPECT_LT(load.point.position, store.point.position);
		EXPECT_EQ(load.outcomes.at(0).token, store.input_token);
		const auto &shift = region.values.at(store.arguments.at(0).index);
		EXPECT_EQ(form.operation, shift.operation);
		EXPECT_EQ(load.outcomes.at(0).results.at(0), shift.operands.at(0));
		EXPECT_EQ(32u, region.values.at(shift.operands.at(1).index).immediate);
		for (const SourceEffect *effect : {&load, &store}) {
			const auto &fault = region.edges.at(effect->outcomes.at(1).edge.index);
			const auto &state = region.exits.at(fault.to.exit.index).state;
			EXPECT_EQ(SourceEdgeRole::Fault, fault.role);
			EXPECT_EQ(block.input.flags, state.flags);
			EXPECT_EQ(block.input.registers, state.registers);
		}
		auto unverified = region;
		unverified.effects.at(load.id.index).contract.requires_write_access = false;
		EXPECT_EQ("source-effect-contract", VerifySourceStructure(unverified, ownership, source).reason);
		unverified = region;
		unverified.effects.at(store.id.index).address = block.input.registers[regESP];
		EXPECT_EQ("source-effect-contract", VerifySourceStructure(unverified, ownership, source).reason);
		source.instructions[shift_rva].options = roLockPrefix;
		EXPECT_FALSE(LiftSourceRegions(source, ownership, result, error));
		EXPECT_FALSE(error.reason.empty());
	}
}

constexpr uint32_t port_entry_rva = 0x1000;

struct PortFlow {
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	uint32_t return_rva;

	explicit PortFlow(SourceInstruction first, bool external_call = false)
		: PortFlow(std::vector<SourceInstruction>{std::move(first)}, external_call) {}

	explicit PortFlow(std::vector<SourceInstruction> instructions, bool external_call = false)
	{
		ownership.accepted = true;
		ownership.public_entries.push_back({"ports", port_entry_rva});
		uint32_t next = port_entry_rva;
		for (auto &instruction : instructions) {
			instruction.rva = next;
			next += static_cast<uint32_t>(instruction.bytes.size());
			Append(instruction, next, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		}
		if (external_call) {
			SourceInstruction call;
			call.rva = next;
			call.opcode = cmCall;
			call.bytes = {0xe8, 0xf7, 0x0f, 0, 0};
			Append(call, 0x2000, SourceEdgeKind::DirectCall, RegionEdgeKind::ExternalCall);
			next += static_cast<uint32_t>(call.bytes.size());
			ownership.edges.push_back({{call.rva, next, true, SourceEdgeKind::CallContinuation},
				RegionEdgeKind::PrivateControl, "ports", "ports"});
		}
		return_rva = next;
		SourceInstruction ret;
		ret.rva = return_rva;
		ret.opcode = cmRet;
		ret.bytes = {0xc3};
		Append(ret, 0, SourceEdgeKind::Return, RegionEdgeKind::Return);
	}

	void Append(const SourceInstruction &instruction, uint32_t to, SourceEdgeKind kind, RegionEdgeKind role)
	{
		source.instructions.emplace(instruction.rva, instruction);
		ownership.instructions.emplace(instruction.rva, OwnedSourceInstruction{"ports", {port_entry_rva}});
		ownership.edges.push_back({{instruction.rva, to, to != 0, kind}, role, "ports",
			role == RegionEdgeKind::PrivateControl ? "ports" : ""});
	}
};

SourcePhiInput &PhiInput(SourceBlock &block, SourceValueId port, SourceEdgeId edge)
{
	const auto phi = std::find_if(block.phis.begin(), block.phis.end(),
		[port](const SourcePhi &item) { return item.value == port; });
	auto &incoming = block.phis.at(std::distance(block.phis.begin(), phi)).incoming;
	const auto item = std::find_if(incoming.begin(), incoming.end(),
		[edge](const SourcePhiInput &input) { return input.edge == edge; });
	return incoming.at(std::distance(incoming.begin(), item));
}

TEST(RegionVMSourceIRTest, VerifiesMemoryMovesAgainstOriginalOperand)
{
	SourceInstruction load;
	load.opcode = cmMovzx;
	load.bytes = {0x0f, 0xb6, 0x01}; // movzx eax, byte ptr [rcx]
	load.operands[0].native_kind = otRegistr;
	load.operands[0].reg = regEAX;
	load.operands[0].width = 32;
	load.operands[1].native_kind = otMemory | otRegistr;
	load.operands[1].reg = regECX;
	load.operands[1].width = 8;
	load.operands[1].address_width = 64;
	const PortFlow fixture(load);

	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	auto region = regions.front();
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, fixture.ownership, fixture.source).status);
	ASSERT_EQ(1u, region.blocks.front().effects.size());
	const auto id = region.blocks.front().effects.front();
	ASSERT_EQ(8u, region.effects.at(id.index).contract.width);
	region.effects.at(id.index).contract.required_alignment = 2;
	const auto alignment = VerifySourceStructure(region, fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, alignment.status);
	EXPECT_EQ("source-scalar-move-memory", alignment.reason);
	EXPECT_EQ(port_entry_rva, alignment.rva);

	auto wider = load;
	wider.bytes[1] = 0xb7; // movzx eax, word ptr [rcx]
	wider.operands[1].width = 16;
	auto store = load;
	store.opcode = cmMov;
	store.opcode_offset = 1;
	store.bytes = {0x40, 0x88, 0x11}; // mov byte ptr [rcx], dl
	store.operands[0] = load.operands[1];
	store.operands[1] = load.operands[0];
	store.operands[1].reg = regEDX;
	store.operands[1].width = 8;
	SourceInstruction nop;
	nop.opcode = cmNop;
	nop.bytes = {0x0f, 0x1f, 0x01}; // nop dword ptr [rcx]
	auto shift = store;
	shift.opcode = cmShl;
	shift.opcode_offset = 0;
	shift.bytes = {0xc0, 0x21, 0x01}; // shl byte ptr [rcx], 1
	shift.operands[1].native_kind = otValue;
	shift.operands[1].value = 1;

	// Each replacement has the same instruction boundaries and a coherent SSA and effect schedule.
	for (const auto *replacement : {&wider, &store, &nop, &shift}) {
		SCOPED_TRACE(replacement->opcode);
		const PortFlow alternate(*replacement);
		ASSERT_TRUE(LiftSourceRegions(alternate.source, fixture.ownership, regions, error)) << error.detail;
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure,
			VerifySourceStructure(regions.front(), fixture.ownership, alternate.source).status);
		const auto mismatch = VerifySourceStructure(regions.front(), fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, mismatch.status);
		EXPECT_EQ("source-scalar-move-memory", mismatch.reason);
		EXPECT_EQ(port_entry_rva, mismatch.rva);
	}
}

TEST(RegionVMSourceIRTest, ProvesScalarMoveEffectiveAddressesAtTheRuntimeImageBase)
{
	constexpr uint64_t preferred = 0x140000000ull;
	constexpr uint64_t dynamic = 0x1ffff0000ull;
	constexpr uint64_t absolute = preferred + 0x4000;
	constexpr uint64_t stack = 0x5000;
	struct Form {
		std::vector<uint8_t> bytes;
		uint16_t address_width;
		uint16_t kind;
		uint64_t operand;
		bool ip_relative;
		uint16_t relocation;
		uint64_t effective;
		bool doubled = false;
	};
	const Form forms[] = {
		{{0x48, 0x8b, 0x44, 0x91, 0xf8}, 64, otMemory | otBaseRegistr | otRegistr | otValue,
			UINT64_MAX - 7, false, 0, 0x1111111200000005ull},
		{{0x67, 0x8b, 0x44, 0x91, 0xf8}, 32, otMemory | otBaseRegistr | otRegistr | otValue,
			UINT64_MAX - 7, false, 0, 5},
		{{0x67, 0x8b, 0x44, 0x09, 0xf8}, 32, otMemory | otBaseRegistr | otRegistr | otValue,
			UINT64_MAX - 7, false, 0, 0xfffffff2u, true},
		{{0x48, 0x8b, 0x04, 0x25, 0xf8, 0xff, 0xff, 0xff}, 64, otMemory | otValue,
			UINT64_MAX - 7, false, 0, UINT64_MAX - 7},
		{{0x48, 0x8b, 0x05, 0xf8, 0xff, 0xff, 0xff}, 64, otMemory | otValue,
			preferred + port_entry_rva - 1, true, 0, dynamic + port_entry_rva - 1},
		{{0x67, 0x8b, 0x05, 0xf8, 0xff, 0xff, 0xff}, 32, otMemory | otValue,
			preferred + port_entry_rva - 1, true, 0, uint32_t(dynamic + port_entry_rva - 1)},
		{{0x48, 0xa1, 0, 0x40, 0, 0x40, 1, 0, 0, 0}, 64, otMemory | otValue,
			absolute, false, 0, absolute},
		{{0x48, 0xa1, 0, 0x40, 0, 0x40, 1, 0, 0, 0}, 64, otMemory | otValue,
			absolute, false, 64, dynamic + 0x4000},
		{{0x67, 0xa1, 0, 0x40, 0, 0x40}, 32, otMemory | otValue,
			uint32_t(absolute), false, 32, uint32_t(dynamic + 0x4000)},
	};
	struct MoveMemory : SourceEnvironment {
		SourceEffectReply Perform(const SourceEffectRequest &request) override
		{
			SourceEffectReply reply;
			reply.outcome = SourceOutcome::Normal;
			reply.results.emplace_back(request.effect->contract.width,
				request.address == 0x5000 ? 0x2000 : 0x89abcdef, UINT64_MAX);
			return reply;
		}
	} environment;
	for (const auto &form : forms) {
		SCOPED_TRACE(std::distance(forms, &form));
		SourceInstruction original;
		original.opcode = cmMov;
		original.bytes = form.bytes;
		original.opcode_offset = 1;
		auto &reg = original.operands[0];
		reg.native_kind = otRegistr;
		reg.reg = regEAX;
		reg.width = form.address_width;
		auto &memory = original.operands[1];
		memory.width = reg.width;
		memory.native_kind = form.kind;
		memory.address_width = form.address_width;
		memory.value_width = form.relocation;
		memory.has_absolute_address = form.ip_relative;
		memory.has_relocation = form.relocation != 0;
		memory.image_base_relocation_width = form.relocation;
		memory.value = form.operand;
		memory.base_reg = regECX;
		memory.reg = form.doubled ? regECX : regEDX;
		memory.scale_shift = form.doubled ? 0 : 2;
		PortFlow fixture(original);
		fixture.source.preferred_image_base = preferred;
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		const auto verified = VerifySourceStructure(regions.front(), fixture.ownership, fixture.source);
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status) << verified.detail;
		EXPECT_EQ((std::vector<uint32_t>{port_entry_rva}), verified.checked_scalar_move_rvas);

		SourceExecutionInput input;
		input.image_base = dynamic;
		input.entry_rva = port_entry_rva;
		input.state.registers.fill({64, UINT64_MAX, UINT64_MAX});
		input.state.flags.fill({1, 1, 1});
		input.state.rflags_rest = {64, 0x202, UINT64_MAX};
		input.state.registers[regESP].value = stack;
		input.state.registers[regECX].value = 0x11111111fffffffdull;
		input.state.registers[regEDX].value = 4;
		// SIB scaling discards this bit before the effective address is observed.
		input.state.registers[memory.reg].defined_mask &= ~(uint64_t(1) << (form.address_width - 1));
		const auto replay = ExecuteSourceRegion(regions.front(), input, environment);
		ASSERT_EQ(SourceExecutionStatus::Returned, replay.status) << replay.detail;
		ASSERT_EQ(2u, replay.effects.size());
		EXPECT_EQ(form.effective, replay.effects.front().address);
		EXPECT_EQ(0x89abcdefu, replay.state.registers[regEAX].value);
		EXPECT_EQ(UINT64_MAX, replay.state.registers[regEAX].defined_mask);
	}
}

TEST(RegionVMSourceIRTest, RejectsCoherentButDifferentScalarMoveDataAndState)
{
	SourceInstruction load;
	load.opcode = cmMov;
	load.bytes = {0x8a, 0x64, 0x91, 0xf8}; // mov ah, [rcx + rdx*4 - 8]
	auto &destination = load.operands[0];
	destination.native_kind = otHiPartRegistr;
	destination.width = 8;
	auto &memory = load.operands[1];
	memory.native_kind = otMemory | otBaseRegistr | otRegistr | otValue;
	memory.width = 8;
	memory.address_width = 64;
	memory.base_reg = regECX;
	memory.reg = regEDX;
	memory.scale_shift = 2;
	memory.value = UINT64_MAX - 7;
	PortFlow fixture(load);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	const auto region = regions.front();
	const auto check = [&](const SourceRegionIR &actual, const char *reason) {
		const auto result = VerifySourceStructure(actual, fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, result.status);
		EXPECT_EQ(reason, result.reason) << result.detail;
		EXPECT_EQ(port_entry_rva, result.rva);
		EXPECT_TRUE(result.checked_scalar_move_rvas.empty());
	};
	for (const size_t change : {0, 1, 2}) {
		auto different = load;
		auto &address = different.operands[1];
		if (change == 0) {
			address.base_reg = regEBX;
			different.bytes[2] = 0x93;
		} else if (change == 1) {
			address.reg = regEBX;
			different.bytes[2] = 0x99;
		} else {
			address.value += 1;
			different.bytes[3] = 0xf9;
		}
		const PortFlow altered(different);
		ASSERT_TRUE(LiftSourceRegions(altered.source, altered.ownership, regions, error)) << error.detail;
		check(regions.front(), "source-scalar-move-address");
	}
	auto wrong = region;
	auto &first = wrong.blocks.front();
	const auto destination_id = first.output.registers[regEAX];
	auto &insert = wrong.values.at(destination_id.index);
	ASSERT_EQ(SourceOp::Insert, insert.operation);
	insert.operands[0] = first.input.registers[regEBX];
	check(wrong, "source-scalar-move-result");

	wrong = region;
	auto &block = wrong.blocks.front();
	const auto direct = block.outgoing.back();
	ASSERT_EQ(SourceEdgeRole::Direct, wrong.edges.at(direct.index).role);
	block.output.flags[0] = block.input.flags[1];
	auto &successor = wrong.blocks.back();
	PhiInput(successor, successor.input.flags[0], direct).value = block.output.flags[0];
	check(wrong, "source-scalar-move-state");

	wrong = region;
	auto &guarded = wrong.effects.front().outcomes.front();
	guarded.condition = wrong.blocks.front().input.flags[0];
	wrong.edges.at(guarded.edge.index).guard = guarded.condition;
	check(wrong, "source-scalar-move-outcome");

	const auto address_id = region.effects.front().address;
	wrong = region;
	auto &address = wrong.values.at(address_id.index);
	ASSERT_EQ(SourceOp::Add, address.operation);
	std::swap(address.operands[0], address.operands[1]);
	const auto equivalent = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::VerifiedStructure, equivalent.status) << equivalent.detail;
	EXPECT_EQ((std::vector<uint32_t>{port_entry_rva}), equivalent.checked_scalar_move_rvas);

	// 4*RDX plus bit zero of RDX must not certify the original 5*RDX term.
	load.bytes[2] = 0x92; // mov ah, [rdx + rdx*4 - 8]
	load.operands[1].base_reg = regEDX;
	const PortFlow same_register(load);
	ASSERT_TRUE(LiftSourceRegions(same_register.source, same_register.ownership, regions, error)) << error.detail;
	auto &candidate = regions.front();
	const auto candidate_address = candidate.effects.front().address;
	auto &sum = candidate.values.at(candidate_address.index);
	const auto base_id = sum.operands.front();
	const auto scale_id = sum.operands.back();
	auto &base = candidate.values.at(base_id.index);
	ASSERT_EQ(SourceOp::Add, base.operation);
	const auto displacement = base.operands.front();
	base.operation = SourceOp::Slice;
	base.bits = 1;
	base.operands.erase(base.operands.begin());
	sum.operands = {displacement, scale_id, base_id};
	const auto unproved = VerifySourceStructure(candidate, same_register.ownership, same_register.source);
	EXPECT_EQ(SourceVerificationStatus::UnprovedSemantics, unproved.status) << unproved.detail;
	EXPECT_EQ("source-scalar-move-unproved", unproved.reason);
	EXPECT_TRUE(unproved.Failed());
	EXPECT_EQ(port_entry_rva, unproved.rva);
	EXPECT_TRUE(unproved.checked_scalar_move_rvas.empty());
}

TEST(RegionVMSourceIRTest, ProvesScalarMoveStoreAndRegisterSources)
{
	SourceInstruction store;
	store.opcode = cmMov;
	store.bytes = {0x88, 0x21}; // mov [rcx], ah
	store.operands[0].native_kind = otMemory | otRegistr;
	store.operands[0].reg = regECX;
	store.operands[0].width = 8;
	store.operands[0].address_width = 64;
	store.operands[1].native_kind = otHiPartRegistr;
	store.operands[1].width = 8;
	SourceInstruction copy;
	copy.opcode = cmMovzx;
	copy.bytes = {0x0f, 0xb6, 0xc4}; // movzx eax, ah
	copy.operands[0].native_kind = otRegistr;
	copy.operands[0].width = 32;
	copy.operands[1] = store.operands[1];
	const PortFlow fixture(std::vector<SourceInstruction>{store, copy});
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	const auto verified = VerifySourceStructure(regions.front(), fixture.ownership, fixture.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status) << verified.detail;
	EXPECT_EQ((std::vector<uint32_t>{port_entry_rva, port_entry_rva + 2}), verified.checked_scalar_move_rvas);

	store.bytes[1] = 0x01;
	store.operands[1].native_kind = otRegistr; // AL rather than AH
	const PortFlow wrong_store(std::vector<SourceInstruction>{store, copy});
	ASSERT_TRUE(LiftSourceRegions(wrong_store.source, fixture.ownership, regions, error)) << error.detail;
	const auto bytes = VerifySourceStructure(regions.front(), fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, bytes.status);
	EXPECT_EQ("source-scalar-move-store", bytes.reason);
	EXPECT_EQ(port_entry_rva, bytes.rva);

	store = fixture.source.instructions.at(port_entry_rva);
	copy.bytes[2] = 0xc0;
	copy.operands[1].native_kind = otRegistr; // AL rather than AH
	const PortFlow wrong_copy(std::vector<SourceInstruction>{store, copy});
	ASSERT_TRUE(LiftSourceRegions(wrong_copy.source, fixture.ownership, regions, error)) << error.detail;
	const auto register_bits = VerifySourceStructure(regions.front(), fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, register_bits.status);
	EXPECT_EQ("source-scalar-move-result", register_bits.reason);
	EXPECT_EQ(port_entry_rva + 2, register_bits.rva);
	EXPECT_EQ((std::vector<uint32_t>{port_entry_rva}), register_bits.checked_scalar_move_rvas);

	store.bytes = {0x48, 0xc7, 0x01, 0, 0, 0, 0x80}; // mov qword ptr [rcx], sign-extended imm32
	store.opcode_offset = 1;
	store.operands[0].width = 64;
	store.operands[1].native_kind = otValue;
	store.operands[1].width = 64;
	store.operands[1].value_width = 32;
	store.operands[1].value = 0x80000000u;
	const PortFlow literal_store(store);
	ASSERT_TRUE(LiftSourceRegions(literal_store.source, literal_store.ownership, regions, error)) << error.detail;
	auto &literal_region = regions.front();
	const auto correct_literal = VerifySourceStructure(literal_region, literal_store.ownership, literal_store.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, correct_literal.status) << correct_literal.detail;
	const auto argument = literal_region.effects.front().arguments.front();
	literal_region.values.at(argument.index).immediate = 0x80000000u;
	const auto wrong_literal = VerifySourceStructure(literal_region, literal_store.ownership, literal_store.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, wrong_literal.status);
	EXPECT_EQ("source-scalar-move-store", wrong_literal.reason);
}

TEST(RegionVMSourceIRTest, ProvesScalarSignedMovesAndRejectsChangedDataAndState)
{
	struct Form {
		std::vector<uint8_t> bytes;
		uint16_t source_width;
		uint16_t destination_width;
		bool high_byte = false;
	};
	const Form forms[] = {
		{{0x66, 0x0f, 0xbe, 0xc4}, 8, 16, true}, // movsx ax, ah
		{{0x0f, 0xbe, 0xc1}, 8, 32},
		{{0x48, 0x0f, 0xbe, 0xc1}, 8, 64},
		{{0x0f, 0xbf, 0xc1}, 16, 32},
		{{0x48, 0x0f, 0xbf, 0xc1}, 16, 64},
		{{0x66, 0x63, 0xc1}, 16, 16},
		{{0x63, 0xc1}, 32, 32},
		{{0x48, 0x63, 0xc1}, 32, 64},
	};
	constexpr uint64_t stack = 0x100004000ull;
	constexpr uint64_t operand_address = 0x100007003ull;
	constexpr uint64_t initial_rax = 0x8877665544332211;
	struct ReadMemory : SourceEnvironment {
		uint64_t value = 0;
		SourceEffectReply Perform(const SourceEffectRequest &request) override
		{
			SourceEffectReply reply;
			reply.outcome = SourceOutcome::Normal;
			reply.results.emplace_back(request.effect->contract.width, request.address == stack ? 0x2000 : value, UINT64_MAX);
			return reply;
		}
	} environment;

	for (const auto &form : forms) {
		for (bool memory : {false, true}) {
			SCOPED_TRACE(::testing::Message() << ::testing::PrintToString(form.bytes) << " memory=" << memory);
			const bool high_byte = form.high_byte && !memory;
			SourceInstruction move;
			move.opcode = form.bytes[form.bytes.size() - 2] == 0x63 ? cmMovsxd : cmMovsx;
			move.bytes = form.bytes;
			move.opcode_offset = form.bytes.front() == 0x66 || form.bytes.front() == 0x48 ? 1 : 0;
			if (memory)
				move.bytes.back() = 0x01; // [rcx]
			move.operands[0].native_kind = otRegistr;
			move.operands[0].reg = regEAX;
			move.operands[0].width = form.destination_width;
			move.operands[1].native_kind = memory ? otMemory | otRegistr : high_byte ? otHiPartRegistr : otRegistr;
			move.operands[1].reg = high_byte ? regEAX : regECX;
			move.operands[1].width = form.source_width;
			move.operands[1].address_width = memory ? 64 : 0;
			const PortFlow fixture(move);
			std::vector<SourceRegionIR> regions;
			ProjectError error;
			ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
			const auto &region = regions.front();
			const auto verified = VerifySourceStructure(region, fixture.ownership, fixture.source);
			ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status) << verified.detail;
			EXPECT_EQ((std::vector<uint32_t>{port_entry_rva}), verified.checked_scalar_move_rvas);
			const auto &block = region.blocks.front();
			ASSERT_EQ(memory ? 1u : 0u, block.effects.size());
			if (memory)
				EXPECT_EQ(form.source_width, region.effects.at(block.effects.front().index).contract.width);

			for (const bool negative : {false, true}) {
				SCOPED_TRACE(negative);
				const uint64_t sign = uint64_t(1) << (form.source_width - 1);
				const uint64_t low = 0x35 | (negative ? sign : 0);
				const uint64_t extended = low | (negative ? UINT64_MAX << form.source_width : 0);
				SourceExecutionInput input;
				input.entry_rva = port_entry_rva;
				input.state.registers.fill({64, UINT64_MAX, UINT64_MAX});
				input.state.flags.fill({1, 1, 1});
				input.state.rflags_rest = {64, 0x202, UINT64_MAX};
				input.state.registers[regESP].value = stack;
				input.state.registers[regEAX].value = high_byte ? (initial_rax & ~uint64_t(0xff00)) | (low << 8) : initial_rax;
				input.state.registers[regECX].value = memory ? operand_address : (0xcafe432100000000 | low);
				environment.value = low;
				const auto replay = ExecuteSourceRegion(region, input, environment);
				ASSERT_EQ(SourceExecutionStatus::Returned, replay.status) << replay.detail;
				const uint64_t expected = form.destination_width == 64 ? extended : form.destination_width == 32 ?
					static_cast<uint32_t>(extended) : (initial_rax & ~uint64_t(0xffff)) | static_cast<uint16_t>(extended);
				EXPECT_EQ(expected, replay.state.registers[regEAX].value);
				EXPECT_EQ(UINT64_MAX, replay.state.registers[regEAX].defined_mask);
				EXPECT_EQ(input.state.registers[regECX].value, replay.state.registers[regECX].value);
				EXPECT_EQ(1u, replay.state.flags[0].value);
				ASSERT_EQ(memory ? 2u : 1u, replay.effects.size());
				if (memory)
					EXPECT_EQ(operand_address, replay.effects.front().address);
			}

			const auto reject = [&](const SourceRegionIR &changed, const char *reason) {
				const auto decision = VerifySourceStructure(changed, fixture.ownership, fixture.source);
				EXPECT_EQ(SourceVerificationStatus::InvalidStructure, decision.status);
				EXPECT_EQ(reason, decision.reason) << decision.detail;
				EXPECT_EQ(port_entry_rva, decision.rva);
			};
			if (form.source_width < form.destination_width) {
				auto wrong = region;
				const auto sign = std::find_if(block.values.begin(), block.values.end(), [&](SourceValueId id) {
					return wrong.values.at(id.index).operation == SourceOp::SignExtend;
				});
				ASSERT_NE(block.values.end(), sign);
				wrong.values.at(sign->index).operation = SourceOp::ZeroExtend;
				reject(wrong, "source-scalar-move-result");
			}
			if (form.destination_width < 64) {
				auto wrong = region;
				auto &output = wrong.values.at(block.output.registers[regEAX].index);
				if (form.destination_width == 16) {
					ASSERT_EQ(SourceOp::Insert, output.operation);
					output.operands[0] = block.input.registers[regEDX];
				} else {
					ASSERT_EQ(SourceOp::ZeroExtend, output.operation);
					output.operation = SourceOp::SignExtend;
				}
				reject(wrong, "source-scalar-move-result");
			}
			if (memory && form.source_width == 32 && form.destination_width == 64) {
				auto wrong = region;
				wrong.effects.at(block.effects.front().index).address = block.input.registers[regEDX];
				reject(wrong, "source-scalar-move-address");

				wrong = region;
				wrong.blocks.front().output.flags[0] = block.input.flags[1];
				const auto direct = block.outgoing.back();
				ASSERT_EQ(SourceEdgeRole::Direct, region.edges.at(direct.index).role);
				auto &successor = wrong.blocks.back();
				PhiInput(successor, successor.input.flags[0], direct).value = block.input.flags[1];
				reject(wrong, "source-scalar-move-state");
			}
		}
	}
}

TEST(RegionVMSourceIRTest, RejectsUnconsumedPartialOperationInScalarMoveSchedule)
{
	SourceInstruction move;
	move.opcode = cmMov;
	move.bytes = {0x89, 0xd8}; // mov eax, ebx
	move.operands[0].native_kind = move.operands[1].native_kind = otRegistr;
	move.operands[0].width = move.operands[1].width = 32;
	move.operands[0].reg = regEAX;
	move.operands[1].reg = regEBX;
	const PortFlow fixture(move);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	auto &region = regions.front();
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, fixture.ownership, fixture.source).status);

	auto &block = region.blocks.front();
	uint32_t position = region.values.at(block.values.back().index).point.position + 1;
	const SourceValueId zero(static_cast<uint32_t>(region.values.size()));
	region.values.push_back({SourceValueKind::Bits, 64, SourceOp::Constant, {}, 0, {block.id, position++}});
	const SourceValueId divide(static_cast<uint32_t>(region.values.size()));
	region.values.push_back({SourceValueKind::Bits, 64, SourceOp::DivideQuotient,
		{block.input.registers[regEAX], block.input.registers[regEDX], zero}, 0, {block.id, position++}});
	block.values.push_back(zero);
	block.values.push_back(divide);
	for (const auto edge : block.outgoing)
		region.edges.at(edge.index).from.position = position;

	struct NoEffects : SourceEnvironment {
		SourceEffectReply Perform(const SourceEffectRequest &) override
		{
			ADD_FAILURE() << "The divide must be evaluated before the return effect";
			return {};
		}
	} environment;
	SourceExecutionInput input;
	input.entry_rva = port_entry_rva;
	input.state.registers.fill({64, 0, UINT64_MAX});
	input.state.flags.fill({1, 0, 1});
	input.state.rflags_rest = {64, 0x202, UINT64_MAX};
	for (const auto operation : {SourceOp::DivideQuotient, SourceOp::DivideRemainder}) {
		region.values.at(divide.index).operation = operation;
		EXPECT_EQ(SourceExecutionStatus::InvalidIR, ExecuteSourceRegion(region, input, environment).status);
		const auto result = VerifySourceStructure(region, fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::UnprovedSemantics, result.status) << result.detail;
		EXPECT_EQ("source-scalar-move-unproved", result.reason);
		EXPECT_EQ(port_entry_rva, result.rva);
		EXPECT_TRUE(result.checked_scalar_move_rvas.empty());
	}
}

TEST(RegionVMSourceIRTest, VerifiesAllOwnedOriginalInstructionBlocks)
{
	SourceInstruction nop;
	nop.opcode = cmNop;
	nop.bytes = {0x90};
	PortFlow fixture(std::vector<SourceInstruction>{nop, nop});
	const uint32_t middle_rva = port_entry_rva + 1;
	const uint32_t other_rva = 0x2000;
	auto other = fixture.source.instructions.at(fixture.return_rva);
	other.rva = other_rva;
	fixture.source.instructions.emplace(other_rva, other);
	fixture.ownership.instructions.emplace(other_rva, OwnedSourceInstruction{"separate", {other_rva}});
	fixture.ownership.public_entries.push_back({"separate", other_rva});
	fixture.ownership.edges.push_back({{other_rva, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "separate", ""});

	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	ASSERT_EQ(2u, regions.size());
	const auto &original = regions.at(0);
	ASSERT_EQ("ports", original.region_id);
	const auto verified = VerifySourceStructure(original, fixture.ownership, fixture.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status);
	EXPECT_EQ(3u, verified.owned_instructions);
	EXPECT_EQ(3u, verified.checked_instructions);
	const auto separate = VerifySourceStructure(regions.at(1), fixture.ownership, fixture.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, separate.status);
	EXPECT_EQ(1u, separate.owned_instructions);
	EXPECT_EQ(1u, separate.checked_instructions);

	auto wrong = original;
	wrong.blocks.at(1).origin.instruction_rva = port_entry_rva;
	const auto duplicate = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, duplicate.status);
	EXPECT_EQ("source-block-coverage", duplicate.reason);
	EXPECT_EQ(port_entry_rva, duplicate.rva);

	wrong = original;
	wrong.blocks.at(1).origin.substep = 1;
	const auto substep = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, substep.status);
	EXPECT_EQ("source-block-coverage", substep.reason);
	EXPECT_EQ(middle_rva, substep.rva);

	// Build a coherent SSA graph that skips an owned instruction on its sole entry path.
	auto shorter = fixture.ownership;
	shorter.instructions.erase(middle_rva);
	shorter.edges.at(0).source.target_rva = fixture.return_rva;
	shorter.edges.erase(shorter.edges.begin() + 1);
	ASSERT_TRUE(LiftSourceRegions(fixture.source, shorter, regions, error)) << error.detail;
	const auto missing = VerifySourceStructure(regions.at(0), fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, missing.status);
	EXPECT_EQ("source-block-coverage", missing.reason);
	EXPECT_EQ(middle_rva, missing.rva);
	EXPECT_EQ(3u, missing.owned_instructions);
	EXPECT_EQ(2u, missing.checked_instructions);
}

TEST(RegionVMSourceIRTest, VerifiesEveryGlobalEffectIsScheduled)
{
	SourceInstruction fence;
	fence.opcode = cmMfence;
	fence.bytes = {0x0f, 0xae, 0xf0};
	const PortFlow fixture(fence);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	const auto &original = regions.front();
	const auto verified = VerifySourceStructure(original, fixture.ownership, fixture.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status);
	EXPECT_EQ(original.effects.size(), verified.declared_effects);
	EXPECT_EQ(original.effects.size(), verified.checked_effects);
	ASSERT_EQ(1u, original.blocks.front().effects.size());
	const auto id = original.blocks.front().effects.front();
	ASSERT_EQ(SourceEffectKind::Fence, original.effects.at(id.index).kind);

	auto wrong = original;
	auto orphan = original.effects.at(id.index);
	orphan.id = SourceEffectId(static_cast<uint32_t>(wrong.effects.size()));
	wrong.effects.push_back(std::move(orphan));
	const auto missing = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, missing.status);
	EXPECT_EQ("source-effect-coverage", missing.reason);
	EXPECT_EQ(port_entry_rva, missing.rva);
	EXPECT_EQ(wrong.effects.size(), missing.declared_effects);
	EXPECT_EQ(original.effects.size(), missing.checked_effects);

	wrong = original;
	wrong.blocks.front().effects.push_back(id);
	EXPECT_EQ("source-effect-order", VerifySourceStructure(wrong, fixture.ownership, fixture.source).reason);
}

TEST(RegionVMSourceIRTest, VerifiesNamedPhiPortsOnOriginalControlAndEntryEdges)
{
	SourceInstruction nop;
	nop.opcode = cmNop;
	nop.bytes = {0x90};
	const PortFlow fixture(nop);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	auto region = std::move(regions.front());
	std::reverse(region.blocks.at(0).phis.begin(), region.blocks.at(0).phis.end());
	std::reverse(region.blocks.at(1).phis.begin(), region.blocks.at(1).phis.end());
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, fixture.ownership, fixture.source).status);

	auto wrong = region;
	auto &successor = wrong.blocks.at(1);
	const auto transfer = wrong.blocks.at(0).outgoing.front();
	std::swap(PhiInput(successor, successor.input.registers[regEAX], transfer).value,
		PhiInput(successor, successor.input.registers[regEDX], transfer).value);
	const auto wrong_control = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ("source-phi-port-binding", wrong_control.reason);
	EXPECT_EQ(fixture.return_rva, wrong_control.rva);
	EXPECT_NE(std::string::npos, wrong_control.detail.find("RAX"));

	wrong = region;
	auto &first = wrong.blocks.front();
	auto &entry = wrong.entries.front();
	std::swap(PhiInput(first, first.input.registers[regEAX], entry.edge).value,
		PhiInput(first, first.input.registers[regEDX], entry.edge).value);
	const auto wrong_entry = VerifySourceStructure(wrong, fixture.ownership, fixture.source);
	EXPECT_EQ("source-phi-port-binding", wrong_entry.reason);
	EXPECT_EQ(port_entry_rva, wrong_entry.rva);

	wrong = region;
	wrong.blocks.front().input.registers[regEAX] = wrong.blocks.front().input.registers[regEDX];
	EXPECT_EQ("source-phi-ports", VerifySourceStructure(wrong, fixture.ownership, fixture.source).reason);

	wrong = region;
	auto &aliased = wrong.entries.front();
	aliased.state.registers[regEAX] = aliased.state.registers[regEDX];
	PhiInput(wrong.blocks.front(), wrong.blocks.front().input.registers[regEAX], aliased.edge).value =
		aliased.state.registers[regEAX];
	EXPECT_EQ("source-entry-state", VerifySourceStructure(wrong, fixture.ownership, fixture.source).reason);

	auto missing_admission = fixture.ownership;
	missing_admission.public_entries.clear();
	EXPECT_EQ("source-entry-rva", VerifySourceStructure(region, missing_admission, fixture.source).reason);
}

TEST(RegionVMSourceIRTest, VerifiesRepeatedMoveBackedgeAndExternalCallContinuationPorts)
{
	SourceInstruction repeated;
	repeated.opcode = cmMovs;
	repeated.prefix = cmRep;
	repeated.bytes = {0xf3, 0xa4};
	repeated.operands[0].width = 8;
	const PortFlow loop(repeated);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(loop.source, loop.ownership, regions, error)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	const auto repeat_verification = VerifySourceStructure(regions.front(), loop.ownership, loop.source);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, repeat_verification.status);
	EXPECT_EQ(2u, repeat_verification.owned_instructions);
	EXPECT_EQ(2u, repeat_verification.checked_instructions);
	EXPECT_EQ(3u, repeat_verification.checked_blocks);
	EXPECT_EQ(3u, repeat_verification.declared_effects);
	EXPECT_EQ(3u, repeat_verification.checked_effects);
	auto &head = regions.front().blocks.at(0);
	const auto &body = regions.front().blocks.at(1);
	const auto backedge = std::find_if(body.outgoing.begin(), body.outgoing.end(), [&](SourceEdgeId id) {
		return regions.front().edges.at(id.index).to.block == head.id;
	});
	ASSERT_NE(body.outgoing.end(), backedge);
	std::swap(PhiInput(head, head.input.registers[regESI], *backedge).value,
		PhiInput(head, head.input.registers[regEDI], *backedge).value);
	const auto wrong_backedge = VerifySourceStructure(regions.front(), loop.ownership, loop.source);
	EXPECT_EQ("source-phi-port-binding", wrong_backedge.reason);
	EXPECT_EQ(port_entry_rva, wrong_backedge.rva);

	SourceInstruction scalar;
	scalar.opcode = cmMovsd;
	scalar.bytes = {0xf2, 0x0f, 0x10, 0xc1};
	scalar.operands[0].native_kind = otXMMRegistr;
	scalar.operands[0].width = 128;
	scalar.operands[1] = scalar.operands[0];
	scalar.operands[1].reg = 1;
	const PortFlow external(scalar, true);
	ASSERT_TRUE(LiftSourceRegions(external.source, external.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	ASSERT_EQ(SourceVerificationStatus::UnresolvedBoundary, VerifySourceStructure(regions.front(), external.ownership, external.source).status);
	auto &after_call = regions.front().blocks.back();
	const auto continuation = after_call.phis.front().incoming.front().edge;
	ASSERT_EQ(SourceEdgeRole::Unbound, regions.front().edges.at(continuation.index).role);
	std::swap(PhiInput(after_call, after_call.input.xmm[0].low, continuation).value,
		PhiInput(after_call, after_call.input.xmm[0].high, continuation).value);
	const auto wrong_call = VerifySourceStructure(regions.front(), external.ownership, external.source);
	EXPECT_EQ("source-phi-port-binding", wrong_call.reason);
	EXPECT_EQ(external.return_rva, wrong_call.rva);
	EXPECT_NE(std::string::npos, wrong_call.detail.find("XMM0"));
}

} // namespace
