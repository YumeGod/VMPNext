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

namespace {

using namespace regionvm;

constexpr uint32_t entry_rva = 0x1000;
constexpr uint64_t stack_pointer = 0x8000;
constexpr uint64_t outside_return = 0x123456789abcdef0;

class DivideFixture {
public:
	explicit DivideFixture(IntelCommandType opcode = cmDiv)
	{
		ownership.accepted = true;
		SourceInstruction divide;
		divide.rva = entry_rva;
		divide.opcode = opcode;
		divide.bytes = {0x48, 0xf7, static_cast<uint8_t>(opcode == cmIdiv ? 0xf9 : 0xf1)};
		divide.opcode_offset = 1;
		divide.operands[0].native_kind = otRegistr;
		divide.operands[0].reg = regECX;
		divide.operands[0].width = 64;
		source.instructions.emplace(divide.rva, divide);
		SourceInstruction ret;
		ret.rva = entry_rva + static_cast<uint32_t>(divide.bytes.size());
		ret.opcode = cmRet;
		ret.bytes = {0xc3};
		source.instructions.emplace(ret.rva, ret);
		OwnedSourceInstruction owner;
		owner.region_id = "divide";
		owner.member_rvas = {entry_rva};
		ownership.instructions.emplace(divide.rva, owner);
		ownership.instructions.emplace(ret.rva, owner);
		RegionEntry entry;
		entry.region_id = owner.region_id;
		entry.rva = entry_rva;
		ownership.public_entries.push_back(entry);
		RegionControlEdge fallthrough;
		fallthrough.kind = RegionEdgeKind::PrivateControl;
		fallthrough.source_region = fallthrough.target_region = owner.region_id;
		fallthrough.source.from_rva = divide.rva;
		fallthrough.source.target_rva = ret.rva;
		fallthrough.source.has_target = true;
		ownership.edges.push_back(fallthrough);
		RegionControlEdge returns;
		returns.kind = RegionEdgeKind::Return;
		returns.source_region = owner.region_id;
		returns.source.kind = SourceEdgeKind::Return;
		returns.source.from_rva = ret.rva;
		ownership.edges.push_back(returns);
	}

	SourceAnalysis source;
	RegionOwnershipPlan ownership;
};

struct ReferenceEnvironment : SourceEnvironment {
	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		SourceEffectReply reply;
		events.push_back(request.effect->kind);
		if (request.effect->kind == SourceEffectKind::IntegerDivide) {
			reply.outcome = request.permits_normal ? SourceOutcome::Normal : SourceOutcome::Fault;
		} else if (request.effect->kind == SourceEffectKind::Load && request.has_address && request.address == stack_pointer) {
			reply.outcome = SourceOutcome::Normal;
			reply.results.emplace_back(64, outside_return, ~uint64_t(0));
		}
		return reply;
	}
	std::vector<SourceEffectKind> events;
};

SourceExecutionInput Input(uint64_t divisor)
{
	SourceExecutionInput input;
	input.entry_rva = entry_rva;
	for (auto &reg : input.state.registers)
		reg = SourceRuntimeBits(64, 0, ~uint64_t(0));
	for (auto &flag : input.state.flags)
		flag = SourceRuntimeBits(1, 0, 1);
	input.state.rflags_rest = SourceRuntimeBits(64, 0x202, ~uint64_t(0));
	input.state.registers[regEAX].value = 17;
	input.state.registers[regECX].value = divisor;
	input.state.registers[regESP].value = stack_pointer;
	return input;
}

TEST(RegionVMReferenceTest, ExecutesOneEffectPerStepAndStopsAtAnArithmeticFault)
{
	DivideFixture fixture;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.reason << ' ' << error.detail;
	const auto &region = regions.front();
	EXPECT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, fixture.ownership).status);

	ReferenceEnvironment ordinary;
	const auto normal = ExecuteSourceRegion(region, Input(5), ordinary);
	ASSERT_EQ(SourceExecutionStatus::Returned, normal.status) << normal.detail;
	EXPECT_EQ(SourceDivisionFault::None, ClassifySourceDivideFault(normal));
	EXPECT_EQ(3u, normal.state.registers[regEAX].value);
	EXPECT_EQ(2u, normal.state.registers[regEDX].value);
	EXPECT_EQ(outside_return, normal.destination.value);
	EXPECT_EQ(0u, normal.state.flags[static_cast<size_t>(SourceFlag::Overflow)].defined_mask);
	ASSERT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::IntegerDivide, SourceEffectKind::Load}), ordinary.events);
	ASSERT_EQ(2u, normal.effects.size());
	EXPECT_EQ(normal.effects.front().output_token, normal.effects.back().input_token);

	ReferenceEnvironment failing;
	const auto fault = ExecuteSourceRegion(region, Input(0), failing);
	ASSERT_EQ(SourceExecutionStatus::Fault, fault.status) << fault.detail;
	EXPECT_EQ(SourceFaultKind::DivideError, fault.fault);
	EXPECT_EQ(SourceDivisionFault::ZeroDivisor, ClassifySourceDivideFault(fault));
	EXPECT_EQ(entry_rva, fault.origin.instruction_rva);
	EXPECT_EQ(17u, fault.state.registers[regEAX].value);
	EXPECT_EQ(stack_pointer, fault.state.registers[regESP].value);
	EXPECT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::IntegerDivide}), failing.events);
}

TEST(RegionVMReferenceTest, ClassifiesConcreteDivideFaultAndPreservesBothDividendRegisters)
{
	for (const auto opcode : {cmDiv, cmIdiv}) {
		SCOPED_TRACE(opcode);
		DivideFixture fixture(opcode);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		const uint64_t low = uint64_t(1) << 63;
		const uint64_t high = opcode == cmDiv ? 3 : ~uint64_t(0);
		const uint64_t nonzero = opcode == cmDiv ? 3 : ~uint64_t(0);
		for (const uint64_t divisor : {uint64_t(0), nonzero}) {
			SCOPED_TRACE(divisor);
			auto input = Input(divisor);
			input.state.registers[regEAX].value = low;
			input.state.registers[regEDX].value = high;
			ReferenceEnvironment environment;
			const auto result = ExecuteSourceRegion(regions.front(), input, environment);
			ASSERT_EQ(SourceExecutionStatus::Fault, result.status) << result.detail;
			EXPECT_EQ(divisor ? SourceDivisionFault::QuotientOverflow : SourceDivisionFault::ZeroDivisor,
				ClassifySourceDivideFault(result));
			EXPECT_EQ(low, result.state.registers[regEAX].value);
			EXPECT_EQ(high, result.state.registers[regEDX].value);
			EXPECT_EQ(~uint64_t(0), result.state.registers[regEDX].defined_mask);
			EXPECT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::IntegerDivide}), environment.events);
		}
	}
}

TEST(RegionVMReferenceTest, KnownZeroDivisorFaultsEvenWhenTheDividendIsUncertain)
{
	for (const auto opcode : {cmDiv, cmIdiv}) {
		SCOPED_TRACE(opcode);
		DivideFixture fixture(opcode);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		auto input = Input(0);
		input.state.registers[regEAX].defined_mask = 0xff;
		input.state.registers[regEDX].defined_mask = 0;
		ReferenceEnvironment environment;
		const auto result = ExecuteSourceRegion(regions.front(), input, environment);
		ASSERT_EQ(SourceExecutionStatus::Fault, result.status) << result.detail;
		EXPECT_EQ(SourceDivisionFault::ZeroDivisor, ClassifySourceDivideFault(result));
		EXPECT_EQ(input.state.registers[regEAX].defined_mask, result.state.registers[regEAX].defined_mask);
		EXPECT_EQ(input.state.registers[regEDX].defined_mask, result.state.registers[regEDX].defined_mask);
		EXPECT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::IntegerDivide}), environment.events);
	}
}

TEST(RegionVMReferenceTest, ReportsUndefinedWhenIntegerDivideCouldSucceedOrFault)
{
	for (const auto opcode : {cmDiv, cmIdiv}) {
		SCOPED_TRACE(opcode);
		DivideFixture fixture(opcode);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		// The unspecified low bit of the divisor can select zero or one.
		auto uncertain_divisor = Input(0);
		uncertain_divisor.state.registers[regECX].defined_mask = ~uint64_t(1);
		// With divisor one, either completion of the high bit of the indicated operand is legal.
		auto uncertain_quotient = Input(1);
		const auto uncertain_register = opcode == cmDiv ? regEDX : regEAX;
		uncertain_quotient.state.registers[uncertain_register].defined_mask = ~(uint64_t(1) << 63);
		for (const auto &input : {uncertain_divisor, uncertain_quotient}) {
			ReferenceEnvironment environment;
			const auto result = ExecuteSourceRegion(regions.front(), input, environment);
			EXPECT_EQ(SourceExecutionStatus::UndefinedObservation, result.status) << result.detail;
			EXPECT_EQ(SourceDivisionFault::None, ClassifySourceDivideFault(result));
			EXPECT_TRUE(environment.events.empty());
		}
	}
}

TEST(RegionVMReferenceTest, ReportsUndefinedObservedAddressBeforeCallingTheEnvironment)
{
	DivideFixture fixture;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	auto input = Input(5);
	input.state.registers[regESP].defined_mask = 0;
	ReferenceEnvironment environment;
	const auto execution = ExecuteSourceRegion(regions.front(), input, environment);
	EXPECT_EQ(SourceExecutionStatus::UndefinedObservation, execution.status);
	EXPECT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::IntegerDivide}), environment.events);
}

TEST(RegionVMReferenceTest, StructuralCheckRejectsFaultLocationAndEffectOrderMutations)
{
	DivideFixture fixture;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	const auto &source = regions.front();
	auto wrong_position = source;
	const auto fault = wrong_position.effects.front().outcomes.back().edge;
	const auto exit = wrong_position.edges.at(fault.index).to.exit;
	++wrong_position.exits.at(exit.index).origin.substep;
	EXPECT_EQ("source-fault-position", VerifySourceStructure(wrong_position, fixture.ownership).reason);

	auto wrong_token = source;
	wrong_token.effects.front().input_token = wrong_token.effects.front().outcomes.front().token;
	EXPECT_EQ("source-effect-order", VerifySourceStructure(wrong_token, fixture.ownership).reason);
}

} // namespace
