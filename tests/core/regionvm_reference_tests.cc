#include "../../core/regionvm_reference.h"
#include "../../core/regionvm_reviewed_contracts.h"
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

class LeafFixture {
public:
	explicit LeafFixture(IntelCommandType opcode = cmDiv) : LeafFixture(DivideInstruction(opcode)) {}

	explicit LeafFixture(const SourceInstruction &instruction)
	{
		ownership.accepted = true;
		source.instructions.emplace(instruction.rva, instruction);
		SourceInstruction ret;
		ret.rva = entry_rva + static_cast<uint32_t>(instruction.bytes.size());
		ret.opcode = cmRet;
		ret.bytes = {0xc3};
		source.instructions.emplace(ret.rva, ret);
		OwnedSourceInstruction owner;
		owner.region_id = "leaf";
		owner.member_rvas = {entry_rva};
		ownership.instructions.emplace(instruction.rva, owner);
		ownership.instructions.emplace(ret.rva, owner);
		RegionEntry entry;
		entry.region_id = owner.region_id;
		entry.rva = entry_rva;
		ownership.public_entries.push_back(entry);
		RegionControlEdge fallthrough;
		fallthrough.kind = RegionEdgeKind::PrivateControl;
		fallthrough.source_region = fallthrough.target_region = owner.region_id;
		fallthrough.source.from_rva = instruction.rva;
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

private:
	static SourceInstruction DivideInstruction(IntelCommandType opcode)
	{
		SourceInstruction divide;
		divide.rva = entry_rva;
		divide.opcode = opcode;
		divide.bytes = {0x48, 0xf7, static_cast<uint8_t>(opcode == cmIdiv ? 0xf9 : 0xf1)};
		divide.opcode_offset = 1;
		divide.operands[0].native_kind = otRegistr;
		divide.operands[0].reg = regECX;
		divide.operands[0].width = 64;
		return divide;
	}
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

constexpr uint32_t scalar_call_rva = entry_rva + 8;
constexpr uint32_t scalar_continuation = scalar_call_rva + 5;
constexpr uint32_t scalar_callee = 0x2000;

LeafFixture ReviewedScalarCaller(IntelCommandType operation, uint8_t xmm_destination = 0, uint8_t xmm_source = 1,
	uint8_t frame_bytes = 40)
{
	SourceInstruction adjust;
	adjust.rva = entry_rva;
	adjust.opcode = cmSub;
	adjust.bytes = {0x48, 0x83, 0xec, frame_bytes};
	adjust.operands[0].native_kind = otRegistr;
	adjust.operands[0].reg = regESP;
	adjust.operands[0].width = 64;
	adjust.operands[1].native_kind = otValue;
	adjust.operands[1].width = 64;
	adjust.operands[1].value = frame_bytes;
	LeafFixture fixture(adjust);
	fixture.source.instructions.erase(entry_rva + 4);
	fixture.ownership.instructions.erase(entry_rva + 4);
	fixture.ownership.edges.clear();
	const auto append = [&](SourceInstruction instruction, RegionEdgeKind kind, SourceEdgeKind transfer, uint32_t target = 0) {
		const uint32_t rva = instruction.rva;
		fixture.source.instructions[rva] = std::move(instruction);
		fixture.ownership.instructions[rva] = fixture.ownership.instructions.at(entry_rva);
		RegionControlEdge edge;
		edge.kind = kind;
		edge.source_region = "leaf";
		edge.target_region = kind == RegionEdgeKind::PrivateControl ? "leaf" : "";
		edge.source = {rva, target, target != 0, transfer};
		fixture.ownership.edges.push_back(edge);
	};
	append(adjust, RegionEdgeKind::PrivateControl, SourceEdgeKind::Fallthrough, entry_rva + 4);
	SourceInstruction scalar;
	scalar.rva = entry_rva + 4;
	scalar.opcode = operation;
	scalar.bytes = {static_cast<uint8_t>(operation == cmMovss ? 0xf3 : 0xf2), 0x0f, 0x10,
		static_cast<uint8_t>(0xc0 | (xmm_destination << 3) | xmm_source)};
	scalar.operands[0].native_kind = otXMMRegistr;
	scalar.operands[0].width = 128;
	scalar.operands[0].reg = xmm_destination;
	scalar.operands[1] = scalar.operands[0];
	scalar.operands[1].reg = xmm_source;
	append(scalar, RegionEdgeKind::PrivateControl, SourceEdgeKind::Fallthrough, scalar_call_rva);
	SourceInstruction call;
	call.rva = scalar_call_rva;
	call.opcode = cmCall;
	call.bytes = {0xe8, 0xf3, 0x0f, 0, 0};
	append(call, RegionEdgeKind::ExternalCall, SourceEdgeKind::DirectCall, scalar_callee);
	append(call, RegionEdgeKind::PrivateControl, SourceEdgeKind::CallContinuation, scalar_continuation);
	adjust.rva = scalar_continuation;
	adjust.opcode = cmAdd;
	adjust.bytes[2] = 0xc4;
	append(adjust, RegionEdgeKind::PrivateControl, SourceEdgeKind::Fallthrough, scalar_continuation + 4);
	SourceInstruction ret;
	ret.rva = scalar_continuation + 4;
	ret.opcode = cmRet;
	ret.bytes = {0xc3};
	append(ret, RegionEdgeKind::Return, SourceEdgeKind::Return);
	return fixture;
}

struct ReviewedScalarBinding {
	explicit ReviewedScalarBinding(const SourceRegionIR &region, SourceEffectId effect)
	{
		contracts.front().descriptor_id = "external";
		contracts.front().source_region = region.region_id;
		contracts.front().source_effect = effect.index;
		contracts.front().call_rva = scalar_call_rva;
		contracts.front().source_target_rva = scalar_callee;
		frames.front().descriptor_id = "external";
		frames.front().entry_rva = entry_rva;
		frames.front().call_rva = scalar_call_rva;
		frames.front().stack_offset = -40;
		bindings.matched = true;
		BoundCallSite site;
		site.region_id = region.region_id;
		site.instruction_rva = scalar_call_rva;
		site.continuation_rva = scalar_continuation;
		site.has_continuation = true;
		site.targets.resize(1);
		site.targets.front().descriptor_id = "external";
		site.targets.front().edge_target_rva = scalar_callee;
		bindings.sites.push_back(std::move(site));
	}

	void Bind(SourceExecutionInput &input) const
	{
		input.call_bindings = &bindings;
		input.verified_calls = &contracts;
		input.call_frames = &frames;
	}

	InterfaceBindingPlan bindings;
	std::vector<VerifiedInterfaceContract> contracts{1};
	std::vector<Win64CallFrame> frames{1};
};

struct ReviewedScalarEnvironment : SourceEnvironment {
	explicit ReviewedScalarEnvironment(SourceRuntimeBits returned) : returned(returned) {}
	SourceEffectReply Perform(const SourceEffectRequest &request) override
	{
		SourceEffectReply reply;
		reply.outcome = SourceOutcome::Normal;
		if (request.effect->kind == SourceEffectKind::Load) {
			reply.results.emplace_back(64, outside_return, ~uint64_t(0));
		} else if (request.effect->kind == SourceEffectKind::UnboundCall) {
			arguments = request.arguments;
			windows = request.borrowed_windows;
			if (fault.exception_code) {
				reply.outcome = SourceOutcome::Fault;
				reply.fault = fault;
			} else {
				reply.results.push_back(returned);
			}
		}
		return reply;
	}
	SourceRuntimeBits returned;
	SourceExternalFault fault;
	std::vector<SourceRuntimeBits> arguments;
	std::vector<SourceCallWindow> windows;
};

TEST(RegionVMReferenceTest, ReviewedScalarCallReturnsOnlyDefinedBitsInXmm0)
{
	const auto fixture = ReviewedScalarCaller(cmMovss);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	const auto &region = regions.front();
	ASSERT_EQ(SourceVerificationStatus::UnresolvedBoundary, VerifySourceStructure(region, fixture.ownership, fixture.source).status);
	const auto effect = std::find_if(region.effects.begin(), region.effects.end(), [](const SourceEffect &candidate) {
		return candidate.kind == SourceEffectKind::UnboundCall && candidate.origin.instruction_rva == scalar_call_rva;
	});
	ASSERT_NE(region.effects.end(), effect);
	ReviewedScalarBinding binding(region, effect->id);
	auto input = Input(0);
	input.state.registers[regESP].value = stack_pointer + 8;
	input.state.xmm[1].low = {64, 0x3fa00000, 0xffffffff};
	input.state.xmm[6].high = {64, 0x9876, 0xffff};
	binding.Bind(input);
	InterfaceSignature signature;
	signature.arguments.resize(1);
	signature.arguments.front().type = InterfaceType::F32;
	for (const auto type : {InterfaceType::F32, InterfaceType::F64}) {
		signature.returns = type;
		auto &shape = binding.bindings.sites.front().targets.front().shape;
		ASSERT_TRUE(NormalizeWin64Signature(signature, nullptr, shape, error)) << error.detail;
		ReviewedScalarEnvironment environment({shape.return_width, 0x123456780000ab12ull, 0xfedcba980000fff0ull});
		const auto result = ExecuteSourceRegion(region, input, environment);
		ASSERT_EQ(SourceExecutionStatus::Returned, result.status) << result.detail;
		ASSERT_EQ(1u, environment.arguments.size());
		EXPECT_EQ(32u, environment.arguments.front().bits);
		EXPECT_EQ(0x3fa00000u, environment.arguments.front().value);
		EXPECT_EQ(0xffffffffu, environment.arguments.front().defined_mask);
		EXPECT_EQ(type == InterfaceType::F32 ? 0xab12ull : 0x123456780000ab12ull, result.state.xmm[0].low.value);
		EXPECT_EQ(type == InterfaceType::F32 ? 0xfff0ull : 0xfedcba980000fff0ull, result.state.xmm[0].low.defined_mask);
		EXPECT_EQ(0u, result.state.xmm[0].high.defined_mask);
		EXPECT_EQ(0u, result.state.xmm[1].low.defined_mask);
		EXPECT_EQ(0x9876u, result.state.xmm[6].high.value);
		EXPECT_EQ(0xffffu, result.state.xmm[6].high.defined_mask);
		EXPECT_EQ(0u, result.state.registers[regEAX].defined_mask);
	}
}

TEST(RegionVMReferenceTest, FiniteCallUsesTheOriginalAddressToSelectItsReviewedTarget)
{
	constexpr uint32_t second_target = scalar_callee + 0x10;
	constexpr uint64_t image_base = 0x100000;
	constexpr uint64_t table_base = 0x4000;
	constexpr uint64_t table_offset = 0x20;
	auto fixture = ReviewedScalarCaller(cmMovss);
	auto &call = fixture.source.instructions.at(scalar_call_rva);
	call.bytes = {0x41, 0xff, 0x54, 0xc0, 0x20};
	auto &operand = call.operands[0];
	operand.native_kind = otMemory | otRegistr | otBaseRegistr | otValue;
	operand.width = operand.address_width = 64;
	operand.reg = regEAX;
	operand.base_reg = regR8;
	operand.scale_shift = 3;
	operand.value = table_offset;
	auto edge = std::find_if(fixture.ownership.edges.begin(), fixture.ownership.edges.end(), [](const RegionControlEdge &candidate) {
		return candidate.kind == RegionEdgeKind::ExternalCall;
	});
	ASSERT_NE(fixture.ownership.edges.end(), edge);
	edge->source.kind = SourceEdgeKind::IndirectCall;
	edge->source.has_table_slot = true;
	edge->source.table_slot_rva = static_cast<uint32_t>(table_base + table_offset);
	RegionControlEdge alternate = *edge;
	alternate.source.target_rva = second_target;
	alternate.source.table_slot_rva += 8;
	fixture.ownership.edges.push_back(alternate);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	const auto &region = regions.front();
	const auto effect = std::find_if(region.effects.begin(), region.effects.end(), [](const SourceEffect &candidate) {
		return candidate.kind == SourceEffectKind::UnboundCall;
	});
	ASSERT_NE(region.effects.end(), effect);
	EXPECT_EQ((std::vector<uint32_t>{scalar_callee, second_target}), effect->binding_targets);
	ReviewedScalarBinding binding(region, effect->id);
	binding.contracts.push_back(binding.contracts.front());
	binding.contracts.back().descriptor_id = "second";
	binding.contracts.back().source_target_rva = second_target;
	binding.frames.push_back(binding.frames.front());
	binding.frames.back().descriptor_id = "second";
	auto &targets = binding.bindings.sites[0].targets;
	for (auto &target : targets) {
		target.shape.returns = InterfaceType::I32;
		target.shape.return_width = 32;
	}
	targets.push_back(targets.front());
	targets.back().descriptor_id = "second";
	targets.back().edge_target_rva = second_target;
	struct FiniteEnvironment : ReviewedScalarEnvironment {
		FiniteEnvironment(uint64_t table, uint64_t first, uint64_t second) :
			ReviewedScalarEnvironment({32, 73, 0xffffffff}), table(table), first(first), second(second) {}
		SourceEffectReply Perform(const SourceEffectRequest &request) override
		{
			auto reply = ReviewedScalarEnvironment::Perform(request);
			if (request.effect->kind == SourceEffectKind::Load && (request.address == table || request.address == table + 8))
				reply.results.front().value = request.address == table ? first : second;
			if (request.effect->kind == SourceEffectKind::UnboundCall)
				selected = request.reviewed_call->descriptor_id;
			return reply;
		}
		uint64_t table;
		uint64_t first;
		uint64_t second;
		std::string selected;
	} environment(table_base + table_offset, image_base + scalar_callee, image_base + second_target);
	auto input = Input(0);
	input.image_base = image_base;
	input.state.registers[regESP].value = stack_pointer + 8;
	input.state.registers[regR8].value = table_base;
	input.state.xmm[1].low = {64, 0, ~uint64_t(0)};
	binding.Bind(input);
	for (uint64_t index : {0u, 1u}) {
		input.state.registers[regEAX].value = index;
		const auto result = ExecuteSourceRegion(region, input, environment);
		ASSERT_EQ(SourceExecutionStatus::Returned, result.status) << result.detail;
		EXPECT_EQ(index ? "second" : "external", environment.selected);
		EXPECT_EQ(73u, result.state.registers[regEAX].value);
	}
	environment.second += 1;
	environment.selected.clear();
	EXPECT_EQ(SourceExecutionStatus::Unmodeled, ExecuteSourceRegion(region, input, environment).status);
	EXPECT_TRUE(environment.selected.empty());
}

TEST(RegionVMReferenceTest, ReviewedVariadicDoubleRequiresStaticAndDynamicRegisterCopies)
{
	const auto fixture = ReviewedScalarCaller(cmMovsd, 1, 2);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	const auto &region = regions.front();
	const auto effect = std::find_if(region.effects.begin(), region.effects.end(), [](const SourceEffect &candidate) {
		return candidate.kind == SourceEffectKind::UnboundCall && candidate.origin.instruction_rva == scalar_call_rva;
	});
	ASSERT_NE(region.effects.end(), effect);
	ReviewedScalarBinding binding(region, effect->id);
	InterfaceSignature signature;
	signature.var_args = true;
	signature.fixed_count = 1;
	signature.returns = InterfaceType::I32;
	signature.arguments.resize(1);
	signature.arguments.front().type = InterfaceType::I32;
	CallSite source_site;
	source_site.arguments = signature.arguments;
	InterfaceArgument floating;
	floating.type = InterfaceType::F64;
	source_site.arguments.push_back(floating);
	auto &shape = binding.bindings.sites.front().targets.front().shape;
	ASSERT_TRUE(NormalizeWin64Signature(signature, &source_site, shape, error)) << error.detail;
	binding.frames.front().arguments.resize(2);
	binding.frames.front().arguments[0].origin = Win64ValueOrigin::IncomingRegister;
	binding.frames.front().arguments[0].incoming_register = regECX;
	auto &mirror = binding.frames.front().arguments[1];
	mirror.machine_write_width = 64;
	mirror.integer_duplicate_proved = true;
	constexpr uint64_t double_bits = 0x4004000000000000;
	constexpr uint64_t all_bits = ~uint64_t(0);
	auto input = Input(12);
	input.state.registers[regESP].value = stack_pointer + 8;
	input.state.registers[regEDX] = {64, double_bits, all_bits};
	input.state.xmm[2].low = {64, double_bits, all_bits};
	binding.Bind(input);
	ReviewedScalarEnvironment environment({32, 73, 0xffffffff});
	const auto result = ExecuteSourceRegion(region, input, environment);
	ASSERT_EQ(SourceExecutionStatus::Returned, result.status) << result.detail;
	ASSERT_EQ(2u, environment.arguments.size());
	EXPECT_EQ(32u, environment.arguments[0].bits);
	EXPECT_EQ(12u, environment.arguments[0].value);
	EXPECT_EQ(64u, environment.arguments[1].bits);
	EXPECT_EQ(double_bits, environment.arguments[1].value);
	EXPECT_EQ(all_bits, environment.arguments[1].defined_mask);
	EXPECT_EQ(73u, result.state.registers[regEAX].value);

	const auto reject = [&](const SourceExecutionInput &changed, SourceExecutionStatus status, const char *message) {
		SCOPED_TRACE(message);
		ReviewedScalarEnvironment blocked({32, 73, 0xffffffff});
		const auto refused = ExecuteSourceRegion(region, changed, blocked);
		EXPECT_EQ(status, refused.status) << refused.detail;
		EXPECT_TRUE(blocked.arguments.empty());
	};
	mirror.integer_duplicate_proved = false;
	reject(input, SourceExecutionStatus::Unmodeled, "Missing original copy witness");
	mirror.integer_duplicate_proved = true;
	auto changed = input;
	changed.state.registers[regEDX].value ^= 1;
	reject(changed, SourceExecutionStatus::Unmodeled, "Different defined GPR bits");
	changed = input;
	changed.state.registers[regEDX].defined_mask ^= 1;
	reject(changed, SourceExecutionStatus::UndefinedObservation, "Undefined GPR copy bit");
	changed = input;
	changed.state.xmm[2].low.defined_mask ^= 1;
	reject(changed, SourceExecutionStatus::UndefinedObservation, "Undefined XMM argument bit");
	changed = input;
	changed.verified_calls = nullptr;
	reject(changed, SourceExecutionStatus::Unmodeled, "Missing signature binding");
	binding.contracts.front().borrowed_stack.emplace_back();
	reject(input, SourceExecutionStatus::Unmodeled, "Borrowed memory without reviewed effects");
	binding.contracts.front().borrowed_stack.clear();
	const auto duplicate = binding.frames.front();
	binding.frames.push_back(duplicate);
	reject(input, SourceExecutionStatus::Unmodeled, "Duplicate caller frame proof");
}

TEST(RegionVMReferenceTest, ReviewedStructureCallBindsOriginalReturnWindowAndRax)
{
	constexpr uint8_t frame_bytes = 72;
	constexpr uint32_t return_bytes = 24;
	constexpr int64_t buffer_offset = -24;
	constexpr uint64_t buffer = stack_pointer + 8 + buffer_offset;
	constexpr uint64_t all = ~uint64_t(0);
	auto fixture = ReviewedScalarCaller(cmMovss, 0, 1, frame_bytes);
	auto &lea = fixture.source.instructions.at(entry_rva + 4);
	lea.opcode = cmLea;
	lea.bytes = {0x48, 0x8d, 0x4d, 0xe8};
	lea.operands[0].native_kind = otRegistr;
	lea.operands[0].reg = regECX;
	lea.operands[0].width = 64;
	lea.operands[1].native_kind = otMemory | otBaseRegistr | otValue;
	lea.operands[1].base_reg = regEBP;
	lea.operands[1].width = 64;
	lea.operands[1].address_width = 64;
	lea.operands[1].value = uint64_t(buffer_offset);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	ASSERT_EQ(1u, regions.size());
	const auto &region = regions.front();
	const auto effect = std::find_if(region.effects.begin(), region.effects.end(), [](const SourceEffect &candidate) {
		return candidate.kind == SourceEffectKind::UnboundCall && candidate.origin.instruction_rva == scalar_call_rva;
	});
	ASSERT_NE(region.effects.end(), effect);
	ReviewedScalarBinding binding(region, effect->id);
	InterfaceSignature signature;
	signature.returns = InterfaceType::Pointer;
	signature.sret_bytes = return_bytes;
	signature.arguments.resize(1);
	signature.arguments.front().type = InterfaceType::I64;
	auto &shape = binding.bindings.sites.front().targets.front().shape;
	ASSERT_TRUE(NormalizeWin64Signature(signature, nullptr, shape, error)) << error.detail;
	auto &proof = binding.contracts.front();
	proof.id = "compiler-pdb/win64-sret";
	proof.reviewed_effects = true;
	proof.sret_bytes = return_bytes;
	proof.borrowed_stack.push_back({0, buffer_offset, return_bytes});
	auto &frame = binding.frames.front();
	frame.stack_offset = -frame_bytes;
	frame.arguments.resize(2);
	auto &hidden = frame.arguments.front();
	hidden.origin = Win64ValueOrigin::SourceStackAddress;
	hidden.machine_write_width = 64;
	hidden.source_stack_offset = buffer_offset;
	hidden.source_stack_extent = return_bytes;
	frame.arguments[1].machine_write_width = 64;
	auto input = Input(0);
	input.state.registers[regESP].value = stack_pointer + 8;
	input.state.registers[regEBP].value = stack_pointer + 8;
	input.state.registers[regEDX].value = uint64_t(-3);
	binding.Bind(input);

	ReviewedScalarEnvironment environment({64, buffer, all});
	const auto result = ExecuteSourceRegion(region, input, environment);
	ASSERT_EQ(SourceExecutionStatus::Returned, result.status) << result.detail;
	ASSERT_EQ(2u, environment.arguments.size());
	EXPECT_EQ(buffer, environment.arguments[0].value);
	EXPECT_EQ(uint64_t(-3), environment.arguments[1].value);
	ASSERT_EQ(1u, environment.windows.size());
	EXPECT_EQ(0u, environment.windows.front().argument);
	EXPECT_EQ(buffer, environment.windows.front().address);
	EXPECT_EQ(return_bytes, environment.windows.front().bytes);
	EXPECT_EQ(buffer, result.state.registers[regEAX].value);
	EXPECT_EQ(all, result.state.registers[regEAX].defined_mask);

	for (const SourceRuntimeBits returned : {SourceRuntimeBits{64, buffer + 8, all}, SourceRuntimeBits{64, buffer, all ^ 1}}) {
		ReviewedScalarEnvironment bad_return(returned);
		const auto refused = ExecuteSourceRegion(region, input, bad_return);
		EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, refused.status);
		EXPECT_NE(std::string::npos, refused.detail.find("RAX"));
	}
	ReviewedScalarEnvironment faulted({64, buffer, all});
	faulted.fault = {0xc0000005, scalar_callee + 3, buffer + 8};
	const auto failed = ExecuteSourceRegion(region, input, faulted);
	EXPECT_EQ(SourceExecutionStatus::Fault, failed.status);
	EXPECT_EQ(SourceFaultKind::External, failed.fault);
	EXPECT_EQ(faulted.fault.exception_code, failed.external_fault.exception_code);
	EXPECT_EQ(faulted.fault.address, failed.external_fault.address);

	ReviewedScalarEnvironment blocked({64, buffer, all});
	auto wrong_pointer = input;
	wrong_pointer.state.registers[regEBP].value += 8;
	EXPECT_EQ(SourceExecutionStatus::Unmodeled, ExecuteSourceRegion(region, wrong_pointer, blocked).status);
	proof.reviewed_effects = false;
	EXPECT_EQ(SourceExecutionStatus::Unmodeled, ExecuteSourceRegion(region, input, blocked).status);
	EXPECT_TRUE(blocked.arguments.empty());
}

TEST(RegionVMReferenceTest, SignExtensionPreservesImplicitRegistersAndFlagDefinedness)
{
	constexpr uint64_t negative = 0x88776655923481a1ull;
	constexpr uint64_t positive = 0x0877665512340121ull;
	constexpr uint64_t initial_rdx = 0xabcdef0123456789ull;
	constexpr uint64_t all_bits = ~uint64_t(0);
	constexpr uint64_t partial_rdx = 0xefffffffffffffffull;
	const struct {
		IntelCommandType opcode;
		std::vector<uint8_t> bytes;
		uint8_t source_sign_bit;
		uint64_t negative_rax, positive_rax, negative_rdx, positive_rdx;
		uint64_t unknown_sign_rax_mask, unknown_sign_rdx_mask;
	} forms[] = {
		{cmCbw,  {0x66, 0x98},  7, 0x887766559234ffa1ull, 0x0877665512340021ull, initial_rdx, initial_rdx, 0xffffffffffff007full, partial_rdx},
		{cmCwde, {0x98},       15, 0x00000000ffff81a1ull, 0x0000000000000121ull, initial_rdx, initial_rdx, 0xffffffff00007fffull, partial_rdx},
		{cmCdqe, {0x48, 0x98}, 31, 0xffffffff923481a1ull, 0x0000000012340121ull, initial_rdx, initial_rdx, 0x000000007fffffffull, partial_rdx},
		{cmCwd,  {0x66, 0x99}, 15, negative, positive, 0xabcdef012345ffffull, 0xabcdef0123450000ull, 0xffffffffffff7fffull, 0xefffffffffff0000ull},
		{cmCdq,  {0x99},       31, negative, positive, 0x00000000ffffffffull, 0, 0xffffffff7fffffffull, 0xffffffff00000000ull},
		{cmCqo,  {0x48, 0x99}, 63, negative, positive, all_bits, 0, 0x7fffffffffffffffull, 0},
	};
	for (const auto &form : forms) {
		SCOPED_TRACE(form.opcode);
		SourceInstruction instruction;
		instruction.rva = entry_rva;
		instruction.opcode = form.opcode;
		instruction.bytes = form.bytes;
		instruction.opcode_offset = static_cast<uint8_t>(form.bytes.size() - 1);
		LeafFixture fixture(instruction);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		ASSERT_EQ(1u, regions.size());
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(regions.front(), fixture.ownership, fixture.source).status);
		for (const bool sign : {false, true}) {
			for (const bool known_sign : {false, true}) {
				SCOPED_TRACE(sign);
				SCOPED_TRACE(known_sign);
				auto input = Input(0);
				input.state.registers[regEAX] = SourceRuntimeBits(64, sign ? negative : positive,
					known_sign ? all_bits : all_bits ^ (uint64_t(1) << form.source_sign_bit));
				input.state.registers[regEDX] = SourceRuntimeBits(64, initial_rdx, known_sign ? all_bits : partial_rdx);
				for (size_t index = 0; index < input.state.flags.size(); ++index)
					input.state.flags[index] = SourceRuntimeBits(1, (index + sign) % 2, known_sign || index % 3 != 0);
				ReferenceEnvironment environment;
				const auto result = ExecuteSourceRegion(regions.front(), input, environment);
				ASSERT_EQ(SourceExecutionStatus::Returned, result.status) << result.detail;
				EXPECT_EQ((std::vector<SourceEffectKind>{SourceEffectKind::Load}), environment.events);
				const auto &rax = result.state.registers[regEAX];
				const auto &rdx = result.state.registers[regEDX];
				const uint64_t rax_mask = known_sign ? all_bits : form.unknown_sign_rax_mask;
				const uint64_t rdx_mask = known_sign ? all_bits : form.unknown_sign_rdx_mask;
				EXPECT_EQ(rax_mask, rax.defined_mask);
				EXPECT_EQ(rdx_mask, rdx.defined_mask);
				EXPECT_EQ((sign ? form.negative_rax : form.positive_rax) & rax_mask, rax.value & rax_mask);
				EXPECT_EQ((sign ? form.negative_rdx : form.positive_rdx) & rdx_mask, rdx.value & rdx_mask);
				for (size_t index = 0; index < input.state.flags.size(); ++index) {
					EXPECT_EQ(input.state.flags[index].value, result.state.flags[index].value);
					EXPECT_EQ(input.state.flags[index].defined_mask, result.state.flags[index].defined_mask);
				}
				EXPECT_EQ(input.state.rflags_rest.value, result.state.rflags_rest.value);
				EXPECT_EQ(input.state.rflags_rest.defined_mask, result.state.rflags_rest.defined_mask);
			}
		}
	}
}

TEST(RegionVMReferenceTest, StructuralCheckBindsArithmeticFlagsToTheirResultAndCarry)
{
	const struct {
		IntelCommandType opcode;
		std::vector<uint8_t> bytes;
		bool subtract;
	} forms[] = {
		{cmAdd,     {0x01, 0xc8}, false},
		{cmAdc,     {0x11, 0xc8}, false},
		{cmSub,     {0x29, 0xc8}, true},
		{cmSbb,     {0x19, 0xc8}, true},
		{cmCmp,     {0x39, 0xc8}, true},
		{cmNeg,     {0xf7, 0xd8}, true},
		{cmInc,     {0xff, 0xc0}, false},
		{cmDec,     {0xff, 0xc8}, true},
		{cmXadd,    {0xf0, 0x0f, 0xc1, 0x11}, false},
		{cmCmpxchg, {0xf0, 0x0f, 0xb1, 0x11}, true},
	};
	for (const auto &form : forms) {
		SCOPED_TRACE(form.opcode);
		const bool locked = form.opcode == cmXadd || form.opcode == cmCmpxchg;
		const bool unary = form.opcode == cmNeg || form.opcode == cmInc || form.opcode == cmDec;
		SourceInstruction instruction;
		instruction.rva = entry_rva;
		instruction.opcode = form.opcode;
		instruction.bytes = form.bytes;
		instruction.options = locked ? roLockPrefix : 0;
		instruction.opcode_offset = locked ? 1 : 0;
		instruction.operands[0].native_kind = locked ? otMemory | otRegistr : otRegistr;
		instruction.operands[0].reg = locked ? regECX : regEAX;
		instruction.operands[0].width = 32;
		if (locked)
			instruction.operands[0].address_width = 64;
		if (!unary) {
			instruction.operands[1].native_kind = otRegistr;
			instruction.operands[1].reg = locked ? regEDX : regECX;
			instruction.operands[1].width = 32;
		}
		const LeafFixture fixture(instruction);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		ASSERT_EQ(1u, regions.size());
		const auto &original = regions.front();
		const auto verified = VerifySourceStructure(original, fixture.ownership, fixture.source);
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, verified.status) << verified.detail;

		const auto &block = original.blocks.front();
		const auto flag_id = block.output.flags[static_cast<size_t>(SourceFlag::Zero)];
		const auto &flag = original.values.at(flag_id.index);
		ASSERT_EQ(SourceOp::ArithmeticFlag, flag.operation);
		ASSERT_EQ(4u, flag.operands.size());
		ASSERT_NE(flag.operands[0], flag.operands[1]);
		const auto &output = original.values.at(flag.operands[2].index);
		EXPECT_EQ(form.subtract ? SourceOp::Subtract : SourceOp::Add, output.operation);
		EXPECT_EQ(locked ? 2u : 3u, output.operands.size());
		const auto expect_rejected = [&](const char *changed, const SourceRegionIR &altered) {
			SCOPED_TRACE(changed);
			const auto result = VerifySourceStructure(altered, fixture.ownership, fixture.source);
			EXPECT_EQ(SourceVerificationStatus::InvalidStructure, result.status);
			EXPECT_EQ("source-arithmetic-flag", result.reason);
		};
		auto altered = original;
		auto &changed_flag = altered.values.at(flag_id.index);
		changed_flag.operands[2] = flag.operands[0];
		expect_rejected("result", altered);
		changed_flag = flag;
		changed_flag.operands[0] = flag.operands[1];
		expect_rejected("operands", altered);
		changed_flag = flag;
		const auto formula = form.subtract ? SourceArithmetic::Add : SourceArithmetic::Subtract;
		changed_flag.immediate = (static_cast<uint64_t>(formula) << 8) | static_cast<uint64_t>(SourceFlag::Zero);
		expect_rejected("formula", altered);
		changed_flag = flag;
		changed_flag.operands[3] = block.input.flags[static_cast<size_t>(SourceFlag::Direction)];
		expect_rejected("carry", altered);
	}
}

TEST(RegionVMReferenceTest, ExecutesOneEffectPerStepAndStopsAtAnArithmeticFault)
{
	LeafFixture fixture;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.reason << ' ' << error.detail;
	const auto &region = regions.front();
	EXPECT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(region, fixture.ownership, fixture.source).status);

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
		LeafFixture fixture(opcode);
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
		LeafFixture fixture(opcode);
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
		LeafFixture fixture(opcode);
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
	LeafFixture fixture;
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

SourceInstruction MemoryMove(bool store)
{
	SourceInstruction instruction;
	instruction.rva = entry_rva;
	instruction.opcode = cmMov;
	instruction.bytes = {0x48, static_cast<uint8_t>(store ? 0x89 : 0x8b), 0x01};
	auto &memory = instruction.operands[store ? 0 : 1];
	memory.native_kind = otMemory | otBaseRegistr;
	memory.base_reg = regECX;
	memory.width = memory.address_width = 64;
	auto &reg = instruction.operands[store ? 1 : 0];
	reg.native_kind = otRegistr;
	reg.reg = regEAX;
	reg.width = 64;
	return instruction;
}

struct ReportedMemoryFault : SourceEnvironment {
	explicit ReportedMemoryFault(SourceMemoryFault details, SourceOutcome outcome = SourceOutcome::Fault)
	{
		reply.outcome = outcome;
		reply.memory_fault = details;
	}
	SourceEffectReply Perform(const SourceEffectRequest &) override { return reply; }
	SourceEffectReply reply;
};

TEST(RegionVMReferenceTest, PreservesObservedMemoryFaultByteSeparatelyFromOperandBase)
{
	constexpr uint64_t base = 0x7000;
	const LeafFixture fixture(MemoryMove(false));
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	for (const auto &fault : {SourceMemoryFault{SourceMemoryAccess::Read, true, base + 3},
		SourceMemoryFault{SourceMemoryAccess::Unknown, true, 0}, SourceMemoryFault{SourceMemoryAccess::Read, false, 0}, SourceMemoryFault{}}) {
		const uint64_t operand = fault.has_address && fault.address == 0 ? 0 : base;
		ReportedMemoryFault environment(fault);
		const auto result = ExecuteSourceRegion(regions.front(), Input(operand), environment);
		ASSERT_EQ(SourceExecutionStatus::Fault, result.status) << result.detail;
		ASSERT_EQ(1u, result.effects.size());
		EXPECT_EQ(SourceFaultKind::Memory, result.fault);
		EXPECT_EQ(entry_rva, result.origin.instruction_rva);
		EXPECT_EQ(17u, result.state.registers[regEAX].value);
		EXPECT_EQ(operand, result.effects.front().address);
		for (const auto &observed : {result.memory_fault, result.effects.front().memory_fault}) {
			EXPECT_EQ(fault.access, observed.access);
			EXPECT_EQ(fault.has_address, observed.has_address);
			if (fault.has_address)
				EXPECT_EQ(fault.address, observed.address);
		}
	}
}

TEST(RegionVMReferenceTest, ValidatesMemoryFaultDirectionRangeAndOutcome)
{
	constexpr uint64_t base = 0x7000;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	const auto run = [&](const LeafFixture &fixture, ReportedMemoryFault &environment, uint64_t address) {
		EXPECT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		return ExecuteSourceRegion(regions.at(0), Input(address), environment);
	};
	const LeafFixture load(MemoryMove(false));
	const LeafFixture store(MemoryMove(true));
	ReportedMemoryFault read({SourceMemoryAccess::Read, true, base + 3});
	ReportedMemoryFault write({SourceMemoryAccess::Write, true, base + 3});
	EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, run(load, write, base).status);
	EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, run(store, read, base).status);
	EXPECT_EQ(SourceExecutionStatus::Fault, run(store, write, base).status);
	ReportedMemoryFault outside({SourceMemoryAccess::Read, true, base + 8});
	EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, run(load, outside, base).status);
	ReportedMemoryFault success({SourceMemoryAccess::Read, true, base}, SourceOutcome::Normal);
	EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, run(load, success, base).status);
	EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, run(LeafFixture(), read, 0).status);

	auto rotate = MemoryMove(true);
	rotate.opcode = cmRol;
	rotate.bytes = {0x48, 0xc1, 0x01, 0x01};
	rotate.operands[1].native_kind = otValue;
	rotate.operands[1].width = 8;
	rotate.operands[1].value = 1;
	const auto preflight = run(LeafFixture(rotate), write, base);
	ASSERT_EQ(SourceExecutionStatus::Fault, preflight.status) << preflight.detail;
	ASSERT_EQ(1u, preflight.effects.size());
	EXPECT_EQ(SourceEffectKind::Load, preflight.effects.front().kind);
	EXPECT_EQ(SourceMemoryAccess::Write, preflight.memory_fault.access);
}

TEST(RegionVMReferenceTest, StructuralCheckRejectsMisreportedMemoryAccess)
{
	constexpr uint64_t base = 0x7000;
	for (bool write : {false, true}) {
		SCOPED_TRACE(write ? "store" : "load");
		const LeafFixture fixture(MemoryMove(write));
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		const auto &source = regions.front();
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(source, fixture.ownership, fixture.source).status);
		ReportedMemoryFault environment({write ? SourceMemoryAccess::Write : SourceMemoryAccess::Read, true, base});
		ASSERT_EQ(SourceExecutionStatus::Fault, ExecuteSourceRegion(source, Input(base), environment).status);

		auto altered = source;
		auto &contract = altered.effects.front().contract;
		contract.reads_memory = contract.writes_memory = contract.requires_write_access = false;
		const auto hidden = ExecuteSourceRegion(altered, Input(base), environment);
		EXPECT_EQ(SourceExecutionStatus::InvalidEnvironment, hidden.status) << hidden.detail;
		const auto hidden_access = VerifySourceStructure(altered, fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, hidden_access.status);
		EXPECT_EQ("source-effect-contract", hidden_access.reason);

		contract.reads_memory = write;
		contract.writes_memory = contract.requires_write_access = !write;
		const auto reversed_access = VerifySourceStructure(altered, fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, reversed_access.status);
		EXPECT_EQ("source-effect-contract", reversed_access.reason);

		altered = source;
		auto &effect = altered.effects.front();
		const auto input = source.blocks.at(effect.point.block.index).input.registers[regEAX];
		effect.arguments = write ? std::vector<SourceValueId>{} : std::vector<SourceValueId>{input};
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		effect.arguments = source.effects.front().arguments;
		effect.outcomes.front().results = write ? std::vector<SourceValueId>{input} : std::vector<SourceValueId>{};
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		if (!write) {
			effect.outcomes.front().results = {input};
			EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		}
	}
}

TEST(RegionVMReferenceTest, StructuralCheckValidatesLockedAndFenceEffects)
{
	auto compare_exchange = MemoryMove(true);
	compare_exchange.opcode = cmCmpxchg;
	compare_exchange.options = roLockPrefix;
	compare_exchange.bytes = {0xf0, 0x48, 0x0f, 0xb1, 0x01};
	compare_exchange.opcode_offset = 2;
	compare_exchange.operands[1].reg = regEDX;
	const LeafFixture locked(compare_exchange);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(locked.source, locked.ownership, regions, error)) << error.detail;
	const auto atomic = regions.front();
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(atomic, locked.ownership, locked.source).status);
	ASSERT_EQ(SourceEffectKind::AtomicCompareExchange, atomic.effects.front().kind);
	auto wrong_atomic = atomic;
	wrong_atomic.effects.front().contract.conditional_byte_replacement = false;
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(wrong_atomic, locked.ownership, locked.source).status);
	wrong_atomic = atomic;
	wrong_atomic.effects.front().outcomes.front().results = {atomic.effects.front().arguments.front()};
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(wrong_atomic, locked.ownership, locked.source).status);

	const std::pair<IntelCommandType, uint8_t> fences[] = {{cmLfence, 0xe8}, {cmSfence, 0xf8}, {cmMfence, 0xf0}};
	for (const auto &form : fences) {
		SCOPED_TRACE(form.first);
		SourceInstruction fence;
		fence.rva = entry_rva;
		fence.opcode = form.first;
		fence.bytes = {0x0f, 0xae, form.second};
		const LeafFixture fixture(fence);
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		const auto &source = regions.front();
		ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(source, fixture.ownership, fixture.source).status);
		auto altered = source;
		auto &effect = altered.effects.front();
		const auto input = source.blocks.at(effect.point.block.index).input.registers[regEAX];
		effect.contract.order = SourceMemoryOrder::ProgramOrder;
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		effect.contract.order = source.effects.front().contract.order;
		effect.address = input;
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		effect.address = {};
		effect.arguments = {input};
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		effect.arguments.clear();
		effect.outcomes.front().results = {input};
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
		effect.outcomes.front().results.clear();
		effect.kind = static_cast<SourceEffectKind>(255);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
	}
}

TEST(RegionVMReferenceTest, StructuralCheckValidatesUnboundCallResults)
{
	const auto fixture = ReviewedScalarCaller(cmMovss);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	const auto &source = regions.front();
	ASSERT_EQ(SourceVerificationStatus::UnresolvedBoundary, VerifySourceStructure(source, fixture.ownership, fixture.source).status);
	auto altered = source;
	const auto effect = std::find_if(altered.effects.begin(), altered.effects.end(), [](const SourceEffect &effect) {
		return effect.kind == SourceEffectKind::UnboundCall;
	});
	ASSERT_NE(altered.effects.end(), effect);
	ASSERT_EQ(SourceOutcome::Unbound, effect->outcomes.front().kind);
	auto &results = effect->outcomes.front().results;
	const auto original = results;
	results.pop_back();
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
	results = original;
	results.push_back(results.front());
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
	results = original;
	results.front() = results.back();
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
	results = original;
	effect->arguments = {effect->address};
	EXPECT_EQ(SourceVerificationStatus::InvalidStructure, VerifySourceStructure(altered, fixture.ownership, fixture.source).status);
}

TEST(RegionVMReferenceTest, StructuralCheckRejectsFaultExitPortSubstitutions)
{
	auto load = MemoryMove(false);
	load.opcode = cmMovsd;
	load.bytes = {0xf2, 0x0f, 0x10, 0x01};
	load.operands[0].native_kind = otXMMRegistr;
	load.operands[0].width = 128;
	const LeafFixture fixture(load);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error, SourceLiftMode::ScalarXmm)) << error.detail;
	const auto &source = regions.front();
	ASSERT_TRUE(source.tracks_xmm);
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(source, fixture.ownership, fixture.source).status);
	const auto &load_effect = source.effects.front();
	ASSERT_EQ(SourceEffectKind::Load, load_effect.kind);
	const auto &fault = load_effect.outcomes.back();
	ASSERT_EQ(SourceOutcome::Fault, fault.kind);
	const auto exit = source.edges.at(fault.edge.index).to.exit;

	constexpr uint64_t base = 0x7000;
	auto input = Input(base);
	input.state.xmm[0].low = {64, 0x1122, ~uint64_t(0)};
	input.state.xmm[0].high = {64, 0x3344, ~uint64_t(0)};
	ReportedMemoryFault environment({SourceMemoryAccess::Read, true, base});
	const auto original = ExecuteSourceRegion(source, input, environment);
	ASSERT_EQ(SourceExecutionStatus::Fault, original.status) << original.detail;
	EXPECT_EQ(17u, original.state.registers[regEAX].value);
	EXPECT_EQ(0x1122u, original.state.xmm[0].low.value);
	EXPECT_EQ(0x3344u, original.state.xmm[0].high.value);

	auto altered = source;
	auto &state = altered.exits.at(exit.index).state;
	const auto expect_rejected = [&](const char *port) {
		SCOPED_TRACE(port);
		const auto result = VerifySourceStructure(altered, fixture.ownership, fixture.source);
		EXPECT_EQ(SourceVerificationStatus::InvalidStructure, result.status);
		EXPECT_EQ("source-fault-state", result.reason);
		EXPECT_EQ(entry_rva, result.rva);
		EXPECT_NE(std::string::npos, result.detail.find(port)) << result.detail;
	};
	state.registers[regEAX] = state.registers[regECX];
	const auto substituted = ExecuteSourceRegion(altered, input, environment);
	ASSERT_EQ(SourceExecutionStatus::Fault, substituted.status) << substituted.detail;
	EXPECT_EQ(base, substituted.state.registers[regEAX].value);
	RecordProperty("original_fault_rax", std::to_string(original.state.registers[regEAX].value));
	RecordProperty("substituted_fault_rax", std::to_string(substituted.state.registers[regEAX].value));
	expect_rejected("RAX");

	const auto substitute = [&](const char *name, SourceValueId &slot, SourceValueId replacement) {
		const auto prior = slot;
		ASSERT_NE(prior, replacement);
		slot = replacement;
		expect_rejected(name);
		slot = prior;
	};
	state = source.exits.at(exit.index).state;
	substitute("CF", state.flags[static_cast<size_t>(SourceFlag::Carry)], state.flags[static_cast<size_t>(SourceFlag::Zero)]);
	substitute("RFLAGS remainder", state.rflags_rest, state.registers[regEAX]);
	substitute("XMM0 low", state.xmm[0].low, state.xmm[0].high);
	substitute("XMM0 high", state.xmm[0].high, state.xmm[0].low);
	substitute("effect token", state.token, load_effect.outcomes.front().token);
}

TEST(RegionVMReferenceTest, FaultRestorationUsesCompletedRepIterationsAndUnpoppedReturnStack)
{
	SourceInstruction repeated;
	repeated.rva = entry_rva;
	repeated.opcode = cmMovs;
	repeated.prefix = cmRep;
	repeated.bytes = {0xf3, 0xa4};
	repeated.operands[0].width = 8;
	const LeafFixture loop(repeated);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(loop.source, loop.ownership, regions, error)) << error.detail;
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(regions.front(), loop.ownership, loop.source).status);

	struct RepeatEnvironment final : SourceEnvironment {
		std::vector<uint64_t> committed;

		SourceEffectReply Perform(const SourceEffectRequest &request) override
		{
			SourceEffectReply reply;
			reply.outcome = SourceOutcome::Normal;
			if (request.effect->kind == SourceEffectKind::Load)
				reply.results.emplace_back(8, request.address & 255, 255);
			else if (committed.empty())
				committed.push_back(request.arguments.at(0).value);
			else {
				reply.outcome = SourceOutcome::Fault;
				reply.memory_fault = {SourceMemoryAccess::Write, true, request.address};
			}
			return reply;
		}
	} repeat_environment;
	auto input = Input(3);
	input.state.registers[regESI].value = 0x6040;
	input.state.registers[regEDI].value = 0x7000;
	const auto interrupted = ExecuteSourceRegion(regions.front(), input, repeat_environment);
	ASSERT_EQ(SourceExecutionStatus::Fault, interrupted.status) << interrupted.detail;
	EXPECT_EQ((std::vector<uint64_t>{0x40}), repeat_environment.committed);
	EXPECT_EQ(entry_rva, interrupted.origin.instruction_rva);
	ASSERT_EQ(4u, interrupted.effects.size());
	EXPECT_EQ(SourceEffectKind::Store, interrupted.effects[1].kind);
	EXPECT_EQ(0x7000u, interrupted.effects[1].address);
	EXPECT_EQ(SourceOutcome::Normal, interrupted.effects[1].outcome);
	EXPECT_EQ(SourceEffectKind::Load, interrupted.effects[2].kind);
	EXPECT_EQ(0x6041u, interrupted.effects[2].address);
	EXPECT_EQ(SourceOutcome::Normal, interrupted.effects[2].outcome);
	EXPECT_EQ(SourceEffectKind::Store, interrupted.effects[3].kind);
	EXPECT_EQ(0x7001u, interrupted.effects[3].address);
	EXPECT_EQ(SourceOutcome::Fault, interrupted.effects[3].outcome);
	EXPECT_EQ(interrupted.effects[2].output_token, interrupted.effects[3].input_token);
	EXPECT_EQ(2u, interrupted.state.registers[regECX].value);
	EXPECT_EQ(0x6041u, interrupted.state.registers[regESI].value);
	EXPECT_EQ(0x7001u, interrupted.state.registers[regEDI].value);

	SourceInstruction nop;
	nop.rva = entry_rva;
	nop.opcode = cmNop;
	nop.bytes = {0x90};
	const LeafFixture leaf(nop);
	ASSERT_TRUE(LiftSourceRegions(leaf.source, leaf.ownership, regions, error)) << error.detail;
	ASSERT_EQ(SourceVerificationStatus::VerifiedStructure, VerifySourceStructure(regions.front(), leaf.ownership, leaf.source).status);
	ReportedMemoryFault bad_stack({SourceMemoryAccess::Read, true, stack_pointer + 2});
	const auto blocked = ExecuteSourceRegion(regions.front(), Input(0), bad_stack);
	ASSERT_EQ(SourceExecutionStatus::Fault, blocked.status) << blocked.detail;
	EXPECT_EQ(entry_rva + 1, blocked.origin.instruction_rva);
	EXPECT_EQ(stack_pointer, blocked.state.registers[regESP].value);
	ReferenceEnvironment good_stack;
	const auto returned = ExecuteSourceRegion(regions.front(), Input(0), good_stack);
	ASSERT_EQ(SourceExecutionStatus::Returned, returned.status) << returned.detail;
	EXPECT_EQ(outside_return, returned.destination.value);
	EXPECT_EQ(stack_pointer + 8, returned.state.registers[regESP].value);
}

TEST(RegionVMReferenceTest, StructuralCheckRejectsFaultLocationAndEffectOrderMutations)
{
	LeafFixture fixture;
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	const auto &source = regions.front();
	auto wrong_position = source;
	const auto fault = wrong_position.effects.front().outcomes.back().edge;
	const auto exit = wrong_position.edges.at(fault.index).to.exit;
	++wrong_position.exits.at(exit.index).origin.substep;
	EXPECT_EQ("source-fault-position", VerifySourceStructure(wrong_position, fixture.ownership, fixture.source).reason);

	auto wrong_token = source;
	wrong_token.effects.front().input_token = wrong_token.effects.front().outcomes.front().token;
	EXPECT_EQ("source-effect-order", VerifySourceStructure(wrong_token, fixture.ownership, fixture.source).reason);
}

} // namespace
