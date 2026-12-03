#include "../../core/precompiled.h"
#include "../../core/regionvm_call_binding.h"
#include "../../core/regionvm_abi_win64.h"
#include "../../core/regionvm_selection.h"
#include "../../core/regionvm_source_ir.h"
#include "../../runtime/common.h"
#include "../../runtime/crypto.h"
#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/intel.h"

#include <gtest/gtest.h>

namespace {

using namespace regionvm;

InterfaceArgument Argument(InterfaceType type)
{
	InterfaceArgument argument;
	argument.type = type;
	return argument;
}

void Instruction(SourceAnalysis &source, uint32_t rva, const std::vector<uint8_t> &bytes)
{
	source.instructions[rva].rva = rva;
	source.instructions[rva].bytes = bytes;
}

struct ImportCallFixture {
	ImportCallFixture()
	{
		Instruction(source, 0x1000, {0xff, 0x15, 0xfa, 0x1f, 0, 0});
		Instruction(source, 0x1006, {0xc3});
		Instruction(source, 0x2000, {0xc3});
		source.edges = {{0x1000, 0x3000, true, SourceEdgeKind::ImportCall},
			{0x1000, 0x1006, true, SourceEdgeKind::CallContinuation}};
		SourceImport import;
		import.iat_rva = 0x3000;
		import.library = "FIXTURE.dll";
		import.name = "WriteAndReenter";
		source.imports_by_slot.emplace(import.iat_rva, import);
		ownership.accepted = true;
		ownership.instructions[0x1000].region_id = "order";
		ownership.instructions[0x1006].region_id = "order";
		ownership.instructions[0x2000].region_id = "order";
		RegionControlEdge edge;
		edge.source = source.edges[0];
		edge.kind = RegionEdgeKind::ExternalCall;
		edge.source_region = "order";
		ownership.edges.push_back(edge);
		Region region;
		region.id = "order";
		project.regions.push_back(region);
		CallDescriptor descriptor;
		descriptor.id = "write";
		descriptor.signature.returns = InterfaceType::I32;
		descriptor.signature.arguments = {Argument(InterfaceType::I32)};
		descriptor.target.kind = ExternalTargetKind::ImportName;
		descriptor.target.dll = "fixture";
		descriptor.target.name = import.name;
		project.interfaces.calls.push_back(descriptor);
	}
	ProjectConfig project;
	SelectionPlan selection;
	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	InterfaceBindingPlan plan;
	ProjectError error;
	bool Bind() { return BindRegionInterfaces(project, selection, source, ownership, plan, error); }
};

TEST(RegionVMCallBindingTest, NormalizesShadowSpaceStackAndDuplicateVariadicVectorArguments)
{
	InterfaceSignature signature;
	signature.var_args = true;
	signature.fixed_count = 1;
	signature.returns = InterfaceType::Pointer;
	signature.sret_bytes = 24;
	signature.arguments = {Argument(InterfaceType::FunctionPointer)};
	signature.arguments.front().callback = "fixed-callback";
	CallSite site;
	site.arguments = {signature.arguments.front(), Argument(InterfaceType::F64),
		Argument(InterfaceType::U64), Argument(InterfaceType::I32), Argument(InterfaceType::FunctionPointer)};
	site.arguments.back().callback = "variadic-callback";
	Win64CallShape shape;
	ProjectError error;
	ASSERT_TRUE(NormalizeWin64Signature(signature, &site, shape, error)) << error.reason;
	EXPECT_EQ(48u, shape.outgoing_bytes);
	EXPECT_EQ(24u, shape.return_buffer_bytes);
	EXPECT_EQ(64u, shape.return_width);
	ASSERT_EQ(6u, shape.arguments.size());
	EXPECT_TRUE(shape.arguments[0].hidden_return_buffer);
	EXPECT_TRUE(shape.arguments[0].callback_descriptor_id.empty());
	EXPECT_EQ(1u, shape.arguments[1].register_index);
	EXPECT_EQ("fixed-callback", shape.arguments[1].callback_descriptor_id);
	EXPECT_EQ(Win64ArgumentLocation::VectorRegister, shape.arguments[2].location);
	EXPECT_EQ(2u, shape.arguments[2].register_index);
	EXPECT_TRUE(shape.arguments[2].duplicate_to_integer_register);
	EXPECT_EQ(Win64ArgumentLocation::StackSlot, shape.arguments[4].location);
	EXPECT_EQ(32u, shape.arguments[4].stack_offset);
	EXPECT_EQ(40u, shape.arguments[5].stack_offset);
	EXPECT_EQ("variadic-callback", shape.arguments[5].callback_descriptor_id);
	site.arguments[2] = Argument(InterfaceType::F32);
	EXPECT_FALSE(NormalizeWin64Signature(signature, &site, shape, error));
	EXPECT_EQ("unsupported-call-shape", error.reason);
}

TEST(RegionVMCallBindingTest, UsesExactOriginalImportSlotAndCaseSensitiveName)
{
	ImportCallFixture fixture;
	ASSERT_TRUE(fixture.Bind()) << fixture.error.reason;
	ASSERT_EQ(1u, fixture.plan.sites.size());
	const BoundCallSite &site = fixture.plan.sites.front();
	EXPECT_TRUE(site.has_continuation);
	EXPECT_EQ(0x1006u, site.continuation_rva);
	ASSERT_EQ(1u, site.targets.size());
	EXPECT_EQ(CallTransport::ImportSlot, site.targets.front().transport);
	EXPECT_EQ(0x3000u, site.targets.front().import.iat_rva);
	EXPECT_EQ(32u, site.targets.front().shape.arguments.front().width);
	fixture.project.interfaces.calls.front().target.name = "writeAndReenter";
	EXPECT_FALSE(fixture.Bind());
	EXPECT_EQ("missing-external-call-descriptor", fixture.error.reason);
	fixture.project.interfaces.calls.front().target.kind = ExternalTargetKind::ImportOrdinal;
	fixture.project.interfaces.calls.front().target.ordinal = 83;
	fixture.source.imports_by_slot.at(0x3000).by_ordinal = true;
	fixture.source.imports_by_slot.at(0x3000).ordinal = 83;
	fixture.source.imports_by_slot.at(0x3000).name.clear();
	ASSERT_TRUE(fixture.Bind()) << fixture.error.reason;
	EXPECT_EQ(83u, fixture.plan.sites.front().targets.front().import.ordinal);
}

TEST(RegionVMCallBindingTest, UsesAnOriginalSingleJumpThunkAndRejectsUnknownSlots)
{
	ImportCallFixture fixture;
	Instruction(fixture.source, 0x1000, {0xe8, 0xfb, 0x00, 0x00, 0x00});
	Instruction(fixture.source, 0x1005, {0xc3});
	Instruction(fixture.source, 0x1100, {0xff, 0x25, 0xfa, 0x1e, 0, 0});
	fixture.source.edges = {{0x1000, 0x1100, true, SourceEdgeKind::DirectCall},
		{0x1000, 0x1005, true, SourceEdgeKind::CallContinuation},
		{0x1100, 0x3000, true, SourceEdgeKind::ImportJump}};
	fixture.ownership.edges[0].source = fixture.source.edges[0];
	ASSERT_TRUE(fixture.Bind()) << fixture.error.reason;
	ASSERT_EQ(1u, fixture.plan.sites.size());
	EXPECT_EQ(CallTransport::ImportThunk, fixture.plan.sites.front().targets.front().transport);
	EXPECT_EQ(0x1100u, fixture.plan.sites.front().targets.front().edge_target_rva);
	fixture.source.imports_by_slot.clear();
	EXPECT_FALSE(fixture.Bind());
	EXPECT_EQ("unproved-external-call-target", fixture.error.reason);
}

TEST(RegionVMCallBindingTest, DisallowsClassifyingOwnedBytesAsExternalAndRequiresPublicCallback)
{
	ImportCallFixture fixture;
	CallDescriptor false_external;
	false_external.id = "false-external";
	false_external.target.kind = ExternalTargetKind::Rva;
	false_external.target.rva = 0x1002;
	fixture.project.interfaces.calls.push_back(false_external);
	EXPECT_FALSE(fixture.Bind());
	EXPECT_EQ("external-target-owned-by-region", fixture.error.reason);
	fixture.project.interfaces.calls.pop_back();
	SelectedMember member;
	member.region_id = "order";
	member.rva = 0x2000;
	fixture.selection.members.push_back(member);
	CallbackDescriptor callback;
	callback.id = "callback";
	callback.region = "order";
	callback.entry.rva = 0x2000;
	callback.lifetime = CallbackLifetime::Unknown;
	fixture.project.interfaces.callbacks.push_back(callback);
	EXPECT_FALSE(fixture.Bind());
	EXPECT_EQ("unproved-callback-entry", fixture.error.reason);
	RegionEntry entry;
	entry.rva = 0x2000;
	entry.region_id = "order";
	fixture.ownership.public_entries.push_back(entry);
	ASSERT_TRUE(fixture.Bind()) << fixture.error.reason;
	ASSERT_EQ(1u, fixture.plan.callbacks.size());
	EXPECT_EQ(CallbackLifetime::Unknown, fixture.plan.callbacks.front().lifetime);
}

SourceOperand Register(uint8_t reg, uint16_t width)
{
	SourceOperand operand;
	operand.native_kind = otRegistr;
	operand.reg = reg;
	operand.width = width;
	return operand;
}

SourceOperand Immediate(uint64_t value)
{
	SourceOperand operand;
	operand.native_kind = otValue;
	operand.value = value;
	return operand;
}

SourceOperand StackAddress(uint64_t offset)
{
	SourceOperand operand;
	operand.native_kind = otMemory | otBaseRegistr | otValue;
	operand.base_reg = regESP;
	operand.address_width = 64;
	operand.value = offset;
	return operand;
}

struct StackObservationFixture {
	StackObservationFixture()
	{
		ownership.accepted = true;
		ownership.public_entries.push_back({"stack-check", next});
		SourceRoot root;
		root.rva = next;
		root.kind = SourceRootKind::MapSymbol;
		root.function_entry = true;
		source.roots.push_back(root);
	}

	void Add(const std::vector<uint8_t> &bytes, IntelCommandType opcode, const SourceOperand &destination = {},
		const SourceOperand &operand = {})
	{
		Instruction(source, next, bytes);
		SourceInstruction &original = source.instructions.at(next);
		original.opcode = opcode;
		original.operands[0] = destination;
		original.operands[1] = operand;
		ownership.instructions.emplace(next, OwnedSourceInstruction{"stack-check", {0x1000}});
		if (opcode == cmRet)
			ownership.edges.push_back({{next, 0, false, SourceEdgeKind::Return}, RegionEdgeKind::Return, "stack-check"});
		else
			ownership.edges.push_back({{next, next + uint32_t(bytes.size()), true, SourceEdgeKind::Fallthrough},
				RegionEdgeKind::PrivateControl, "stack-check", "stack-check"});
		next += static_cast<uint32_t>(bytes.size());
	}

	SourceAnalysis source;
	RegionOwnershipPlan ownership;
	uint32_t next = 0x1000;
};

TEST(RegionVMStackObservationTest, ReportsTheOriginalCrossAddressSubtraction)
{
	const auto rsp = Register(regESP, 64);
	const auto rax = Register(regEAX, 64);
	StackObservationFixture fixture;
	fixture.Add({0x48, 0x83, 0xec, 0x28}, cmSub, rsp, Immediate(0x28));
	fixture.Add({0x48, 0x8d, 0x44, 0x24, 0x10}, cmLea, rax, StackAddress(0x10));
	fixture.Add({0x48, 0x2b, 0xc1}, cmSub, rax, Register(regECX, 64));
	fixture.Add({0x48, 0x83, 0xc4, 0x28}, cmAdd, rsp, Immediate(0x28));
	fixture.Add({0xc3}, cmRet);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	EXPECT_FALSE(RejectWin64StackObservations(fixture.source, fixture.ownership, regions, error));
	EXPECT_EQ("stack-address-observed", error.reason);
	EXPECT_EQ("Region=stack-check, RVA=0x1009", error.selector);
}

TEST(RegionVMStackObservationTest, DistinguishesAFrameAliasReadingTheReturnSlotFromOrdinaryReturn)
{
	const auto rbp = Register(regEBP, 64);
	const auto rax = Register(regEAX, 64);
	for (bool reads_return_word : {false, true}) {
		SCOPED_TRACE(reads_return_word);
		StackObservationFixture fixture;
		fixture.Add({0x55}, cmPush, rbp);
		fixture.Add({0x48, 0x8b, 0xec}, cmMov, rbp, Register(regESP, 64));
		if (reads_return_word) {
			auto frame = StackAddress(8);
			frame.base_reg = regEBP;
			frame.width = 64;
			fixture.Add({0x48, 0x8b, 0x45, 8}, cmMov, rax, frame);
		} else {
			fixture.Add({0x8b, 0xc1}, cmMov, Register(regEAX, 32), Register(regECX, 32));
		}
		fixture.Add({0x5d}, cmPop, rbp);
		fixture.Add({0xc3}, cmRet);
		std::vector<SourceRegionIR> regions;
		ProjectError error;
		ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
		EXPECT_EQ(!reads_return_word, RejectWin64StackObservations(fixture.source, fixture.ownership, regions, error));
		EXPECT_EQ(reads_return_word ? "stack-return-address-observed" : "", error.reason);
		EXPECT_EQ(reads_return_word ? "Region=stack-check, RVA=0x1004" : "", error.selector);
	}
}

TEST(RegionVMStackObservationTest, AllowsSpillingLocalReferencesAndSameObjectDifference)
{
	const auto rsp = Register(regESP, 64);
	const auto rax = Register(regEAX, 64);
	const auto rcx = Register(regECX, 64);
	const auto rdx = Register(regEDX, 64);
	auto spill = StackAddress(8);
	spill.width = 64;
	StackObservationFixture fixture;
	fixture.Add({0x48, 0x83, 0xec, 0x28}, cmSub, rsp, Immediate(0x28));
	fixture.Add({0x48, 0x8d, 0x4c, 0x24, 0x10}, cmLea, rcx, StackAddress(0x10));
	fixture.Add({0x48, 0x89, 0x4c, 0x24, 0x08}, cmMov, spill, rcx);
	fixture.Add({0x48, 0x8b, 0x54, 0x24, 0x08}, cmMov, rdx, spill);
	fixture.Add({0x48, 0x8d, 0x44, 0x24, 0x12}, cmLea, rax, StackAddress(0x12));
	fixture.Add({0x48, 0x2b, 0xc2}, cmSub, rax, rdx);
	fixture.Add({0x48, 0x83, 0xc4, 0x28}, cmAdd, rsp, Immediate(0x28));
	fixture.Add({0xc3}, cmRet);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	EXPECT_TRUE(RejectWin64StackObservations(fixture.source, fixture.ownership, regions, error)) << error.reason;
}

TEST(RegionVMStackObservationTest, KeepsTheCallerOwnedIncomingArgumentAddress)
{
	StackObservationFixture fixture;
	fixture.Add({0x48, 0x8d, 0x44, 0x24, 0x28}, cmLea, Register(regEAX, 64), StackAddress(0x28));
	SourceOperand output;
	output.native_kind = otMemory | otRegistr;
	output.reg = regECX;
	output.width = output.address_width = 64;
	fixture.Add({0x48, 0x89, 0x01}, cmMov, output, Register(regEAX, 64));
	fixture.Add({0xc3}, cmRet);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	EXPECT_TRUE(RejectWin64StackObservations(fixture.source, fixture.ownership, regions, error)) << error.reason;
}

TEST(RegionVMStackObservationTest, LeavesUnprovedReturnValuesAndUnusedComparisonFlagsAlone)
{
	const auto rsp = Register(regESP, 64);
	const auto rax = Register(regEAX, 64);
	StackObservationFixture fixture;
	fixture.Add({0x48, 0x83, 0xec, 0x28}, cmSub, rsp, Immediate(0x28));
	fixture.Add({0x48, 0x8d, 0x44, 0x24, 0x10}, cmLea, rax, StackAddress(0x10));
	fixture.Add({0x48, 0x3b, 0xc1}, cmCmp, rax, Register(regECX, 64));
	fixture.Add({0x48, 0x83, 0xc4, 0x28}, cmAdd, rsp, Immediate(0x28));
	fixture.Add({0xc3}, cmRet);
	std::vector<SourceRegionIR> regions;
	ProjectError error;
	ASSERT_TRUE(LiftSourceRegions(fixture.source, fixture.ownership, regions, error)) << error.detail;
	EXPECT_TRUE(RejectWin64StackObservations(fixture.source, fixture.ownership, regions, error)) << error.reason;
}

struct FrameFixture : ImportCallFixture {
	FrameFixture()
	{
		source.instructions.clear();
		source.edges.clear();
		ownership.instructions.clear();
		ownership.edges.clear();
		Original(0x1100, {0x48, 0x83, 0xec, 0x48}, cmSub, Register(regESP, 64), Immediate(0x48));
		Original(0x1104, {0x48, 0x8d, 0x4c, 0x24, 0x30}, cmLea, Register(regECX, 64), StackAddress(0x30));
		Original(0x1109, {0x48, 0x8d, 0x54, 0x24, 0x32}, cmLea, Register(regEDX, 64), StackAddress(0x32));
		Original(0x110e, {0x41, 0xb8, 0x2a, 0, 0, 0}, cmMov, Register(regR8, 32), Immediate(42));
		Original(0x1114, {0xff, 0x15, 0xe6, 0x1e, 0, 0}, cmCall, SourceOperand(), SourceOperand());
		Original(0x111a, {0xc3}, cmRet, SourceOperand(), SourceOperand());
		Control(0x1100, 0x1104, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1104, 0x1109, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1109, 0x110e, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x110e, 0x1114, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1114, 0x3000, SourceEdgeKind::ImportCall, RegionEdgeKind::ExternalCall);
		Control(0x1114, 0x111a, SourceEdgeKind::CallContinuation, RegionEdgeKind::PrivateControl);
		SelectedMember member;
		member.rva = 0x1100;
		member.region_id = "order";
		selection.members.push_back(member);
		SourceRoot root;
		root.rva = 0x1100;
		root.kind = SourceRootKind::Member;
		root.function_entry = true;
		source.roots.push_back(root);
		InterfaceArgument left = Argument(InterfaceType::Pointer);
		left.bytes = 4;
		left.relocatable_sync_borrow = true;
		InterfaceArgument right = left;
		right.bytes = 2;
		project.interfaces.calls.front().signature.arguments = {left, right, Argument(InterfaceType::I32)};
	}
	void Original(uint32_t rva, const std::vector<uint8_t> &bytes, IntelCommandType opcode, const SourceOperand &first, const SourceOperand &second)
	{
		Instruction(source, rva, bytes);
		source.instructions[rva].opcode = opcode;
		source.instructions[rva].operands[0] = first;
		source.instructions[rva].operands[1] = second;
		ownership.instructions[rva].region_id = "order";
	}
	void Control(uint32_t from, uint32_t target, SourceEdgeKind kind, RegionEdgeKind role)
	{
		source.edges.push_back({from, target, true, kind});
		RegionControlEdge edge;
		edge.kind = role;
		edge.source = source.edges.back();
		edge.source_region = "order";
		ownership.edges.push_back(edge);
	}
	bool Prove()
	{
		return Bind() && ProveWin64CallFrames(project, selection, source, ownership, plan, frames, error);
	}
	std::vector<Win64CallFrame> frames;
};

TEST(RegionVMCallBindingTest, ProvesOriginalFrameAndFindsOverlappingLocalAddresses)
{
	FrameFixture fixture;
	ASSERT_TRUE(fixture.Prove()) << fixture.error.reason << ' ' << fixture.error.detail;
	ASSERT_EQ(1u, fixture.frames.size());
	const Win64CallFrame &frame = fixture.frames.front();
	EXPECT_EQ(-72, frame.stack_offset);
	EXPECT_EQ((std::vector<uint32_t>{0x1100, 0x1104, 0x1109, 0x110e}), frame.original_path);
	ASSERT_EQ(3u, frame.arguments.size());
	EXPECT_EQ(Win64ValueOrigin::SourceStackAddress, frame.arguments[0].origin);
	EXPECT_EQ(-24, frame.arguments[0].source_stack_offset);
	EXPECT_EQ(4u, frame.arguments[0].source_stack_extent);
	EXPECT_EQ(-22, frame.arguments[1].source_stack_offset);
	EXPECT_EQ(2u, frame.arguments[1].source_stack_extent);
	EXPECT_EQ(32u, frame.arguments[2].machine_write_width);
}

TEST(RegionVMCallBindingTest, RejectsPublishingAProvedLocalAddressAsAnIntegerCallArgument)
{
	FrameFixture fixture;
	fixture.project.interfaces.calls.front().signature.arguments[0] = Argument(InterfaceType::U64);
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("stack-address-observed", fixture.error.reason);
	EXPECT_EQ("Region=order, RVA=0x1114, parameter=0", fixture.error.selector);
}

TEST(RegionVMCallBindingTest, RejectsNarrowingMissingBorrowOutgoingAliasAndUnknownStack)
{
	FrameFixture fixture;
	auto &arguments = fixture.project.interfaces.calls.front().signature.arguments;
	arguments.back().type = InterfaceType::I16;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
	arguments.back().type = InterfaceType::I32;
	arguments[0].relocatable_sync_borrow = false;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unknown-stack-borrow-contract", fixture.error.reason);
	arguments[0].relocatable_sync_borrow = true;
	fixture.source.instructions.at(0x1104).operands[1] = StackAddress(0x18);
	fixture.source.instructions.at(0x1104).bytes.back() = 0x18;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("stack-outgoing-alias", fixture.error.reason);
	fixture.source.instructions.at(0x1104).operands[1] = StackAddress(0x30);
	fixture.source.instructions.at(0x1104).bytes.back() = 0x30;
	fixture.source.instructions.at(0x1100).operands[1] = Immediate(0x40);
	fixture.source.instructions.at(0x1100).bytes.back() = 0x40;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("invalid-win64-outgoing-frame", fixture.error.reason);
}

struct JoinedFrameFixture : FrameFixture {
	JoinedFrameFixture()
	{
		for (uint32_t rva : {0x1104, 0x1109, 0x110e}) {
			source.instructions.erase(rva);
			ownership.instructions.erase(rva);
		}
		source.edges.clear();
		ownership.edges.clear();
		Original(0x1104, {0x85, 0xc9}, cmTest, Register(regECX, 32), Register(regECX, 32));
		Original(0x1106, {0x74, 0x07}, cmJmpWithFlag, SourceOperand(), SourceOperand());
		Original(0x1108, {0x48, 0x89, 0xd1}, cmMov, Register(regECX, 64), Register(regEDX, 64));
		Original(0x110b, {0xeb, 0x07}, cmJmp, SourceOperand(), SourceOperand());
		Original(0x110f, {0x48, 0x31, 0xc9}, cmXor, Register(regECX, 64), Register(regECX, 64));
		Original(0x1112, {0x66, 0x90}, cmNop, SourceOperand(), SourceOperand());
		Control(0x1100, 0x1104, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1104, 0x1106, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1106, 0x1108, SourceEdgeKind::BranchNotTaken, RegionEdgeKind::PrivateControl);
		Control(0x1106, 0x110f, SourceEdgeKind::BranchTaken, RegionEdgeKind::PrivateControl);
		Control(0x1108, 0x110b, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x110b, 0x1114, SourceEdgeKind::DirectJump, RegionEdgeKind::PrivateControl);
		Control(0x110f, 0x1112, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1112, 0x1114, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
		Control(0x1114, 0x3000, SourceEdgeKind::ImportCall, RegionEdgeKind::ExternalCall);
		Control(0x1114, 0x111a, SourceEdgeKind::CallContinuation, RegionEdgeKind::PrivateControl);
		project.interfaces.calls.front().signature.arguments = {Argument(InterfaceType::Pointer)};
	}
};

TEST(RegionVMCallBindingTest, ProvesFixedScalarXmmWritesAndRejectsUnprovedShapes)
{
	FrameFixture fixture;
	fixture.source.instructions.clear();
	fixture.source.edges.clear();
	fixture.ownership.instructions.clear();
	fixture.ownership.edges.clear();
	const SourceOperand none;
	SourceOperand xmm;
	xmm.native_kind = otXMMRegistr;
	xmm.width = 128;
	xmm.reg = 2;
	SourceOperand data;
	data.native_kind = otMemory | otValue;
	data.width = 64;
	data.address_width = 64;
	data.value = 0x180002018;
	data.has_absolute_address = true;
	fixture.Original(0x1100, {0x48, 0x83, 0xec, 0x28}, cmSub, Register(regESP, 64), Immediate(0x28));
	fixture.Original(0x1104, {0xf2, 0x0f, 0x10, 0x15, 0x0c, 0x0f, 0, 0}, cmMovsd, xmm, data);
	fixture.Original(0x110c, {0xba, 0x0c, 0, 0, 0}, cmMov, Register(regEDX, 32), Immediate(12));
	xmm.reg = 0;
	data.width = 32;
	data.value = 0x180002010;
	fixture.Original(0x1111, {0xf3, 0x0f, 0x10, 0x05, 0xf7, 0x0e, 0, 0}, cmMovss, xmm, data);
	fixture.Original(0x1119, {0xff, 0x15, 0xe1, 0x1e, 0, 0}, cmCall, none, none);
	fixture.Original(0x111f, {0xc3}, cmRet, none, none);
	fixture.Control(0x1100, 0x1104, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1104, 0x110c, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x110c, 0x1111, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1111, 0x1119, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1119, 0x3000, SourceEdgeKind::ImportCall, RegionEdgeKind::ExternalCall);
	fixture.Control(0x1119, 0x111f, SourceEdgeKind::CallContinuation, RegionEdgeKind::PrivateControl);
	auto &signature = fixture.project.interfaces.calls.front().signature;
	signature.arguments = {Argument(InterfaceType::F32), Argument(InterfaceType::I32), Argument(InterfaceType::F64)};
	ASSERT_TRUE(fixture.Prove()) << fixture.error.reason << ' ' << fixture.error.detail;
	ASSERT_EQ(1u, fixture.frames.size());
	const auto &witnesses = fixture.frames.front().arguments;
	ASSERT_EQ(3u, witnesses.size());
	EXPECT_EQ(32u, witnesses[0].machine_write_width);
	EXPECT_EQ(0x1111u, witnesses[0].definition_rva);
	EXPECT_EQ(64u, witnesses[2].machine_write_width);
	EXPECT_EQ(0x1104u, witnesses[2].definition_rva);

	signature.arguments[0].type = InterfaceType::F64;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
	signature.arguments[0].type = InterfaceType::F32;
	signature.arguments[1].type = InterfaceType::F32;
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
	signature.arguments[1].type = InterfaceType::I32;

	signature.var_args = true;
	signature.fixed_count = 3;
	CallSite site;
	site.rva = 0x1119;
	site.descriptor = fixture.project.interfaces.calls.front().id;
	site.arguments = signature.arguments;
	fixture.project.regions.front().call_sites.push_back(std::move(site));
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-varargs-float-duplicate", fixture.error.reason);
}

TEST(RegionVMCallBindingTest, RequiresLiveVariadicXmmCopyOnEveryPath)
{
	FrameFixture fixture;
	fixture.source.instructions.clear();
	fixture.source.edges.clear();
	fixture.ownership.instructions.clear();
	fixture.ownership.edges.clear();
	const SourceOperand none;
	SourceOperand xmm;
	xmm.native_kind = otXMMRegistr;
	xmm.width = 128;
	xmm.reg = 1;
	SourceOperand data;
	data.native_kind = otMemory | otValue;
	data.width = 64;
	data.address_width = 64;
	data.value = 0x180002010;
	data.has_absolute_address = true;
	const SourceOperand rdx = Register(regEDX, 64);
	fixture.Original(0x1100, {0x48, 0x83, 0xec, 0x28}, cmSub, Register(regESP, 64), Immediate(0x28));
	fixture.Original(0x1104, {0xb9, 0x0c, 0, 0, 0}, cmMov, Register(regECX, 32), Immediate(12));
	fixture.Original(0x1109, {0xf2, 0x0f, 0x10, 0x0d, 0xff, 0x0e, 0, 0}, cmMovsd, xmm, data);
	fixture.Original(0x1111, {0x74, 0x0d}, cmJmpWithFlag, none, none);
	fixture.Original(0x1113, {0x66, 0x48, 0x0f, 0x7e, 0xca}, cmMovd, rdx, xmm);
	fixture.Original(0x1118, {0xeb, 0x1c}, cmJmp, none, none);
	fixture.Original(0x1120, {0x66, 0x48, 0x0f, 0x7e, 0xca}, cmMovd, rdx, xmm);
	fixture.Original(0x1125, {0x90}, cmNop, none, none);
	fixture.Original(0x1136, {0xff, 0x15, 0xc4, 0x1e, 0, 0}, cmCall, none, none);
	fixture.Original(0x113c, {0xc3}, cmRet, none, none);
	fixture.Control(0x1100, 0x1104, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1104, 0x1109, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1109, 0x1111, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1111, 0x1113, SourceEdgeKind::BranchNotTaken, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1111, 0x1120, SourceEdgeKind::BranchTaken, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1113, 0x1118, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1118, 0x1136, SourceEdgeKind::DirectJump, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1120, 0x1125, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1125, 0x1136, SourceEdgeKind::Fallthrough, RegionEdgeKind::PrivateControl);
	fixture.Control(0x1136, 0x3000, SourceEdgeKind::ImportCall, RegionEdgeKind::ExternalCall);
	fixture.Control(0x1136, 0x113c, SourceEdgeKind::CallContinuation, RegionEdgeKind::PrivateControl);
	auto &call = fixture.project.interfaces.calls.front();
	call.signature.var_args = true;
	call.signature.fixed_count = 1;
	call.signature.arguments = {Argument(InterfaceType::I32)};
	CallSite site;
	site.rva = 0x1136;
	site.descriptor = call.id;
	site.arguments = {Argument(InterfaceType::I32), Argument(InterfaceType::F64)};
	fixture.project.regions.front().call_sites.push_back(std::move(site));

	ASSERT_TRUE(fixture.Prove()) << fixture.error.reason << ' ' << fixture.error.detail;
	ASSERT_EQ(1u, fixture.frames.size());
	ASSERT_EQ((std::vector<uint32_t>{0x1136}), fixture.frames.front().merge_rvas);
	ASSERT_EQ(2u, fixture.frames.front().arguments.size());
	EXPECT_TRUE(fixture.frames.front().arguments[1].integer_duplicate_proved);
	EXPECT_EQ(0u, fixture.frames.front().arguments[1].integer_duplicate_definition_rva);

	// Reloading even the same memory address does not preserve a live copy.
	fixture.Original(0x1125, {0xf2, 0x0f, 0x10, 0x0d, 0xe3, 0x0e, 0, 0}, cmMovsd, xmm, data);
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-varargs-float-duplicate", fixture.error.reason);

	// An independent 64-bit write cannot take the place of the earlier copy.
	fixture.Original(0x1125, {0x48, 0xba, 0, 0, 0, 0, 0, 0, 4, 0x40}, cmMov, rdx, Immediate(0x4004000000000000));
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-varargs-float-duplicate", fixture.error.reason);
}

TEST(RegionVMCallBindingTest, RejectsUnknownXmmWidthThroughStackAndIntegerCopies)
{
	FrameFixture fixture;
	SourceOperand xmm;
	xmm.native_kind = otXMMRegistr;
	xmm.width = 128;
	xmm.reg = 1;
	SourceOperand stack = StackAddress(0);
	stack.width = 64;
	const SourceOperand rdx = Register(regEDX, 64);
	fixture.Original(0x1104, {0xf2, 0x0f, 0x11, 0x0c, 0x24}, cmMovsd, stack, xmm);
	fixture.Original(0x1109, {0xf2, 0x0f, 0x10, 0x0c, 0x24}, cmMovsd, xmm, stack);
	fixture.Original(0x110e, {0x66, 0x48, 0x0f, 0x7e, 0xca}, cmMovd, rdx, xmm);
	auto &call = fixture.project.interfaces.calls.front();
	call.signature.var_args = true;
	call.signature.fixed_count = 1;
	call.signature.arguments = {Argument(InterfaceType::I32)};
	CallSite site;
	site.rva = 0x1114;
	site.descriptor = call.id;
	site.arguments = {Argument(InterfaceType::I32), Argument(InterfaceType::F64)};
	fixture.project.regions.front().call_sites.push_back(std::move(site));

	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);

	const SourceOperand rax = Register(regEAX, 64);
	fixture.Original(0x1104, {0x66, 0x48, 0x0f, 0x7e, 0xc8}, cmMovd, rax, xmm);
	fixture.Original(0x1109, {0x48, 0x89, 0xc2}, cmMov, rdx, rax);
	fixture.Original(0x110e, {0x90}, cmNop, SourceOperand(), SourceOperand());
	call.signature.var_args = false;
	call.signature.fixed_count = 0;
	call.signature.arguments = {Argument(InterfaceType::I32), Argument(InterfaceType::I64)};
	fixture.project.regions.front().call_sites.clear();
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
}

struct XmmStackSliceFixture : FrameFixture {
	XmmStackSliceFixture()
	{
		source.instructions.erase(source.instructions.upper_bound(0x1100), source.instructions.end());
		ownership.instructions.erase(ownership.instructions.upper_bound(0x1100), ownership.instructions.end());
		source.edges.clear();
		ownership.edges.clear();
	}

	void Edge(uint32_t from, uint32_t to, SourceEdgeKind kind = SourceEdgeKind::Fallthrough)
	{
		Control(from, to, kind, RegionEdgeKind::PrivateControl);
	}

	void Spill(uint32_t rva)
	{
		auto slot = StackAddress(0x28);
		slot.width = 64;
		SourceOperand xmm;
		xmm.native_kind = otXMMRegistr;
		xmm.width = 128;
		xmm.reg = 1;
		Original(rva, {0xf2, 0x0f, 0x11, 0x4c, 0x24, 0x28}, cmMovsd, slot, xmm);
	}

	void WriteConstant(uint32_t rva, uint8_t displacement, uint16_t width)
	{
		auto slot = StackAddress(displacement);
		slot.width = width;
		const auto bytes = width == 8 ? std::vector<uint8_t>{0xc6, 0x44, 0x24, displacement, 0x2a} :
			std::vector<uint8_t>{0xc7, 0x44, 0x24, displacement, 0x2a, 0, 0, 0};
		Original(rva, bytes, cmMov, slot, Immediate(42));
	}

	void ReadAndCall(uint32_t rva, uint8_t displacement, uint16_t width)
	{
		auto slot = StackAddress(displacement);
		slot.width = width;
		const auto bytes = width == 32 ? std::vector<uint8_t>{0x8b, 0x4c, 0x24, displacement} :
			std::vector<uint8_t>{0x48, 0x8b, 0x4c, 0x24, displacement};
		Original(rva, bytes, cmMov, Register(regECX, width), slot);
		const uint32_t call = rva + static_cast<uint32_t>(bytes.size());
		const uint32_t continuation = call + 6;
		const uint32_t rel = 0x3000 - continuation;
		Original(call, {0xff, 0x15, uint8_t(rel), uint8_t(rel >> 8), uint8_t(rel >> 16), uint8_t(rel >> 24)}, cmCall, {}, {});
		Original(continuation, {0x48, 0x83, 0xc4, 0x48}, cmAdd, Register(regESP, 64), Immediate(0x48));
		Original(continuation + 4, {0xc3}, cmRet, {}, {});
		Edge(rva, call);
		Control(call, 0x3000, SourceEdgeKind::ImportCall, RegionEdgeKind::ExternalCall);
		Edge(call, continuation, SourceEdgeKind::CallContinuation);
		project.interfaces.calls.front().signature.arguments = {Argument(width == 32 ? InterfaceType::I32 : InterfaceType::I64)};
	}
};

TEST(RegionVMCallBindingTest, KeepsUnknownXmmWidthOnStackSlicesUntilTheyAreOverwritten)
{
	const struct {
		uint8_t read_offset;
		uint16_t read_width;
		uint8_t write_offset;
		uint16_t write_width;
		bool proved;
	} cases[] = {
		{0x2c, 32, 0, 0, false},
		{0x28, 32, 0, 0, false},
		{0x2c, 32, 0x28, 32, false},
		{0x2c, 32, 0x2c, 8, false},
		{0x28, 32, 0x2c, 32, false},
		{0x28, 64, 0x2c, 32, false},
		{0x2c, 32, 0x2c, 32, true},
	};
	for (const auto &item : cases) {
		SCOPED_TRACE(::testing::Message() << "read " << unsigned(item.read_offset) << "/" << item.read_width
			<< ", write " << unsigned(item.write_offset) << "/" << item.write_width);
		XmmStackSliceFixture fixture;
		fixture.Spill(0x1104);
		fixture.Edge(0x1100, 0x1104);
		uint32_t read = 0x110a;
		fixture.Edge(0x1104, read);
		if (item.write_width) {
			fixture.WriteConstant(read, item.write_offset, item.write_width);
			const uint32_t next = read + (item.write_width == 8 ? 5 : 8);
			fixture.Edge(read, next);
			read = next;
		}
		fixture.ReadAndCall(read, item.read_offset, item.read_width);
		const bool proved = fixture.Prove();
		EXPECT_EQ(item.proved, proved);
		if (item.proved && proved) {
			ASSERT_EQ(1u, fixture.frames.size());
			ASSERT_EQ(1u, fixture.frames.front().arguments.size());
			EXPECT_EQ(32u, fixture.frames.front().arguments[0].machine_write_width);
			EXPECT_EQ(read, fixture.frames.front().arguments[0].definition_rva);
		} else if (!item.proved)
			EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
	}
}

TEST(RegionVMCallBindingTest, RequiresEveryPathToOverwriteTheObservedXmmStackSlice)
{
	for (bool overwrites_on_spill_path : {false, true}) {
		SCOPED_TRACE(overwrites_on_spill_path);
		XmmStackSliceFixture fixture;
		fixture.Original(0x1104, {0x85, 0xc0}, cmTest, Register(regEAX, 32), Register(regEAX, 32));
		fixture.Original(0x1106, {0x74, 0x10}, cmJmpWithFlag, {}, {});
		fixture.Spill(0x1108);
		if (overwrites_on_spill_path)
			fixture.WriteConstant(0x110e, 0x2c, 32);
		else
			fixture.Original(0x110e, {0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0}, cmNop, {}, {});
		fixture.Original(0x1116, {0xeb, 8}, cmJmp, {}, {});
		fixture.WriteConstant(0x1118, 0x2c, 32);
		fixture.Edge(0x1100, 0x1104);
		fixture.Edge(0x1104, 0x1106);
		fixture.Edge(0x1106, 0x1108, SourceEdgeKind::BranchNotTaken);
		fixture.Edge(0x1106, 0x1118, SourceEdgeKind::BranchTaken);
		fixture.Edge(0x1108, 0x110e);
		fixture.Edge(0x110e, 0x1116);
		fixture.Edge(0x1116, 0x1120, SourceEdgeKind::DirectJump);
		fixture.Edge(0x1118, 0x1120);
		fixture.ReadAndCall(0x1120, 0x2c, 32);
		EXPECT_EQ(overwrites_on_spill_path, fixture.Prove());
		if (!overwrites_on_spill_path)
			EXPECT_EQ("unproved-call-argument-width", fixture.error.reason);
	}
}

TEST(RegionVMCallBindingTest, MergesOriginalBranchesWithNullableCallerAddress)
{
	JoinedFrameFixture fixture;
	ASSERT_TRUE(fixture.Prove()) << fixture.error.reason << ' ' << fixture.error.detail;
	ASSERT_EQ(1u, fixture.frames.size());
	const Win64CallFrame &frame = fixture.frames.front();
	EXPECT_EQ(-72, frame.stack_offset);
	EXPECT_EQ((std::vector<uint32_t>{0x1114}), frame.merge_rvas);
	EXPECT_EQ((std::vector<uint32_t>{0x1100, 0x1104, 0x1106, 0x1108, 0x110b, 0x110f, 0x1112, 0x1114}), frame.original_frame_rvas);
	ASSERT_EQ(1u, frame.arguments.size());
	const auto &pointer = frame.arguments.front();
	EXPECT_EQ(Win64ValueOrigin::CallerAddress, pointer.origin);
	EXPECT_EQ(regEDX, pointer.incoming_register);
	EXPECT_EQ(64u, pointer.machine_write_width);
	EXPECT_EQ(0u, pointer.definition_rva);
	EXPECT_TRUE(pointer.may_be_null);
}

TEST(RegionVMCallBindingTest, RejectsJoiningDifferentPointerOriginsAndStackHeights)
{
	JoinedFrameFixture fixture;
	fixture.Original(0x110f, {0x4c, 0x89, 0xc1}, cmMov, Register(regECX, 64), Register(regR8, 64));
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-pointer-origin", fixture.error.reason);

	fixture.Original(0x110f, {0x48, 0xff, 0xf0}, cmPush, Register(regEAX, 64), SourceOperand());
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-win64-call-frame", fixture.error.reason);
	EXPECT_EQ("Paths disagree on the original stack pointer at RVA=0x1114", fixture.error.detail);
}

TEST(RegionVMCallBindingTest, RejectsReusingVolatileArgumentAfterOriginalCallContinuesAroundLoop)
{
	JoinedFrameFixture fixture;
	fixture.Original(0x111a, {0xeb, 0xe8}, cmJmp, SourceOperand(), SourceOperand());
	fixture.Control(0x111a, 0x1104, SourceEdgeKind::DirectJump, RegionEdgeKind::PrivateControl);
	EXPECT_FALSE(fixture.Prove());
	EXPECT_EQ("unproved-call-pointer-origin", fixture.error.reason);
}

} // namespace
