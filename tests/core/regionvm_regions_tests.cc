#include "../../core/regionvm_regions.h"
#include "../../core/regionvm_selection.h"

#include <algorithm>

namespace {

using namespace regionvm;

void Instruction(SourceAnalysis &source, uint32_t rva, std::initializer_list<uint8_t> bytes)
{
	SourceInstruction instruction;
	instruction.rva = rva;
	instruction.file_offset = rva;
	instruction.bytes.assign(bytes);
	source.instructions.emplace(rva, std::move(instruction));
}

void Edge(SourceAnalysis &source, SourceEdgeKind kind, uint32_t from, uint32_t to = 0,
	uint32_t table_slot = 0)
{
	SourceControlEdge edge;
	edge.kind = kind;
	edge.from_rva = from;
	edge.target_rva = to;
	edge.has_target = to != 0;
	edge.table_slot_rva = table_slot;
	edge.has_table_slot = table_slot != 0;
	source.edges.push_back(edge);
}

void Entry(SourceAnalysis &source, SourceRootKind kind, uint32_t rva, uint32_t origin = 0)
{
	SourceRoot root;
	root.kind = kind;
	root.rva = rva;
	root.origin_rva = origin;
	root.external_ingress = true;
	source.roots.push_back(root);
}

void Member(SelectionPlan &selection, const char *region_id, uint32_t rva)
{
	SelectedMember member;
	member.region_id = region_id;
	member.rva = rva;
	member.selector.rva = rva;
	member.selector.raw = "RVA=" + project_xml::FormatRva(rva);
	selection.members.push_back(member);
}

const RegionControlEdge *FindEdge(const RegionOwnershipPlan &plan, uint32_t from, uint32_t target)
{
	const auto found = std::find_if(plan.edges.begin(), plan.edges.end(), [=](const RegionControlEdge &edge) {
		return edge.source.from_rva == from && edge.source.has_target && edge.source.target_rva == target;
	});
	return found == plan.edges.end() ? nullptr : &*found;
}

TEST(RegionVMRegionsTest, KeepsPrivateCallsAndCyclesAndRecordsProvedPublicIngress)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0xe8, 0xfb, 0, 0, 0});
	Instruction(source, 0x1005, {0x75, 0xf9});
	Instruction(source, 0x1007, {0xc3});
	Instruction(source, 0x1100, {0xc3});
	Instruction(source, 0x2000, {0xe8, 0xfb, 0xef, 0xff, 0xff});
	Instruction(source, 0x2005, {0xc3});
	Edge(source, SourceEdgeKind::DirectCall, 0x1000, 0x1100);
	Edge(source, SourceEdgeKind::CallContinuation, 0x1000, 0x1005);
	Edge(source, SourceEdgeKind::BranchTaken, 0x1005, 0x1000);
	Edge(source, SourceEdgeKind::BranchNotTaken, 0x1005, 0x1007);
	Edge(source, SourceEdgeKind::Return, 0x1007);
	Edge(source, SourceEdgeKind::Return, 0x1100);
	Edge(source, SourceEdgeKind::DirectCall, 0x2000, 0x1000);
	Edge(source, SourceEdgeKind::CallContinuation, 0x2000, 0x2005);
	Edge(source, SourceEdgeKind::Return, 0x2005);
	Entry(source, SourceRootKind::Export, 0x1000, 0x4000);
	SelectionPlan selection;
	Member(selection, "order", 0x1100);
	Member(selection, "order", 0x1000);
	RegionOwnershipPlan plan;
	ProjectError error;
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason << ' ' << error.detail;
	EXPECT_TRUE(plan.accepted);
	EXPECT_EQ(4u, plan.instructions.size());
	ASSERT_EQ(1u, plan.cycles.size());
	EXPECT_EQ((std::vector<uint32_t>{0x1000, 0x1005}), plan.cycles.front().instruction_rvas);
	const RegionControlEdge *call = FindEdge(plan, 0x1000, 0x1100);
	ASSERT_NE(nullptr, call);
	EXPECT_EQ(RegionEdgeKind::PrivateCall, call->kind);
	const RegionControlEdge *cycle_edge = FindEdge(plan, 0x1005, 0x1000);
	ASSERT_NE(nullptr, cycle_edge);
	EXPECT_TRUE(cycle_edge->within_cycle);
	ASSERT_EQ(1u, plan.public_entries.size());
	EXPECT_EQ(0x1000u, plan.public_entries.front().rva);
	ASSERT_EQ(1u, plan.public_entries.front().sources.size());
	EXPECT_EQ(SourceRootKind::Export, plan.public_entries.front().sources.front().kind);
	EXPECT_EQ((std::vector<uint32_t>{0x2000}), plan.public_entries.front().outside_predecessors);
}

TEST(RegionVMRegionsTest, AllowsSharedTailOnlyWithOneRegionOwner)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0xeb, 0x2e});
	Instruction(source, 0x1010, {0xeb, 0x1e});
	Instruction(source, 0x1030, {0xc3});
	Edge(source, SourceEdgeKind::DirectJump, 0x1000, 0x1030);
	Edge(source, SourceEdgeKind::DirectJump, 0x1010, 0x1030);
	Edge(source, SourceEdgeKind::Return, 0x1030);
	SelectionPlan selection;
	Member(selection, "order", 0x1000);
	Member(selection, "order", 0x1010);
	RegionOwnershipPlan plan;
	ProjectError error;
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason;
	EXPECT_EQ((std::vector<uint32_t>{0x1000, 0x1010}), plan.instructions.at(0x1030).member_rvas);
	Member(selection, "order", 0x1030);
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason;
	EXPECT_EQ((std::vector<uint32_t>{0x1000, 0x1010, 0x1030}), plan.instructions.at(0x1030).member_rvas);
	selection.members.pop_back();
	selection.members[1].region_id = "other";
	for (size_t order = 0; order < 2; ++order) {
		EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
		EXPECT_EQ("conflicting-region-ownership", error.reason);
		ASSERT_FALSE(plan.diagnostics.empty());
		EXPECT_EQ(0x1030u, plan.diagnostics.back().source_rva);
		EXPECT_EQ(0x1000u, plan.diagnostics.back().conflicting_rva);
		std::reverse(selection.members.begin(), selection.members.end());
	}
}

TEST(RegionVMRegionsTest, RejectsNativeIngressToPrivateCodeAndAllowsProvedAdditionalEntry)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0x90});
	Instruction(source, 0x1001, {0xc3});
	Instruction(source, 0x2000, {0xe9, 0xfc, 0xef, 0xff, 0xff});
	Edge(source, SourceEdgeKind::Fallthrough, 0x1000, 0x1001);
	Edge(source, SourceEdgeKind::Return, 0x1001);
	Edge(source, SourceEdgeKind::DirectJump, 0x2000, 0x1001);
	SelectionPlan selection;
	Member(selection, "order", 0x1000);
	RegionOwnershipPlan plan;
	ProjectError error;
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("external-edge-into-private-code", error.reason);
	EXPECT_EQ(0x2000u, plan.diagnostics.back().conflicting_rva);
	Entry(source, SourceRootKind::ExplicitExternalEntry, 0x1001, 0x1000);
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason << ' ' << error.detail;
	ASSERT_EQ(1u, plan.public_entries.size());
	EXPECT_EQ(0x1001u, plan.public_entries.front().rva);
	EXPECT_EQ((std::vector<uint32_t>{0x2000}), plan.public_entries.front().outside_predecessors);
	source.roots.clear();
	source.edges.pop_back();
	Entry(source, SourceRootKind::RipCodeAddress, 0x1001, 0x2000);
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("external-entry-into-private-code", error.reason);
	EXPECT_EQ(0x2000u, plan.diagnostics.back().conflicting_rva);
}

TEST(RegionVMRegionsTest, RejectsMidInstructionMembersInBothDeclarationOrders)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0x48, 0x83, 0xec, 0x20});
	Instruction(source, 0x1002, {0xec});
	SelectionPlan selection;
	Member(selection, "order", 0x1000);
	Member(selection, "order", 0x1002);
	RegionOwnershipPlan plan;
	ProjectError error;
	for (size_t order = 0; order < 2; ++order) {
		EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
		EXPECT_EQ("member-not-instruction-boundary", error.reason);
		EXPECT_EQ(0x1002u, plan.diagnostics.back().source_rva);
		EXPECT_EQ(0x1000u, plan.diagnostics.back().conflicting_rva);
		std::reverse(selection.members.begin(), selection.members.end());
	}
}

TEST(RegionVMRegionsTest, RequiresExactTargetCoverageAndDoesNotTreatUnrelatedRelocationAsTableInternal)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0x89, 0xc9});
	Instruction(source, 0x1002, {0x83, 0xf9, 0x02});
	Instruction(source, 0x1005, {0x77, 0x19});
	Instruction(source, 0x1007, {0xff, 0x24, 0xcd, 0, 0x30, 0, 0});
	Instruction(source, 0x1010, {0xc3});
	Instruction(source, 0x1011, {0xc3});
	Instruction(source, 0x1020, {0xc3});
	Edge(source, SourceEdgeKind::Fallthrough, 0x1000, 0x1002);
	Edge(source, SourceEdgeKind::Fallthrough, 0x1002, 0x1005);
	Edge(source, SourceEdgeKind::BranchTaken, 0x1005, 0x1020);
	Edge(source, SourceEdgeKind::BranchNotTaken, 0x1005, 0x1007);
	Edge(source, SourceEdgeKind::IndirectJump, 0x1007, 0x1010, 0x3000);
	Edge(source, SourceEdgeKind::IndirectJump, 0x1007, 0x1010, 0x3008);
	Edge(source, SourceEdgeKind::IndirectJump, 0x1007, 0x1011, 0x3010);
	Edge(source, SourceEdgeKind::Return, 0x1010);
	Edge(source, SourceEdgeKind::Return, 0x1011);
	Edge(source, SourceEdgeKind::Return, 0x1020);
	SourceTargetSet set;
	set.dispatch_rva = 0x1007;
	set.guard_rva = 0x1005;
	set.index_definition_rva = 0x1000;
	set.table_rva = 0x3000;
	set.slot_size = 8;
	set.slots_only_proven_local = true;
	set.targets = {0x1010, 0x1010, 0x1011};
	source.complete_target_sets.push_back(set);
	Entry(source, SourceRootKind::BaseRelocation, 0x1010, 0x3000);
	Entry(source, SourceRootKind::BaseRelocation, 0x1010, 0x3008);
	Entry(source, SourceRootKind::BaseRelocation, 0x1011, 0x3010);
	SelectionPlan selection;
	Member(selection, "order", 0x1000);
	RegionOwnershipPlan plan;
	ProjectError error;
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason;
	EXPECT_TRUE(plan.public_entries.empty());
	EXPECT_EQ(3, std::count_if(plan.edges.begin(), plan.edges.end(), [](const RegionControlEdge &edge) {
		return edge.source.kind == SourceEdgeKind::IndirectJump && edge.kind == RegionEdgeKind::PrivateControl;
	}));
	source.complete_target_sets.front().slots_only_proven_local = false;
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("external-entry-into-private-code", error.reason);
	source.complete_target_sets.front().slots_only_proven_local = true;
	Entry(source, SourceRootKind::BaseRelocation, 0x1010, 0x3018);
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("external-entry-into-private-code", error.reason);
	source.roots.pop_back();
	source.edges.erase(source.edges.begin() + 5);
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("invalid-indirect-target-proof", error.reason);
}

TEST(RegionVMRegionsTest, RejectsUnprovedSelectedTransferAndRecordsUnresolvedOutsideTransfer)
{
	SourceAnalysis source;
	Instruction(source, 0x1000, {0xff, 0xe0});
	Instruction(source, 0x2000, {0xc3});
	Edge(source, SourceEdgeKind::IndirectJump, 0x1000);
	Edge(source, SourceEdgeKind::Return, 0x2000);
	SelectionPlan selection;
	Member(selection, "order", 0x1000);
	RegionOwnershipPlan plan;
	ProjectError error;
	EXPECT_FALSE(BuildRegionOwnership(source, selection, plan, error));
	EXPECT_EQ("unresolved-indirect-target", error.reason);
	selection.members.clear();
	Member(selection, "other", 0x2000);
	ASSERT_TRUE(BuildRegionOwnership(source, selection, plan, error)) << error.reason;
	ASSERT_EQ(2u, plan.edges.size());
	EXPECT_EQ(RegionEdgeKind::UnresolvedOutside, plan.edges.front().kind);
}

} // namespace
