#include "precompiled.h"
#include <gtest/gtest.h>

#include "../../runtime/common.h"
#include "../../runtime/crypto.h"
#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/intel.h"
#include "../../core/regionvm_host_win64.h"
#include "../../core/regionvm_rewrite.h"
#include "../../core/regionvm_selection.h"

namespace {

using namespace regionvm;

class RegionVMHostWin64Test : public testing::Test {
protected:
	void SetUp() override;
	SourceAnalysis analysis;
	RegionOwnershipPlan ownership;
	SourceRegionIR source;
	RegionCandidate candidate;
	ProjectError error;
	std::vector<Win64ReturnBoundary> proofs;
};

void RegionVMHostWin64Test::SetUp()
{
	SourceInstruction mov;
	mov.rva = 0x1000;
	mov.bytes = {0x8b, 0xc1};
	mov.opcode = cmMov;
	mov.operands[0].native_kind = otRegistr;
	mov.operands[0].width = 32;
	mov.operands[0].reg = regEAX;
	mov.operands[1] = mov.operands[0];
	mov.operands[1].reg = regECX;
	SourceInstruction ret;
	ret.rva = 0x1002;
	ret.bytes = {0xc3};
	ret.opcode = cmRet;
	analysis.input_sha256 = std::string(64, '9');
	analysis.instructions.emplace(mov.rva, mov);
	analysis.instructions.emplace(ret.rva, ret);
	analysis.edges.push_back({mov.rva, ret.rva, true, SourceEdgeKind::Fallthrough});
	analysis.edges.push_back({ret.rva, 0, false, SourceEdgeKind::Return});
	ownership.accepted = true;
	ownership.instructions.emplace(mov.rva, OwnedSourceInstruction{"leaf", {mov.rva}});
	ownership.instructions.emplace(ret.rva, OwnedSourceInstruction{"leaf", {mov.rva}});
	ownership.edges.push_back({analysis.edges[0], RegionEdgeKind::PrivateControl, "leaf", "leaf"});
	ownership.edges.push_back({analysis.edges[1], RegionEdgeKind::Return, "leaf", {}});
	ownership.public_entries.push_back({"leaf", mov.rva});
	std::vector<SourceRegionIR> regions;
	ASSERT_TRUE(LiftSourceRegions(analysis, ownership, regions, error)) << error.reason;
	ASSERT_EQ(1u, regions.size());
	source = std::move(regions.front());
	ASSERT_TRUE(BuildRegionLayouts(source, {source.blocks[0].id, source.blocks[1].id}, {}, analysis.input_sha256, 0, candidate.layouts, error)) << error.reason;
}

TEST_F(RegionVMHostWin64Test, KeepsOriginalStackReadAndSeparatesReturnFromItsFault)
{
	ASSERT_TRUE(ProveWin64ReturnBoundaries(analysis, source, candidate, proofs, error)) << error.detail;
	ASSERT_EQ(1u, proofs.size());
	const Win64ReturnBoundary &site = proofs.front();
	EXPECT_EQ(0x1002u, site.original_rva);
	EXPECT_EQ(source.blocks[1].input.registers[regEAX], site.rax);
	EXPECT_EQ(source.blocks[1].input.registers[regESP], source.effects.at(site.effect.index).address);
	EXPECT_EQ(SourceEdgeRole::EffectNormal, source.edges.at(site.normal.index).role);
	EXPECT_EQ(SourceEdgeRole::Fault, source.edges.at(site.fault.index).role);
	EXPECT_EQ(SourceEdgeRole::Exit, source.edges.at(site.exit.index).role);
	for (uint32_t phase = 0; phase < site.layouts.size(); ++phase)
		EXPECT_EQ(site.cut.index * 4 + phase, site.layouts[phase].index);
}

TEST_F(RegionVMHostWin64Test, RejectsWrongAddressWidthFaultAndReturnOpcode)
{
	const SourceEffect original = source.effects.front();
	source.effects.front().address = source.blocks[1].input.registers[regEAX];
	EXPECT_FALSE(ProveWin64ReturnBoundaries(analysis, source, candidate, proofs, error));
	source.effects.front() = original;
	source.effects.front().contract.width = 32;
	EXPECT_FALSE(ProveWin64ReturnBoundaries(analysis, source, candidate, proofs, error));
	source.effects.front() = original;
	source.effects.front().contract.may_fault = false;
	EXPECT_FALSE(ProveWin64ReturnBoundaries(analysis, source, candidate, proofs, error));
	source.effects.front() = original;
	analysis.instructions.at(0x1002).bytes = {0xc2, 0x08, 0x00};
	EXPECT_FALSE(ProveWin64ReturnBoundaries(analysis, source, candidate, proofs, error));
	EXPECT_EQ("unsupported-win64-return-boundary", error.reason);
	EXPECT_TRUE(proofs.empty());
}

} // namespace
