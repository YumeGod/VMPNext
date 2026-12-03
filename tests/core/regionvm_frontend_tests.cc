#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/pefile.h"
#include "../../core/regionvm_frontend.h"
#include "../../core/regionvm_selection.h"

#include <algorithm>

#ifdef _WIN32
namespace {

using namespace regionvm;

SelectedMember MemberAt(const PEArchitecture &architecture, uint32_t rva)
{
	SelectedMember member;
	member.rva = rva;
	member.address = architecture.image_base() + rva;
	member.selector.rva = rva;
	member.selector.raw = "RVA=" + project_xml::FormatRva(rva);
	return member;
}

TEST(RegionVMFrontendTest, CapturesNativeBytesAndUnwindAndImportProvenance)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &architecture = *image.arch_pe();
	const uint64_t original_position = image.stream()->Tell();
	SelectionPlan plan;
	plan.members.push_back(MemberAt(architecture, 0x10a0));
	const std::vector<EffectiveMemberSelection> effective(plan.members.size());
	SourceImageSnapshot snapshot;
	SourceAnalysis source;
	ProjectError error;
	ASSERT_TRUE(CaptureSourceImage(architecture, snapshot, error)) << error.reason << ' ' << error.detail;
	EXPECT_EQ(64u, snapshot.input_sha256.size());
	EXPECT_EQ(image.stream()->Size(), snapshot.bytes.size());
	ASSERT_TRUE(AnalyzeSourceImage(architecture, snapshot, plan, effective, source, error)) << error.reason << ' ' << error.detail;
	EXPECT_EQ(original_position, image.stream()->Tell());
	EXPECT_EQ(snapshot.input_sha256, source.input_sha256);
	const auto found = source.instructions.find(0x10a0);
	ASSERT_NE(source.instructions.end(), found);
	EXPECT_EQ(0x4a0u, found->second.file_offset);
	EXPECT_EQ((std::vector<uint8_t>{0x48, 0x83, 0xec, 0x38}), found->second.bytes);

	const auto unwind = std::find_if(source.roots.begin(), source.roots.end(), [](const SourceRoot &root) {
		return root.kind == SourceRootKind::UnwindFunction && root.rva == 0x10a0;
	});
	ASSERT_NE(source.roots.end(), unwind);
	EXPECT_EQ(0x5018u, unwind->origin_rva);
	EXPECT_EQ(0x2818u, unwind->origin_file_offset);
	EXPECT_TRUE(unwind->has_origin_file_offset);
	EXPECT_TRUE(unwind->function_entry);
	EXPECT_FALSE(unwind->external_ingress);
	EXPECT_TRUE(std::any_of(source.function_ranges.begin(), source.function_ranges.end(), [](const SourceFunctionRange &range) {
		return range.begin_rva == 0x10a0 && range.end_rva > 0x10af && range.record_rva == 0x5018;
	}));
	EXPECT_TRUE(std::any_of(source.edges.begin(), source.edges.end(), [](const SourceControlEdge &edge) {
		return edge.from_rva == 0x10af && edge.kind == SourceEdgeKind::ImportCall && edge.has_target && edge.target_rva == 0x20b0;
	}));
	EXPECT_TRUE(std::any_of(source.edges.begin(), source.edges.end(), [](const SourceControlEdge &edge) {
		return edge.from_rva == 0x10af && edge.kind == SourceEdgeKind::CallContinuation && edge.has_target && edge.target_rva == 0x10b5;
	}));
	EXPECT_EQ(0u, source.instructions.count(0x20b0));
}

TEST(RegionVMFrontendTest, PreservesBothRvasWhenEntryLandsInsideAnInstruction)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &architecture = *image.arch_pe();
	SelectionPlan plan;
	plan.members.push_back(MemberAt(architecture, 0x10a2));
	SourceAnalysis source;
	ProjectError error;
	ASSERT_TRUE(AnalyzeSourceImage(architecture, plan, std::vector<EffectiveMemberSelection>(1), source, error))
		<< error.reason << ' ' << error.detail;
	EXPECT_EQ(1u, source.instructions.count(0x10a0));
	EXPECT_EQ(0u, source.instructions.count(0x10a2));
	const auto diagnostic = std::find_if(source.diagnostics.begin(), source.diagnostics.end(), [](const SourceDiagnostic &issue) {
		return issue.has_source_rva && issue.source_rva == 0x10a2;
	});
	ASSERT_NE(source.diagnostics.end(), diagnostic);
	EXPECT_EQ("entry-not-instruction-boundary", diagnostic->reason);
	EXPECT_TRUE(diagnostic->has_conflicting_rva);
	EXPECT_EQ(0x10a0u, diagnostic->conflicting_rva);
}

TEST(RegionVMFrontendTest, RejectsTruncatedSnapshotAndUnsupportedImage)
{
	PEFile native;
	ASSERT_EQ(osSuccess, native.Open("test-binaries/seh-x64", foRead));
	SourceImageSnapshot snapshot;
	SourceAnalysis source;
	ProjectError error;
	ASSERT_TRUE(CaptureSourceImage(*native.arch_pe(), snapshot, error)) << error.detail;
	snapshot.bytes.resize(63);
	EXPECT_FALSE(AnalyzeSourceImage(*native.arch_pe(), snapshot, {}, {}, source, error));
	EXPECT_EQ("source-image-preflight", error.reason);
	EXPECT_TRUE(source.instructions.empty());

	PEFile x86;
	ASSERT_EQ(osSuccess, x86.Open("test-binaries/seh-x86", foRead));
	EXPECT_FALSE(CaptureSourceImage(*x86.arch_pe(), snapshot, error));
	EXPECT_EQ("source-image-preflight", error.reason);
}

} // namespace
#endif
