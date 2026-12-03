#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/pefile.h"
#include "../../core/elffile.h"
#include "../../core/regionvm_selection.h"
#include "../../third-party/tinyxml/tinyxml.h"

namespace {

using namespace regionvm;

const uint32_t member_rva = 0x10a0;
const uint32_t other_rva = 0x1000;

bool MakeRequest(const char *member_xml, const char *procedures, SelectionRequest &request, ProjectError &error)
{
	TiXmlDocument member_document;
	member_document.Parse(member_xml);
	Selector selector;
	if (!member_document.RootElement() || !project_xml::ReadSelector(*member_document.RootElement(), selector, error))
		return false;
	ProjectConfig config;
	config.backend = Backend::RegionVM;
	Region region;
	region.id = "fixture";
	region.members.push_back(selector);
	config.regions.push_back(region);
	TiXmlDocument document;
	const std::string xml = std::string("<Document><Protection><Procedures>") + procedures + "</Procedures></Protection></Document>";
	document.Parse(xml.c_str());
	if (document.Error())
		return false;
	request = CaptureSelectionRequest(config, document);
	return true;
}

TEST(RegionVMSelectionTest, AdmitsNativeEntryAndBuildsMemberOnlySelection)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &arch = *image.arch_pe();
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a0'/>", "", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.reason << ' ' << error.detail;
	ASSERT_EQ(1u, plan.members.size());
	const uint64_t address = arch.image_base() + member_rva;
	EXPECT_EQ(member_rva, plan.members[0].rva);
	EXPECT_EQ(address, plan.members[0].address);
	EXPECT_EQ("RVA=0x10a0", plan.members[0].selector.raw);
	EXPECT_TRUE(plan.members[0].procedure_indices.empty());
	EXPECT_TRUE(plan.members[0].map_candidates.empty());
	EXPECT_EQ(nullptr, arch.function_list()->GetFunctionByAddress(address));
	ASSERT_TRUE(MaterializeSelections(image, plan, error)) << error.reason << ' ' << error.detail;
	const auto *function = arch.function_list()->GetFunctionByAddress(address);
	ASSERT_NE(nullptr, function);
	EXPECT_EQ(ctVirtualization, function->compilation_type());
	EXPECT_TRUE(function->need_compile());
	EXPECT_EQ(0u, function->compilation_options());
	EXPECT_TRUE(IsMemberOnlySelection(plan, arch, *function));
}

TEST(RegionVMSelectionTest, RejectsEmptyUnsupportedDataAndUnprovenRequests)
{
	PEFile image;
	PEFile x86;
	ELFFile elf(nullptr);
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	ASSERT_EQ(osSuccess, x86.Open("test-binaries/seh-x86", foRead));
	ASSERT_EQ(osSuccess, elf.Open("test-binaries/Project1-linux-x64", foRead));
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("empty-region-selection", error.reason);
	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a0'/>", "", request, error));
	const IFile *const unsupported[] = {&x86, &elf, nullptr};
	for (const auto *input : unsupported) {
		EXPECT_FALSE(ResolveSelections(input, request, plan, error));
		EXPECT_EQ("unsupported-regionvm-input", error.reason);
		EXPECT_NE(std::string::npos, error.selector.find("RVA=0x10a0"));
	}
	request.regions[0].members.clear();
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("empty-region-selection", error.reason);

	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a1'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("unproven-member-entry", error.reason);
	EXPECT_NE(std::string::npos, error.selector.find("resolved RVA=0x10a1"));
	ASSERT_TRUE(MakeRequest("<Member RVA='0xffffffff'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("non-code-member", error.reason);
	ASSERT_TRUE(MakeRequest("<Member MapAddress='NoSuchName'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("unresolved-member", error.reason);
	const auto *data = image.arch_pe()->segment_list()->GetSectionByName(".rdata");
	ASSERT_NE(nullptr, data);
	image.arch_pe()->map_function_list()->Add(data->address(), 0, otData, FunctionName("DataMember"));
	ASSERT_TRUE(MakeRequest("<Member MapAddress='DataMember'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("non-code-member", error.reason);
}

TEST(RegionVMSelectionTest, UsesCodeLookupOrderAndRejectsAliasedOwners)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &arch = *image.arch_pe();
	const uint64_t base = arch.image_base();
	arch.map_function_list()->Add(base + member_rva, 0, otCode, FunctionName("FixtureFn"));
	arch.map_function_list()->Add(base + other_rva, 0, otCode, FunctionName("FixtureFn"));
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	ASSERT_TRUE(MakeRequest("<Member MapAddress='FixtureFn'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("ambiguous-member", error.reason);
	ASSERT_TRUE(MakeRequest("<Member MapAddress='fixturefn' Index='0'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("unresolved-member", error.reason);
	ASSERT_TRUE(MakeRequest("<Member MapAddress='FixtureFn' Index='2'/>", "", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("unresolved-member", error.reason);
	ASSERT_TRUE(MakeRequest("<Member MapAddress='FixtureFn' Index='1'/>", "", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.detail;
	ASSERT_EQ(1u, plan.members.size());
	EXPECT_EQ(other_rva, plan.members[0].rva);
	const std::vector<uint64_t> candidates = {base + member_rva, base + other_rva};
	EXPECT_EQ(candidates, plan.members[0].map_candidates);

	Selector alias;
	TiXmlElement alias_node("Member");
	alias_node.SetAttribute("RVA", "0x1000");
	ASSERT_TRUE(project_xml::ReadSelector(alias_node, alias, error));
	request.regions[0].members.push_back(alias);
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.detail.find("MapAddress=FixtureFn, Index=1"));
	request.regions[0].members.pop_back();
	Region duplicate;
	duplicate.id = "other-region";
	duplicate.members = {alias};
	request.regions.push_back(duplicate);
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.selector.find("Region=other-region"));
}

TEST(RegionVMSelectionTest, PreservesExplicitSourcesAndRejectsConflictsBeforeOverwrite)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &arch = *image.arch_pe();
	const uint64_t base = arch.image_base();
	arch.map_function_list()->Add(base + other_rva, 0, otCode, FunctionName("FixtureFn"));
	arch.map_function_list()->Add(base + member_rva, 0, otCode, FunctionName("FixtureFn"));
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a0'/>",
		"<Procedure Architecture='i386' Address='0x1400010a0' CompilationType='2' IncludedInCompilation='false'/>"
		"<Procedure Architecture='amd64' MapAddress='FixtureFn' Index='0' CompilationType='1'/>"
		"<Procedure Architecture='amd64' MapAddress='FixtureFn' Index='1' CompilationType='0' Options='8192' Folder='0' BreakOffset='13'><ExtOffset>4</ExtOffset></Procedure>"
		"<Procedure Address='0x1400010a0' CompilationType='0' Options='8192'/>", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.detail;
	ASSERT_EQ(4u, plan.procedures.size());
	const std::vector<size_t> sources = {2, 3};
	EXPECT_EQ(sources, plan.members[0].procedure_indices);
	EXPECT_EQ(coLockToKey, plan.members[0].procedure_options);
	EXPECT_EQ("i386", plan.procedures[0].architecture);
	EXPECT_EQ("1", plan.procedures[2].index_text);
	EXPECT_EQ("0", plan.procedures[2].folder_text);
	EXPECT_EQ("13", plan.procedures[2].break_offset_text);
	ASSERT_EQ(1u, plan.procedures[2].external_offsets.size());
	EXPECT_EQ("4", plan.procedures[2].external_offsets[0]);
	EXPECT_FALSE(MaterializeSelections(image, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_EQ(nullptr, arch.function_list()->GetFunctionByAddress(base + member_rva));
	Folder *folder = image.folder_list()->Add("member-folder");
	auto *existing = arch.function_list()->AddByAddress(base + member_rva, ctVirtualization, coLockToKey, true, folder);
	ASSERT_NE(nullptr, existing);
	existing->set_break_address(base + member_rva + 13);
	ASSERT_NE(nullptr, existing->ext_command_list()->Add(base + member_rva + 4));
	ASSERT_TRUE(MaterializeSelections(image, plan, error, {folder})) << error.detail;
	EXPECT_EQ(existing, arch.function_list()->GetFunctionByAddress(base + member_rva));
	EXPECT_EQ(folder, existing->folder());
	EXPECT_EQ(base + member_rva + 13, existing->break_address());
	ASSERT_EQ(1u, existing->ext_command_list()->count());
	EXPECT_EQ(base + member_rva + 4, existing->ext_command_list()->item(0)->address());
	EXPECT_FALSE(IsMemberOnlySelection(plan, arch, *existing));

	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a0'/>",
		"<Procedure MapAddress='FixtureFn' Index='1' CompilationType='2' IncludedInCompilation='false'/>"
		"<Procedure Address='0x1400010a0' CompilationType='0'/>", request, error));
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.detail.find("Index=1"));
	EXPECT_NE(std::string::npos, error.detail.find("IncludedInCompilation=false"));
	EXPECT_NE(std::string::npos, error.selector.find("resolved RVA=0x10a0"));
}

TEST(RegionVMSelectionTest, RejectsMalformedBoundIntegersAndConflictingMetadata)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	const auto *architecture = image.arch_pe();
	const uint64_t address = architecture->image_base() + member_rva;
	architecture->map_function_list()->Add(address, 0, otCode, FunctionName("FixtureFn"));
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	const char *member = "<Member RVA='0x10a0'/>";
	const struct {
		const char *xml;
		const char *detail;
	} malformed[] = {
		{"<Procedure Address='0x1400010a0junk'/>", "invalid Address='0x1400010a0junk'"},
		{"<Procedure MapAddress='FixtureFn' Index='0junk'/>", "invalid Index='0junk'"},
		{"<Procedure MapAddress='FixtureFn' CompilationType='0junk'/>", "invalid CompilationType='0junk'"},
		{"<Procedure MapAddress='FixtureFn' Options='8192junk'/>", "invalid Options='8192junk'"},
		{"<Procedure MapAddress='FixtureFn' Folder='0junk'/>", "invalid Folder='0junk'"},
		{"<Procedure MapAddress='FixtureFn' BreakOffset='13junk'/>", "invalid BreakOffset='13junk'"},
		{"<Procedure MapAddress='FixtureFn'><ExtOffset>4junk</ExtOffset></Procedure>", "invalid ExtOffset='4junk'"},
		{"<Procedure MapAddress='FixtureFn'><ExtOffset/></Procedure>", "invalid ExtOffset=''"},
		{"<Procedure MapAddress='FixtureFn' Folder='0'/><Procedure Address='0x1400010a0' Folder='1'/>",
			"Folder=1 conflicting with Folder=0 from Procedure [MapAddress=FixtureFn]"},
		{"<Procedure MapAddress='FixtureFn' BreakOffset='13'/><Procedure Address='0x1400010a0' BreakOffset='15'/>",
			"BreakOffset=15 conflicting with BreakOffset=13 from Procedure [MapAddress=FixtureFn]"},
	};
	for (const auto &fixture : malformed) {
		SCOPED_TRACE(fixture.xml);
		ASSERT_TRUE(MakeRequest(member, fixture.xml, request, error));
		EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
		EXPECT_EQ("region-selection-conflict", error.reason);
		EXPECT_NE(std::string::npos, error.detail.find(fixture.detail)) << error.detail;
		EXPECT_NE(std::string::npos, error.selector.find("resolved RVA=0x10a0"));
	}

	ASSERT_TRUE(MakeRequest(member, "<Procedure MapAddress='FixtureFn'><ExtOffset>1</ExtOffset></Procedure>", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.detail;
	ASSERT_NE(nullptr, architecture->function_list()->AddByAddress(address, ctVirtualization, 0, true, nullptr));
	EXPECT_FALSE(MaterializeSelections(image, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.detail.find("ExtOffset=1 is not a decoded instruction entry"));
}

TEST(RegionVMSelectionTest, PreservesSdkTypeAndLockToKeySources)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &arch = *image.arch_pe();
	const uint64_t address = arch.image_base() + member_rva;
	auto *marker = arch.map_function_list()->Add(address, 0, otMarker, FunctionName("FixtureMarker"));
	ASSERT_EQ(marker, arch.map_function_list()->GetFunctionByAddress(address));
	marker->set_compilation_type(ctVirtualization);
	marker->set_lock_to_key(true);
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	ASSERT_TRUE(MakeRequest("<Member MapAddress='FixtureMarker'/>", "", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.detail;
	EXPECT_EQ(ctVirtualization, plan.members[0].sdk_type);
	EXPECT_TRUE(plan.members[0].sdk_lock_to_key);
	EXPECT_EQ(0u, plan.members[0].procedure_options);
	ASSERT_TRUE(MaterializeSelections(image, plan, error)) << error.reason << ' ' << error.detail;
	const auto *function = arch.function_list()->GetFunctionByAddress(address);
	ASSERT_NE(nullptr, function);
	EXPECT_EQ(coLockToKey, function->compilation_options());
	EXPECT_TRUE(IsMemberOnlySelection(plan, arch, *function));
	marker->set_compilation_type(ctUltra);
	EXPECT_FALSE(ResolveSelections(&image, request, plan, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.detail.find("SDK marker"));
}

TEST(RegionVMSelectionTest, ReconcilesHookUpdatesAndDetectsSelectionConflicts)
{
	PEFile image;
	ASSERT_EQ(osSuccess, image.Open("test-binaries/seh-x64", foRead));
	auto &arch = *image.arch_pe();
	SelectionRequest request;
	SelectionPlan plan;
	ProjectError error;
	ASSERT_TRUE(MakeRequest("<Member RVA='0x10a0'/>", "", request, error));
	ASSERT_TRUE(ResolveSelections(&image, request, plan, error)) << error.detail;
	ASSERT_TRUE(MaterializeSelections(image, plan, error)) << error.detail;
	const uint64_t address = arch.image_base() + member_rva;
	auto *function = arch.function_list()->GetFunctionByAddress(address);
	ASSERT_NE(nullptr, function);
	SelectionCheckpoint checkpoint;
	std::vector<EffectiveMemberSelection> frozen;
	ASSERT_TRUE(CaptureSelectionCheckpoint(arch, plan, checkpoint, error)) << error.detail;
	const uint64_t external_entry = function->entry()->next_address();
	ASSERT_NE(nullptr, function->ext_command_list()->Add(external_entry));
	function->set_break_address(address + 13);
	ASSERT_TRUE(ReconcileSelections(arch, plan, checkpoint, frozen, error)) << error.detail;
	ASSERT_EQ(1u, frozen.size());
	ASSERT_EQ(1u, frozen[0].external_entries.size());
	EXPECT_EQ(external_entry, frozen[0].external_entries[0]);
	EXPECT_EQ(address + 13, frozen[0].break_address);

	function->set_compilation_type(ctMutation);
	EXPECT_FALSE(ReconcileSelections(arch, plan, checkpoint, frozen, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	function->set_compilation_type(ctVirtualization);
	function->set_need_compile(false);
	EXPECT_FALSE(ReconcileSelections(arch, plan, checkpoint, frozen, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	function->set_need_compile(true);
	function->set_compilation_options(coLockToKey);
	EXPECT_FALSE(ReconcileSelections(arch, plan, checkpoint, frozen, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	function->set_compilation_options(0);
	RecordSelectionRemoval(checkpoint, *function);
	delete function;
	ASSERT_NE(nullptr, arch.function_list()->AddByAddress(address, ctVirtualization, 0, true, nullptr));
	EXPECT_FALSE(ReconcileSelections(arch, plan, checkpoint, frozen, error));
	EXPECT_EQ("region-selection-conflict", error.reason);
	EXPECT_NE(std::string::npos, error.detail.find("removed or replaced"));
}

} // namespace
