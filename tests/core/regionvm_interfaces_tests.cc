#include "../../core/regionvm_interfaces.h"
#include "../../core/osutils.h"
#include "../../third-party/tinyxml/tinyxml.h"

namespace {

using namespace regionvm;

const char *const evidence_hash = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
const char *const canonical_evidence_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

bool ReadTable(const std::string &xml, InterfaceTable &table, ProjectError &error)
{
	TiXmlDocument document;
	document.Parse(xml.c_str());
	return !document.Error() && document.RootElement() && ParseInterfaceTable(*document.RootElement(), table, error);
}

bool ReadSite(const char *xml, CallSite &site, ProjectError &error)
{
	TiXmlDocument document;
	document.Parse(xml);
	return !document.Error() && document.RootElement() && ParseCallSite(*document.RootElement(), site, error);
}

bool ReadMember(const char *xml, Selector &member, ProjectError &error)
{
	TiXmlDocument document;
	document.Parse(xml);
	return !document.Error() && document.RootElement() && project_xml::ReadSelector(*document.RootElement(), member, error);
}

TEST(RegionVMInterfacesTest, ReadsAndWritesDeclaredWin64Interfaces)
{
	const std::string xml =
		"<RegionVMInterfaces Version='1'>"
		"<CallDescriptor Id='walk' ABI='win64' VarArgs='false' Returns='i32' Memory='readwrite' Fault='may' Unwind='never' Reenter='may'>"
		"<Import DLL='Fixture.DLL' Name='WalkExact'/>"
		"<Arg Type='ptr' Bytes='4' Align='4' Access='write' Escape='never' StackBorrow='relocatable-sync'/>"
		"<Arg Type='fnptr' Callback='visit'/><Arg Type='u64'/>"
		"<Evidence File='contracts/walk.json' SHA256='" + std::string(evidence_hash) + "'/>"
		"</CallDescriptor>"
		"<CallDescriptor Id='ordinal' ABI='win64' VarArgs='false' Returns='void'><Import DLL='Fixture.DLL' Ordinal='65535'/></CallDescriptor>"
		"<CallDescriptor Id='target' ABI='win64' VarArgs='false' Returns='void'><ExternalRVA RVA='0xFFFFFFFF'/></CallDescriptor>"
		"<CallDescriptor Id='variadic' ABI='win64' VarArgs='true' FixedCount='1' Returns='ptr' SRetBytes='32'><Arg Type='ptr'/></CallDescriptor>"
		"<CallbackDescriptor Id='visit' Region='work' MapAddress='VisitExact' Index='2' ABI='win64' VarArgs='false' Returns='i32' Lifetime='call'>"
		"<Arg Type='ptr'/><Evidence File='callback.json' SHA256='" + std::string(evidence_hash) + "'/>"
		"</CallbackDescriptor>"
		"<CallbackDescriptor Id='after' Region='work' RVA='0x0100' ABI='win64' VarArgs='false' Returns='void' Lifetime='module'/>"
		"</RegionVMInterfaces>";
	const char *const site_xml = "<CallSite RVA='0xA100' Descriptor='variadic'><Arg Type='ptr'/><Arg Type='f64'/><Arg Type='i32'/></CallSite>";
	InterfaceTable table;
	ProjectError error;
	ASSERT_TRUE(ReadTable(xml, table, error)) << error.detail;
	CallSite site;
	ASSERT_TRUE(ReadSite(site_xml, site, error)) << error.detail;
	Region region;
	region.id = "work";
	Selector visit;
	Selector after;
	ASSERT_TRUE(ReadMember("<Member MapAddress='VisitExact' Index='2'/>", visit, error));
	ASSERT_TRUE(ReadMember("<Member RVA='0x100'/>", after, error));
	region.members = {visit, after};
	region.call_sites = {site};
	ASSERT_TRUE(ValidateInterfaceReferences(table, {region}, error)) << error.detail;

	TiXmlElement output("RegionVMInterfaces");
	SaveInterfaceTable(output, table);
	SaveInterfaceTable(output, table);
	InterfaceTable roundtrip;
	ASSERT_TRUE(ParseInterfaceTable(output, roundtrip, error)) << error.detail;
	ASSERT_EQ(4u, roundtrip.calls.size());
	ASSERT_EQ(2u, roundtrip.callbacks.size());
	const CallDescriptor &walk = roundtrip.calls[0];
	EXPECT_EQ(ExternalTargetKind::ImportName, walk.target.kind);
	EXPECT_EQ("Fixture.DLL", walk.target.dll);
	EXPECT_EQ("WalkExact", walk.target.name);
	EXPECT_EQ(MemoryAccess::ReadWrite, walk.memory);
	EXPECT_EQ(EffectPossibility::May, walk.fault);
	EXPECT_EQ(EffectPossibility::Never, walk.unwind);
	EXPECT_EQ(EffectPossibility::May, walk.reenter);
	ASSERT_EQ(3u, walk.signature.arguments.size());
	EXPECT_EQ(InterfaceType::Pointer, walk.signature.arguments[0].type);
	EXPECT_EQ(4u, walk.signature.arguments[0].bytes);
	EXPECT_EQ(4u, walk.signature.arguments[0].alignment);
	EXPECT_EQ(MemoryAccess::Write, walk.signature.arguments[0].access);
	EXPECT_EQ(EffectPossibility::Never, walk.signature.arguments[0].escape);
	EXPECT_TRUE(walk.signature.arguments[0].relocatable_sync_borrow);
	EXPECT_EQ("visit", walk.signature.arguments[1].callback);
	ASSERT_EQ(1u, walk.evidence.size());
	EXPECT_EQ("contracts/walk.json", walk.evidence[0].file);
	EXPECT_EQ(canonical_evidence_hash, walk.evidence[0].sha256);
	EXPECT_EQ(ExternalTargetKind::ImportOrdinal, roundtrip.calls[1].target.kind);
	EXPECT_EQ(65535u, roundtrip.calls[1].target.ordinal);
	EXPECT_EQ(ExternalTargetKind::Rva, roundtrip.calls[2].target.kind);
	EXPECT_EQ(uint32_t(-1), roundtrip.calls[2].target.rva);
	EXPECT_EQ(ExternalTargetKind::CallSite, roundtrip.calls[3].target.kind);
	EXPECT_TRUE(roundtrip.calls[3].signature.var_args);
	EXPECT_EQ(1u, roundtrip.calls[3].signature.fixed_count);
	EXPECT_EQ(32u, roundtrip.calls[3].signature.sret_bytes);
	EXPECT_EQ(CallbackLifetime::Call, roundtrip.callbacks[0].lifetime);
	EXPECT_EQ(2u, roundtrip.callbacks[0].entry.index);
	EXPECT_EQ(CallbackLifetime::Module, roundtrip.callbacks[1].lifetime);
	EXPECT_EQ(0x100u, roundtrip.callbacks[1].entry.rva);
	EXPECT_EQ(MemoryAccess::Unknown, roundtrip.callbacks[0].signature.arguments[0].access);
	EXPECT_EQ(EffectPossibility::Unknown, roundtrip.callbacks[0].signature.arguments[0].escape);

	TiXmlElement saved_site("CallSite");
	SaveCallSite(saved_site, site);
	SaveCallSite(saved_site, site);
	CallSite roundtrip_site;
	ASSERT_TRUE(ParseCallSite(saved_site, roundtrip_site, error)) << error.detail;
	EXPECT_STREQ("0xa100", saved_site.Attribute("RVA"));
	ASSERT_EQ(3u, roundtrip_site.arguments.size());
	EXPECT_EQ(InterfaceType::F64, roundtrip_site.arguments[1].type);
	region.call_sites = {roundtrip_site};
	EXPECT_TRUE(ValidateInterfaceReferences(roundtrip, {region}, error)) << error.detail;
}

TEST(RegionVMInterfacesTest, RejectsUnknownAndMalformedDeclarations)
{
	InterfaceTable table;
	ProjectError error;
	EXPECT_FALSE(ReadTable("<RegionVMInterfaces/>", table, error));
	EXPECT_EQ("invalid-interface-version", error.reason);
	EXPECT_FALSE(ReadTable("<RegionVMInterfaces Version='01'/>", table, error));
	EXPECT_EQ("invalid-interface-version", error.reason);
	EXPECT_FALSE(ReadTable("<RegionVMInterfaces Version='1' Version='1'/>", table, error));

	const char *const invalid[] = {
		"<Unknown/>",
		"<CallDescriptor Id='call' VarArgs='false' Returns='i32'/>",
		"<CallDescriptor Id='call' ABI='Win64' VarArgs='false' Returns='i32'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='False' Returns='i32'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='I32'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32' Memory='Read'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32' Extra='true'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32' SRetBytes='16'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='ptr' SRetBytes='4294967296'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32' FixedCount='0'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='true' Returns='i32'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='true' Returns='i32' FixedCount='1'/>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Import DLL='a.dll' Name='A' Ordinal='1'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Import DLL='a.dll' Ordinal='65536'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Import DLL='a.dll' Ordinal='0x1'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><ExternalRVA RVA='0X1'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><ExternalRVA RVA='0x1'/><Import DLL='a.dll' Name='A'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='void'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='fnptr'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='ptr' Callback='cb'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='ptr' Align='3'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='ptr' Bytes='0'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='i32' StackBorrow='relocatable-sync'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='ptr' StackBorrow='Relocatable-Sync'/></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Arg Type='i32'><Extra/></Arg></CallDescriptor>",
		"<CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='i32'><Evidence File='proof.json' SHA256='bad'/></CallDescriptor>",
		"<CallbackDescriptor Id='cb' Region='work' RVA='0x1' MapAddress='Visit' ABI='win64' VarArgs='false' Returns='void'/>",
		"<CallbackDescriptor Id='cb' Region='work' RVA='0x1' Index='1' ABI='win64' VarArgs='false' Returns='void'/>",
		"<CallbackDescriptor Id='cb' Region='work' RVA='0x1' ABI='win64' VarArgs='false' Returns='void' Lifetime='Call'/>",
		"<CallbackDescriptor Id='cb' Region='work' RVA='0x1' ABI='win64' VarArgs='false' Returns='void'><Arg Type='ptr' StackBorrow='relocatable-sync'/></CallbackDescriptor>",
		"<CallDescriptor Id='dupe' ABI='win64' VarArgs='false' Returns='void'/>"
		"<CallbackDescriptor Id='dupe' Region='work' RVA='0x1' ABI='win64' VarArgs='false' Returns='void'/>",
	};
	for (const char *element : invalid) {
		SCOPED_TRACE(element);
		error = ProjectError();
		EXPECT_FALSE(ReadTable(std::string("<RegionVMInterfaces Version='1'>") + element + "</RegionVMInterfaces>", table, error));
		EXPECT_FALSE(error.reason.empty());
		EXPECT_GT(error.location.row, 0);
		EXPECT_NE(std::string::npos, error.location.path.find("/RegionVMInterfaces/"));
	}

	const std::string evidence = "<Evidence File='proof.json' SHA256='" + std::string(evidence_hash) + "'/>";
	EXPECT_FALSE(ReadTable("<RegionVMInterfaces Version='1'><CallDescriptor Id='call' ABI='win64' VarArgs='false' Returns='void'>" +
		evidence + evidence + "</CallDescriptor></RegionVMInterfaces>", table, error));
	EXPECT_EQ("duplicate-evidence", error.reason);
	EXPECT_TRUE(table.calls.empty());
}

TEST(RegionVMInterfacesTest, ValidatesReferencesAndAllowsDistinctCandidatesAtSameSite)
{
	InterfaceTable table;
	ProjectError error;
	ASSERT_TRUE(ReadTable(
		"<RegionVMInterfaces Version='1'>"
		"<CallDescriptor Id='send' ABI='win64' VarArgs='false' Returns='void'><Arg Type='fnptr' Callback='cb'/></CallDescriptor>"
		"<CallDescriptor Id='other' ABI='win64' VarArgs='false' Returns='void'><Arg Type='fnptr' Callback='cb'/></CallDescriptor>"
		"<CallbackDescriptor Id='cb' Region='work' MapAddress='Visit' Index='1' ABI='win64' VarArgs='false' Returns='void'/>"
		"</RegionVMInterfaces>", table, error));
	Region region;
	region.id = "work";
	Selector member;
	CallSite site;
	CallSite alternative;
	ASSERT_TRUE(ReadMember("<Member MapAddress='Visit' Index='1'/>", member, error));
	ASSERT_TRUE(ReadSite("<CallSite RVA='0x10' Descriptor='send'/>", site, error));
	ASSERT_TRUE(ReadSite("<CallSite RVA='0x10' Descriptor='other'/>", alternative, error));
	region.members = {member};
	region.call_sites = {site, alternative};
	EXPECT_TRUE(ValidateInterfaceReferences(table, {region}, error)) << error.detail;

	region.call_sites.push_back(site);
	EXPECT_FALSE(ValidateInterfaceReferences(table, {region}, error));
	EXPECT_EQ("duplicate-call-site", error.reason);
	region.call_sites.pop_back();
	region.call_sites[0].descriptor = "cb";
	EXPECT_FALSE(ValidateInterfaceReferences(table, {region}, error));
	EXPECT_EQ("unknown-call-descriptor", error.reason);
	EXPECT_EQ(site.raw, error.selector);
	region.call_sites[0] = site;
	region.members[0].index = 0;
	EXPECT_FALSE(ValidateInterfaceReferences(table, {region}, error));
	EXPECT_EQ("invalid-callback-binding", error.reason);
	region.members[0] = member;
	table.calls[0].signature.arguments[0].callback = "CB";
	EXPECT_FALSE(ValidateInterfaceReferences(table, {region}, error));
	EXPECT_EQ("unknown-callback-descriptor", error.reason);
}

TEST(RegionVMInterfacesTest, ChecksVariadicArgumentsAndTheirDefaultPromotions)
{
	InterfaceTable table;
	ProjectError error;
	ASSERT_TRUE(ReadTable(
		"<RegionVMInterfaces Version='1'>"
		"<CallDescriptor Id='var' ABI='win64' VarArgs='true' FixedCount='1' Returns='void'><Arg Type='u8'/></CallDescriptor>"
		"</RegionVMInterfaces>", table, error));
	Region region;
	region.id = "work";
	CallSite site;
	ASSERT_TRUE(ReadSite("<CallSite RVA='0x10' Descriptor='var'><Arg Type='u8'/><Arg Type='i32'/><Arg Type='f64'/></CallSite>", site, error));
	region.call_sites = {site};
	EXPECT_TRUE(ValidateInterfaceReferences(table, {region}, error));

	const char *const invalid[] = {
		"<CallSite RVA='0x10' Descriptor='var'/>",
		"<CallSite RVA='0x10' Descriptor='var'><Arg Type='i32'/></CallSite>",
		"<CallSite RVA='0x10' Descriptor='var'><Arg Type='u8'/><Arg Type='u16'/></CallSite>",
		"<CallSite RVA='0x10' Descriptor='var'><Arg Type='u8'/><Arg Type='f32'/></CallSite>",
	};
	for (const char *input : invalid) {
		SCOPED_TRACE(input);
		ASSERT_TRUE(ReadSite(input, site, error)) << error.detail;
		region.call_sites = {site};
		EXPECT_FALSE(ValidateInterfaceReferences(table, {region}, error));
		EXPECT_EQ("unsupported-call-shape", error.reason);
	}
	EXPECT_FALSE(ReadSite("<CallSite RVA='0x100000000' Descriptor='var'/>", site, error));
	EXPECT_EQ("invalid-selector", error.reason);
	EXPECT_FALSE(ReadSite("<CallSite RVA='0x1' Descriptor='var'><Target/></CallSite>", site, error));
	EXPECT_EQ("unexpected-element", error.reason);
}

TEST(RegionVMInterfacesTest, RebasesCallAndCallbackEvidenceToSameFiles)
{
#ifdef VMP_GNU
	const std::string root = "/regionvm-fixture";
#else
	const std::string root = "C:\\regionvm-fixture";
#endif
	const std::string old_directory = os::CombinePaths(root.c_str(), "models");
	const std::string prefix_sibling = os::CombinePaths(root.c_str(), "model");
	InterfaceTable table;
	CallDescriptor call;
	CallbackDescriptor callback;
	EvidenceReference evidence;
	evidence.file = "contract.json";
	evidence.sha256 = canonical_evidence_hash;
	call.evidence.push_back(evidence);
	callback.evidence.push_back(evidence);
	table.calls.push_back(call);
	table.callbacks.push_back(callback);
	RebaseEvidencePaths(table, old_directory, old_directory);
	EXPECT_EQ("contract.json", table.calls[0].evidence[0].file);
	RebaseEvidencePaths(table, old_directory, prefix_sibling);
	const std::string absolute = os::CombinePaths(old_directory.c_str(), "contract.json");
	EXPECT_EQ(absolute, table.calls[0].evidence[0].file);
	EXPECT_EQ(absolute, table.callbacks[0].evidence[0].file);
	RebaseEvidencePaths(table, prefix_sibling, root);
	const std::string rebased = os::CombinePaths("models", "contract.json");
	EXPECT_EQ(rebased, table.calls[0].evidence[0].file);
	EXPECT_EQ(rebased, table.callbacks[0].evidence[0].file);
	EXPECT_EQ(canonical_evidence_hash, table.calls[0].evidence[0].sha256);
}

} // namespace
