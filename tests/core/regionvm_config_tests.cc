#include "../../core/objects.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/core.h"
#include "../../core/osutils.h"
#include "../../core/regionvm_report.h"
#include "../../core/script.h"

#include <fstream>
#include <iterator>

namespace {

class ProjectLog : public ILog {
public:
	void Notify(MessageType type, IObject *, const std::string &message) override
	{
		if (type == mtError)
			error = message;
		if (type == mtScript)
			script_messages.push_back(message);
	}
	void StartProgress(const std::string &, unsigned long long) override {}
	void StepProgress(unsigned long long, bool) override {}
	void EndProgress() override {}
	void set_warnings_as_errors(bool) override {}
	void set_arch_name(const std::string &) override {}
	std::string error;
	std::vector<std::string> script_messages;
};

void WriteProjectFile(const std::string &path, const std::string &contents)
{
	std::ofstream stream(path.c_str(), std::ios::binary);
	stream << contents;
	ASSERT_TRUE(stream.good());
}

std::string ReadProjectFile(const std::string &path)
{
	std::ifstream stream(path.c_str(), std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
}

std::string ProjectXml(const std::string &attributes, const std::string &children)
{
	return "<Document Version=\"2\"><VendorData Id=\"root-extra\"/>"
		"<Protection InputFileName=\"../seh-x64\" VendorSetting=\"keep\" " + attributes + ">" + children +
		"</Protection><Script><![CDATA[-- embedded script]]></Script></Document>";
}

const char *member = "<Regions><Region Id=\"order\"><Member RVA=\"0x1000\"/></Region></Regions>";
const char *project_directory = "test-binaries/regionvm-config";

} // namespace

TEST(RegionVMConfigTest, CoreMergesBoundProceduresIndependentlyOfXmlOrder)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string source = std::string(project_directory) + "/procedure-order.vmp";
	const std::string folders = "<Folders><Folder Name=\"outer\"/><Folder Name=\"selected\"/>"
		"<Folder Name=\"nested\" Parent=\"0\"/></Folders>";
	const std::string first = "<Procedure Address=\"0x1400010a0\" Options=\"8192\" Folder=\"1\" BreakOffset=\"13\">"
		"<ExtOffset>13</ExtOffset></Procedure>";
	const std::string second = "<Procedure Address=\"" + std::to_string(0x1400010a0ull) +
		"\" Options=\"0\"><ExtOffset>4</ExtOffset><ExtOffset>13</ExtOffset></Procedure>";
	const std::string unrelated = "<Procedure Address=\"0x140001000\" CompilationType=\"1junk\"/>";
	const std::string regions = "<Regions><Region Id=\"order\"><Member RVA=\"0x10a0\"/></Region></Regions>";
	for (const auto &ordered : {first + second, second + first}) {
		WriteProjectFile(source, ProjectXml("VMBackend=\"regionvm\"",
			folders + "<Procedures>" + ordered + unrelated + "</Procedures>" + regions));
		ProjectLog log;
		Core core(&log);
		ASSERT_TRUE(core.Open(source)) << log.error;
		const auto *functions = core.input_file()->item(0)->function_list();
		const auto *selected = functions->GetFunctionByAddress(0x1400010a0ull);
		ASSERT_NE(nullptr, selected);
		EXPECT_EQ(coLockToKey, selected->compilation_options());
		EXPECT_EQ(0x1400010adull, selected->break_address());
		ASSERT_NE(nullptr, selected->folder());
		EXPECT_EQ("selected", selected->folder()->name());
		const auto *entries = selected->ext_command_list();
		ASSERT_EQ(2u, entries->count());
		EXPECT_EQ(0x1400010a4ull, entries->item(0)->address());
		EXPECT_EQ(0x1400010adull, entries->item(1)->address());
		const auto *legacy = functions->GetFunctionByAddress(0x140001000ull);
		ASSERT_NE(nullptr, legacy);
		EXPECT_EQ(ctMutation, legacy->compilation_type());
	}
}

TEST(RegionVMConfigTest, CoreRoundTripAndSaveAs)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string source = std::string(project_directory) + "/source.vmp";
	const std::string source_evidence = std::string(project_directory) + "/contract.json";
	const std::string target_directory = std::string(project_directory) + "/moved";
	ASSERT_TRUE(os::PathCreate(target_directory.c_str()));
	const std::string target = target_directory + "/moved.vmp";
	const std::string seed = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
	const std::string interfaces = "<RegionVMInterfaces Version=\"1\">"
		"<CallDescriptor Id=\"helper\" ABI=\"win64\" Returns=\"i32\" VarArgs=\"false\">"
		"<Import DLL=\"fixture.dll\" Name=\"Check\"/>"
		"<Arg Type=\"u32\"/><Evidence File=\"contract.json\" SHA256=\"" + std::string(64, 'a') + "\"/>"
		"</CallDescriptor></RegionVMInterfaces>";
	WriteProjectFile(source_evidence, "evidence path marker");
	WriteProjectFile(source, ProjectXml("VMBackend=\"regionvm\" RegionVMSeed=\"" + seed + "\"",
		"<Procedures><Procedure Address=\"0x1400010a0\" CompilationType=\"0\">"
		"<ExtOffset>4</ExtOffset></Procedure></Procedures>"
		"<Regions><Region Id=\"order\"><Member RVA=\"0x000010A0\"/>"
		"<Member RVA=\"0x1000\"/><CallSite RVA=\"0x2000\" Descriptor=\"helper\"/>"
		"</Region></Regions>" + interfaces));

	ProjectLog log;
	Core core(&log);
	ASSERT_TRUE(core.Open(source)) << log.error;
	const IArchitecture *architecture = core.input_file()->item(0);
	ASSERT_NE(static_cast<IFunction *>(NULL), architecture->function_list()->GetFunctionByAddress(0x140001000ull));
	const IFunction *explicit_member = architecture->function_list()->GetFunctionByAddress(0x1400010a0ull);
	ASSERT_NE(static_cast<const IFunction *>(NULL), explicit_member);
	ASSERT_EQ(1u, explicit_member->ext_command_list()->count());
	EXPECT_EQ(0x1400010a4ull, explicit_member->ext_command_list()->item(0)->address());
	core.LoadFromTemplate(*core.template_manager()->item(0));
	TiXmlElement template_node("Template");
	ProjectTemplate project_template(NULL, "Shared settings", false);
	project_template.ReadFromCore(core);
	project_template.SaveToNode(&template_node);
	EXPECT_FALSE(template_node.Attribute("VMBackend"));
	EXPECT_FALSE(template_node.Attribute("RegionVMSeed"));
	EXPECT_FALSE(template_node.FirstChildElement("Regions"));
	EXPECT_FALSE(template_node.FirstChildElement("RegionVMInterfaces"));
	ASSERT_TRUE(core.Save());
	const std::string canonical = ReadProjectFile(source);
	EXPECT_NE(canonical.find("RegionVMProfile=\"max\""), std::string::npos);
	EXPECT_NE(canonical.find("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), std::string::npos);
	EXPECT_NE(canonical.find("RVA=\"0x10a0\""), std::string::npos);
	EXPECT_NE(canonical.find("RVA=\"0x1000\""), std::string::npos);
	EXPECT_NE(canonical.find("Address=\"" + std::to_string(0x1400010a0ull) + "\""), std::string::npos);
	EXPECT_EQ(canonical.find("Address=\"" + std::to_string(0x140001000ull) + "\""), std::string::npos);

	EXPECT_FALSE(core.SaveAs(target_directory + "/missing/moved.vmp"));
	EXPECT_EQ(source, core.project_file_name());
	EXPECT_EQ("../seh-x64", core.input_file_name());
	ASSERT_TRUE(core.Save());
	EXPECT_NE(ReadProjectFile(source).find("File=\"contract.json\""), std::string::npos);
#ifdef _WIN32
	const auto expect_exception_rejection = [&](const std::string &path) {
		SCOPED_TRACE(path);
		log.error.clear();
		ASSERT_TRUE(core.Open(path)) << log.error;
		EXPECT_FALSE(core.Compile());
		const auto &result = core.regionvm_result();
		// The member starts in a function covered by the fixture's C++ exception handler.
		EXPECT_EQ("unmodeled-source-exception-metadata", result.reason) << log.error;
		EXPECT_TRUE(result.diagnostic_source.has_rva);
		EXPECT_EQ("order", result.diagnostic_source.region_id);
		EXPECT_EQ(0x1000u, result.diagnostic_source.rva);
		EXPECT_EQ("Region=order, RVA=0x1000, RVA=0x1000, related RVA=0x2820", result.diagnostic_selector);
		EXPECT_NE(std::string::npos, log.error.find("[unmodeled-source-exception-metadata]")) << log.error;
	};
	expect_exception_rejection(source);
#endif
	ASSERT_TRUE(core.SaveAs(target));
	const std::string relocated = ReadProjectFile(target);
	EXPECT_NE(relocated.find("VendorData Id=\"root-extra\""), std::string::npos);
	EXPECT_NE(relocated.find("VendorSetting=\"keep\""), std::string::npos);
	EXPECT_NE(relocated.find("-- embedded script"), std::string::npos);
	TiXmlDocument document;
	ASSERT_TRUE(document.LoadFile(target.c_str()));
	const TiXmlElement *protection = document.RootElement()->FirstChildElement("Protection");
	ASSERT_TRUE(protection);
	const TiXmlElement *table = protection->FirstChildElement("RegionVMInterfaces");
	ASSERT_TRUE(table);
	const TiXmlElement *descriptor = table->FirstChildElement("CallDescriptor");
	ASSERT_TRUE(descriptor);
	const TiXmlElement *evidence = descriptor->FirstChildElement("Evidence");
	ASSERT_TRUE(evidence);
	ASSERT_TRUE(evidence->Attribute("File"));
	EXPECT_EQ("evidence path marker", ReadProjectFile(os::CombinePaths(target_directory.c_str(), evidence->Attribute("File"))));
#ifdef _WIN32
	expect_exception_rejection(target);
#else
	ASSERT_TRUE(core.Open(target)) << log.error;
	EXPECT_FALSE(core.Compile());
	EXPECT_NE(log.error.find("[unsupported-regionvm-host]"), std::string::npos);
#endif
	WriteProjectFile(target, "<Document><Protection VMBackend=\"regionvm\">");
	const std::string unreadable_copy = target_directory + "/unreadable-copy.vmp";
	EXPECT_FALSE(core.SaveAs(unreadable_copy));
	EXPECT_EQ(target, core.project_file_name());
	EXPECT_FALSE(os::FileExists(unreadable_copy.c_str()));
}

TEST(RegionVMConfigTest, SavesConfigurationWithoutOpeningAnInput)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string project = std::string(project_directory) + "/selection-only.vmp";
	const std::string copy = std::string(project_directory) + "/selection-copy.vmp";
	WriteProjectFile(project, "<Document><Protection VMBackend=\"regionvm\"/></Document>");
	ProjectLog log;
	Core core(&log);
	ASSERT_TRUE(core.Open(project)) << log.error;
	ASSERT_TRUE(core.SaveAs(copy));
	EXPECT_TRUE(core.input_file_name().empty());
	const std::string saved = ReadProjectFile(copy);
	EXPECT_NE(saved.find("RegionVMProfile=\"max\""), std::string::npos);
	EXPECT_NE(saved.find("RegionVMSeed=\"random\""), std::string::npos);
	EXPECT_FALSE(core.Compile());
	EXPECT_NE(log.error.find("empty-region-selection"), std::string::npos);
}

TEST(RegionVMConfigTest, FailedOpenAndReopenClearStrictSelection)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string strict = std::string(project_directory) + "/random.vmp";
	const std::string broken = std::string(project_directory) + "/broken.vmp";
	const std::string legacy = std::string(project_directory) + "/legacy.vmp";
	const std::string script_only = std::string(project_directory) + "/script-only.vmp";
	WriteProjectFile(strict, ProjectXml("VMBackend=\"regionvm\"", member));
	WriteProjectFile(broken, ProjectXml("VMBackend=\"regionvm\" RegionVMSeed=\" random\"", member));
	WriteProjectFile(legacy, "[ProjectInfo]\nVersion=2\nInputFileName=../win64-app-msvc-amd64\nOptions=0\nCount=0\n");
	WriteProjectFile(script_only, "<Document Version=\"2\"><Protection/>"
		"<Script>print('legacy script executed')</Script></Document>");
	ProjectLog log;
	Core core(&log);
	ASSERT_TRUE(core.Open(strict)) << log.error;
	ASSERT_TRUE(core.Save());
	EXPECT_NE(ReadProjectFile(strict).find("RegionVMSeed=\"random\""), std::string::npos);
	core.Close();
	EXPECT_TRUE(core.Compile());
	EXPECT_FALSE(core.Open(broken));
	EXPECT_NE(log.error.find("invalid-regionvm-seed"), std::string::npos);
	EXPECT_TRUE(core.project_file_name().empty());
	EXPECT_EQ(static_cast<IFile *>(NULL), core.input_file());
	ASSERT_TRUE(core.Open(strict)) << log.error;
	CompileCancellation cancellation;
	ASSERT_EQ(CompileCancellation::RequestResult::Accepted, cancellation.Request());
	EXPECT_FALSE(core.Compile(&cancellation));
	EXPECT_EQ("regionvm-cancelled", core.regionvm_result().reason);
	EXPECT_FALSE(core.Open(broken));
	ASSERT_TRUE(core.Open(legacy)) << log.error;
	ASSERT_TRUE(core.Save());
	EXPECT_EQ(ReadProjectFile(legacy).find("VMBackend"), std::string::npos);
	EXPECT_FALSE(core.Open(broken));
	ASSERT_TRUE(core.Open(script_only)) << log.error;
	ASSERT_EQ(nullptr, core.input_file());
	EXPECT_TRUE(core.Compile());
	EXPECT_EQ((std::vector<std::string>{"legacy script executed"}), log.script_messages);
	core.Close();
	EXPECT_TRUE(core.Compile());
}

TEST(RegionVMConfigTest, RejectedStrictOpenPreservesDiagnosticAndReport)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string directory = project_directory;
	const std::string project = directory + "/rejected-open.vmp";
	const std::string target = directory + "/kept.dll";
	const std::string existing_project = directory + "/rejected-copy.vmp";
	const std::string existing_xml = "<Document Version=\"2\"><Protection/></Document>";
	const std::string original = ReadProjectFile("test-binaries/win32-dll-test1-i386");
	ASSERT_FALSE(original.empty());
	WriteProjectFile(target, original);
	WriteProjectFile(existing_project, existing_xml);
	const std::string attributes = "VMBackend=\"regionvm\" OutputFileName=\"kept.dll\"";
	const struct {
		std::string xml;
		const char *stage;
		const char *reason;
	} cases[] = {
		{"<Document><Protection " + attributes + ">", "configuration", "invalid-project-xml"},
		{ProjectXml(attributes, "<Regions><Region Id=\"missing\"><Member MapAddress=\"missing-test-member\"/>"
			"</Region></Regions>"), "selection", "unresolved-member"},
	};
	for (const auto &test : cases) {
		SCOPED_TRACE(test.stage);
		WriteProjectFile(project, test.xml);
		ProjectLog log;
		Core core(&log);
#ifdef _WIN32
		core.SetRegionVMReportRoot(directory + "/rejected-open-reports");
#endif
		ASSERT_FALSE(core.Open(project));
		ASSERT_EQ(nullptr, core.input_file());
		ASSERT_TRUE(core.regionvm_result().requested);
		ASSERT_EQ(test.reason, core.regionvm_result().reason) << log.error;
#ifdef _WIN32
		ASSERT_TRUE(core.WriteRegionVMReport());
		ASSERT_FALSE(core.regionvm_result().run_id.empty());
		ASSERT_FALSE(core.regionvm_result().project_sha256.empty());
#endif
		const auto rejected = core.regionvm_result();
		const std::string original_error = log.error;
		core.script()->set_text("print('unexpected script execution')");
		EXPECT_FALSE(core.Compile());
		EXPECT_FALSE(core.Save());
		EXPECT_FALSE(core.SaveAs(existing_project));
		EXPECT_TRUE(core.project_file_name().empty());
		EXPECT_EQ(existing_xml, ReadProjectFile(existing_project));
		EXPECT_EQ(test.xml, ReadProjectFile(project));
		CompileCancellation cancellation;
		EXPECT_EQ(CompileCancellation::RequestResult::Accepted, cancellation.Request());
		EXPECT_FALSE(core.Compile(&cancellation));
		EXPECT_FALSE(core.AnalyzeRegionVMSource());
		EXPECT_TRUE(log.script_messages.empty());
		EXPECT_EQ(original_error, log.error);
		const auto &result = core.regionvm_result();
		EXPECT_TRUE(result.requested);
		EXPECT_EQ(rejected.status, result.status);
		EXPECT_EQ(test.stage, result.stage);
		EXPECT_EQ(test.reason, result.reason);
		EXPECT_EQ(rejected.detail, result.detail);
		EXPECT_EQ(rejected.diagnostic_selector, result.diagnostic_selector);
		EXPECT_EQ(rejected.members.size(), result.members.size());
		EXPECT_EQ(rejected.project_sha256, result.project_sha256);
		EXPECT_TRUE(core.WriteRegionVMReport());
		EXPECT_EQ(rejected.run_id, result.run_id);
		EXPECT_EQ(rejected.directory, result.directory);
		EXPECT_EQ(original, ReadProjectFile(target));
		core.Close();
		EXPECT_EQ(rejected.run_id, core.regionvm_result().run_id);
		EXPECT_TRUE(core.Compile());
	}
}

TEST(RegionVMConfigTest, RejectMalformedProjectDeclarations)
{
	ASSERT_TRUE(os::PathCreate(project_directory));
	const std::string path = std::string(project_directory) + "/malformed.vmp";
	const struct {
		const char *attributes;
		const char *children;
		const char *reason;
	} cases[] = {
		{ "VMBackend=\"RegionVM\"", member, "invalid-vm-backend" },
		{ "VMBackend=\"\"", "", "invalid-vm-backend" },
		{ "VMBackend=\"legacy\"", member, "regionvm-config-with-legacy" },
		{ "RegionVMProfile=\"max\"", "", "regionvm-config-with-legacy" },
		{ "VMBackend=\"regionvm\" RegionVMProfile=\"bootstrap\"", member, "invalid-regionvm-profile" },
		{ "VMBackend=\"regionvm\" RegionVMSeed=\"0xff\"", member, "invalid-regionvm-seed" },
		{ "VMBackend=\"legacy\" VMBackend=\"regionvm\"", member, "invalid-project-xml" },
		{ "VMBackend=regionvm", member, "invalid-project-xml" },
		{ "VMBackend=\"regionvm\"", "<Regions><Region Id=\"r\"/></Regions>", "empty-region" },
		{ "VMBackend=\"regionvm\"", "<Regions><Region Id=\"r\"><Member RVA=\"0x100000000\"/></Region></Regions>", "invalid-selector" },
		{ "VMBackend=\"regionvm\"", "<Regions><Region Id=\"r\"><Member RVA=\"0x0A\"/><Member RVA=\"0xa\"/></Region></Regions>", "duplicate-member" },
		{ "VMBackend=\"regionvm\"", "<Regions><Region Id=\"r\"><Member MapAddress=\"F\" Index=\"0junk\"/></Region></Regions>", "invalid-selector" },
		{ "VMBackend=\"regionvm\"", "<Regions><Region Id=\"r\"><Member Unknown=\"F\"/></Region></Regions>", "unknown-attribute" },
	};
	ProjectLog log;
	Core core(&log);
	for (const auto &test : cases) {
		SCOPED_TRACE(test.attributes);
		SCOPED_TRACE(test.children);
		WriteProjectFile(path, ProjectXml(test.attributes, test.children));
		EXPECT_FALSE(core.Open(path));
		EXPECT_NE(log.error.find(std::string("[") + test.reason + "]"), std::string::npos) << log.error;
		EXPECT_NE(log.error.find(path), std::string::npos) << log.error;
		EXPECT_EQ(static_cast<IFile *>(NULL), core.input_file());
	}
	WriteProjectFile(path, "[ProjectInfo]\nInputFileName=unused.exe\nVMBackend=\n");
	EXPECT_FALSE(core.Open(path));
	EXPECT_NE(log.error.find("regionvm-requires-xml"), std::string::npos) << log.error;
}
