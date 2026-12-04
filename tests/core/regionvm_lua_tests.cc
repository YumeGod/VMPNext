#ifdef _WIN64

#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/core.h"
#include "../../core/pefile.h"
#include "../../core/regionvm_pe_artifact.h"
#include "../../core/regionvm_product.h"
#include "../../core/regionvm_transaction.h"
#include "../../core/script.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <fstream>
#include <iterator>
#include "gtest/gtest.h"

namespace {

class LuaLog : public ILog {
public:
	void Notify(MessageType type, IObject *, const std::string &message) override
	{
		if (type == mtError)
			errors.push_back(message);
		if (type == mtScript) {
			events.push_back(message);
			if (on_event)
				on_event(message);
		}
	}
	void StartProgress(const std::string &, unsigned long long) override {}
	void StepProgress(unsigned long long, bool) override {}
	void EndProgress() override {}
	void set_warnings_as_errors(bool) override {}
	void set_arch_name(const std::string &) override {}

	std::vector<std::string> events;
	std::vector<std::string> errors;
	std::function<void(const std::string &)> on_event;
};

class PrivateOutput {
public:
	bool Create()
	{
		wchar_t path[MAX_PATH + 1]{};
		const DWORD length = GetTempPathW(MAX_PATH + 1, path);
		if (!length || length >= MAX_PATH)
			return false;
		wchar_t file[MAX_PATH + 1]{};
		if (!GetTempFileNameW(path, L"rvl", 0, file))
			return false;
		path_ = file;
		return DeleteFileW(path_.c_str()) != FALSE;
	}
	~PrivateOutput()
	{
		if (!path_.empty())
			DeleteFileW(path_.c_str());
	}
	std::string name() const { return os::ToUTF8(path_); }

private:
	std::wstring path_;
};

std::string IdentityScript(const std::string &owner)
{
	return "local function observe(phase)\n"
		"  local name = vmprotect.extractFileName(vmprotect.core():outputFileName())\n"
		"  assert(name == '" + owner + "', 'wrong Lua owner ' .. name)\n"
		"  print(phase .. ':' .. name)\n"
		"end\n"
		"observe('top')\n"
		"function OnBeforeCompilation() observe('before') end\n"
		"function OnAfterSaveFile() observe('after-save') end\n";
}

TEST(RegionVMLuaTest, TwoLiveCoresUseTheirOwnTopLevelAndCallbacks)
{
	LuaLog first_log;
	LuaLog second_log;
	Core first(&first_log);
	Core second(&second_log);
	first.set_output_file_name("first-owner.exe");
	second.set_output_file_name("second-owner.exe");
	first.script()->set_text(IdentityScript("first-owner.exe"));
	second.script()->set_text(IdentityScript("second-owner.exe"));
	Core *const prior = Script::core();
	EXPECT_TRUE(first.Compile());
	EXPECT_EQ(prior, Script::core());
	EXPECT_TRUE(second.Compile());
	EXPECT_EQ(prior, Script::core());
	first.script()->DoBeforeCompilation();
	second.script()->DoBeforeCompilation();
	first.script()->DoAfterSaveFile();
	second.script()->DoAfterSaveFile();
	EXPECT_EQ(prior, Script::core());
	EXPECT_EQ((std::vector<std::string>{"top:first-owner.exe", "before:first-owner.exe", "after-save:first-owner.exe"}),
		first_log.events);
	EXPECT_EQ((std::vector<std::string>{"top:second-owner.exe", "before:second-owner.exe", "after-save:second-owner.exe"}),
		second_log.events);
	EXPECT_TRUE(first_log.errors.empty());
	EXPECT_TRUE(second_log.errors.empty());
}

TEST(RegionVMLuaTest, RestoresOuterBindingAfterNestedHookException)
{
	LuaLog outer_log;
	LuaLog inner_log;
	Core outer(&outer_log);
	Core inner(&inner_log);
	outer.set_output_file_name("outer-owner.exe");
	inner.set_output_file_name("inner-owner.exe");
	outer.script()->set_text(
		"print('outer-enter')\n"
		"assert(vmprotect.extractFileName(vmprotect.core():outputFileName()) == 'outer-owner.exe')\n"
		"print('outer-resumed')\n");
	inner.script()->set_text(
		"assert(vmprotect.extractFileName(vmprotect.core():outputFileName()) == 'inner-owner.exe')\n"
		"print('inner-top')\n"
		"function OnBeforeSaveFile()\n"
		"  assert(vmprotect.extractFileName(vmprotect.core():outputFileName()) == 'inner-owner.exe')\n"
		"  print('inner-before-error')\n"
		"  error('inner-hook-fixture')\n"
		"end\n"
		"function OnAfterSaveFile() print('inner-recovered') end\n");
	Core *const initial = Script::core();
	bool invoked_nested = false;
	outer_log.on_event = [&](const std::string &message) {
		if (message != "outer-enter")
			return;
		invoked_nested = true;
		EXPECT_EQ(&outer, Script::core());
		ASSERT_TRUE(inner.Compile());
		EXPECT_EQ(&outer, Script::core());
		try {
			inner.script()->DoBeforeSaveFile();
			ADD_FAILURE() << "expected inner callback exception";
		} catch (const std::runtime_error &error) {
			EXPECT_NE(std::string::npos, std::string(error.what()).find("inner-hook-fixture"));
		}
		EXPECT_EQ(&outer, Script::core());
		inner.script()->DoAfterSaveFile();
		EXPECT_EQ(&outer, Script::core());
		inner.script()->set_text("print('inner-top-error')\nerror('inner-top-fixture')\n");
		EXPECT_FALSE(inner.Compile());
		EXPECT_EQ(&outer, Script::core());
	};
	EXPECT_TRUE(outer.Compile());
	EXPECT_TRUE(invoked_nested);
	EXPECT_EQ(initial, Script::core());
	EXPECT_EQ((std::vector<std::string>{"outer-enter", "outer-resumed"}), outer_log.events);
	EXPECT_EQ((std::vector<std::string>{"inner-top", "inner-before-error", "inner-recovered", "inner-top-error"}),
		inner_log.events);
	EXPECT_TRUE(outer_log.errors.empty());
	ASSERT_EQ(1u, inner_log.errors.size());
	EXPECT_NE(std::string::npos, inner_log.errors.front().find("inner-top-fixture"));
}

TEST(RegionVMLuaTest, LegacyCompilationOrdersHooksAndPublishesBeforeFinalHook)
{
	const char *fixture = "test-binaries/seh-x64";
	PrivateOutput output;
	ASSERT_TRUE(output.Create());
	LuaLog log;
	Core core(&log);
	ASSERT_TRUE(core.Open(fixture));
	core.set_options(cpPack);
	core.set_output_file_name(output.name());
	core.script()->set_text(
		"local function observe(phase)\n"
		"  local owner = vmprotect.core()\n"
		"  local image = owner:outputFile() and 'object' or 'nil'\n"
		"  print(phase .. ':' .. image)\n"
		"end\n"
		"observe('top')\n"
		"function OnBeforeCompilation() observe('before-compilation') end\n"
		"function OnBeforeSaveFile() observe('before-save') end\n"
		"function OnBeforePackFile() observe('before-pack') end\n"
		"function OnAfterSaveFile() observe('after-save') end\n"
		"function OnAfterCompilation()\n"
		"  observe('after-compilation')\n"
		"  local output = assert(io.open(vmprotect.core():outputFileName(), 'rb'))\n"
		"  assert(output:read(2) == 'MZ')\n"
		"  output:close()\n"
		"end\n");
	ASSERT_TRUE(core.Compile());
	EXPECT_EQ((std::vector<std::string>{"top:nil", "before-compilation:object", "before-save:object",
		"before-pack:object", "after-save:object", "after-compilation:nil"}), log.events);
	EXPECT_TRUE(log.errors.empty());
}

std::string ReadFixture(const std::string &path)
{
	std::ifstream file(os::FromUTF8(path).c_str(), std::ios::binary);
	return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

TEST(RegionVMLuaTest, FinalHookSeesClosedOutputAndVerifierReadsItsStagedChange)
{
	const std::string original = ReadFixture("test-binaries/seh-x64");
	const std::string marker = "rvm-final-hook-tail";
	ASSERT_EQ("MZ", original.substr(0, 2));
	for (bool throw_in_hook : {false, true}) {
		SCOPED_TRACE(throw_in_hook);
		PrivateOutput output;
		ASSERT_TRUE(output.Create());
		{
			std::ofstream old(os::FromUTF8(output.name()).c_str(), std::ios::binary);
			old.write(original.data(), original.size());
			ASSERT_TRUE(old.good());
		}
		LuaLog log;
		Core core(&log);
		core.set_output_file_name(output.name());
		core.script()->set_text(
			"function OnAfterCompilation()\n"
			"  local owner = vmprotect.core()\n"
			"  assert(owner:outputFile() == nil, 'output object still open')\n"
			"  local path = owner:outputFileName()\n"
			"  print('final-stage:' .. path)\n"
			"  local stream = assert(io.open(path, 'ab'))\n"
			"  assert(stream:write('" + marker + "'))\n"
			"  assert(stream:close())\n" + (throw_in_hook ? "  error('final-hook-fixture')\n" : "") +
			"end\n");
		ASSERT_TRUE(core.Compile());
		std::wstring stage_path;
		bool verified = false;
		{
			regionvm::RegionVMTransaction transaction;
			std::string error;
			ASSERT_TRUE(transaction.Begin(output.name(), error)) << error;
			stage_path = os::FromUTF8(transaction.staged_path());
			const HANDLE writer = transaction.DuplicateWriter(error);
			ASSERT_NE(INVALID_HANDLE_VALUE, writer) << error;
			DWORD written = 0;
			const DWORD size = static_cast<DWORD>(original.size());
			if (!WriteFile(writer, original.data(), size, &written, nullptr) || written != size) {
				CloseHandle(writer);
				FAIL() << "failed to seed staged fixture bytes";
			}
			PEFile staged_object;
			regionvm::StagedOutputView view(core, staged_object, transaction.staged_path());
			const auto finalize = [&] {
				return regionvm::FinalizeStagedOutput(transaction, [&] {
					if (!CloseHandle(writer))
						throw std::runtime_error("unable to close fixture writer");
					view.DetachOutput();
				}, [&] {
					core.script()->DoAfterCompilation();
				}, [&](HANDLE reader, std::string &) {
					verified = true;
					EXPECT_EQ((std::vector<std::string>{"final-stage:" + transaction.staged_path()}), log.events);
					EXPECT_EQ(original, ReadFixture(output.name()));
					std::string bytes(original.size() + marker.size(), '\0');
					DWORD read = 0;
					return ReadFile(reader, &bytes[0], static_cast<DWORD>(bytes.size()), &read, nullptr) &&
						read == bytes.size() && bytes == original + marker;
				}, error);
			};
			if (throw_in_hook) {
				try {
					finalize();
					ADD_FAILURE() << "expected Lua final-hook exception";
				} catch (const std::runtime_error &exception) {
					EXPECT_NE(std::string::npos, std::string(exception.what()).find("final-hook-fixture"));
				}
			} else {
				EXPECT_TRUE(finalize()) << error;
			}
			EXPECT_EQ((std::vector<std::string>{"final-stage:" + transaction.staged_path()}), log.events);
		}
		EXPECT_EQ(!throw_in_hook, verified);
		EXPECT_EQ(INVALID_FILE_ATTRIBUTES, GetFileAttributesW(stage_path.c_str()));
		EXPECT_EQ(throw_in_hook ? original : original + marker, ReadFixture(output.name()));
	}
}

template <class Value>
void Store(std::vector<uint8_t> &bytes, size_t offset, const Value &value)
{
	std::memcpy(bytes.data() + offset, &value, sizeof(value));
}

TEST(RegionVMPeArtifactTest, RereadsDllExportLookupsBeforePublishing)
{
	using namespace regionvm;
	constexpr size_t nt_offset = 0x80;
	constexpr size_t directory_offset = nt_offset + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
		offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
	constexpr size_t export_raw = 0x600, address_raw = 0x640, names_raw = 0x660, indexes_raw = 0x680;
	const IMAGE_DATA_DIRECTORY exports{0x2000, 0x100};
	const std::vector<uint8_t> entry{0xb8, 1, 0, 0, 0, 0xc3};
	SourceImageSnapshot snapshot;
	snapshot.bytes.resize(0x800);
	IMAGE_DOS_HEADER dos{};
	dos.e_magic = IMAGE_DOS_SIGNATURE;
	dos.e_lfanew = nt_offset;
	Store(snapshot.bytes, 0, dos);
	IMAGE_NT_HEADERS64 nt{};
	nt.Signature = IMAGE_NT_SIGNATURE;
	nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
	nt.FileHeader.NumberOfSections = 2;
	nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
	nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
	nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
	nt.OptionalHeader.ImageBase = 0x180000000;
	nt.OptionalHeader.SectionAlignment = 0x1000;
	nt.OptionalHeader.FileAlignment = 0x200;
	nt.OptionalHeader.SizeOfImage = 0x3000;
	nt.OptionalHeader.SizeOfHeaders = 0x400;
	nt.OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
	nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
	nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = exports;
	nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = {0x2140, sizeof(IMAGE_IMPORT_DESCRIPTOR)};
	Store(snapshot.bytes, nt_offset, nt);
	IMAGE_SECTION_HEADER code{}, data{};
	std::memcpy(code.Name, ".text", 5);
	code.Misc.VirtualSize = code.SizeOfRawData = 0x200;
	code.VirtualAddress = 0x1000;
	code.PointerToRawData = 0x400;
	code.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
	std::memcpy(data.Name, ".data", 5);
	data.Misc.VirtualSize = data.SizeOfRawData = 0x200;
	data.VirtualAddress = 0x2000;
	data.PointerToRawData = export_raw;
	data.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
	Store(snapshot.bytes, nt_offset + sizeof(nt), code);
	Store(snapshot.bytes, nt_offset + sizeof(nt) + sizeof(code), data);
	std::copy(entry.begin(), entry.end(), snapshot.bytes.begin() + code.PointerToRawData);
	std::copy(entry.begin(), entry.end(), snapshot.bytes.begin() + code.PointerToRawData + 0x10);
	IMAGE_EXPORT_DIRECTORY directory{};
	directory.Name = 0x20b0;
	directory.Base = 20;
	directory.NumberOfFunctions = 7;
	directory.NumberOfNames = 3;
	directory.AddressOfFunctions = 0x2040;
	directory.AddressOfNames = 0x2060;
	directory.AddressOfNameOrdinals = 0x2080;
	Store(snapshot.bytes, export_raw, directory);
	const uint32_t targets[] = {0, 0x1000, 0, 0x1010, 0x20c0, 0x2100, 0};
	const uint32_t names[] = {0x2090, 0x20a0, 0x20a8};
	const uint16_t indexes[] = {1, 1, 4};
	Store(snapshot.bytes, address_raw, targets);
	Store(snapshot.bytes, names_raw, names);
	Store(snapshot.bytes, indexes_raw, indexes);
	Store(snapshot.bytes, 0x690, "Entry");
	Store(snapshot.bytes, 0x6a0, "EntryA");
	Store(snapshot.bytes, 0x6a8, "Forward");
	Store(snapshot.bytes, 0x6b0, "fixture.dll");
	Store(snapshot.bytes, 0x6c0, "KERNEL32.GetTickCount");
	Store(snapshot.bytes, 0x700, uint32_t(41));

	SourceAnalysis source;
	SourceInstruction mov, ret;
	mov.rva = 0x1000;
	mov.file_offset = 0x400;
	mov.bytes.assign(entry.begin(), entry.end() - 1);
	ret.rva = 0x1005;
	ret.file_offset = 0x405;
	ret.bytes = {0xc3};
	source.instructions.emplace(mov.rva, mov);
	source.instructions.emplace(ret.rva, ret);
	RegionOwnershipPlan ownership;
	ownership.accepted = true;
	ownership.public_entries.push_back({"leaf", mov.rva});
	ownership.instructions.emplace(mov.rva, OwnedSourceInstruction{"leaf", {mov.rva}});
	ownership.instructions.emplace(ret.rva, OwnedSourceInstruction{"leaf", {mov.rva}});
	Win64HostRoutine routine;
	routine.region_id = "leaf";
	routine.source_entry_rva = mov.rva;
	routine.code = entry;
	routine.bundle_size = static_cast<uint32_t>(entry.size());
	routine.returns.push_back({5, ret.rva, SourceEffectId(0), SourceEdgeId(0), SourceEdgeId(1)});
	routine.unwind.push_back({0, 6, {1, 0, 0, 0}});
	RegionPeArtifact artifact;
	ProjectError assembly_error;
	ASSERT_TRUE(AssembleRegionPeArtifact(snapshot, source, ownership, {routine}, artifact, assembly_error)) << assembly_error.detail;

	const auto check = [](const RegionPeArtifact &expected, const std::vector<uint8_t> &staged, const char *diagnostic) {
		PrivateOutput output;
		ASSERT_TRUE(output.Create());
		const std::wstring path = os::FromUTF8(output.name());
		{
			std::ofstream file(path.c_str(), std::ios::binary);
			file.write(reinterpret_cast<const char *>(staged.data()), staged.size());
			ASSERT_TRUE(file.good());
		}
		const HANDLE reader = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
			FILE_ATTRIBUTE_NORMAL, nullptr);
		ASSERT_NE(INVALID_HANDLE_VALUE, reader);
		std::vector<VerifiedMemberLocation> locations;
		std::vector<RegionPeBundleLocation> bundles;
		ProjectError failure;
		const bool verified = ObservePackedRegionPeArtifact(reader, expected, locations, bundles, failure, false);
		EXPECT_TRUE(CloseHandle(reader));
		EXPECT_EQ(!diagnostic, verified) << failure.detail;
		EXPECT_EQ(verified ? 1u : 0u, locations.size());
		if (diagnostic) {
			EXPECT_EQ("regionvm-final-export-abi", failure.reason);
			EXPECT_NE(std::string::npos, failure.detail.find(diagnostic)) << failure.detail;
		}
	};
	check(artifact, artifact.bytes, nullptr);

	std::vector<uint8_t> staged = artifact.bytes;
	IMAGE_EXPORT_DIRECTORY trimmed = directory;
	trimmed.Base = 21;
	trimmed.NumberOfFunctions = 5;
	trimmed.NumberOfNames = 4;
	trimmed.AddressOfFunctions += 4;
	const uint32_t additional_names[] = {0x2090, 0x20a0, 0x20a8, 0x20d8};
	const uint16_t adjusted_indexes[] = {0, 0, 3, 1};
	Store(staged, export_raw, trimmed);
	Store(staged, names_raw, additional_names);
	Store(staged, indexes_raw, adjusted_indexes);
	Store(staged, address_raw + 4 * sizeof(uint32_t), uint32_t(0x20e0));
	Store(staged, 0x6d8, "Hole");
	Store(staged, 0x6e0, "KERNEL32.GetTickCount");
	check(artifact, staged, nullptr);

	Store(staged, indexes_raw + sizeof(uint16_t), uint16_t(2));
	check(artifact, staged, "names or their ordinal mappings");
	Store(staged, indexes_raw + sizeof(uint16_t), uint16_t(0));
	Store(staged, address_raw + 2 * sizeof(uint32_t), uint32_t(0x1010));
	check(artifact, staged, "ordinals or their targets");
	Store(staged, address_raw + 2 * sizeof(uint32_t), uint32_t(0));
	Store(staged, 0x6e0, "KERNEL32.GetTickCount64");
	check(artifact, staged, "ordinals or their targets");
	Store(staged, names_raw, uint32_t(0x20a8));
	check(artifact, staged, "cannot be decoded");

	RegionPeArtifact without_exports;
	Store(snapshot.bytes, directory_offset, IMAGE_DATA_DIRECTORY{});
	ASSERT_TRUE(AssembleRegionPeArtifact(snapshot, source, ownership, {routine}, without_exports, assembly_error)) << assembly_error.detail;
	check(without_exports, without_exports.bytes, nullptr);
	check(without_exports, artifact.bytes, "ordinals or their targets");
}

} // namespace

#endif
