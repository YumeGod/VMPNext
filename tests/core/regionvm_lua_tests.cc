#ifdef _WIN64

#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/streams.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/core.h"
#include "../../core/pefile.h"
#include "../../core/regionvm_product.h"
#include "../../core/regionvm_transaction.h"
#include "../../core/script.h"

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

} // namespace

#endif
