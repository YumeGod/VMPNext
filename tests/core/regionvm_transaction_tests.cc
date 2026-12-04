#ifdef _WIN32

#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/regionvm_transaction.h"

#include <atomic>
#include <aclapi.h>
#include <cstring>
#include <iostream>
#include <shellapi.h>
#include <stdexcept>
#include <winternl.h>
#include "gtest/gtest.h"

namespace {

using regionvm::RegionVMTransaction;

const DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr DWORD worker_timeout_ms = 30000;
constexpr auto file_case_sensitive_information = static_cast<FILE_INFORMATION_CLASS>(71);

struct CloseWorkerHandle {
	void operator()(void *handle) const
	{
		if (handle != INVALID_HANDLE_VALUE)
			CloseHandle(handle);
	}
};

using WorkerHandle = std::unique_ptr<void, CloseWorkerHandle>;

struct FreeAclMemory {
	void operator()(void *memory) const { LocalFree(memory); }
};

using AclMemory = std::unique_ptr<void, FreeAclMemory>;

struct FileDacl {
	AclMemory descriptor;
	PACL acl = nullptr;
	SECURITY_DESCRIPTOR_CONTROL control = 0;
	std::vector<uint8_t> bytes;

	DWORD Read(const std::wstring &path)
	{
		PSECURITY_DESCRIPTOR raw = nullptr;
		const auto status = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
			nullptr, nullptr, &acl, nullptr, &raw);
		descriptor.reset(raw);
		if (status != ERROR_SUCCESS)
			return status;
		DWORD revision = 0;
		if (!GetSecurityDescriptorControl(raw, &control, &revision))
			return GetLastError();
		if (acl) {
			ACL_SIZE_INFORMATION size{};
			if (!GetAclInformation(acl, &size, sizeof(size), AclSizeInformation))
				return GetLastError();
			const auto *start = reinterpret_cast<const uint8_t *>(acl);
			bytes.assign(start, start + size.AclBytesInUse);
		}
		return ERROR_SUCCESS;
	}
};

class ScopedPathDeny {
public:
	explicit ScopedPathDeny(const std::wstring &path) : path_(path) {}
	~ScopedPathDeny() { EXPECT_EQ(ERROR_SUCCESS, Restore()); }

	DWORD Apply(DWORD access)
	{
		const auto read = prior_.Read(path_);
		if (read != ERROR_SUCCESS)
			return read;
		HANDLE token = nullptr;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
			return GetLastError();
		WorkerHandle held(token);
		DWORD length = 0;
		GetTokenInformation(token, TokenUser, nullptr, 0, &length);
		if (!length)
			return GetLastError();
		std::vector<uint8_t> user(length);
		if (!GetTokenInformation(token, TokenUser, user.data(), length, &length))
			return GetLastError();
		EXPLICIT_ACCESS_W deny{};
		deny.grfAccessPermissions = access;
		deny.grfAccessMode = DENY_ACCESS;
		deny.grfInheritance = NO_INHERITANCE;
		BuildTrusteeWithSidW(&deny.Trustee, reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid);
		PACL updated = nullptr;
		const auto add = SetEntriesInAclW(1, &deny, prior_.acl, &updated);
		AclMemory owned(updated);
		if (add != ERROR_SUCCESS)
			return add;
		const auto apply = SetNamedSecurityInfoW(&path_[0], SE_FILE_OBJECT,
			DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, updated, nullptr);
		applied_ = apply == ERROR_SUCCESS;
		return apply;
	}

	DWORD Restore()
	{
		if (!applied_)
			return ERROR_SUCCESS;
		const SECURITY_INFORMATION inheritance = (prior_.control & SE_DACL_PROTECTED) ?
			PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION;
		const auto status = SetNamedSecurityInfoW(&path_[0], SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | inheritance,
			nullptr, nullptr, prior_.acl, nullptr);
		applied_ = status != ERROR_SUCCESS;
		return status;
	}

private:
	std::wstring path_;
	FileDacl prior_;
	bool applied_ = false;
};

struct RestoreFileAttributes {
	std::wstring path;
	DWORD attributes;
	~RestoreFileAttributes() { EXPECT_TRUE(SetFileAttributesW(path.c_str(), attributes)); }
};

std::wstring WorkerOption(const std::wstring &prefix)
{
	int count = 0;
	auto arguments = CommandLineToArgvW(GetCommandLineW(), &count);
	std::wstring value;
	for (int index = 0; arguments && index < count; ++index) {
		const std::wstring item(arguments[index]);
		if (!item.compare(0, prefix.size(), prefix)) {
			value = item.substr(prefix.size());
			break;
		}
	}
	if (arguments)
		LocalFree(arguments);
	return value;
}

class TransactionWorker {
public:
	~TransactionWorker()
	{
		if (release_)
			SetEvent(release_.get());
		if (process_ && WaitForSingleObject(process_.get(), worker_timeout_ms) == WAIT_TIMEOUT) {
			TerminateProcess(process_.get(), 1);
			WaitForSingleObject(process_.get(), worker_timeout_ms);
		}
	}

	void Start(const std::wstring &target, const std::wstring &mode)
	{
		wchar_t module[MAX_PATH + 1]{};
		const DWORD size = GetModuleFileNameW(nullptr, module, MAX_PATH + 1);
		ASSERT_GT(size, 0u);
		ASSERT_LT(size, static_cast<DWORD>(MAX_PATH));
		static std::atomic<unsigned int> sequence(0);
		const std::wstring event = L"Local\\RegionVMTransaction-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
			std::to_wstring(++sequence);
		ready_.reset(CreateEventW(nullptr, TRUE, FALSE, (event + L"-ready").c_str()));
		release_.reset(CreateEventW(nullptr, TRUE, FALSE, (event + L"-release").c_str()));
		ASSERT_TRUE(ready_ && release_);
		std::wstring command = std::wstring(L"\"") + module +
			L"\" --gtest_also_run_disabled_tests --gtest_filter=RegionVMTransactionWorker.DISABLED_WriteFixture " +
			L"--transaction-test-mode=" + mode + L" \"--transaction-test-target=" + target + L"\" --transaction-test-events=" + event;
		STARTUPINFOW startup{};
		startup.cb = sizeof(startup);
		PROCESS_INFORMATION child{};
		ASSERT_TRUE(CreateProcessW(module, &command[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &child)) << GetLastError();
		CloseHandle(child.hThread);
		process_.reset(child.hProcess);
		pid_ = child.dwProcessId;
	}

	void WaitForStaging() const
	{
		ASSERT_NE(nullptr, process_.get());
		const HANDLE events[] = {ready_.get(), process_.get()};
		ASSERT_EQ(WAIT_OBJECT_0, WaitForMultipleObjects(2, events, FALSE, worker_timeout_ms)) << pid_;
	}

	void Release() const { ASSERT_TRUE(SetEvent(release_.get())); }
	DWORD pid() const { return pid_; }

	void ExpectSuccess() const
	{
		ASSERT_NE(nullptr, process_.get());
		ASSERT_EQ(WAIT_OBJECT_0, WaitForSingleObject(process_.get(), worker_timeout_ms)) << pid_;
		DWORD result = 0;
		ASSERT_TRUE(GetExitCodeProcess(process_.get(), &result));
		EXPECT_EQ(0u, result) << pid_;
	}

private:
	WorkerHandle ready_;
	WorkerHandle release_;
	WorkerHandle process_;
	DWORD pid_ = 0;
};

class RegionVMTransactionTest : public testing::Test {
protected:
	void SetUp() override
	{
		wchar_t parent[MAX_PATH + 1]{};
		const DWORD length = GetTempPathW(MAX_PATH + 1, parent);
		ASSERT_GT(length, 0u);
		ASSERT_LT(length, static_cast<DWORD>(MAX_PATH));
		static std::atomic<unsigned int> sequence(0);
		directory_ = std::wstring(parent) + L"vmp-regionvm-transaction-" +
			std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(++sequence);
		ASSERT_TRUE(CreateDirectoryW(directory_.c_str(), nullptr));
		created_ = true;
	}

	void TearDown() override
	{
		if (!created_)
			return;
		WIN32_FIND_DATAW entry{};
		const HANDLE files = FindFirstFileW(Path(L"*").c_str(), &entry);
		if (files != INVALID_HANDLE_VALUE) {
			do {
				if (!(entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
					EXPECT_TRUE(DeleteFileW(Path(entry.cFileName).c_str()));
			} while (FindNextFileW(files, &entry));
			FindClose(files);
		}
		EXPECT_TRUE(RemoveDirectoryW(directory_.c_str()));
	}

	std::wstring Path(const wchar_t *name = L"result.txt") const { return directory_ + L'\\' + name; }
	std::string Target(const wchar_t *name = L"result.txt") const { return os::ToUTF8(Path(name)); }
	const std::wstring &Directory() const { return directory_; }

	void Create(const std::wstring &path, const char *bytes)
	{
		HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
		ASSERT_NE(INVALID_HANDLE_VALUE, file);
		Write(file, bytes);
		EXPECT_TRUE(CloseHandle(file));
	}

	void Write(HANDLE file, const char *bytes)
	{
		const DWORD length = static_cast<DWORD>(strlen(bytes));
		DWORD count = 0;
		ASSERT_TRUE(WriteFile(file, bytes, length, &count, nullptr));
		ASSERT_EQ(length, count);
		EXPECT_TRUE(FlushFileBuffers(file));
	}

	void Stage(RegionVMTransaction &transaction, const char *bytes)
	{
		std::string error;
		const HANDLE writer = transaction.DuplicateWriter(error);
		ASSERT_NE(INVALID_HANDLE_VALUE, writer) << error;
		Write(writer, bytes);
		ASSERT_TRUE(CloseHandle(writer));
		ASSERT_TRUE(transaction.Seal(error)) << error;
	}

	static std::string Read(HANDLE handle)
	{
		char bytes[64]{};
		DWORD count = 0;
		EXPECT_TRUE(ReadFile(handle, bytes, sizeof(bytes), &count, nullptr));
		return std::string(bytes, count);
	}

	std::string ReadTarget(const wchar_t *name = L"result.txt") const
	{
		const HANDLE file = CreateFileW(Path(name).c_str(), GENERIC_READ, share_all, nullptr, OPEN_EXISTING, 0, nullptr);
		EXPECT_NE(INVALID_HANDLE_VALUE, file);
		if (file == INVALID_HANDLE_VALUE)
			return std::string();
		const std::string bytes = Read(file);
		EXPECT_TRUE(CloseHandle(file));
		return bytes;
	}

	static bool Exists(const std::wstring &path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

	void ExpectNoTransactionFiles() const
	{
		WIN32_FIND_DATAW entry{};
		const HANDLE files = FindFirstFileW(Path(L".~regionvm-*").c_str(), &entry);
		if (files != INVALID_HANDLE_VALUE)
			FindClose(files);
		EXPECT_EQ(INVALID_HANDLE_VALUE, files);
	}

private:
	std::wstring directory_;
	bool created_ = false;
};

TEST(RegionVMTransactionWorker, DISABLED_WriteFixture)
{
	const auto mode = WorkerOption(L"--transaction-test-mode=");
	ASSERT_FALSE(mode.empty());
	const auto path = WorkerOption(L"--transaction-test-target=");
	const auto events = WorkerOption(L"--transaction-test-events=");
	ASSERT_FALSE(path.empty());
	ASSERT_FALSE(events.empty());
	RegionVMTransaction transaction;
	std::string error;
	if (mode == L"conflict") {
		EXPECT_FALSE(transaction.Begin(os::ToUTF8(path), error));
		EXPECT_EQ(0u, error.find("transaction-target-conflict")) << error;
		EXPECT_TRUE(transaction.staged_path().empty());
		return;
	}
	ASSERT_TRUE(mode == L"hold" || mode == L"hold-other" || mode == L"retry" || mode == L"cancel");
	ASSERT_TRUE(transaction.Begin(os::ToUTF8(path), error)) << error;
	const std::string payload = mode == L"retry" ? "retry bytes" : mode == L"hold-other" ? "other bytes" : "child bytes";
	{
		const HANDLE duplicate = transaction.DuplicateWriter(error);
		ASSERT_NE(INVALID_HANDLE_VALUE, duplicate) << error;
		WorkerHandle writer(duplicate);
		DWORD written = 0;
		ASSERT_TRUE(WriteFile(writer.get(), payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr));
		ASSERT_EQ(payload.size(), written);
	}
	ASSERT_TRUE(transaction.Seal(error)) << error;
	if (mode != L"retry") {
		WorkerHandle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, (events + L"-ready").c_str()));
		WorkerHandle release(OpenEventW(SYNCHRONIZE, FALSE, (events + L"-release").c_str()));
		ASSERT_TRUE(ready && release);
		ASSERT_TRUE(SetEvent(ready.get()));
		ASSERT_EQ(WAIT_OBJECT_0, WaitForSingleObject(release.get(), worker_timeout_ms));
		if (mode == L"cancel")
			return;
	}
	EXPECT_TRUE(transaction.Publish([&](HANDLE reader, std::string &) {
		char bytes[64]{};
		DWORD count = 0;
		return ReadFile(reader, bytes, sizeof(bytes), &count, nullptr) && std::string(bytes, count) == payload;
	}, error)) << error;
}

TEST_F(RegionVMTransactionTest, PublishesExactVerifiedFileForNewTarget)
{
	RegionVMTransaction transaction;
	std::string error;
	ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
	const std::wstring stage = os::FromUTF8(transaction.staged_path());
	EXPECT_TRUE(Exists(stage));
	EXPECT_FALSE(Exists(Path()));
	Stage(transaction, "draft");
	EXPECT_FALSE(Exists(Path()));
	FILE_ID_INFO verified{};
	ASSERT_TRUE(transaction.Publish([&](HANDLE reader, std::string &) {
		EXPECT_FALSE(Exists(Path()));
		EXPECT_EQ("draft", Read(reader));
		EXPECT_TRUE(GetFileInformationByHandleEx(reader, FileIdInfo, &verified, sizeof(verified)));
		DWORD count = 0;
		EXPECT_FALSE(WriteFile(reader, "x", 1, &count, nullptr));
		HANDLE external = CreateFileW(stage.c_str(), GENERIC_WRITE, share_all, nullptr, OPEN_EXISTING, 0, nullptr);
		EXPECT_EQ(INVALID_HANDLE_VALUE, external);
		if (external != INVALID_HANDLE_VALUE)
			CloseHandle(external);
		return true;
	}, error)) << error;
	EXPECT_FALSE(Exists(stage));
	EXPECT_EQ("draft", ReadTarget());
	const HANDLE published = CreateFileW(Path().c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING, 0, nullptr);
	ASSERT_NE(INVALID_HANDLE_VALUE, published);
	FILE_ID_INFO actual{};
	EXPECT_TRUE(GetFileInformationByHandleEx(published, FileIdInfo, &actual, sizeof(actual)));
	EXPECT_TRUE(CloseHandle(published));
	EXPECT_EQ(verified.VolumeSerialNumber, actual.VolumeSerialNumber);
	EXPECT_EQ(0, memcmp(&verified.FileId, &actual.FileId, sizeof(actual.FileId)));
}

TEST_F(RegionVMTransactionTest, RollbackPreservesOldBytesAndExistingTargetCanBeReplaced)
{
	Create(Path(), "old");
	std::wstring rejected_stage;
	std::string error;
	{
		RegionVMTransaction rejected;
		ASSERT_TRUE(rejected.Begin(Target(), error)) << error;
		rejected_stage = os::FromUTF8(rejected.staged_path());
		Stage(rejected, "bad");
		EXPECT_FALSE(rejected.Publish([&](HANDLE reader, std::string &message) {
			EXPECT_EQ("bad", Read(reader));
			EXPECT_EQ("old", ReadTarget());
			message = "fixture-rejected";
			return false;
		}, error));
		EXPECT_EQ("fixture-rejected", error);
	}
	EXPECT_FALSE(Exists(rejected_stage));
	EXPECT_EQ("old", ReadTarget());
	RegionVMTransaction accepted;
	ASSERT_TRUE(accepted.Begin(Target(), error)) << error;
	Stage(accepted, "new");
	ASSERT_TRUE(accepted.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "new"; }, error)) << error;
	EXPECT_EQ("new", ReadTarget());
}

TEST_F(RegionVMTransactionTest, FailsReplacementWithOccupiedTargetAndPreservesBytes)
{
	Create(Path(), "old");
	std::string error;
	std::wstring stage;
	{
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		stage = os::FromUTF8(transaction.staged_path());
		Stage(transaction, "new");
		const HANDLE occupied = CreateFileW(Path().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
		ASSERT_NE(INVALID_HANDLE_VALUE, occupied);
		EXPECT_FALSE(transaction.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "new"; }, error));
		EXPECT_EQ("old", Read(occupied));
		EXPECT_TRUE(CloseHandle(occupied));
	}
	EXPECT_FALSE(Exists(stage));
	EXPECT_EQ("old", ReadTarget());
}

TEST_F(RegionVMTransactionTest, LocksCanonicalTargetAndPreservesLateArrivals)
{
	RegionVMTransaction first;
	std::string error;
	ASSERT_TRUE(first.Begin(Target(), error)) << error;
	RegionVMTransaction conflict;
	EXPECT_FALSE(conflict.Begin(Target(L".\\RESULT.TXT"), error));
	EXPECT_NE(std::string::npos, error.find("transaction-target-conflict")) << error;
	RegionVMTransaction independent;
	ASSERT_TRUE(independent.Begin(Target(L"separate.txt"), error)) << error;
	Stage(first, "draft");
	Create(Path(), "late");
	EXPECT_FALSE(first.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "draft"; }, error));
	EXPECT_EQ("transaction-target-changed", error);
	EXPECT_EQ("late", ReadTarget());
}

TEST_F(RegionVMTransactionTest, KeepsAnExplicitOutputMatchingTheNextStagingNameAbsentUntilPublish)
{
	std::wstring first_stage;
	std::string error;
	{
		RegionVMTransaction seed;
		ASSERT_TRUE(seed.Begin(Target(), error)) << error;
		first_stage = os::FromUTF8(seed.staged_path());
	}
	const auto first_leaf = first_stage.substr(first_stage.find_last_of(L'\\') + 1);
	const size_t number = first_leaf.find_last_of(L'-') + 1;
	const auto id = std::stoull(first_leaf.substr(number));
	const std::wstring target = first_leaf.substr(0, number) + std::to_wstring(id + 1) + L".tmp";
	ASSERT_FALSE(Exists(Path(target.c_str())));
	std::wstring rejected_stage;
	{
		RegionVMTransaction rejected;
		ASSERT_TRUE(rejected.Begin(Target(target.c_str()), error)) << error;
		rejected_stage = os::FromUTF8(rejected.staged_path());
		EXPECT_FALSE(Exists(Path(target.c_str())));
		Stage(rejected, "rejected bytes");
		EXPECT_FALSE(rejected.Publish([&](HANDLE reader, std::string &) {
			EXPECT_EQ("rejected bytes", Read(reader));
			EXPECT_FALSE(Exists(Path(target.c_str())));
			return false;
		}, error));
		EXPECT_EQ("transaction-stage-validation", error);
	}
	EXPECT_FALSE(Exists(rejected_stage));
	EXPECT_FALSE(Exists(Path(target.c_str())));
	ExpectNoTransactionFiles();
	RegionVMTransaction retry;
	ASSERT_TRUE(retry.Begin(Target(target.c_str()), error)) << error;
	const auto accepted_stage = os::FromUTF8(retry.staged_path());
	Stage(retry, "accepted bytes");
	ASSERT_TRUE(retry.Publish([&](HANDLE reader, std::string &) {
		EXPECT_FALSE(Exists(Path(target.c_str())));
		return Read(reader) == "accepted bytes";
	}, error)) << error;
	EXPECT_EQ("accepted bytes", ReadTarget(target.c_str()));
	EXPECT_FALSE(Exists(accepted_stage));
}

TEST_F(RegionVMTransactionTest, KeepsExplicitOutputAbsentWhenTheOldAuxiliaryNameGeneratedItsShortAlias)
{
	const auto check = [&](const wchar_t *long_leaf, const wchar_t *fallback_alias) {
		const auto long_path = Path(long_leaf);
		Create(long_path, "8.3 alias probe");
		WIN32_FIND_DATAW info{};
		const HANDLE found = FindFirstFileW(long_path.c_str(), &info);
		ASSERT_NE(INVALID_HANDLE_VALUE, found);
		ASSERT_TRUE(FindClose(found));
		ASSERT_TRUE(DeleteFileW(long_path.c_str()));
		const auto leaf = info.cAlternateFileName[0] ? info.cAlternateFileName : fallback_alias;
		const auto target = Path(leaf);
		ASSERT_FALSE(Exists(target));
		std::string error;
		{
			RegionVMTransaction transaction;
			ASSERT_TRUE(transaction.Begin(Target(leaf), error)) << error;
			EXPECT_FALSE(Exists(target));
			Stage(transaction, "candidate bytes");
			EXPECT_FALSE(transaction.Publish([&](HANDLE reader, std::string &) {
				EXPECT_FALSE(Exists(target));
				EXPECT_EQ("candidate bytes", Read(reader));
				return false;
			}, error));
			EXPECT_EQ("transaction-stage-validation", error);
		}
		EXPECT_FALSE(Exists(target));
		ExpectNoTransactionFiles();
		std::wcout << L"Checked absent output " << leaf << L" while auxiliary files were live"
			<< (info.cAlternateFileName[0] ? L" (observed Windows short name)" : L" (short names disabled)") << L'\n';
	};
	check(L".~regionvm-probe.tmp", L"~REGIO~1.TMP");
	check(L".~regionvm-probe.lock", L"~REGIO~1.LOC");
}

TEST_F(RegionVMTransactionTest, RejectsReplacementOfTheStagedPath)
{
	std::string error;
	std::wstring stage;
	{
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		stage = os::FromUTF8(transaction.staged_path());
		Stage(transaction, "verified intent");
		ASSERT_TRUE(MoveFileW(stage.c_str(), Path(L"moved.tmp").c_str()));
		Create(stage, "different file");
		EXPECT_FALSE(transaction.Publish([](HANDLE, std::string &) {
			ADD_FAILURE() << "must not inspect the substituted file";
			return true;
		}, error));
		EXPECT_EQ("transaction-stage-replaced", error);
	}
	EXPECT_TRUE(Exists(stage));
	EXPECT_FALSE(Exists(Path()));
}

TEST_F(RegionVMTransactionTest, RefusesVerificationWhileDuplicateWriterIsOpen)
{
	RegionVMTransaction transaction;
	std::string error;
	ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
	const HANDLE writer = transaction.DuplicateWriter(error);
	ASSERT_NE(INVALID_HANDLE_VALUE, writer) << error;
	Write(writer, "draft");
	EXPECT_TRUE(transaction.Seal(error)) << error;
	EXPECT_FALSE(transaction.Publish([](HANDLE, std::string &) { return true; }, error));
	EXPECT_NE(std::string::npos, error.find("transaction-stage-lock-for-verification")) << error;
	EXPECT_FALSE(Exists(Path()));
	EXPECT_TRUE(CloseHandle(writer));
	ASSERT_TRUE(transaction.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "draft"; }, error)) << error;
	EXPECT_EQ("draft", ReadTarget());
}

TEST_F(RegionVMTransactionTest, VerificationFailureLeavesNewTargetAbsentAndRequiresRevalidation)
{
	RegionVMTransaction transaction;
	std::string error;
	ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
	Stage(transaction, "draft bytes");
	unsigned verifications = 0;
	const auto verify = [&](HANDLE reader, std::string &message) {
		EXPECT_FALSE(Exists(Path()));
		EXPECT_EQ("draft bytes", Read(reader));
		if (++verifications == 1) {
			message = "fixture-validation-failed";
			return false;
		}
		return true;
	};
	EXPECT_FALSE(transaction.Publish(verify, error));
	EXPECT_EQ("fixture-validation-failed", error);
	EXPECT_FALSE(Exists(Path()));
	ASSERT_TRUE(transaction.Publish(verify, error)) << error;
	EXPECT_EQ(2u, verifications);
	EXPECT_EQ("draft bytes", ReadTarget());
	ExpectNoTransactionFiles();
}

TEST_F(RegionVMTransactionTest, TwoProcessesSerializeAliasedTargetsWithAndWithoutOldBytes)
{
	for (const bool existing : {false, true}) {
		const wchar_t *name = existing ? L"replace.txt" : L"publish.txt";
		const auto target = Path(name);
		const auto alias = Path(existing ? L".\\REPLACE.TXT" : L".\\PUBLISH.TXT");
		if (existing)
			Create(target, "old bytes");
		TransactionWorker first;
		first.Start(target, L"hold");
		first.WaitForStaging();
		TransactionWorker conflict;
		conflict.Start(alias, L"conflict");
		conflict.ExpectSuccess();
		ASSERT_NE(first.pid(), conflict.pid());
		if (existing)
			EXPECT_EQ("old bytes", ReadTarget(name));
		else
			EXPECT_FALSE(Exists(target));
		first.Release();
		first.ExpectSuccess();
		EXPECT_EQ("child bytes", ReadTarget(name));
		ExpectNoTransactionFiles();
		TransactionWorker retry;
		retry.Start(alias, L"retry");
		retry.ExpectSuccess();
		EXPECT_EQ("retry bytes", ReadTarget(name));
		ExpectNoTransactionFiles();
		std::cout << "Transaction alias staging and retry, existing=" << existing << " staged PID=" << first.pid()
			<< " conflict PID=" << conflict.pid() << " retry PID=" << retry.pid() << '\n';
	}
}

TEST_F(RegionVMTransactionTest, TwoProcessesStageAndPublishDifferentPathsIndependently)
{
	Create(Path(L"first.txt"), "first old bytes");
	TransactionWorker first;
	TransactionWorker second;
	first.Start(Path(L"first.txt"), L"hold");
	second.Start(Path(L"second.txt"), L"hold-other");
	first.WaitForStaging();
	second.WaitForStaging();
	ASSERT_NE(first.pid(), second.pid());
	EXPECT_EQ("first old bytes", ReadTarget(L"first.txt"));
	EXPECT_FALSE(Exists(Path(L"second.txt")));
	second.Release();
	second.ExpectSuccess();
	EXPECT_EQ("other bytes", ReadTarget(L"second.txt"));
	EXPECT_EQ("first old bytes", ReadTarget(L"first.txt"));
	first.Release();
	first.ExpectSuccess();
	EXPECT_EQ("child bytes", ReadTarget(L"first.txt"));
	EXPECT_EQ("other bytes", ReadTarget(L"second.txt"));
	ExpectNoTransactionFiles();
	std::cout << "Independent staged PIDs " << first.pid() << " and " << second.pid() << '\n';
}

TEST_F(RegionVMTransactionTest, TwoProcessesPublishDistinctTargetCasingsInCaseSensitiveDirectory)
{
	using SetInformation = NTSTATUS (NTAPI *)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS);
	const auto set_information = reinterpret_cast<SetInformation>(
		GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile"));
	ASSERT_TRUE(set_information);
	{
		WorkerHandle directory(CreateFileW(Directory().c_str(),
			FILE_WRITE_ATTRIBUTES | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD,
			share_all, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
		ASSERT_NE(INVALID_HANDLE_VALUE, directory.get());
		IO_STATUS_BLOCK io_status{};
		ULONG flags = FILE_CS_FLAG_CASE_SENSITIVE_DIR;
		const NTSTATUS status = set_information(directory.get(), &io_status, &flags, sizeof(flags), file_case_sensitive_information);
		ASSERT_GE(status, 0L) << std::hex << status;
	}
	Create(Path(L"result.txt"), "lowercase original");
	ASSERT_FALSE(Exists(Path(L"RESULT.TXT")));
	TransactionWorker lower;
	TransactionWorker upper;
	lower.Start(Path(L"result.txt"), L"hold");
	lower.WaitForStaging();
	upper.Start(Path(L"RESULT.TXT"), L"hold-other");
	upper.WaitForStaging();
	upper.Release();
	upper.ExpectSuccess();
	EXPECT_EQ("lowercase original", ReadTarget(L"result.txt"));
	EXPECT_EQ("other bytes", ReadTarget(L"RESULT.TXT"));
	lower.Release();
	lower.ExpectSuccess();
	EXPECT_EQ("child bytes", ReadTarget(L"result.txt"));
	EXPECT_EQ("other bytes", ReadTarget(L"RESULT.TXT"));
	ExpectNoTransactionFiles();
}

TEST_F(RegionVMTransactionTest, CancelsSealedChildWithoutPublicationAndReleasesItsTarget)
{
	for (const bool existing : {false, true}) {
		const wchar_t *name = existing ? L"kept.txt" : L"absent.txt";
		const auto target = Path(name);
		if (existing)
			Create(target, "unchanged");
		TransactionWorker worker;
		worker.Start(target, L"cancel");
		worker.WaitForStaging();
		worker.Release();
		worker.ExpectSuccess();
		if (existing)
			EXPECT_EQ("unchanged", ReadTarget(name));
		else
			EXPECT_FALSE(Exists(target));
		ExpectNoTransactionFiles();
		TransactionWorker retry;
		retry.Start(target, L"retry");
		retry.ExpectSuccess();
		EXPECT_EQ("retry bytes", ReadTarget(name));
		ExpectNoTransactionFiles();
	}
}

TEST_F(RegionVMTransactionTest, CancellationAtFinalReplacePreservesBothTargetStatesAndAllowsRetry)
{
	for (const bool existing : {false, true}) {
		const wchar_t *name = existing ? L"kept.txt" : L"absent.txt";
		if (existing)
			Create(Path(name), "old bytes");
		std::string error;
		std::wstring cancelled_stage;
		const auto check_original = [&]() {
			if (existing)
				EXPECT_EQ("old bytes", ReadTarget(name));
			else
				EXPECT_FALSE(Exists(Path(name)));
		};
		{
			RegionVMTransaction transaction;
			ASSERT_TRUE(transaction.Begin(Target(name), error)) << error;
			cancelled_stage = os::FromUTF8(transaction.staged_path());
			Stage(transaction, "cancelled bytes");
			bool verified = false;
			const auto verify = [&](HANDLE reader, std::string &) {
				verified = Read(reader) == "cancelled bytes";
				return verified;
			};
			const auto cancel = [&]() {
				EXPECT_TRUE(verified);
				check_original();
				RegionVMTransaction conflict;
				std::string conflict_error;
				EXPECT_FALSE(conflict.Begin(Target(name), conflict_error));
				EXPECT_EQ(0u, conflict_error.find("transaction-target-conflict")) << conflict_error;
				throw canceled_error("fixture cancellation");
			};
			EXPECT_THROW(transaction.Publish(verify, error, cancel), canceled_error);
		}
		check_original();
		EXPECT_FALSE(Exists(cancelled_stage));
		ExpectNoTransactionFiles();
		RegionVMTransaction retry;
		ASSERT_TRUE(retry.Begin(Target(name), error)) << error;
		Stage(retry, "retry bytes");
		ASSERT_TRUE(retry.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "retry bytes"; }, error)) << error;
		EXPECT_EQ("retry bytes", ReadTarget(name));
		ExpectNoTransactionFiles();
	}
}

TEST_F(RegionVMTransactionTest, RejectsSameSizeTargetEditWithPreservedWriteTime)
{
	Create(Path(), "old");
	const auto target = Path();
	FILETIME original{};
	FILE_BASIC_INFO original_basic{};
	{
		WorkerHandle file(CreateFileW(target.c_str(), GENERIC_READ, share_all, nullptr, OPEN_EXISTING, 0, nullptr));
		ASSERT_NE(INVALID_HANDLE_VALUE, file.get());
		ASSERT_TRUE(GetFileTime(file.get(), nullptr, nullptr, &original));
		ASSERT_TRUE(GetFileInformationByHandleEx(file.get(), FileBasicInfo, &original_basic, sizeof(original_basic)));
	}
	std::string error;
	{
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		Stage(transaction, "new");
		{
			WorkerHandle file(CreateFileW(target.c_str(), GENERIC_WRITE, share_all, nullptr, OPEN_EXISTING, 0, nullptr));
			ASSERT_NE(INVALID_HANDLE_VALUE, file.get());
			Write(file.get(), "edt");
			ASSERT_TRUE(SetFileTime(file.get(), nullptr, nullptr, &original));
		}
		{
			WorkerHandle file(CreateFileW(target.c_str(), GENERIC_READ, share_all, nullptr, OPEN_EXISTING, 0, nullptr));
			ASSERT_NE(INVALID_HANDLE_VALUE, file.get());
			FILETIME after_edit{};
			FILE_BASIC_INFO edited_basic{};
			ASSERT_TRUE(GetFileTime(file.get(), nullptr, nullptr, &after_edit));
			ASSERT_EQ(0, CompareFileTime(&original, &after_edit));
			ASSERT_TRUE(GetFileInformationByHandleEx(file.get(), FileBasicInfo, &edited_basic, sizeof(edited_basic)));
			EXPECT_NE(original_basic.ChangeTime.QuadPart, edited_basic.ChangeTime.QuadPart);
		}
		EXPECT_EQ("edt", ReadTarget());
		EXPECT_FALSE(transaction.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "new"; }, error));
		EXPECT_EQ("transaction-target-changed", error);
		EXPECT_EQ("edt", ReadTarget());
	}
	ExpectNoTransactionFiles();
	RegionVMTransaction retry;
	ASSERT_TRUE(retry.Begin(Target(), error)) << error;
	Stage(retry, "new");
	ASSERT_TRUE(retry.Publish([&](HANDLE reader, std::string &) {
		return Read(reader) == "new" && ReadTarget() == "edt";
	}, error)) << error;
	EXPECT_EQ("new", ReadTarget());
	ExpectNoTransactionFiles();
}

TEST_F(RegionVMTransactionTest, PreservesInputSnapshotWhenOutputUsesTheSamePath)
{
	Create(Path(), "original input bytes");
	WorkerHandle input(CreateFileW(Path().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr));
	ASSERT_NE(INVALID_HANDLE_VALUE, input.get());
	const std::string snapshot = Read(input.get());
	ASSERT_EQ("original input bytes", snapshot);
	const std::string staged = "verified result from " + snapshot;
	RegionVMTransaction transaction;
	std::string error;
	ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
	Stage(transaction, staged.c_str());
	EXPECT_EQ(snapshot, ReadTarget());
	unsigned verifications = 0;
	const auto verify = [&](HANDLE reader, std::string &) {
		++verifications;
		return Read(reader) == staged && ReadTarget() == snapshot;
	};
	EXPECT_FALSE(transaction.Publish(verify, error));
	EXPECT_EQ(1u, verifications);
	EXPECT_EQ(snapshot, ReadTarget());
	std::cout << "Same input and output path, publication with the input open returned " << error << '\n';
	input.reset();
	ASSERT_TRUE(transaction.Publish(verify, error)) << error;
	EXPECT_EQ(2u, verifications);
	EXPECT_EQ(staged, ReadTarget());
	EXPECT_EQ("original input bytes", snapshot);
	ExpectNoTransactionFiles();
}

TEST_F(RegionVMTransactionTest, PreservesExistingFileDaclAndAttributesThroughValidationAndRenameFailures)
{
	const auto path = Path();
	Create(path, "original content");
	ScopedPathDeny permission(path);
	ASSERT_EQ(ERROR_SUCCESS, permission.Apply(FILE_APPEND_DATA));
	const DWORD original_attributes = GetFileAttributesW(path.c_str());
	ASSERT_NE(INVALID_FILE_ATTRIBUTES, original_attributes);
	RestoreFileAttributes attributes{path, original_attributes};
	ASSERT_TRUE(SetFileAttributesW(path.c_str(), original_attributes | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_READONLY));
	const DWORD before_attributes = GetFileAttributesW(path.c_str());
	FileDacl before_dacl;
	ASSERT_EQ(ERROR_SUCCESS, before_dacl.Read(path));
	ASSERT_NE(0u, before_dacl.control & SE_DACL_PROTECTED);
	ASSERT_FALSE(before_dacl.bytes.empty());
	const auto check_original = [&]() {
		FileDacl after_dacl;
		ASSERT_EQ(ERROR_SUCCESS, after_dacl.Read(path));
		EXPECT_EQ(before_dacl.control, after_dacl.control);
		EXPECT_EQ(before_dacl.bytes, after_dacl.bytes);
		EXPECT_EQ(before_attributes, GetFileAttributesW(path.c_str()));
		EXPECT_EQ("original content", ReadTarget());
		ExpectNoTransactionFiles();
	};
	std::string error;
	{
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		Stage(transaction, "candidate bytes");
		EXPECT_FALSE(transaction.Publish([](HANDLE, std::string &) { return false; }, error));
		EXPECT_EQ("transaction-stage-validation", error);
	}
	check_original();
	try {
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		Stage(transaction, "candidate bytes");
		transaction.Publish([](HANDLE, std::string &) -> bool { throw std::runtime_error("fixture validation exception"); }, error);
		ADD_FAILURE() << "The validation exception must leave the transaction.";
	} catch (const std::runtime_error &failure) {
		EXPECT_STREQ("fixture validation exception", failure.what());
	}
	check_original();
	{
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(Target(), error)) << error;
		Stage(transaction, "candidate bytes");
		EXPECT_FALSE(transaction.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "candidate bytes"; }, error));
		EXPECT_EQ(0u, error.find("transaction-target-replace")) << error;
		std::cout << "Read-only existing target reached final rename and returned " << error << '\n';
	}
	check_original();
}

TEST_F(RegionVMTransactionTest, ReadOnlyDirectoryDeniesStagingAndBothTargetsCanRetry)
{
	Create(Path(L"existing.txt"), "old file");
	ScopedPathDeny permission(Directory());
	ASSERT_EQ(ERROR_SUCCESS, permission.Apply(FILE_ADD_FILE));
	for (const auto name : {L"existing.txt", L"missing.txt"}) {
		RegionVMTransaction transaction;
		std::string error;
		EXPECT_FALSE(transaction.Begin(Target(name), error));
		EXPECT_EQ("transaction-directory-open (Win32 5)", error);
		EXPECT_TRUE(transaction.staged_path().empty());
	}
	EXPECT_EQ("old file", ReadTarget(L"existing.txt"));
	EXPECT_FALSE(Exists(Path(L"missing.txt")));
	ExpectNoTransactionFiles();
	ASSERT_EQ(ERROR_SUCCESS, permission.Restore());
	for (const auto name : {L"existing.txt", L"missing.txt"}) {
		RegionVMTransaction retry;
		std::string error;
		ASSERT_TRUE(retry.Begin(Target(name), error)) << error;
		Stage(retry, "published");
		ASSERT_TRUE(retry.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "published"; }, error)) << error;
		EXPECT_EQ("published", ReadTarget(name));
	}
	ExpectNoTransactionFiles();
}

} // namespace

#endif
