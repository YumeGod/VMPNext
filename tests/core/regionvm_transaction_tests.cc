#ifdef _WIN32

#include "../../core/objects.h"
#include "../../core/osutils.h"
#include "../../core/regionvm_transaction.h"

#include <atomic>
#include <cstring>
#include "gtest/gtest.h"

namespace {

using regionvm::RegionVMTransaction;

const DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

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

	std::wstring Path(const wchar_t *name = L"result.exe") const { return directory_ + L'\\' + name; }
	std::string Target(const wchar_t *name = L"result.exe") const { return os::ToUTF8(Path(name)); }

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

	std::string ReadTarget() const
	{
		const HANDLE file = CreateFileW(Path().c_str(), GENERIC_READ, share_all, nullptr, OPEN_EXISTING, 0, nullptr);
		EXPECT_NE(INVALID_HANDLE_VALUE, file);
		if (file == INVALID_HANDLE_VALUE)
			return std::string();
		const std::string bytes = Read(file);
		EXPECT_TRUE(CloseHandle(file));
		return bytes;
	}

	static bool Exists(const std::wstring &path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }

private:
	std::wstring directory_;
	bool created_ = false;
};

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
	EXPECT_FALSE(conflict.Begin(Target(L".\\RESULT.EXE"), error));
	EXPECT_NE(std::string::npos, error.find("transaction-target-conflict")) << error;
	RegionVMTransaction independent;
	ASSERT_TRUE(independent.Begin(Target(L"separate.exe"), error)) << error;
	Stage(first, "draft");
	Create(Path(), "late");
	EXPECT_FALSE(first.Publish([&](HANDLE reader, std::string &) { return Read(reader) == "draft"; }, error));
	EXPECT_EQ("transaction-target-changed", error);
	EXPECT_EQ("late", ReadTarget());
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

} // namespace

#endif
