#include "regionvm_transaction.h"

#ifdef _WIN32

#include "objects.h"
#include "osutils.h"

#include <atomic>
#include <cstddef>
#include <cstring>

namespace regionvm {
namespace {

const DWORD share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

class FileHandle {
public:
	explicit FileHandle(HANDLE handle = INVALID_HANDLE_VALUE) : handle_(handle) {}
	~FileHandle() { Close(); }
	FileHandle(const FileHandle &) = delete;
	FileHandle &operator=(const FileHandle &) = delete;

	HANDLE get() const { return handle_; }
	explicit operator bool() const { return handle_ != INVALID_HANDLE_VALUE; }
	bool Close()
	{
		if (!*this)
			return true;
		const HANDLE handle = handle_;
		handle_ = INVALID_HANDLE_VALUE;
		return CloseHandle(handle) != FALSE;
	}
	void Reset(HANDLE handle = INVALID_HANDLE_VALUE)
	{
		Close();
		handle_ = handle;
	}

private:
	HANDLE handle_;
};

bool Fail(std::string &error, const char *reason, DWORD status = ERROR_SUCCESS)
{
	error = reason;
	if (status != ERROR_SUCCESS)
		error += " (Win32 " + std::to_string(status) + ")";
	return false;
}

bool QueryIdentity(HANDLE file, FILE_ID_INFO &identity)
{
	return GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity)) != FALSE;
}

bool SameFile(const FILE_ID_INFO &left, const FILE_ID_INFO &right)
{
	return left.VolumeSerialNumber == right.VolumeSerialNumber &&
		memcmp(&left.FileId, &right.FileId, sizeof(left.FileId)) == 0;
}

std::wstring FullPath(const std::wstring &path)
{
	const DWORD required = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
	if (!required)
		return std::wstring();
	std::wstring result(required, L'\0');
	const DWORD written = GetFullPathNameW(path.c_str(), required, &result[0], nullptr);
	if (!written || written >= required)
		return std::wstring();
	result.resize(written);
	return result;
}

std::wstring PathOf(HANDLE file)
{
	const DWORD required = GetFinalPathNameByHandleW(file, nullptr, 0, FILE_NAME_NORMALIZED);
	if (!required)
		return std::wstring();
	std::wstring path(required, L'\0');
	const DWORD written = GetFinalPathNameByHandleW(file, &path[0], required, FILE_NAME_NORMALIZED);
	if (!written || written >= required)
		return std::wstring();
	path.resize(written);
	return path;
}

std::wstring Join(const std::wstring &directory, const std::wstring &leaf)
{
	return directory.back() == L'\\' ? directory + leaf : directory + L'\\' + leaf;
}

bool ValidLeaf(const std::wstring &leaf)
{
	return !leaf.empty() && leaf.back() != L'.' && leaf.back() != L' ' &&
		leaf.find_first_of(L"<>:\"/\\|?*") == std::wstring::npos;
}

struct TargetState {
	bool exists = false;
	FILE_ID_INFO identity{};
	LARGE_INTEGER write_time{};
	LARGE_INTEGER change_time{};
	LARGE_INTEGER size{};
};

bool InspectTarget(const std::wstring &path, TargetState &target, std::string &error, std::wstring *actual_name = nullptr)
{
	FileHandle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING,
		FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (!file) {
		const DWORD status = GetLastError();
		if (status == ERROR_FILE_NOT_FOUND) {
			target = TargetState();
			return true;
		}
		return Fail(error, "transaction-target-open", status);
	}
	FILE_BASIC_INFO basic{};
	FILE_STANDARD_INFO standard{};
	if (!QueryIdentity(file.get(), target.identity) ||
		!GetFileInformationByHandleEx(file.get(), FileBasicInfo, &basic, sizeof(basic)) ||
		!GetFileInformationByHandleEx(file.get(), FileStandardInfo, &standard, sizeof(standard)))
		return Fail(error, "transaction-target-identity", GetLastError());
	if (basic.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
		return Fail(error, "transaction-target-not-regular-file");
	if (actual_name) {
		const std::wstring actual_path = PathOf(file.get());
		if (actual_path.empty())
			return Fail(error, "transaction-target-path", GetLastError());
		*actual_name = actual_path.substr(actual_path.find_last_of(L'\\') + 1);
	}
	target.exists = true;
	target.write_time = basic.LastWriteTime;
	target.change_time = basic.ChangeTime;
	target.size = standard.EndOfFile;
	return true;
}

bool SameTarget(const TargetState &original, const TargetState &current)
{
	return original.exists == current.exists && (!original.exists ||
		(SameFile(original.identity, current.identity) && original.size.QuadPart == current.size.QuadPart &&
			original.write_time.QuadPart == current.write_time.QuadPart && original.change_time.QuadPart == current.change_time.QuadPart));
}

std::wstring LockName(const std::wstring &leaf)
{
	const int length = static_cast<int>(leaf.size());
	const int required = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, leaf.data(), length,
		nullptr, 0, nullptr, nullptr, 0);
	if (!required)
		return std::wstring();
	std::wstring folded(required, L'\0');
	if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, leaf.data(), length,
		&folded[0], required, nullptr, nullptr, 0))
		return std::wstring();
	uint64_t key = 14695981039346656037ull;
	for (wchar_t character : folded) {
		key ^= static_cast<uint16_t>(character);
		key *= 1099511628211ull;
	}
	return L".~regionvm-" + std::to_wstring(key) + L".lock";
}

bool CheckPathIdentity(const std::wstring &path, DWORD flags, const FILE_ID_INFO &expected)
{
	FileHandle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING, flags, nullptr));
	FILE_ID_INFO actual{};
	return file && QueryIdentity(file.get(), actual) && SameFile(actual, expected);
}

} // namespace

struct RegionVMTransaction::State {
	FileHandle directory;
	FileHandle lock;
	FileHandle anchor;
	FileHandle writer;
	std::wstring directory_path;
	std::wstring target_leaf;
	std::wstring target_path;
	std::wstring stage_path;
	std::string stage_utf8;
	FILE_ID_INFO directory_identity{};
	FILE_ID_INFO stage_identity{};
	TargetState original;
	bool sealed = false;
	bool published = false;

	~State()
	{
		writer.Close();
		if (anchor && !published && CheckPathIdentity(stage_path, FILE_FLAG_OPEN_REPARSE_POINT, stage_identity)) {
			FileHandle removal(ReOpenFile(anchor.get(), DELETE, share_all, 0));
			FILE_DISPOSITION_INFO disposition{TRUE};
			if (removal)
				SetFileInformationByHandle(removal.get(), FileDispositionInfo, &disposition, sizeof(disposition));
		}
	}
};

RegionVMTransaction::RegionVMTransaction() = default;
RegionVMTransaction::~RegionVMTransaction() = default;

bool RegionVMTransaction::Begin(const std::string &target, std::string &error)
{
	error.clear();
	if (state_)
		return Fail(error, "transaction-already-open");
	if (target.empty() || target.find('\0') != std::string::npos || !os::ValidateUTF8(target))
		return Fail(error, "transaction-invalid-target");
	const std::wstring full = FullPath(os::FromUTF8(target));
	const size_t separator = full.find_last_of(L'\\');
	if (separator == std::wstring::npos)
		return Fail(error, "transaction-invalid-target");
	std::unique_ptr<State> next(new State);
	next->target_leaf = full.substr(separator + 1);
	if (!ValidLeaf(next->target_leaf))
		return Fail(error, "transaction-invalid-target");
	std::wstring parent = full.substr(0, separator);
	if (!parent.empty() && parent.back() == L':')
		parent += L'\\';
	next->directory.Reset(CreateFileW(parent.c_str(), FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_READ_ATTRIBUTES,
		FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (!next->directory || !QueryIdentity(next->directory.get(), next->directory_identity))
		return Fail(error, "transaction-directory-open", GetLastError());
	next->directory_path = PathOf(next->directory.get());
	if (next->directory_path.empty())
		return Fail(error, "transaction-directory-path", GetLastError());

	std::wstring actual_name;
	TargetState before_lock;
	if (!InspectTarget(Join(next->directory_path, next->target_leaf), before_lock, error, &actual_name))
		return false;
	if (before_lock.exists)
		next->target_leaf = actual_name;
	next->target_path = Join(next->directory_path, next->target_leaf);
	const std::wstring lock_name = LockName(next->target_leaf);
	if (lock_name.empty())
		return Fail(error, "transaction-lock-name", GetLastError());
	next->lock.Reset(CreateFileW(Join(next->directory_path, lock_name).c_str(), DELETE, 0, nullptr,
		CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
	if (!next->lock) {
		const DWORD status = GetLastError();
		return Fail(error, status == ERROR_FILE_EXISTS || status == ERROR_ALREADY_EXISTS ||
			status == ERROR_SHARING_VIOLATION ? "transaction-target-conflict" : "transaction-lock-open", status);
	}
	if (!InspectTarget(next->target_path, next->original, error))
		return false;
	if (!SameTarget(before_lock, next->original))
		return Fail(error, "transaction-target-changed");

	static std::atomic<uint64_t> sequence(0);
	for (unsigned int attempt = 0; attempt < 32; ++attempt) {
		const std::wstring stage_name = L".~regionvm-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
			std::to_wstring(++sequence) + L".tmp";
		next->stage_path = Join(next->directory_path, stage_name);
		next->anchor.Reset(CreateFileW(next->stage_path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr,
			CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
		if (next->anchor)
			break;
		const DWORD status = GetLastError();
		if (status != ERROR_FILE_EXISTS && status != ERROR_ALREADY_EXISTS)
			return Fail(error, "transaction-stage-create", status);
	}
	if (!next->anchor)
		return Fail(error, "transaction-stage-name-collision");
	if (!QueryIdentity(next->anchor.get(), next->stage_identity))
		return Fail(error, "transaction-stage-identity", GetLastError());
	if (next->stage_identity.VolumeSerialNumber != next->directory_identity.VolumeSerialNumber ||
		!CheckPathIdentity(next->directory_path, FILE_FLAG_BACKUP_SEMANTICS, next->directory_identity))
		return Fail(error, "transaction-directory-changed");
	next->writer.Reset(ReOpenFile(next->anchor.get(), GENERIC_READ | GENERIC_WRITE, share_all, 0));
	if (!next->writer)
		return Fail(error, "transaction-stage-writer", GetLastError());
	next->stage_utf8 = os::ToUTF8(next->stage_path);
	state_ = std::move(next);
	return true;
}

const std::string &RegionVMTransaction::staged_path() const
{
	static const std::string empty;
	return state_ ? state_->stage_utf8 : empty;
}

HANDLE RegionVMTransaction::DuplicateWriter(std::string &error)
{
	error.clear();
	if (!state_ || !state_->writer || state_->sealed) {
		Fail(error, "transaction-writer-unavailable");
		return INVALID_HANDLE_VALUE;
	}
	HANDLE copy = INVALID_HANDLE_VALUE;
	const HANDLE process = GetCurrentProcess();
	if (!DuplicateHandle(process, state_->writer.get(), process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
		Fail(error, "transaction-writer-duplicate", GetLastError());
		return INVALID_HANDLE_VALUE;
	}
	return copy;
}

bool RegionVMTransaction::Seal(std::string &error)
{
	error.clear();
	if (!state_ || !state_->writer || state_->sealed)
		return Fail(error, "transaction-writer-unavailable");
	if (!FlushFileBuffers(state_->writer.get()))
		return Fail(error, "transaction-stage-flush", GetLastError());
	if (!state_->writer.Close())
		return Fail(error, "transaction-stage-close", GetLastError());
	state_->sealed = true;
	return true;
}

bool RegionVMTransaction::Publish(const Validator &verify, std::string &error)
{
	error.clear();
	if (!state_ || !state_->sealed || state_->published || !verify)
		return Fail(error, "transaction-unready-to-publish");
	State &state = *state_;
	FileHandle file(ReOpenFile(state.anchor.get(), GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, 0));
	if (!file)
		return Fail(error, "transaction-stage-lock-for-verification", GetLastError());
	if (!CheckPathIdentity(state.directory_path, FILE_FLAG_BACKUP_SEMANTICS, state.directory_identity))
		return Fail(error, "transaction-directory-changed");
	if (!CheckPathIdentity(state.stage_path, FILE_FLAG_OPEN_REPARSE_POINT, state.stage_identity))
		return Fail(error, "transaction-stage-replaced");
	if (!FlushFileBuffers(file.get()))
		return Fail(error, "transaction-stage-flush", GetLastError());
	const HANDLE process = GetCurrentProcess();
	HANDLE read_copy = INVALID_HANDLE_VALUE;
	if (!DuplicateHandle(process, file.get(), process, &read_copy, FILE_GENERIC_READ, FALSE, 0))
		return Fail(error, "transaction-stage-verification-view", GetLastError());
	FileHandle reader(read_copy);
	if (!verify(reader.get(), error)) {
		if (error.empty())
			Fail(error, "transaction-stage-validation");
		return false;
	}
	if (!reader.Close())
		return Fail(error, "transaction-stage-verification-close", GetLastError());

	TargetState current;
	if (!InspectTarget(state.target_path, current, error))
		return false;
	if (!SameTarget(state.original, current))
		return Fail(error, "transaction-target-changed");
	if (!CheckPathIdentity(state.directory_path, FILE_FLAG_BACKUP_SEMANTICS, state.directory_identity))
		return Fail(error, "transaction-directory-changed");
	const size_t name_bytes = state.target_path.size() * sizeof(wchar_t);
	const DWORD info_bytes = static_cast<DWORD>(sizeof(FILE_RENAME_INFO) + name_bytes);
	std::unique_ptr<char[]> storage(new char[info_bytes]());
	auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.get());
#if defined(NONAMELESSUNION) && (_WIN32_WINNT >= _WIN32_WINNT_WIN10_RS1)
	rename->DUMMYUNIONNAME.ReplaceIfExists = state.original.exists ? TRUE : FALSE;
#else
	rename->ReplaceIfExists = state.original.exists ? TRUE : FALSE;
#endif
	rename->FileNameLength = static_cast<DWORD>(name_bytes);
	memcpy(rename->FileName, state.target_path.data(), name_bytes);
	if (!SetFileInformationByHandle(file.get(), FileRenameInfo, rename, info_bytes)) {
		const DWORD status = GetLastError();
		return Fail(error, status == ERROR_SHARING_VIOLATION || status == ERROR_LOCK_VIOLATION ?
			"transaction-target-occupied" : "transaction-target-replace", status);
	}
	state.published = true;
	file.Close();
	state.anchor.Close();
	state.lock.Close();
	state.directory.Close();
	return true;
}

} // namespace regionvm

#endif
