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

bool Fail(TransactionFailure &failure, std::string &error, const char *reason, const char *operation,
	DWORD status = ERROR_SUCCESS)
{
	failure = {operation, status};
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

std::wstring FullPath(const std::wstring &path, DWORD &status)
{
	const DWORD required = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
	if (!required) {
		status = GetLastError();
		return std::wstring();
	}
	std::wstring result(required, L'\0');
	const DWORD written = GetFullPathNameW(path.c_str(), required, &result[0], nullptr);
	if (!written)
		status = GetLastError();
	if (!written || written >= required)
		return std::wstring();
	result.resize(written);
	return result;
}

std::wstring PathOf(HANDLE file, DWORD &status)
{
	const DWORD required = GetFinalPathNameByHandleW(file, nullptr, 0, FILE_NAME_NORMALIZED);
	if (!required) {
		status = GetLastError();
		return std::wstring();
	}
	std::wstring path(required, L'\0');
	const DWORD written = GetFinalPathNameByHandleW(file, &path[0], required, FILE_NAME_NORMALIZED);
	if (!written)
		status = GetLastError();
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

bool HasExtension(const std::wstring &leaf, const wchar_t *extension)
{
	const size_t dot = leaf.find_last_of(L'.');
	return dot != std::wstring::npos &&
		CompareStringOrdinal(leaf.c_str() + dot, -1, extension, -1, TRUE) == CSTR_EQUAL;
}

bool QueryDirectoryCaseSensitivity(HANDLE directory, bool &case_sensitive, DWORD &status)
{
#if defined(NTDDI_WIN10_19H1) && NTDDI_VERSION >= NTDDI_WIN10_19H1
	constexpr auto information_class = FileCaseSensitiveInfo;
#else
	// Older SDK targets can omit FileCaseSensitiveInfo from FILE_INFO_BY_HANDLE_CLASS.
	constexpr auto information_class = static_cast<FILE_INFO_BY_HANDLE_CLASS>(23);
#endif
	FILE_CASE_SENSITIVE_INFORMATION info{};
	if (GetFileInformationByHandleEx(directory, information_class, &info, sizeof(info))) {
		case_sensitive = (info.Flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR) != 0;
		return true;
	}
	const DWORD code = GetLastError();
	// Older Windows or file systems without per-directory case sensitivity reject this information class.
	if (code == ERROR_INVALID_FUNCTION || code == ERROR_NOT_SUPPORTED || code == ERROR_INVALID_PARAMETER)
		return true;
	status = code;
	return false;
}

bool InspectTarget(const std::wstring &path, TargetState &target, TransactionFailure &failure, std::string &error,
	std::wstring *actual_name = nullptr)
{
	FileHandle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING,
		FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (!file) {
		const DWORD status = GetLastError();
		if (status == ERROR_FILE_NOT_FOUND) {
			target.observation = TargetState::Observation::Absent;
			return true;
		}
		return Fail(failure, error, "transaction-target-open", "CreateFileW", status);
	}
	FILE_ID_INFO identity{};
	FILE_BASIC_INFO basic{};
	FILE_STANDARD_INFO standard{};
	if (!QueryIdentity(file.get(), identity))
		return Fail(failure, error, "transaction-target-identity", "GetFileInformationByHandleEx(FileIdInfo)", GetLastError());
	if (!GetFileInformationByHandleEx(file.get(), FileBasicInfo, &basic, sizeof(basic)))
		return Fail(failure, error, "transaction-target-identity", "GetFileInformationByHandleEx(FileBasicInfo)", GetLastError());
	if (!GetFileInformationByHandleEx(file.get(), FileStandardInfo, &standard, sizeof(standard)))
		return Fail(failure, error, "transaction-target-identity", "GetFileInformationByHandleEx(FileStandardInfo)", GetLastError());
	if (basic.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
		return Fail(failure, error, "transaction-target-not-regular-file", "validate-target-type");
	target = {TargetState::Observation::Present, identity, basic.LastWriteTime, basic.ChangeTime, standard.EndOfFile};
	if (actual_name) {
		DWORD status = ERROR_SUCCESS;
		const std::wstring actual_path = PathOf(file.get(), status);
		if (actual_path.empty())
			return Fail(failure, error, "transaction-target-path", "GetFinalPathNameByHandleW", status);
		*actual_name = actual_path.substr(actual_path.find_last_of(L'\\') + 1);
	}
	return true;
}

bool SameTarget(const TargetState &original, const TargetState &current)
{
	return original.observation == current.observation && (!original.exists() ||
		(SameFile(original.identity, current.identity) && original.size.QuadPart == current.size.QuadPart &&
			original.write_time.QuadPart == current.write_time.QuadPart && original.change_time.QuadPart == current.change_time.QuadPart));
}

std::wstring LockName(const std::wstring &leaf, bool case_sensitive, DWORD &status)
{
	std::wstring canonical = leaf;
	if (!case_sensitive) {
		const int length = static_cast<int>(leaf.size());
		const int required = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, leaf.data(), length,
			nullptr, 0, nullptr, nullptr, 0);
		if (!required) {
			status = GetLastError();
			return std::wstring();
		}
		canonical.resize(required);
		if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, leaf.data(), length,
			&canonical[0], required, nullptr, nullptr, 0)) {
			status = GetLastError();
			return std::wstring();
		}
	}
	uint64_t key = 14695981039346656037ull;
	for (wchar_t character : canonical) {
		key ^= static_cast<uint16_t>(character);
		key *= 1099511628211ull;
	}
	// A long .lock name can also be visible through a generated .LOC short name.
	const wchar_t *extension = HasExtension(leaf, L".lock") || HasExtension(leaf, L".loc") ? L".rvl" : L".lock";
	return L".~regionvm-" + std::to_wstring(key) + extension;
}

bool CheckPathIdentity(const std::wstring &path, DWORD flags, const FILE_ID_INFO &expected, DWORD *status = nullptr)
{
	FileHandle file(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr, OPEN_EXISTING, flags, nullptr));
	FILE_ID_INFO actual{};
	if (!file || !QueryIdentity(file.get(), actual)) {
		if (status)
			*status = GetLastError();
		return false;
	}
	return SameFile(actual, expected);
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
	failure_ = {};
	if (state_)
		return Fail(failure_, error, "transaction-already-open", "begin-transaction");
	original_target_ = {};
	if (target.empty() || target.find('\0') != std::string::npos || !os::ValidateUTF8(target))
		return Fail(failure_, error, "transaction-invalid-target", "validate-target-path");
	DWORD status = ERROR_SUCCESS;
	const std::wstring full = FullPath(os::FromUTF8(target), status);
	if (full.empty())
		return Fail(failure_, error, "transaction-invalid-target", "GetFullPathNameW", status);
	const size_t separator = full.find_last_of(L'\\');
	if (separator == std::wstring::npos)
		return Fail(failure_, error, "transaction-invalid-target", "validate-target-path");
	std::unique_ptr<State> next(new State);
	next->target_leaf = full.substr(separator + 1);
	if (!ValidLeaf(next->target_leaf))
		return Fail(failure_, error, "transaction-invalid-target", "validate-target-path");
	std::wstring parent = full.substr(0, separator);
	if (!parent.empty() && parent.back() == L':')
		parent += L'\\';
	next->directory.Reset(CreateFileW(parent.c_str(), FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_READ_ATTRIBUTES,
		FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
	if (!next->directory)
		return Fail(failure_, error, "transaction-directory-open", "CreateFileW", GetLastError());
	if (!QueryIdentity(next->directory.get(), next->directory_identity))
		return Fail(failure_, error, "transaction-directory-open", "GetFileInformationByHandleEx(FileIdInfo)", GetLastError());
	next->directory_path = PathOf(next->directory.get(), status);
	if (next->directory_path.empty())
		return Fail(failure_, error, "transaction-directory-path", "GetFinalPathNameByHandleW", status);
	bool case_sensitive = false;
	if (!QueryDirectoryCaseSensitivity(next->directory.get(), case_sensitive, status))
		return Fail(failure_, error, "transaction-directory-case-sensitivity",
			"GetFileInformationByHandleEx(FileCaseSensitiveInfo)", status);

	std::wstring actual_name;
	if (!InspectTarget(Join(next->directory_path, next->target_leaf), original_target_, failure_, error, &actual_name))
		return false;
	if (original_target_.exists())
		next->target_leaf = actual_name;
	next->target_path = Join(next->directory_path, next->target_leaf);
	const std::wstring lock_name = LockName(next->target_leaf, case_sensitive, status);
	if (lock_name.empty())
		return Fail(failure_, error, "transaction-lock-name", "LCMapStringEx", status);
	const std::wstring lock_path = Join(next->directory_path, lock_name);
	next->lock.Reset(CreateFileW(lock_path.c_str(), DELETE, 0, nullptr,
		CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, nullptr));
	if (!next->lock) {
		status = GetLastError();
		return Fail(failure_, error, status == ERROR_FILE_EXISTS || status == ERROR_ALREADY_EXISTS ||
			status == ERROR_SHARING_VIOLATION ? "transaction-target-conflict" : "transaction-lock-open", "CreateFileW", status);
	}
	TargetState after_lock;
	if (!InspectTarget(next->target_path, after_lock, failure_, error))
		return false;
	if (!SameTarget(original_target_, after_lock))
		return Fail(failure_, error, "transaction-target-changed", "compare-target-identity");

	static std::atomic<uint64_t> sequence(0);
	// Keep both the long staging name and its generated short name disjoint from the requested target.
	const wchar_t *stage_extension = HasExtension(next->target_leaf, L".tmp") ? L".rvt" : L".tmp";
	for (unsigned int attempt = 0; attempt < 32; ++attempt) {
		const std::wstring stage_name = L".~regionvm-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
			std::to_wstring(++sequence) + stage_extension;
		next->stage_path = Join(next->directory_path, stage_name);
		next->anchor.Reset(CreateFileW(next->stage_path.c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr,
			CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
		if (next->anchor)
			break;
		status = GetLastError();
		if (status != ERROR_FILE_EXISTS && status != ERROR_ALREADY_EXISTS)
			return Fail(failure_, error, "transaction-stage-create", "CreateFileW", status);
	}
	if (!next->anchor)
		return Fail(failure_, error, "transaction-stage-name-collision", "CreateFileW", status);
	if (!QueryIdentity(next->anchor.get(), next->stage_identity))
		return Fail(failure_, error, "transaction-stage-identity", "GetFileInformationByHandleEx(FileIdInfo)", GetLastError());
	if (next->stage_identity.VolumeSerialNumber != next->directory_identity.VolumeSerialNumber)
		return Fail(failure_, error, "transaction-directory-changed", "compare-stage-volume");
	status = ERROR_SUCCESS;
	if (!CheckPathIdentity(next->directory_path, FILE_FLAG_BACKUP_SEMANTICS, next->directory_identity, &status))
		return Fail(failure_, error, "transaction-directory-changed", "check-directory-identity", status);
	next->writer.Reset(ReOpenFile(next->anchor.get(), GENERIC_READ | GENERIC_WRITE, share_all, 0));
	if (!next->writer)
		return Fail(failure_, error, "transaction-stage-writer", "ReOpenFile", GetLastError());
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
	failure_ = {};
	if (!state_ || !state_->writer || state_->sealed) {
		Fail(failure_, error, "transaction-writer-unavailable", "duplicate-staged-writer");
		return INVALID_HANDLE_VALUE;
	}
	HANDLE copy = INVALID_HANDLE_VALUE;
	const HANDLE process = GetCurrentProcess();
	if (!DuplicateHandle(process, state_->writer.get(), process, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
		Fail(failure_, error, "transaction-writer-duplicate", "DuplicateHandle", GetLastError());
		return INVALID_HANDLE_VALUE;
	}
	return copy;
}

bool RegionVMTransaction::Seal(std::string &error)
{
	error.clear();
	failure_ = {};
	if (!state_ || !state_->writer || state_->sealed)
		return Fail(failure_, error, "transaction-writer-unavailable", "seal-staged-output");
	if (!FlushFileBuffers(state_->writer.get()))
		return Fail(failure_, error, "transaction-stage-flush", "FlushFileBuffers", GetLastError());
	if (!state_->writer.Close())
		return Fail(failure_, error, "transaction-stage-close", "CloseHandle", GetLastError());
	state_->sealed = true;
	return true;
}

bool RegionVMTransaction::Publish(const Validator &verify, std::string &error, const std::function<void()> &before_replace)
{
	error.clear();
	failure_ = {};
	if (!state_ || !state_->sealed || state_->published || !verify)
		return Fail(failure_, error, "transaction-unready-to-publish", "publish-staged-output");
	State &state = *state_;
	FileHandle file(ReOpenFile(state.anchor.get(), GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ, 0));
	if (!file)
		return Fail(failure_, error, "transaction-stage-lock-for-verification", "ReOpenFile", GetLastError());
	DWORD status = ERROR_SUCCESS;
	if (!CheckPathIdentity(state.directory_path, FILE_FLAG_BACKUP_SEMANTICS, state.directory_identity, &status))
		return Fail(failure_, error, "transaction-directory-changed", "check-directory-identity", status);
	if (!CheckPathIdentity(state.stage_path, FILE_FLAG_OPEN_REPARSE_POINT, state.stage_identity, &status))
		return Fail(failure_, error, "transaction-stage-replaced", "check-stage-identity", status);
	if (!FlushFileBuffers(file.get()))
		return Fail(failure_, error, "transaction-stage-flush", "FlushFileBuffers", GetLastError());
	const HANDLE process = GetCurrentProcess();
	HANDLE read_copy = INVALID_HANDLE_VALUE;
	if (!DuplicateHandle(process, file.get(), process, &read_copy, FILE_GENERIC_READ, FALSE, 0))
		return Fail(failure_, error, "transaction-stage-verification-view", "DuplicateHandle", GetLastError());
	FileHandle reader(read_copy);
	if (!verify(reader.get(), error)) {
		if (error.empty())
			return Fail(failure_, error, "transaction-stage-validation", "validate-staged-output");
		return false;
	}
	if (!reader.Close())
		return Fail(failure_, error, "transaction-stage-verification-close", "CloseHandle", GetLastError());

	TargetState current;
	if (!InspectTarget(state.target_path, current, failure_, error))
		return false;
	if (!SameTarget(original_target_, current))
		return Fail(failure_, error, "transaction-target-changed", "compare-target-identity");
	if (!CheckPathIdentity(state.directory_path, FILE_FLAG_BACKUP_SEMANTICS, state.directory_identity, &status))
		return Fail(failure_, error, "transaction-directory-changed", "check-directory-identity", status);
	const size_t name_bytes = state.target_path.size() * sizeof(wchar_t);
	const DWORD info_bytes = static_cast<DWORD>(sizeof(FILE_RENAME_INFO) + name_bytes);
	std::unique_ptr<char[]> storage(new char[info_bytes]());
	auto *rename = reinterpret_cast<FILE_RENAME_INFO *>(storage.get());
#if defined(NONAMELESSUNION) && (_WIN32_WINNT >= _WIN32_WINNT_WIN10_RS1)
	rename->DUMMYUNIONNAME.ReplaceIfExists = original_target_.exists() ? TRUE : FALSE;
#else
	rename->ReplaceIfExists = original_target_.exists() ? TRUE : FALSE;
#endif
	rename->FileNameLength = static_cast<DWORD>(name_bytes);
	memcpy(rename->FileName, state.target_path.data(), name_bytes);
	if (before_replace)
		before_replace();
	if (!SetFileInformationByHandle(file.get(), FileRenameInfo, rename, info_bytes)) {
		status = GetLastError();
		return Fail(failure_, error, status == ERROR_SHARING_VIOLATION || status == ERROR_LOCK_VIOLATION ?
			"transaction-target-occupied" : "transaction-target-replace", "SetFileInformationByHandle(FileRenameInfo)", status);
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
