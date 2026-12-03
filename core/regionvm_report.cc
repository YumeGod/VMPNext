#include "regionvm_report.h"

#ifdef _WIN32

#include "objects.h"
#include "osutils.h"
#include "streams.h"

#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <utility>

#pragma comment(lib, "bcrypt.lib")

namespace regionvm {
namespace {

const char hex_digits[] = "0123456789abcdef";

std::string Hex(const uint8_t *bytes, size_t size)
{
	std::string result;
	result.reserve(size * 2);
	for (size_t i = 0; i < size; ++i) {
		result += hex_digits[bytes[i] >> 4];
		result += hex_digits[bytes[i] & 0x0f];
	}
	return result;
}

class Hash {
public:
	~Hash()
	{
		if (hash_)
			BCryptDestroyHash(hash_);
		if (provider_)
			BCryptCloseAlgorithmProvider(provider_, 0);
	}

	bool Open()
	{
		ULONG length = 0;
		ULONG returned = 0;
		if (BCryptOpenAlgorithmProvider(&provider_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
			BCryptGetProperty(provider_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&length), sizeof(length), &returned, 0) < 0 ||
			returned != sizeof(length) || !length)
			return false;
		object_.resize(length);
		return BCryptCreateHash(provider_, &hash_, object_.data(), length, nullptr, 0, 0) >= 0;
	}

	bool Add(const uint8_t *data, ULONG size)
	{
		return BCryptHashData(hash_, const_cast<PUCHAR>(data), size, 0) >= 0;
	}

	bool Finish(std::string &hex)
	{
		uint8_t bytes[32];
		if (BCryptFinishHash(hash_, bytes, sizeof(bytes), 0) < 0)
			return false;
		hex = Hex(bytes, sizeof(bytes));
		return true;
	}

private:
	BCRYPT_ALG_HANDLE provider_ = nullptr;
	BCRYPT_HASH_HANDLE hash_ = nullptr;
	std::vector<uint8_t> object_;
};

template <typename Read>
bool HashExact(uint64_t size, Read read, std::string &hex)
{
	Hash hash;
	if (!hash.Open())
		return false;
	uint8_t buffer[64 * 1024];
	while (size) {
		const ULONG chunk = static_cast<ULONG>(std::min<uint64_t>(size, sizeof(buffer)));
		const size_t read_size = read(buffer, chunk);
		if (!read_size || read_size > chunk || !hash.Add(buffer, static_cast<ULONG>(read_size)))
			return false;
		size -= read_size;
	}
	return hash.Finish(hex);
}

bool Fail(std::string &error, const char *stage, DWORD status = ERROR_SUCCESS)
{
	error = stage;
	if (status != ERROR_SUCCESS)
		error += " (Win32 " + std::to_string(status) + ")";
	return false;
}

bool ValidUtf8(const std::string &value)
{
	return value.empty() || (value.size() <= size_t(std::numeric_limits<int>::max()) &&
		MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0) > 0);
}

bool ValidDigest(const std::string &value)
{
	return value.empty() || (value.size() == 64 && value.find_first_not_of("0123456789abcdef") == std::string::npos);
}

bool ValidText(const BuildResult &result)
{
	for (const std::string *value : { &result.status, &result.stage, &result.reason, &result.detail, &result.diagnostic_selector }) {
		if (!ValidUtf8(*value))
			return false;
	}
	for (const std::string *digest : { &result.project_sha256, &result.input_sha256, &result.configuration_sha256,
		&result.script_sha256, &result.output_sha256 }) {
		if (!ValidDigest(*digest))
			return false;
	}
	for (const auto &member : result.members) {
		if (!ValidUtf8(member.region_id) || !ValidUtf8(member.input_selector) || !ValidUtf8(member.member))
			return false;
	}
	return std::all_of(result.observed_hooks.begin(), result.observed_hooks.end(), ValidUtf8);
}

std::string JsonString(const std::string &value)
{
	std::string result(1, '"');
	for (unsigned char byte : value) {
		if (byte == '"' || byte == '\\') {
			result += '\\';
			result += static_cast<char>(byte);
		} else if (byte < 0x20) {
			result += "\\u00";
			result += hex_digits[byte >> 4];
			result += hex_digits[byte & 0x0f];
		} else {
			result += static_cast<char>(byte);
		}
	}
	result += '"';
	return result;
}

std::string StringValue(const std::string &value)
{
	return value.empty() ? "null" : JsonString(value);
}

std::string EvidenceJson(const BuildResult &result, const std::string &id)
{
	std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-result\",\n  \"run_id\": " + JsonString(id) +
		",\n  \"backend\": \"regionvm\",\n  \"requested\": " + (result.requested ? "true" : "false") +
		",\n  \"declarations_captured\": " + (result.declarations_captured ? "true" : "false") +
		",\n  \"stage\": " + StringValue(result.stage) +
		",\n  \"status\": " + StringValue(result.status) +
		",\n  \"reason\": " + StringValue(result.reason) +
		",\n  \"detail\": " + StringValue(result.detail) +
		",\n  \"diagnostic_selector\": " + StringValue(result.diagnostic_selector) +
		",\n  \"project_sha256\": " + StringValue(result.project_sha256) +
		",\n  \"input_sha256\": " + StringValue(result.input_sha256) +
		",\n  \"input_pe_sha256\": " + StringValue(result.input_sha256) +
		",\n  \"configuration_sha256\": " + StringValue(result.configuration_sha256) +
		",\n  \"script_sha256\": " + StringValue(result.script_sha256) +
		",\n  \"output_sha256\": " + StringValue(result.output_sha256) +
		",\n  \"product_pe_sha256\": " + StringValue(result.output_sha256) +
		",\n  \"observed_hooks\": [";
	const char *separator = "";
	for (const auto &hook : result.observed_hooks) {
		json += separator + JsonString(hook);
		separator = ", ";
	}
	json += "]\n}\n";
	return json;
}

std::string CoverageJson(const BuildResult &result, const std::string &id)
{
	const size_t resolved = std::count_if(result.members.begin(), result.members.end(), [](const ReportMember &member) { return member.resolved; });
	const size_t frozen = std::count_if(result.members.begin(), result.members.end(), [](const ReportMember &member) { return member.frozen; });
	const auto quantity = [&result](size_t count) { return result.declarations_captured ? std::to_string(count) : "null"; };
	std::string json = "{\n  \"schema_version\": 1,\n  \"scope\": \"build\",\n  \"schema_kind\": \"regionvm-build-request-coverage\",\n  \"run_id\": " + JsonString(id) +
		",\n  \"requested_profile\": " + (result.requested && result.declarations_captured ? "\"max\"" : "null") +
		",\n  \"actual_profile\": null,\n  \"build_seed\": null,\n  \"product_pe_sha256\": " + StringValue(result.output_sha256) +
		",\n  \"requested_regions\": " + quantity(result.requested_regions) +
		",\n  \"denominator\": {\"requested\": " + quantity(result.members.size()) +
		", \"parsed\": " + quantity(result.members.size()) +
		", \"resolved\": " + quantity(resolved) +
		", \"frozen\": " + quantity(frozen) +
		", \"linked\": null, \"verified\": null},\n  \"records\": [";
	const char *separator = "";
	for (const auto &member : result.members) {
		json += std::string(separator) + "\n    {\"region_id\": " + StringValue(member.region_id) +
			", \"input_selector\": " + StringValue(member.input_selector) +
			", \"member\": " + StringValue(member.member) +
			", \"source_rva\": " + (member.resolved ? std::to_string(member.source_rva) : "null") +
			", \"stage\": " + (member.frozen ? "\"freeze\"" : (member.resolved ? "\"resolve\"" : "\"request\"")) +
			", \"status\": " + (member.frozen ? "\"frozen\"" : (member.resolved ? "\"resolved\"" : "\"requested\"")) +
			", \"reason\": null, \"detail\": null}";
		separator = ",";
	}
	if (!result.reason.empty()) {
		json += std::string(separator) + "\n    {\"region_id\": null, \"input_selector\": " + StringValue(result.diagnostic_selector) +
			", \"member\": null, \"source_rva\": null, \"stage\": " + StringValue(result.stage) +
			", \"status\": " + StringValue(result.status) + ", \"reason\": " + JsonString(result.reason) +
			", \"detail\": " + StringValue(result.detail) + "}";
	}
	json += "\n  ]\n}\n";
	return json;
}

struct CloseHandleOnExit {
	void operator()(void *handle) const { CloseHandle(handle); }
};

struct LocalFreeOnExit {
	void operator()(void *memory) const { LocalFree(memory); }
};

using SecurityDescriptor = std::unique_ptr<void, LocalFreeOnExit>;

bool CurrentUserDescriptor(SecurityDescriptor &descriptor, std::string &error)
{
	HANDLE token = nullptr;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
		return Fail(error, "report-current-user-token", GetLastError());
	const std::unique_ptr<void, CloseHandleOnExit> close_token(token);
	DWORD required = 0;
	if (GetTokenInformation(token, TokenUser, nullptr, 0, &required) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !required)
		return Fail(error, "report-current-user-size", GetLastError());
	std::vector<uint8_t> buffer(required);
	if (!GetTokenInformation(token, TokenUser, buffer.data(), required, &required))
		return Fail(error, "report-current-user-sid", GetLastError());
	const TOKEN_USER *user = reinterpret_cast<const TOKEN_USER *>(buffer.data());
	LPWSTR text = nullptr;
	if (!ConvertSidToStringSidW(user->User.Sid, &text))
		return Fail(error, "report-current-user-sid", GetLastError());
	const SecurityDescriptor free_sid(text);
	const std::wstring acl = std::wstring(L"D:P(A;OICI;FA;;;") + text + L")";
	PSECURITY_DESCRIPTOR security = nullptr;
	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &security, nullptr))
		return Fail(error, "report-private-acl", GetLastError());
	descriptor.reset(security);
	return true;
}

std::wstring DirectoryRoot(const std::string &root)
{
	if (root.empty()) {
		WCHAR local[MAX_PATH];
		if (FAILED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, local)))
			return {};
		return std::wstring(local) + L"\\VMProtect\\RegionVM\\builds";
	}
	if (!ValidUtf8(root) || root.find('\0') != std::string::npos)
		return {};
	const std::wstring requested = os::FromUTF8(root);
	const DWORD length = GetFullPathNameW(requested.c_str(), 0, nullptr, nullptr);
	if (!length)
		return {};
	std::wstring absolute(length, L'\0');
	const DWORD written = GetFullPathNameW(requested.c_str(), length, &absolute[0], nullptr);
	if (!written || written >= length)
		return {};
	absolute.resize(written);
	return absolute;
}

std::wstring Child(const std::wstring &directory, const std::wstring &filename)
{
	return directory.back() == L'\\' ? directory + filename : directory + L'\\' + filename;
}

bool AllocateRunDirectory(const std::wstring &root, std::string &id, std::wstring &directory, std::string &error)
{
	if (!os::PathCreate(os::ToUTF8(root).c_str()))
		return Fail(error, "report-root-create", GetLastError());
	const DWORD attributes = GetFileAttributesW(root.c_str());
	if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY))
		return Fail(error, "report-root-not-directory");
	SecurityDescriptor descriptor;
	if (!CurrentUserDescriptor(descriptor, error))
		return false;
	SECURITY_ATTRIBUTES security = { sizeof(security), descriptor.get(), FALSE };
	for (unsigned int attempt = 0; attempt < 16; ++attempt) {
		uint8_t random[16];
		if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
			return Fail(error, "report-run-id-random");
		id = Hex(random, sizeof(random));
		directory = Child(root, std::wstring(id.begin(), id.end()));
		if (CreateDirectoryW(directory.c_str(), &security))
			return true;
		const DWORD status = GetLastError();
		if (status != ERROR_ALREADY_EXISTS)
			return Fail(error, "report-run-directory-create", status);
	}
	return Fail(error, "report-run-id-collision");
}

bool WriteJson(const std::wstring &path, const std::string &data, std::string &error)
{
	const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file == INVALID_HANDLE_VALUE)
		return Fail(error, "report-file-create", GetLastError());
	size_t done = 0;
	DWORD write_error = ERROR_SUCCESS;
	while (done < data.size()) {
		const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - done, 64 * 1024));
		DWORD written = 0;
		if (!WriteFile(file, data.data() + done, chunk, &written, nullptr)) {
			write_error = GetLastError();
			break;
		}
		if (!written) {
			write_error = ERROR_WRITE_FAULT;
			break;
		}
		done += written;
	}
	if (write_error == ERROR_SUCCESS && !FlushFileBuffers(file))
		write_error = GetLastError();
	if (!CloseHandle(file) && write_error == ERROR_SUCCESS)
		write_error = GetLastError();
	if (write_error != ERROR_SUCCESS) {
		DeleteFileW(path.c_str());
		return Fail(error, "report-file-write", write_error);
	}
	return true;
}

} // namespace

bool Sha256(const std::string &data, std::string &hex)
{
	Hash hash;
	if (!hash.Open())
		return false;
	for (size_t offset = 0; offset < data.size();) {
		const ULONG chunk = static_cast<ULONG>(std::min<size_t>(data.size() - offset, 64 * 1024));
		if (!hash.Add(reinterpret_cast<const uint8_t *>(data.data() + offset), chunk))
			return false;
		offset += chunk;
	}
	return hash.Finish(hex);
}

bool Sha256(AbstractStream &stream, std::string &hex)
{
	uint64_t saved;
	try {
		saved = stream.Tell();
	} catch (const std::exception &) {
		return false;
	}
	const auto max_position = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
	if (saved > max_position)
		return false;
	std::string candidate;
	bool ok;
	try {
		const uint64_t size = stream.Seek(0, soEnd);
		ok = size <= max_position && stream.Seek(0, soBeginning) == 0 &&
			HashExact(size, [&stream](uint8_t *buffer, ULONG length) { return stream.Read(buffer, length); }, candidate);
	} catch (const std::exception &) {
		ok = false;
	}
	try {
		if (stream.Seek(static_cast<int64_t>(saved), soBeginning) != saved)
			return false;
	} catch (const std::exception &) {
		return false;
	}
	if (ok)
		hex = std::move(candidate);
	return ok;
}

bool Sha256(HANDLE file, std::string &hex)
{
	LARGE_INTEGER zero{};
	LARGE_INTEGER saved{};
	LARGE_INTEGER size{};
	if (!SetFilePointerEx(file, zero, &saved, FILE_CURRENT) || !GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
		!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN))
		return false;
	std::string candidate;
	bool ok;
	try {
		ok = HashExact(static_cast<uint64_t>(size.QuadPart), [file](uint8_t *buffer, ULONG length) {
			DWORD read = 0;
			return ReadFile(file, buffer, length, &read, nullptr) ? read : 0;
		}, candidate);
	} catch (const std::exception &) {
		ok = false;
	}
	if (!SetFilePointerEx(file, saved, nullptr, FILE_BEGIN))
		return false;
	if (ok)
		hex = std::move(candidate);
	return ok;
}

bool WriteBuildResult(BuildResult &result, const std::string &root, std::string &error)
{
	error.clear();
	if (!ValidText(result))
		return Fail(error, "report-invalid-data");
	const std::wstring base = DirectoryRoot(root);
	if (base.empty())
		return Fail(error, "report-root-path");
	std::string id;
	std::wstring directory;
	if (!AllocateRunDirectory(base, id, directory, error))
		return false;
	std::wstring evidence;
	std::wstring coverage;
	std::string directory_utf8;
	std::string evidence_json;
	std::string coverage_json;
	try {
		evidence = Child(directory, L"evidence.json");
		coverage = Child(directory, L"coverage.json");
		directory_utf8 = os::ToUTF8(directory);
		evidence_json = EvidenceJson(result, id);
		coverage_json = CoverageJson(result, id);
	} catch (const std::exception &) {
		RemoveDirectoryW(directory.c_str());
		return Fail(error, "report-json-create");
	}
	if (!WriteJson(evidence, evidence_json, error)) {
		RemoveDirectoryW(directory.c_str());
		return false;
	}
	if (!WriteJson(coverage, coverage_json, error)) {
		DeleteFileW(evidence.c_str());
		RemoveDirectoryW(directory.c_str());
		return false;
	}
	result.run_id = std::move(id);
	result.directory = std::move(directory_utf8);
	return true;
}

} // namespace regionvm

#else

namespace regionvm {

bool Sha256(const std::string &, std::string &) { return false; }
bool Sha256(AbstractStream &, std::string &) { return false; }

bool WriteBuildResult(BuildResult &, const std::string &, std::string &error)
{
	error = "unsupported-regionvm-host";
	return false;
}

} // namespace regionvm

#endif
