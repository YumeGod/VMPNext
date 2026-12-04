#include "../../core/regionvm_report.h"

#ifdef _WIN32

#include "../../core/objects.h"
#include "../../core/files.h"
#include "../../core/processors.h"
#include "../../core/core.h"
#include "../../core/lang.h"
#include "../../VMProtectCon/console.h"
#include "../../core/osutils.h"
#include "../../core/regionvm_product.h"
#include "../../core/streams.h"

#include <aclapi.h>
// SHGetFolderPathW does not need the Shell automation Folder interface.
#define NO_SHDOCVW_GUIDS
#include <shlobj_core.h>
#undef NO_SHDOCVW_GUIDS

namespace {

using namespace regionvm;

const char abc_digest[] = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const char binary_digest[] = "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138";

class ScratchDirectory {
public:
	ScratchDirectory()
	{
		WCHAR temp[MAX_PATH];
		WCHAR reserved[MAX_PATH];
		const DWORD length = GetTempPathW(MAX_PATH, temp);
		if (length && length < MAX_PATH && GetTempFileNameW(temp, L"RVR", 0, reserved) &&
			DeleteFileW(reserved) && CreateDirectoryW(reserved, nullptr))
			root_ = os::ToUTF8(reserved);
	}
	~ScratchDirectory()
	{
		for (const auto &file : files_)
			DeleteFileW(os::FromUTF8(file).c_str());
		for (const auto &directory : runs_) {
			DeleteFileW(os::FromUTF8(os::CombinePaths(directory.c_str(), "evidence.json")).c_str());
			DeleteFileW(os::FromUTF8(os::CombinePaths(directory.c_str(), "coverage.json")).c_str());
			DeleteFileW(os::FromUTF8(os::CombinePaths(directory.c_str(), "publication.json")).c_str());
			RemoveDirectoryW(os::FromUTF8(directory).c_str());
		}
		for (const auto &directory : children_)
			RemoveDirectoryW(os::FromUTF8(directory).c_str());
		if (!root_.empty())
			RemoveDirectoryW(os::FromUTF8(root_).c_str());
	}
	const std::string &root() const { return root_; }
	void AddRun(const BuildResult &result) { runs_.push_back(result.directory); }
	void AddFile(const std::string &file) { files_.push_back(file); }
	void AddChild(const std::string &name) { children_.push_back(name); }

private:
	std::string root_;
	std::vector<std::string> runs_;
	std::vector<std::string> files_;
	std::vector<std::string> children_;
};

bool ReadText(const std::string &directory, const char *name, std::string &contents)
{
	FileStream file;
	if (!file.Open(os::CombinePaths(directory.c_str(), name).c_str(), fmOpenRead | fmShareDenyNone))
		return false;
	contents = file.ReadAll();
	return true;
}

class BrokenRead : public MemoryStream {
public:
	size_t Read(void *, size_t) override { throw std::runtime_error("Read failed"); }
};

TEST(RegionVMReportTest, ComputesSha256OfExactBytesAndRestoresStreamOffset)
{
	std::string hash;
	ASSERT_TRUE(Sha256(std::string(), hash));
	EXPECT_EQ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hash);
	ASSERT_TRUE(Sha256(std::string("abc"), hash));
	EXPECT_EQ(abc_digest, hash);
	const char bytes[] = { 'a', '\0', 'b' };
	ASSERT_TRUE(Sha256(std::string(bytes, sizeof(bytes)), hash));
	EXPECT_EQ(binary_digest, hash);

	MemoryStream input;
	ASSERT_EQ(sizeof(bytes), input.Write(bytes, sizeof(bytes)));
	ASSERT_EQ(1u, input.Seek(1, soBeginning));
	ASSERT_TRUE(Sha256(input, hash));
	EXPECT_EQ(binary_digest, hash);
	EXPECT_EQ(1u, input.Tell());

	BrokenRead broken;
	ASSERT_EQ(sizeof(bytes), broken.Write(bytes, sizeof(bytes)));
	ASSERT_EQ(2u, broken.Seek(2, soBeginning));
	EXPECT_FALSE(Sha256(broken, hash));
	EXPECT_EQ(binary_digest, hash);
	EXPECT_EQ(2u, broken.Tell());
}

TEST(RegionVMReportTest, HashesBorrowedHandleAndRestoresOffset)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	const std::string name = os::CombinePaths(scratch.root().c_str(), "probe-input");
	scratch.AddFile(name);
	const HANDLE file = CreateFileW(os::FromUTF8(name).c_str(), GENERIC_READ | GENERIC_WRITE,
		0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	ASSERT_NE(INVALID_HANDLE_VALUE, file);
	DWORD written = 0;
	EXPECT_TRUE(WriteFile(file, "abc", 3, &written, nullptr));
	EXPECT_EQ(3u, written);
	LARGE_INTEGER offset{};
	offset.QuadPart = 1;
	EXPECT_TRUE(SetFilePointerEx(file, offset, nullptr, FILE_BEGIN));
	std::string hash;
	EXPECT_TRUE(Sha256(file, hash));
	EXPECT_EQ(abc_digest, hash);
	LARGE_INTEGER zero{};
	LARGE_INTEGER current{};
	EXPECT_TRUE(SetFilePointerEx(file, zero, &current, FILE_CURRENT));
	EXPECT_EQ(1, current.QuadPart);
	EXPECT_TRUE(CloseHandle(file));
	EXPECT_FALSE(Sha256(INVALID_HANDLE_VALUE, hash));
}

bool IsPrivateRunDirectory(const std::string &directory)
{
	PACL acl = nullptr;
	PSECURITY_DESCRIPTOR descriptor = nullptr;
	std::wstring path = os::FromUTF8(directory);
	const auto status = GetNamedSecurityInfoW(&path[0], SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
		nullptr, nullptr, &acl, nullptr, &descriptor);
	if (status != ERROR_SUCCESS)
		return false;
	SECURITY_DESCRIPTOR_CONTROL control{};
	DWORD revision = 0;
	ACCESS_ALLOWED_ACE *entry = nullptr;
	const bool private_acl = acl && acl->AceCount == 1 && GetSecurityDescriptorControl(descriptor, &control, &revision) &&
		(control & SE_DACL_PROTECTED) && GetAce(acl, 0, reinterpret_cast<void **>(&entry)) &&
		entry->Header.AceType == ACCESS_ALLOWED_ACE_TYPE;
	HANDLE token = nullptr;
	bool user_matches = false;
	if (private_acl && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
		DWORD needed = 0;
		GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
		std::vector<uint8_t> user(needed);
		if (needed && GetTokenInformation(token, TokenUser, user.data(), needed, &needed))
			user_matches = EqualSid(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid, &entry->SidStart) != FALSE;
		CloseHandle(token);
	}
	LocalFree(descriptor);
	return user_matches;
}

TEST(RegionVMReportTest, RecordsSeparatePrivateRunsAndEscapesUtf8Json)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	const std::string nested = os::CombinePaths(scratch.root().c_str(), "report-\xe9\x9b\xaa");
	scratch.AddChild(nested);
	BuildResult first;
	first.requested = true;
	first.declarations_captured = true;
	first.requested_regions = 1;
	first.stage = "freeze";
	first.status = "failed";
	first.reason = "backend-not-ready";
	first.detail = "quote \" and slash \\ and line\n\xe9\x9b\xaa";
	first.project_sha256 = binary_digest;
	first.input_sha256 = abc_digest;
	first.observed_hooks = { "project", "OnBeforeCompilation" };
	ReportMember member;
	member.region_id = "shipping";
	member.input_selector = "MapAddress=shipping_charge";
	member.member = "shipping_charge";
	member.resolved = true;
	member.frozen = true;
	member.source_rva = 4096;
	first.members.push_back(member);
	BuildResult second = first;
	second.reason = "region-selection-conflict";
	second.diagnostic_selector = "RVA=0x1000";
	second.members[0].frozen = false;
	std::string error;
	ASSERT_TRUE(WriteBuildResult(first, nested, error)) << error;
	scratch.AddRun(first);
	ASSERT_TRUE(WriteBuildResult(second, nested, error)) << error;
	scratch.AddRun(second);
	EXPECT_EQ(32u, first.run_id.size());
	EXPECT_EQ(std::string::npos, first.run_id.find_first_not_of("0123456789abcdef"));
	EXPECT_NE(first.run_id, second.run_id);
	EXPECT_NE(first.directory, second.directory);
	EXPECT_TRUE(IsPrivateRunDirectory(first.directory));
	EXPECT_TRUE(IsPrivateRunDirectory(second.directory));

	std::string evidence;
	std::string coverage;
	std::string other;
	ASSERT_TRUE(ReadText(first.directory, "evidence.json", evidence));
	ASSERT_TRUE(ReadText(first.directory, "coverage.json", coverage));
	ASSERT_TRUE(ReadText(second.directory, "evidence.json", other));
	EXPECT_NE(std::string::npos, evidence.find(first.run_id));
	EXPECT_NE(std::string::npos, coverage.find(first.run_id));
	EXPECT_NE(std::string::npos, evidence.find("\"scope\": \"build\""));
	EXPECT_NE(std::string::npos, evidence.find("\"schema_kind\": \"regionvm-build-result\""));
	EXPECT_NE(std::string::npos, coverage.find("\"scope\": \"build\""));
	EXPECT_NE(std::string::npos, coverage.find("\"schema_kind\": \"regionvm-build-request-coverage\""));
	EXPECT_NE(std::string::npos, evidence.find(std::string("\"project_sha256\": \"") + binary_digest + "\""));
	EXPECT_NE(std::string::npos, evidence.find(abc_digest));
	EXPECT_NE(std::string::npos, evidence.find("\"output_sha256\": null"));
	EXPECT_NE(std::string::npos, evidence.find("quote \\\" and slash \\\\ and line\\u000a\xe9\x9b\xaa"));
	EXPECT_NE(std::string::npos, evidence.find("[\"project\", \"OnBeforeCompilation\"]"));
	EXPECT_NE(std::string::npos, coverage.find("\"source_rva\": 4096"));
	EXPECT_NE(std::string::npos, coverage.find("\"frozen\": 1, \"materialized\": null, \"linked\": null, \"staged_layout_verified\": null, \"verified\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"status\": \"frozen\", \"execution_status\": \"not_run\""));
	EXPECT_NE(std::string::npos, other.find("region-selection-conflict"));
	EXPECT_EQ(std::string::npos, evidence.find(second.run_id));
}

TEST(RegionVMReportTest, RecordsOriginalSourceStructureCoverage)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	BuildResult result;
	auto regions = std::make_shared<std::vector<SourceRegionIR>>(1);
	regions->front().region_id = "source";
	result.source_regions = regions;
	auto verifications = std::make_shared<std::vector<SourceVerification>>(1);
	auto &verification = verifications->front();
	verification.status = SourceVerificationStatus::VerifiedStructure;
	verification.checked_blocks = 3;
	verification.checked_edges = 7;
	verification.checked_effects = 4;
	verification.owned_instructions = 2;
	verification.checked_instructions = 2;
	verification.declared_effects = 4;
	verification.checked_scalar_move_rvas = {0x1000, 0x1008};
	result.source_verifications = verifications;

	std::string error;
	ASSERT_TRUE(WriteBuildResult(result, scratch.root(), error)) << error;
	scratch.AddRun(result);
	scratch.AddFile(os::CombinePaths(result.directory.c_str(), "source-lift.json"));
	std::string lift;
	ASSERT_TRUE(ReadText(result.directory, "source-lift.json", lift));
	const auto structure = lift.find("\"structural_verification\"");
	ASSERT_NE(std::string::npos, structure);
	const auto row = lift.substr(structure);
	EXPECT_NE(std::string::npos, row.find("\"status\":\"verified-structure\""));
	EXPECT_NE(std::string::npos, row.find("\"checked_blocks\":3,\"checked_edges\":7,\"checked_effects\":4"));
	EXPECT_NE(std::string::npos, row.find("\"owned_instructions\":2,\"checked_instructions\":2,\"declared_effects\":4"));
	EXPECT_NE(std::string::npos, row.find("\"checked_scalar_move_rvas\":[4096,4104]"));
}

TEST(RegionVMReportTest, AssociatesOnlyAUniqueOriginalSourceOwnerWithTheMemberFailure)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	BuildResult result;
	result.requested = true;
	result.declarations_captured = true;
	result.requested_regions = 1;
	result.stage = "backend";
	result.status = "unsupported";
	result.reason = "backend-not-ready";
	result.detail = "Fixture source failure";
	for (const uint32_t rva : {0x1000u, 0x1010u}) {
		ReportMember member;
		member.region_id = "math";
		member.input_selector = rva == 0x1000 ? "RVA=0x1000" : "RVA=0x1010";
		member.source_rva = rva;
		member.resolved = true;
		member.frozen = true;
		result.members.push_back(member);
	}
	const auto ownership = std::make_shared<RegionOwnershipPlan>();
	ownership->accepted = true;
	ownership->instructions.emplace(0x1020, OwnedSourceInstruction{"math", {0x1010}});
	result.ownership_plan = ownership;
	result.diagnostic_source.SetSite("math", 0x1020);
	for (const char *mode : {"unique", "shared", "region"}) {
		SCOPED_TRACE(mode);
		if (std::string(mode) == "shared")
			ownership->instructions.at(0x1020).member_rvas.push_back(0x1000);
		if (std::string(mode) == "region")
			result.diagnostic_source.has_rva = false;
		std::string error, coverage;
		ASSERT_TRUE(WriteBuildResult(result, scratch.root(), error)) << error;
		scratch.AddRun(result);
		ASSERT_TRUE(ReadText(result.directory, "coverage.json", coverage));
		const auto begin = coverage.find("\"input_selector\": \"RVA=0x1010\"");
		ASSERT_NE(std::string::npos, begin);
		const auto row = coverage.substr(begin, coverage.find('\n', begin) - begin);
		EXPECT_NE(std::string::npos, row.find("\"status\": \"frozen\", \"execution_status\": \"not_run\""));
		if (std::string(mode) == "unique") {
			EXPECT_NE(std::string::npos, row.find("\"reason\": \"backend-not-ready\""));
			EXPECT_NE(std::string::npos, row.find("\"failure_stage\": \"backend\", \"failure_status\": \"unsupported\""));
			EXPECT_NE(std::string::npos, row.find("\"source_rva\": 4128"));
			EXPECT_EQ(std::string::npos, coverage.find("\"region_id\": null"));
		} else {
			EXPECT_NE(std::string::npos, row.find("\"reason\": null"));
			EXPECT_NE(std::string::npos, coverage.find("\"region_id\": null"));
			EXPECT_NE(std::string::npos, coverage.find("\"diagnostic_region_id\": \"math\""));
		}
	}
}

TEST(RegionVMReportTest, RejectsInvalidRootAndDataWithoutPublishingRunId)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	const std::string file = os::CombinePaths(scratch.root().c_str(), "existing-file");
	scratch.AddFile(file);
	const HANDLE existing = CreateFileW(os::FromUTF8(file).c_str(), GENERIC_WRITE,
		0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	ASSERT_NE(INVALID_HANDLE_VALUE, existing) << GetLastError();
	DWORD written = 0;
	EXPECT_TRUE(WriteFile(existing, "abc", 3, &written, nullptr));
	EXPECT_EQ(3u, written);
	EXPECT_TRUE(CloseHandle(existing));
	BuildResult result;
	result.requested = true;
	result.status = "failed";
	std::string error;
	EXPECT_FALSE(WriteBuildResult(result, file, error));
	EXPECT_EQ("report-root-not-directory", error);
	EXPECT_TRUE(result.run_id.empty());
	EXPECT_TRUE(result.directory.empty());
	std::string contents;
	ASSERT_TRUE(ReadText(scratch.root(), "existing-file", contents));
	EXPECT_EQ("abc", contents);
	result.detail = "\xff";
	EXPECT_FALSE(WriteBuildResult(result, scratch.root(), error));
	EXPECT_EQ("report-invalid-data", error);
	EXPECT_TRUE(result.run_id.empty());
}

TEST(RegionVMReportTest, UsesLocalAppDataForTheDefaultRoot)
{
	ScratchDirectory scratch;
	BuildResult result;
	result.requested = true;
	result.stage = "freeze";
	result.status = "failed";
	result.reason = "backend-not-ready";
	std::string error;
	ASSERT_TRUE(WriteBuildResult(result, "", error)) << error;
	scratch.AddRun(result);
	WCHAR local[MAX_PATH];
	ASSERT_TRUE(SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, local)));
	const std::string root = os::ToUTF8(local) + "\\VMProtect\\RegionVM\\builds\\";
	EXPECT_EQ(root + result.run_id, result.directory);
	EXPECT_TRUE(IsPrivateRunDirectory(result.directory));
	std::string coverage;
	ASSERT_TRUE(ReadText(result.directory, "coverage.json", coverage));
	EXPECT_NE(std::string::npos, coverage.find("\"build_seed\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"build_seed_mode\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"requested_profile\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"requested_regions\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"requested\": null, \"parsed\": null, \"resolved\": null, \"frozen\": null"));

	BuildResult empty = result;
	empty.declarations_captured = true;
	ASSERT_TRUE(WriteBuildResult(empty, scratch.root(), error)) << error;
	scratch.AddRun(empty);
	ASSERT_TRUE(ReadText(empty.directory, "coverage.json", coverage));
	EXPECT_NE(std::string::npos, coverage.find("\"requested_profile\": \"max\""));
	EXPECT_NE(std::string::npos, coverage.find("\"requested_regions\": 0"));
	EXPECT_NE(std::string::npos, coverage.find("\"requested\": 0, \"parsed\": 0, \"resolved\": 0, \"frozen\": 0"));
}

TEST(RegionVMReportTest, RecordsAnAcquiredSeedOnlyInPrivateBuildCoverage)
{
	ScratchDirectory scratch;
	std::string error;
	for (const auto mode : { BuildSeedMode::Fixed, BuildSeedMode::Random }) {
		BuildResult result;
		result.requested = true;
		result.stage = "native-region";
		result.status = "failed";
		result.build_seed.mode = mode;
		const bool random = mode == BuildSeedMode::Random;
		if (random) {
			result.build_seed.value.front() = 0x8e;
			result.build_seed.value.back() = 0xf1;
		}
		const std::string expected = random ? "8e" + std::string(60, '0') + "f1" : std::string(64, '0');
		ASSERT_TRUE(WriteBuildResult(result, scratch.root(), error)) << error;
		scratch.AddRun(result);
		EXPECT_TRUE(IsPrivateRunDirectory(result.directory));
		std::string coverage;
		ASSERT_TRUE(ReadText(result.directory, "coverage.json", coverage));
		EXPECT_NE(std::string::npos, coverage.find("\"build_seed\": \"" + expected + "\""));
		const std::string expected_mode = random ? "random" : "fixed";
		EXPECT_NE(std::string::npos, coverage.find("\"build_seed_mode\": \"" + expected_mode + "\""));
		std::string evidence;
		ASSERT_TRUE(ReadText(result.directory, "evidence.json", evidence));
		EXPECT_EQ(std::string::npos, evidence.find(expected));
		EXPECT_EQ(std::string::npos, evidence.find("\"build_seed_mode\""));
	}
}

TEST(RegionVMReportTest, PublicationReceiptRequiresTheObservedCommit)
{
	ScratchDirectory scratch;
	ASSERT_FALSE(scratch.root().empty());
	BuildResult result;
	result.requested = true;
	result.declarations_captured = true;
	result.staged_image_verified = true;
	result.output_sha256 = abc_digest;
	result.members.emplace_back();
	ReportMember &member = result.members.back();
	member.region_id = "shipping";
	member.resolved = true;
	member.frozen = true;
	member.source_rva = 4096;
	member.native = {"shipping", 4096, 8192, {{8192, 32}}};
	result.status = "unsupported";
	result.stage = "structure-verification";
	result.reason = "unsupported-regionvm-structure-proof";
	std::string error;
	ASSERT_TRUE(WriteBuildResult(result, scratch.root(), error)) << error;
	scratch.AddRun(result);
	std::string coverage;
	ASSERT_TRUE(ReadText(result.directory, "coverage.json", coverage));
	EXPECT_NE(std::string::npos, coverage.find("\"materialized\": 1, \"linked\": 1, \"staged_layout_verified\": 1, \"verified\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"status\": \"staged-layout-verified\", \"execution_status\": \"not_run\""));
	EXPECT_NE(std::string::npos, coverage.find("\"installed_entry_rva\": 8192, \"native_code\": [{\"rva\":8192,\"size\":32}]"));
	EXPECT_NE(std::string::npos, coverage.find("\"actual_profile\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"publication_file\": null"));
	EXPECT_NE(std::string::npos, coverage.find("\"product_pe_sha256\": null"));

	result.max_profile_verified = true;
	result.status = "verified";
	result.stage = "verification";
	result.reason.clear();
	result.original_target.observation = TargetState::Observation::Absent;
	ASSERT_TRUE(WriteBuildResult(result, scratch.root(), error)) << error;
	scratch.AddRun(result);
	ASSERT_TRUE(ReadText(result.directory, "coverage.json", coverage));
	EXPECT_NE(std::string::npos, coverage.find("\"materialized\": 1, \"linked\": 1, \"staged_layout_verified\": 1, \"verified\": 1"));
	EXPECT_NE(std::string::npos, coverage.find("\"status\": \"verified\", \"execution_status\": \"not_run\""));
	EXPECT_NE(std::string::npos, coverage.find("\"actual_profile\": \"max\""));
	EXPECT_NE(std::string::npos, coverage.find("\"publication_file\": \"publication.json\""));
	EXPECT_NE(std::string::npos, coverage.find("\"product_pe_sha256\": null"));
	std::string evidence;
	ASSERT_TRUE(ReadText(result.directory, "evidence.json", evidence));
	EXPECT_NE(std::string::npos, evidence.find("\"product_pe_sha256\": null"));
	EXPECT_NE(std::string::npos, evidence.find(std::string("\"verified_staged_pe_sha256\": \"") + abc_digest + "\""));
	EXPECT_EQ(std::string::npos, evidence.find("\"original_target\""));
	EXPECT_FALSE(WritePublicationReceipt(result, error));
	std::string receipt;
	EXPECT_FALSE(ReadText(result.directory, "publication.json", receipt));

	result.stage = "publication";
	result.status = "published";
	ASSERT_TRUE(WritePublicationReceipt(result, error)) << error;
	ASSERT_TRUE(ReadText(result.directory, "publication.json", receipt));
	RecordProperty("successful_receipt", receipt);
	EXPECT_NE(std::string::npos, receipt.find(result.run_id));
	EXPECT_NE(std::string::npos, receipt.find(abc_digest));
	EXPECT_NE(std::string::npos, receipt.find("\"status\": \"published\""));
	EXPECT_EQ(std::string::npos, receipt.find("\"reason\""));
	EXPECT_EQ(std::string::npos, receipt.find("\"detail\""));
	EXPECT_EQ(std::string::npos, receipt.find("\"original_target\""));
	EXPECT_EQ(std::string::npos, receipt.find("\"operation\""));
	std::string temp;
	EXPECT_FALSE(ReadText(result.directory, "publication.tmp", temp));
}

TEST(RegionVMReportTest, CommittedOutputSurvivesReceiptFailureWithStrictWarnings)
{
	for (const bool block_receipt : {false, true}) {
		SCOPED_TRACE(block_receipt ? "receipt blocked" : "receipt writable");
		ScratchDirectory scratch;
		ASSERT_FALSE(scratch.root().empty());
		const auto target = os::CombinePaths(scratch.root().c_str(), "output.bin");
		scratch.AddFile(target);
		FileStream original;
		ASSERT_TRUE(original.Open(target.c_str(), fmCreate | fmOpenWrite | fmShareExclusive));
		ASSERT_EQ(3u, original.Write("old", 3));
		original.Close();

		BuildResult report;
		report.requested = true;
		Watermark watermark(nullptr, "test watermark", "01234567", 12, true);
		std::string error;
		RegionVMTransaction transaction;
		ASSERT_TRUE(transaction.Begin(target, error)) << error;
		const HANDLE writer = transaction.DuplicateWriter(error);
		ASSERT_NE(INVALID_HANDLE_VALUE, writer) << error;
		DWORD written = 0;
		ASSERT_TRUE(WriteFile(writer, "abc", 3, &written, nullptr));
		ASSERT_EQ(3u, written);
		const auto verify_fixture = [&](HANDLE file, std::string &problem) {
			if (!Sha256(file, report.output_sha256) || report.output_sha256 != abc_digest)
				return false;
			// A byte-only fixture exercises post-publication handling without running PE verification.
			report.staged_image_verified = true;
			report.max_profile_verified = true;
			report.stage = "verification";
			report.status = "verified";
			if (!WriteBuildResult(report, scratch.root(), problem))
				return false;
			scratch.AddRun(report);
			return true;
		};
		ASSERT_TRUE(FinalizeStagedOutput(transaction, [&] { EXPECT_TRUE(CloseHandle(writer)); }, {}, verify_fixture, error, &report)) << error;
		std::string contents, evidence_before, coverage_before;
		ASSERT_TRUE(ReadText(scratch.root(), "output.bin", contents));
		EXPECT_EQ("abc", contents);
		EXPECT_EQ(12u, watermark.use_count());
		ASSERT_TRUE(ReadText(report.directory, "evidence.json", evidence_before));
		ASSERT_TRUE(ReadText(report.directory, "coverage.json", coverage_before));

		if (block_receipt) {
			const auto collision = os::CombinePaths(report.directory.c_str(), "publication.tmp");
			scratch.AddFile(collision);
			FileStream blocker;
			ASSERT_TRUE(blocker.Open(collision.c_str(), fmCreate | fmOpenWrite | fmShareExclusive));
		}

		ConsoleLog log;
		log.set_warnings_as_errors(true);
		testing::internal::CaptureStdout();
		EXPECT_NO_THROW(RecordPublishedOutput(report, &watermark, &log));
		EXPECT_THROW(log.Notify(mtWarning, nullptr, "ordinary warning"), abort_error);
		const std::string diagnostics = testing::internal::GetCapturedStdout();
		RecordProperty(block_receipt ? "blocked_receipt_console" : "writable_receipt_console", diagnostics);
		EXPECT_NE(std::string::npos, diagnostics.find("[" + language[lsError] + "] ordinary warning"));
		EXPECT_EQ("publication", report.stage);
		EXPECT_EQ("published", report.status);
		EXPECT_TRUE(report.reason.empty());
		EXPECT_EQ(13u, watermark.use_count());
		ASSERT_TRUE(ReadText(scratch.root(), "output.bin", contents));
		EXPECT_EQ("abc", contents);

		std::string evidence, coverage, receipt;
		ASSERT_TRUE(ReadText(report.directory, "evidence.json", evidence));
		ASSERT_TRUE(ReadText(report.directory, "coverage.json", coverage));
		EXPECT_EQ(evidence_before, evidence);
		EXPECT_EQ(coverage_before, coverage);
		EXPECT_NE(std::string::npos, evidence.find("\"product_pe_sha256\": null"));
		EXPECT_EQ(!block_receipt, ReadText(report.directory, "publication.json", receipt));
		const std::string receipt_warning = "[" + language[lsWarning] + "] [regionvm-publication-evidence-failed] report-file-create";
		if (block_receipt)
			EXPECT_NE(std::string::npos, diagnostics.find(receipt_warning)) << diagnostics;
		else {
			EXPECT_NE(std::string::npos, receipt.find(report.run_id));
			EXPECT_NE(std::string::npos, receipt.find(abc_digest));
			EXPECT_EQ(std::string::npos, diagnostics.find("regionvm-publication-evidence-failed")) << diagnostics;
		}
	}
}

TEST(RegionVMReportTest, CountsPublishedWatermarkWhenNotificationThrows)
{
	class FailingWatermark : public Watermark {
	public:
		using Watermark::Watermark;
		void Notify(MessageType, IObject *, const std::string &) const override
		{
			throw std::runtime_error("unable to notify watermark change");
		}
	};

	BuildResult report;
	FailingWatermark watermark(nullptr, "test watermark", "01234567", 12, true);
	ConsoleLog log;
	log.set_warnings_as_errors(true);

	testing::internal::CaptureStdout();
	EXPECT_NO_THROW(RecordPublishedOutput(report, &watermark, &log));
	const std::string diagnostics = testing::internal::GetCapturedStdout();
	EXPECT_EQ(13u, watermark.use_count());
	EXPECT_EQ("published", report.status);
	EXPECT_NE(std::string::npos, diagnostics.find("[" + language[lsWarning] +
		"] [regionvm-watermark-update-failed] unable to notify watermark change")) << diagnostics;
}

TEST(RegionVMReportTest, RecordsPublicationFailureAfterVerifyingStageBytes)
{
	for (const bool occupy_target : {false, true}) {
		SCOPED_TRACE(occupy_target ? "rename blocked" : "target changed");
		ScratchDirectory scratch;
		ASSERT_FALSE(scratch.root().empty());
		const std::string target = os::CombinePaths(scratch.root().c_str(), "output.bin");
		scratch.AddFile(target);
		FileStream original;
		ASSERT_TRUE(original.Open(target.c_str(), fmCreate | fmOpenWrite | fmShareExclusive));
		ASSERT_EQ(3u, original.Write("old", 3));
		original.Close();

		BuildResult report;
		report.requested = true;
		std::string error;
		std::string evidence_before;
		std::string coverage_before;
		const auto target_path = os::FromUTF8(target);
		const HANDLE baseline = CreateFileW(target_path.c_str(), FILE_READ_ATTRIBUTES,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
		ASSERT_NE(INVALID_HANDLE_VALUE, baseline);
		FILE_ID_INFO old_identity{};
		FILE_BASIC_INFO old_times{};
		EXPECT_TRUE(GetFileInformationByHandleEx(baseline, FileIdInfo, &old_identity, sizeof(old_identity)));
		EXPECT_TRUE(GetFileInformationByHandleEx(baseline, FileBasicInfo, &old_times, sizeof(old_times)));
		EXPECT_TRUE(CloseHandle(baseline));
		std::string old_file_id;
		for (const BYTE byte : old_identity.FileId.Identifier) {
			const char hex[] = "0123456789abcdef";
			old_file_id += hex[byte >> 4];
			old_file_id += hex[byte & 0x0f];
		}
		HANDLE occupied = INVALID_HANDLE_VALUE;
		{
			RegionVMTransaction transaction;
			ASSERT_TRUE(transaction.Begin(target, error)) << error;
			const HANDLE writer = transaction.DuplicateWriter(error);
			ASSERT_NE(INVALID_HANDLE_VALUE, writer) << error;
			DWORD written = 0;
			ASSERT_TRUE(WriteFile(writer, "abc", 3, &written, nullptr));
			ASSERT_EQ(3u, written);
			const auto verify = [&](HANDLE reader, std::string &problem) {
				if (!Sha256(reader, report.output_sha256) || report.output_sha256 != abc_digest)
					return false;
				report.staged_image_verified = true;
				report.max_profile_verified = true;
				report.stage = "verification";
				report.status = "verified";
				if (!WriteBuildResult(report, scratch.root(), problem))
					return false;
				scratch.AddRun(report);
				EXPECT_TRUE(ReadText(report.directory, "evidence.json", evidence_before));
				EXPECT_TRUE(ReadText(report.directory, "coverage.json", coverage_before));
				if (occupy_target) {
					occupied = CreateFileW(target_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
					return occupied != INVALID_HANDLE_VALUE;
				}
				const HANDLE file = CreateFileW(target_path.c_str(), FILE_WRITE_ATTRIBUTES,
					FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
				if (file == INVALID_HANDLE_VALUE)
					return false;
				const FILETIME modified{1024, 1024};
				const bool changed = SetFileTime(file, nullptr, nullptr, &modified) != FALSE;
				EXPECT_TRUE(CloseHandle(file));
				return changed;
			};
			EXPECT_FALSE(FinalizeStagedOutput(transaction, [&] { EXPECT_TRUE(CloseHandle(writer)); }, {}, verify, error, &report)) << error;
			if (occupied != INVALID_HANDLE_VALUE)
				EXPECT_TRUE(CloseHandle(occupied));
		}

		EXPECT_EQ("publication", report.stage);
		EXPECT_EQ("error", report.status);
		EXPECT_EQ("regionvm-publish-failed", report.reason);
		EXPECT_EQ(error, report.detail);
		RecordProperty(occupy_target ? "rename_error" : "target_check_error", error);
		if (occupy_target) {
			EXPECT_STREQ("SetFileInformationByHandle(FileRenameInfo)", report.transaction_failure.operation);
			EXPECT_TRUE(report.transaction_failure.win32_error == ERROR_ACCESS_DENIED ||
				report.transaction_failure.win32_error == ERROR_SHARING_VIOLATION || report.transaction_failure.win32_error == ERROR_LOCK_VIOLATION);
			EXPECT_TRUE(error.find("transaction-target-occupied") == 0 || error.find("transaction-target-replace") == 0) << error;
		} else {
			EXPECT_STREQ("compare-target-identity", report.transaction_failure.operation);
			EXPECT_EQ(ERROR_SUCCESS, report.transaction_failure.win32_error);
			EXPECT_EQ("transaction-target-changed", error);
		}
		std::string evidence, coverage, receipt, contents;
		ASSERT_TRUE(ReadText(report.directory, "evidence.json", evidence));
		ASSERT_TRUE(ReadText(report.directory, "coverage.json", coverage));
		ASSERT_TRUE(ReadText(report.directory, "publication.json", receipt));
		RecordProperty(occupy_target ? "blocked_rename_receipt" : "target_change_receipt", receipt);
		EXPECT_EQ(evidence_before, evidence);
		EXPECT_EQ(coverage_before, coverage);
		EXPECT_NE(std::string::npos, receipt.find(report.run_id));
		EXPECT_NE(std::string::npos, receipt.find("\"stage\": \"publication\""));
		EXPECT_NE(std::string::npos, receipt.find("\"status\": \"error\""));
		EXPECT_NE(std::string::npos, receipt.find("\"reason\": \"regionvm-publish-failed\""));
		EXPECT_NE(std::string::npos, receipt.find(error));
		EXPECT_NE(std::string::npos, receipt.find("\"product_pe_sha256\": null"));
		EXPECT_NE(std::string::npos, receipt.find("\"source_rva\": null"));
		ASSERT_NE(nullptr, report.transaction_failure.operation);
		EXPECT_NE(std::string::npos, receipt.find(std::string("\"operation\": \"") + report.transaction_failure.operation + "\""));
		const std::string win32_error = occupy_target ? std::to_string(report.transaction_failure.win32_error) : "null";
		EXPECT_NE(std::string::npos, receipt.find("\"win32_error\": " + win32_error + ','));
		EXPECT_NE(std::string::npos, receipt.find("\"original_target\": {\"state\": \"present\""));
		EXPECT_NE(std::string::npos, receipt.find("\"volume_serial_number\": \"" + std::to_string(old_identity.VolumeSerialNumber) + "\""));
		EXPECT_NE(std::string::npos, receipt.find("\"file_id\": \"" + old_file_id + "\""));
		EXPECT_NE(std::string::npos, receipt.find("\"size_bytes\": \"3\""));
		EXPECT_NE(std::string::npos, receipt.find("\"last_write_time_100ns\": \"" + std::to_string(old_times.LastWriteTime.QuadPart) + "\""));
		EXPECT_NE(std::string::npos, receipt.find("\"change_time_100ns\": \"" + std::to_string(old_times.ChangeTime.QuadPart) + "\""));
		EXPECT_NE(std::string::npos, receipt.find(std::string("\"verified_staged_pe_sha256\": \"") + abc_digest + "\""));
		EXPECT_TRUE(ReadText(scratch.root(), "output.bin", contents));
		EXPECT_EQ("old", contents);
	}
}

} // namespace

#endif
