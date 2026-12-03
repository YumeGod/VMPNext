#ifndef REGIONVM_REPORT_H
#define REGIONVM_REPORT_H

#include "regionvm_project_xml.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include "regionvm_transaction.h"
#endif

class AbstractStream;

namespace regionvm {

struct SourceAnalysis;
struct RegionOwnershipPlan;
struct SourceRegionIR;
struct InterfaceBindingPlan;
struct Win64CallFrame;
struct InterfaceEvidenceMatch;
struct VerifiedInterfaceContract;
struct SourceVerification;
struct RegionRewrite;

struct VerifiedCodeRange {
	uint32_t rva = 0;
	uint32_t size = 0;
};

struct VerifiedMemberLocation {
	std::string region_id;
	uint32_t source_rva = 0;
	uint32_t entry_rva = 0;
	std::vector<VerifiedCodeRange> code;
};

enum class PackSectionMode : uint8_t { Packed, Excluded, SharedWritable, NoFileData };

struct PackSectionRecord {
	std::string name;
	uint32_t rva = 0;
	size_t original_bytes = 0;
	size_t stored_bytes = 0;
	PackSectionMode mode = PackSectionMode::NoFileData;
};

struct PackSectionObservations {
	std::vector<PackSectionRecord> sections;
};

struct ReportMember {
	std::string region_id;
	std::string input_selector;
	std::string member;
	SourceLocation declaration;
	bool parsed = true;
	bool resolved = false;
	bool frozen = false;
	uint32_t source_rva = 0;
	VerifiedMemberLocation native;
};

enum class BuildSeedMode : uint8_t { Unavailable, Random, Fixed };

struct BuildSeed {
	std::array<uint8_t, 32> value = {};
	BuildSeedMode mode = BuildSeedMode::Unavailable;
};

struct BuildResult {
	bool requested = false;
	bool declarations_captured = false;
	size_t requested_regions = 0;
	std::string run_id;
	std::string directory;
	std::string status;
	std::string stage;
	std::string reason;
	std::string detail;
#ifdef _WIN32
	TransactionFailure transaction_failure;
	TargetState original_target;
#endif
	std::string diagnostic_selector;
	ProjectDiagnosticSource diagnostic_source;
	SourceLocation diagnostic_member_declaration;
	std::string project_sha256;
	std::string input_sha256;
	std::string configuration_sha256;
	std::string script_sha256;
	BuildSeed build_seed;
	std::string output_sha256;
	std::vector<ReportMember> members;
	std::vector<std::string> observed_hooks;
	std::shared_ptr<const SourceAnalysis> source_analysis;
	std::shared_ptr<const RegionOwnershipPlan> ownership_plan;
	std::shared_ptr<const std::vector<SourceRegionIR>> source_regions;
	std::shared_ptr<const InterfaceBindingPlan> interface_bindings;
	std::shared_ptr<const std::vector<Win64CallFrame>> call_frames;
	std::shared_ptr<const std::vector<InterfaceEvidenceMatch>> interface_evidence;
	std::shared_ptr<const std::vector<VerifiedInterfaceContract>> verified_contracts;
	std::shared_ptr<const std::vector<SourceVerification>> source_verifications;
	std::shared_ptr<const std::vector<RegionRewrite>> region_rewrites;
	bool source_analysis_complete = false;
	bool source_lift_complete = false;
	bool call_frames_complete = false;
	bool interface_evidence_matched = false;
	bool interface_contracts_verified = false;
	uint32_t effective_flags = 0;
	uint32_t effective_vm_flags = 0;
	uint32_t effective_sdk_flags = 0;
	std::string effective_section_name;
	bool effective_policy_captured = false;
	bool effective_registered = false;
	PackSectionObservations packing;
	bool staged_image_verified = false;
	bool max_profile_verified = false;
};

bool WriteBuildResult(BuildResult &result, const std::string &root, std::string &error);
bool Sha256(const std::string &data, std::string &hex);
bool Sha256(AbstractStream &stream, std::string &hex);
#ifdef _WIN32
bool Sha256(HANDLE file, std::string &hex);
bool WritePublicationReceipt(const BuildResult &result, std::string &error);
#endif

} // namespace regionvm

#endif
