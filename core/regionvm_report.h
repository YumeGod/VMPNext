#ifndef REGIONVM_REPORT_H
#define REGIONVM_REPORT_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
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

struct ReportMember {
	std::string region_id;
	std::string input_selector;
	std::string member;
	bool resolved = false;
	bool frozen = false;
	uint32_t source_rva = 0;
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
	std::string diagnostic_selector;
	std::string project_sha256;
	std::string input_sha256;
	std::string configuration_sha256;
	std::string script_sha256;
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
};

bool WriteBuildResult(BuildResult &result, const std::string &root, std::string &error);
bool Sha256(const std::string &data, std::string &hex);
bool Sha256(AbstractStream &stream, std::string &hex);
#ifdef _WIN32
bool Sha256(HANDLE file, std::string &hex);
#endif

} // namespace regionvm

#endif
