#ifndef REGIONVM_PRODUCT_H
#define REGIONVM_PRODUCT_H

#include "regionvm_abi_win64.h"
#include "regionvm_interface_evidence.h"
#include "regionvm_regions.h"
#include "regionvm_reviewed_contracts.h"
#include "regionvm_rewrite.h"
#include "regionvm_report.h"
#include "regionvm_selection.h"
#include "regionvm_source_ir.h"
#include "regionvm_transaction.h"
#include "regionvm_verify.h"

#include <functional>
#include <memory>

class Script;
class Core;
class ILog;
class Watermark;
struct CompileOptions;

namespace regionvm {

class StagedOutputView {
public:
	StagedOutputView(Core &core, IFile &image, const std::string &path);
	~StagedOutputView();
	StagedOutputView(const StagedOutputView &) = delete;
	StagedOutputView &operator=(const StagedOutputView &) = delete;
	void DetachOutput();
	bool CompilePolicyOutput(IFile &output, CompileOptions &options);

private:
	Core &core_;
};

struct BuildContext {
	BuildContext(const ProjectConfig &project_config, const SelectionPlan &plan, const std::string &directory,
		BuildSeed &reported_seed, bool analyze_source_only = false)
		: project(project_config), selection(plan), project_directory(directory), build_seed(reported_seed),
		  source_only(analyze_source_only) {}

	void CheckCancellation() const
	{
		if (check_cancellation)
			check_cancellation();
	}

	const ProjectConfig &project;
	const SelectionPlan &selection;
	const std::string project_directory;
	BuildSeed &build_seed;
	const bool source_only;
	std::vector<EffectiveMemberSelection> frozen_members;
	IArchitecture *source_architecture = nullptr;
	StagedOutputView *staged_view = nullptr;
	SourceImageSnapshot source_image;
	std::shared_ptr<SourceAnalysis> source_analysis;
	std::shared_ptr<RegionOwnershipPlan> ownership_plan;
	std::shared_ptr<std::vector<SourceRegionIR>> source_regions;
	std::shared_ptr<InterfaceBindingPlan> interface_bindings;
	std::shared_ptr<std::vector<Win64CallFrame>> call_frames;
	std::shared_ptr<std::vector<InterfaceEvidenceMatch>> interface_evidence;
	std::shared_ptr<std::vector<VerifiedInterfaceContract>> verified_contracts;
	std::shared_ptr<std::vector<SourceVerification>> source_verifications;
	std::shared_ptr<std::vector<RegionRewrite>> region_rewrites;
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
	PackSectionObservations packing;
	const char *stage = "before-compilation";
	ProjectError error;
	std::function<void()> check_cancellation;
	std::function<bool(HANDLE, std::vector<VerifiedMemberLocation> &, ProjectError &)> verify_staged_image;
	std::function<bool(HANDLE, std::string &)> verify_max_profile;
};

bool RunProjectScript(IArchitecture &input, Script &script, BuildContext &build);
bool AnalyzeRegionVMArchitecture(IArchitecture &architecture, const CompileOptions &options, BuildContext &build);
bool CompileRegionVMArchitecture(IArchitecture &architecture, CompileOptions &options, BuildContext &build);

#ifdef _WIN32
bool FinalizeStagedOutput(RegionVMTransaction &transaction, const std::function<void()> &close_writer,
	const std::function<void()> &final_hook, const RegionVMTransaction::Validator &verify, std::string &error,
	BuildResult *report = nullptr, const std::function<void()> &before_replace = {});
void RecordPublishedOutput(BuildResult &report, Watermark *watermark, ILog *log);
#endif

} // namespace regionvm

#endif
