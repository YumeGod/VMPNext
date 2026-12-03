#include "objects.h"
#include "files.h"
#include "core.h"
#include "lang.h"
#include "script.h"
#include "regionvm_product.h"

namespace regionvm {
namespace {

class ScopedSelectionTracking {
public:
	ScopedSelectionTracking(IFile &image, SelectionCheckpoint &checkpoint)
		: image_(image), previous_(image.SetRegionVMSelectionCheckpoint(&checkpoint)) {}

	~ScopedSelectionTracking() { image_.SetRegionVMSelectionCheckpoint(previous_); }

private:
	IFile &image_;
	SelectionCheckpoint *previous_;
};

bool LinkReviewedCallEffects(BuildContext &build)
{
	for (VerifiedInterfaceContract &contract : *build.verified_contracts) {
		size_t matches = 0;
		for (const SourceRegionIR &region : *build.source_regions) {
			for (const SourceEffect &effect : region.effects) {
				if (effect.kind != SourceEffectKind::UnboundCall || effect.origin.instruction_rva != contract.call_rva ||
					effect.binding_is_iat != contract.source_target_is_iat || effect.binding_rva != contract.source_target_rva)
					continue;
				contract.source_region = region.region_id;
				contract.source_effect = effect.id.index;
				++matches;
			}
		}
		if (matches != 1)
			return project_xml::Fail(build.error, SourceLocation(), "source-call-binding-mismatch", "The verified contract requires one matching original call effect", project_xml::FormatRva(contract.call_rva));
	}
	return true;
}

} // namespace

StagedOutputView::StagedOutputView(Core &core, IFile &image, const std::string &path) : core_(core)
{
	core_.regionvm_staged_path_ = path;
	core_.output_file_ = &image;
	core_.output_architecture_ = nullptr;
}

StagedOutputView::~StagedOutputView()
{
	DetachOutput();
	core_.regionvm_staged_path_.clear();
}

void StagedOutputView::DetachOutput()
{
	core_.output_file_ = nullptr;
	core_.output_architecture_ = nullptr;
}

#ifdef _WIN32
bool FinalizeStagedOutput(RegionVMTransaction &transaction, const std::function<void()> &close_writer,
	const std::function<void()> &final_hook, const RegionVMTransaction::Validator &verify, std::string &error)
{
	close_writer();
	if (!transaction.Seal(error))
		return false;
	if (final_hook)
		final_hook();
	return transaction.Publish(verify, error);
}
#endif

bool RunProjectScript(IArchitecture &input, Script &script, BuildContext &build)
{
	SelectionCheckpoint before;
	if (!CaptureSelectionCheckpoint(input, build.selection, before, build.error))
		return false;

	const ScopedSelectionTracking tracking(*input.owner(), before);
	if (!script.Compile())
		return false;
	std::vector<EffectiveMemberSelection> effective;
	return ReconcileSelections(input, build.selection, before, effective, build.error);
}

bool CompileRegionVMArchitecture(IArchitecture &architecture, Script *script, BuildContext &build)
{
	SelectionCheckpoint before;
	if (!CaptureSelectionCheckpoint(architecture, build.selection, before, build.error))
		return false;

	const ScopedSelectionTracking tracking(*architecture.owner(), before);
	if (script)
		script->DoBeforeCompilation();
	if (!ReconcileSelections(architecture, build.selection, before, build.frozen_members, build.error))
		return false;

	build.stage = "source-analysis";
	if (!build.source_architecture)
		return project_xml::Fail(build.error, SourceLocation(), "missing-source-snapshot", "The build has no original input snapshot");
	build.source_analysis = std::make_shared<SourceAnalysis>();
	if (!AnalyzeSourceImage(*build.source_architecture, build.source_image, build.selection,
		build.frozen_members, *build.source_analysis, build.error))
		return false;
	build.source_analysis_complete = true;
	build.ownership_plan = std::make_shared<RegionOwnershipPlan>();
	if (!BuildRegionOwnership(*build.source_analysis, build.selection, *build.ownership_plan, build.error))
		return false;
	build.stage = "source-lift";
	build.source_regions = std::make_shared<std::vector<SourceRegionIR>>();
	if (!LiftSourceRegions(*build.source_analysis, *build.ownership_plan, *build.source_regions, build.error))
		return false;
	build.source_lift_complete = true;
	build.stage = "call-binding";
	build.interface_bindings = std::make_shared<InterfaceBindingPlan>();
	if (!BindRegionInterfaces(build.project, build.selection, *build.source_analysis, *build.ownership_plan, *build.interface_bindings, build.error))
		return false;
	build.call_frames = std::make_shared<std::vector<Win64CallFrame>>();
	if (!ProveWin64CallFrames(build.project, build.selection, *build.source_analysis, *build.ownership_plan, *build.interface_bindings, *build.call_frames, build.error))
		return false;
	build.call_frames_complete = true;
	build.interface_evidence = std::make_shared<std::vector<InterfaceEvidenceMatch>>();
	if (!MatchInterfaceEvidence(build.project, build.project_directory, *build.source_analysis, *build.interface_bindings,
		*build.call_frames, *build.interface_evidence, build.error))
		return false;
	build.interface_evidence_matched = true;
	build.verified_contracts = std::make_shared<std::vector<VerifiedInterfaceContract>>();
	if (!VerifyReviewedInterfaces(build.project, *build.source_architecture, *build.source_analysis, *build.ownership_plan,
		*build.interface_bindings, *build.call_frames, *build.interface_evidence, *build.verified_contracts, build.error) || !LinkReviewedCallEffects(build))
		return false;
	build.interface_contracts_verified = true;
	build.stage = "source-verification";
	build.source_verifications = std::make_shared<std::vector<SourceVerification>>();
	for (const SourceRegionIR &region : *build.source_regions) {
		build.source_verifications->push_back(VerifySourceStructure(region, *build.ownership_plan));
		const SourceVerification &result = build.source_verifications->back();
		if (result.status == SourceVerificationStatus::InvalidStructure) {
			const std::string selector = result.rva ? "Region=" + region.region_id + ", RVA=" + project_xml::FormatRva(result.rva) : region.region_id;
			return project_xml::Fail(build.error, SourceLocation(), result.reason, result.detail, selector);
		}
	}

	build.stage = "region-rewrite";
	build.region_rewrites = std::make_shared<std::vector<RegionRewrite>>();
	for (const SourceRegionIR &source : *build.source_regions) {
		RegionRewrite rewrite;
		rewrite.region_id = source.region_id;
		if (!PlanRegionCandidates(source, rewrite.candidates, build.error))
			return false;
		build.region_rewrites->push_back(std::move(rewrite));
	}
	build.stage = "backend";
	return project_xml::Fail(build.error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady]);
}

} // namespace regionvm
