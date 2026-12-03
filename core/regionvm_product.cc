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

	return project_xml::Fail(build.error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady]);
}

} // namespace regionvm
