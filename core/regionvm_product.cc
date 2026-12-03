#include "objects.h"
#include "files.h"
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

	return project_xml::Fail(build.error, SourceLocation(), "backend-not-ready", language[lsRegionVMBackendNotReady]);
}

} // namespace regionvm
