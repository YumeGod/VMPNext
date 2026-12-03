#ifndef REGIONVM_PRODUCT_H
#define REGIONVM_PRODUCT_H

#include "regionvm_regions.h"
#include "regionvm_selection.h"
#include "regionvm_transaction.h"

#include <functional>
#include <memory>

class Script;
class Core;

namespace regionvm {

class StagedOutputView {
public:
	StagedOutputView(Core &core, IFile &image, const std::string &path);
	~StagedOutputView();
	StagedOutputView(const StagedOutputView &) = delete;
	StagedOutputView &operator=(const StagedOutputView &) = delete;
	void DetachOutput();

private:
	Core &core_;
};

struct BuildContext {
	explicit BuildContext(const SelectionPlan &plan) : selection(plan) {}

	const SelectionPlan &selection;
	std::vector<EffectiveMemberSelection> frozen_members;
	IArchitecture *source_architecture = nullptr;
	SourceImageSnapshot source_image;
	std::shared_ptr<SourceAnalysis> source_analysis;
	std::shared_ptr<RegionOwnershipPlan> ownership_plan;
	bool source_analysis_complete = false;
	ProjectError error;
	std::function<bool(HANDLE, std::string &)> verify_staged_image;
};

bool RunProjectScript(IArchitecture &input, Script &script, BuildContext &build);
bool CompileRegionVMArchitecture(IArchitecture &architecture, Script *script, BuildContext &build);

#ifdef _WIN32
bool FinalizeStagedOutput(RegionVMTransaction &transaction, const std::function<void()> &close_writer,
	const std::function<void()> &final_hook, const RegionVMTransaction::Validator &verify, std::string &error);
#endif

} // namespace regionvm

#endif
