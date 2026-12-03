#ifndef REGIONVM_PRODUCT_H
#define REGIONVM_PRODUCT_H

#include "regionvm_selection.h"

#include <functional>

class Script;

namespace regionvm {

struct BuildContext {
	explicit BuildContext(const SelectionPlan &plan) : selection(plan) {}

	const SelectionPlan &selection;
	std::vector<EffectiveMemberSelection> frozen_members;
	ProjectError error;
	std::function<bool(HANDLE, std::string &)> verify_staged_image;
};

bool RunProjectScript(IArchitecture &input, Script &script, BuildContext &build);
bool CompileRegionVMArchitecture(IArchitecture &architecture, Script *script, BuildContext &build);

} // namespace regionvm

#endif
