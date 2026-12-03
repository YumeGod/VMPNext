#ifndef REGIONVM_PREDICATION_H
#define REGIONVM_PREDICATION_H

#include "regionvm_source_ir.h"

namespace regionvm {

struct PredicatedArm {
	std::vector<SourceBlockId> blocks;
	// The first edge selects this arm. The last edge reaches the join.
	std::vector<SourceEdgeId> edges;
};

struct PredicatedPhi {
	SourceValueId result;
	std::array<SourceValueId, 2> incoming;
};

struct PredicationPlan {
	SourceBlockId decision;
	SourceValueId predicate;
	SourceBlockId join;
	// Arm zero is the original not-taken path, arm one the taken path.
	std::array<PredicatedArm, 2> arms;
	std::vector<PredicatedPhi> phis;
};

bool ProvePredication(const SourceRegionIR &source, SourceBlockId decision, PredicationPlan &plan, ProjectError &error);
bool VerifyPredication(const SourceRegionIR &source, const PredicationPlan &plan, ProjectError &error);
bool SamePredication(const PredicationPlan &left, const PredicationPlan &right);

} // namespace regionvm

#endif
