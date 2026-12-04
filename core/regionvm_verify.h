#ifndef REGIONVM_VERIFY_H
#define REGIONVM_VERIFY_H

#include "regionvm_source_ir.h"

namespace regionvm {

enum class SourceVerificationStatus { VerifiedStructure, InvalidStructure, UnresolvedBoundary, UnprovedSemantics };

struct SourceVerification {
	SourceVerificationStatus status = SourceVerificationStatus::InvalidStructure;
	uint32_t rva = 0;
	std::string reason;
	std::string detail;
	size_t checked_blocks = 0;
	size_t checked_edges = 0;
	size_t checked_effects = 0;
	size_t owned_instructions = 0;
	size_t checked_instructions = 0;
	size_t declared_effects = 0;
	std::vector<uint32_t> checked_scalar_move_rvas;

	bool Failed() const
	{
		return status == SourceVerificationStatus::InvalidStructure || status == SourceVerificationStatus::UnprovedSemantics;
	}
};

// Checks the SSA graph, effect schedule and private continuations against original ownership.
// Listed scalar MOV/MOVZX/MOVSX/MOVSXD instructions also have a local proof of their original data and machine state,
// including the effective address for memory operands.
// Guard completeness, alias equivalence and loop invariants require separate obligations.
SourceVerification VerifySourceStructure(const SourceRegionIR &region, const RegionOwnershipPlan &ownership, const SourceAnalysis &source);

} // namespace regionvm

#endif
