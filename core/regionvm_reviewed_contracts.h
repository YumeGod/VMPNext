#ifndef REGIONVM_REVIEWED_CONTRACTS_H
#define REGIONVM_REVIEWED_CONTRACTS_H

#include "regionvm_interface_evidence.h"

class IArchitecture;

namespace regionvm {

struct ReviewedBorrowWindow {
	uint32_t argument = 0;
	int64_t original_stack_offset = 0;
	uint32_t bytes = 0;
};

struct VerifiedInterfaceContract {
	std::string id;
	uint32_t version = 0;
	std::string descriptor_id;
	uint32_t call_rva = 0;
	uint32_t iat_rva = 0;
	uint32_t source_target_rva = 0;
	bool source_target_is_iat = false;
	uint32_t callee_rva = 0;
	uint32_t callback_rva = 0;
	uint32_t callback_argument = uint32_t(-1);
	std::string callback_descriptor_id;
	std::string callee_sha256;
	std::string pdb_sha256;
	std::string callback_pdb_sha256;
	std::string callback_image_sha256;
	std::string source_region;
	uint32_t source_effect = uint32_t(-1);
	uint32_t sret_bytes = 0;
	SynchronousCalleeEvidence synchronous_callee;
	SynchronousBodyEvidence synchronous_body;
	uint32_t synchronous_reentry_frame_bytes = 0;
	bool synchronous_callback = false;
	bool synchronous_exception = false;
	bool reviewed_effects = false;
	std::vector<ReviewedBorrowWindow> borrowed_stack;
};

bool VerifyReviewedInterfaces(const ProjectConfig &project, IArchitecture &image, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings,
	const std::vector<Win64CallFrame> &frames, const std::vector<InterfaceEvidenceMatch> &matches,
	std::vector<VerifiedInterfaceContract> &verified, ProjectError &error);

} // namespace regionvm

#endif
