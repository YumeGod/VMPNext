#ifndef REGIONVM_INTERFACE_EVIDENCE_H
#define REGIONVM_INTERFACE_EVIDENCE_H

#include "regionvm_abi_win64.h"
#include "regionvm_pdb_signature.h"
#include "regionvm_source_ir.h"

#include <memory>
#include <set>

namespace regionvm {

struct InterfaceArtifactDigest {
	std::string kind;
	std::string sha256;
	std::string resolved_path;
	uint32_t version = 0;
};

struct InterfaceEvidenceClaim {
	std::string field;
	std::string value;
	uint32_t argument = uint32_t(-1);
};

struct SRetBufferCopy {
	uint32_t rva = 0;
	int64_t source_stack_offset = 0;
	uint32_t destination_offset = 0;
	uint32_t bytes = 0;
};

struct SRetCalleeEvidence {
	std::vector<uint32_t> return_rvas;
	std::vector<uint32_t> buffer_write_rvas;
	std::vector<SRetBufferCopy> buffer_copies;
	uint32_t unproved_rva = 0;
	bool same_return_pointer = false;
	bool confined_buffer_effects = false;
};

struct SynchronousBorrowPointer {
	uint32_t argument = 0;
	uint32_t offset = 0;
};

struct SynchronousBorrowAccess {
	SynchronousBorrowPointer pointer;
	uint16_t bytes = 0;
};

struct SynchronousBodyEvidence {
	std::shared_ptr<const SourceRegionIR> source;
	std::map<SourceEffectId, int64_t> stack_offsets;
	uint32_t fixed_frame_bytes = 0;
	std::set<SourceEffectId> unwind_divides;
	std::map<SourceEffectId, SynchronousBorrowAccess> borrowed_accesses;
};

struct SynchronousCalleeEvidence : SynchronousBodyEvidence {
	uint32_t image_size = 0;
	uint32_t call_rva = 0;
	uint32_t continuation_rva = 0;
	uint32_t effect = uint32_t(-1);
	uint32_t exception_rva = 0;
	int64_t stack_offset = 0;
	std::vector<Win64ArgumentWitness> call_arguments;
	std::map<uint32_t, SynchronousBorrowPointer> callback_borrows;
};

struct InterfaceEvidenceMatch {
	std::string descriptor_id;
	std::string manifest_sha256;
	std::string callee_sha256;
	uint32_t callee_rva = 0;
	bool has_compiler_signature = false;
	InterfaceSignature compiler_signature;
	std::vector<CompilerCallbackSignature> compiler_callbacks;
	SynchronousCalleeEvidence synchronous;
	SRetCalleeEvidence sret;
	std::string pdb_sha256;
	std::vector<uint32_t> source_callsites;
	std::vector<InterfaceEvidenceClaim> claims;
	std::vector<InterfaceArtifactDigest> proof_references;
	std::vector<InterfaceArtifactDigest> fixture_references;
};

SynchronousBodyEvidence InspectSynchronousCallbackEntry(const SourceAnalysis &source, uint32_t entry_rva, const Win64CallShape &shape);

bool MatchInterfaceEvidence(const ProjectConfig &project, const std::string &project_directory,
	const SourceAnalysis &source, const InterfaceBindingPlan &bindings, const std::vector<Win64CallFrame> &frames,
	std::vector<InterfaceEvidenceMatch> &matches, ProjectError &error);

} // namespace regionvm

#endif
