#ifndef REGIONVM_PE_ARTIFACT_H
#define REGIONVM_PE_ARTIFACT_H

#include "regionvm_host_win64.h"
#include "regionvm_report.h"

#ifdef _WIN32
#include <windows.h>
#endif

namespace regionvm {

struct RegionPeBundleLocation {
	std::string region_id;
	uint64_t file_offset = 0;
	uint32_t size = 0;
};

struct RegionPeReturnLocation {
	std::string region_id;
	uint32_t original_rva = 0;
	uint32_t installed_rva = 0;
	SourceEffectId effect;
	SourceEdgeId normal;
	SourceEdgeId fault;
};

struct RegionPeSourceSplit {
	uint32_t emitted_rva = 0;
	uint32_t original_rva = 0;
	std::string original_section_name;
	bool required_on_disk = false;
	bool excluded_by_project = false;
};

struct RegionPeProtectedImports {
	bool required = false;
	uint32_t table_rva = 0;
	uint32_t table_size = 0;
	uint32_t string_key = 0;
};

struct RegionPeHostProjection {
	std::string region_id;
	uint32_t native_entry_rva = 0;
	uint32_t code_size = 0;
	Win64HostInspection inspection;
};

struct RegionPeExportTarget {
	uint32_t direct_rva = 0;
	std::string forwarder;
	bool operator==(const RegionPeExportTarget &other) const
	{
		return direct_rva == other.direct_rva && forwarder == other.forwarder;
	}
};

struct RegionPePublicExports {
	bool is_dll = false;
	std::vector<std::pair<uint32_t, RegionPeExportTarget>> ordinals;
	std::vector<std::pair<std::string, uint32_t>> names;
};

struct RegionPeArtifact {
	std::vector<uint8_t> bytes;
	RegionPePublicExports source_exports;
	std::vector<VerifiedMemberLocation> locations;
	std::vector<RegionPeBundleLocation> bundles;
	std::vector<RegionPeReturnLocation> returns;
	std::vector<VerifiedCodeRange> original_patches;
	std::vector<SourceImport> native_imports;
	std::vector<RegionPeSourceSplit> source_splits;
	RegionPeProtectedImports protected_imports;
	std::vector<RegionPeHostProjection> host_projections;
	uint32_t code_rva = 0;
	uint32_t metadata_rva = 0;
	uint32_t exception_directory_rva = 0;
	uint32_t exception_directory_size = 0;
};

bool AssembleRegionPeArtifact(const SourceImageSnapshot &snapshot, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const std::vector<Win64HostRoutine> &routines, RegionPeArtifact &artifact, ProjectError &error,
	const std::string &code_section_name = ".rvmx");

#ifdef _WIN32
bool VerifyRegionPeArtifact(HANDLE staged, const RegionPeArtifact &expected,
	std::vector<VerifiedMemberLocation> &locations, std::string &error);
bool ObservePackedRegionPeArtifact(HANDLE staged, const RegionPeArtifact &expected,
	std::vector<VerifiedMemberLocation> &locations, std::vector<RegionPeBundleLocation> &actual_bundles, ProjectError &failure,
	bool require_packing = true);
#endif

} // namespace regionvm

#endif
