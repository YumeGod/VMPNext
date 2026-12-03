#ifndef REGIONVM_SELECTION_H
#define REGIONVM_SELECTION_H

#include "regionvm_config.h"
#include <map>

class IArchitecture;
class IFile;
class IFunction;
class Folder;

namespace regionvm {

struct ProcedureDeclaration {
	SourceLocation location;
	std::string raw_selector;
	std::string architecture;
	std::string map_name;
	std::string address_text;
	std::string index_text;
	std::string type_text;
	std::string included_text;
	std::string options_text;
	std::string folder_text;
	std::string break_offset_text;
	std::vector<std::string> external_offsets;
	uint64_t address = 0;
	uint32_t map_index = uint32_t(-1);
	uint32_t compilation_type = 0;
	uint32_t options = 0;
	uint32_t folder_index = 0;
	uint32_t break_offset = 0;
	bool included = true;
	bool valid_address = true;
	bool valid_index = true;
	bool valid_type = true;
	bool valid_inclusion = true;
	bool valid_options = true;
	bool valid_folder = true;
	bool valid_break_offset = true;
};

struct SelectionRequest {
	std::vector<Region> regions;
	std::vector<ProcedureDeclaration> procedures;
};

struct SelectedMember {
	std::string region_id;
	Selector selector;
	uint64_t address = 0;
	uint32_t rva = 0;
	std::vector<size_t> procedure_indices;
	std::vector<uint64_t> map_candidates;
	uint8_t sdk_type = 0xff;
	bool sdk_lock_to_key = false;
	uint32_t procedure_options = 0;
	size_t folder_source = size_t(-1);
	size_t break_source = size_t(-1);
	std::map<uint32_t, size_t> external_sources;
};

struct SelectionPlan {
	std::vector<ProcedureDeclaration> procedures;
	std::vector<SelectedMember> members;
};

struct EffectiveMemberSelection {
	std::string name;
	uint32_t options = 0;
	uint64_t break_address = 0;
	std::vector<uint64_t> external_entries;
};

struct SelectionCheckpoint {
	struct Member {
		const IFunction *object = nullptr;
		EffectiveMemberSelection effective;
		bool removed = false;
	};
	std::vector<Member> members;
};

SelectionRequest CaptureSelectionRequest(const ProjectConfig &config, const TiXmlDocument &document);
bool ResolveSelections(const IFile *image, const SelectionRequest &request, SelectionPlan &result, ProjectError &error,
	std::vector<uint32_t> *resolved_members = nullptr);
bool MaterializeSelections(IFile &image, const SelectionPlan &plan, ProjectError &error,
	const std::vector<Folder *> &project_folders = {});
bool IsMemberOnlySelection(const SelectionPlan &plan, const IArchitecture &architecture, const IFunction &function);
bool CaptureSelectionCheckpoint(const IArchitecture &architecture, const SelectionPlan &plan,
	SelectionCheckpoint &result, ProjectError &error);
void RecordSelectionRemoval(SelectionCheckpoint &checkpoint, const IFunction &function);
bool ReconcileSelections(const IArchitecture &architecture, const SelectionPlan &plan,
	const SelectionCheckpoint &checkpoint, std::vector<EffectiveMemberSelection> &frozen, ProjectError &error);

} // namespace regionvm

#endif
