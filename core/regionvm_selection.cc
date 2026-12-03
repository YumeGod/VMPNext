#include "precompiled.h"
#include "regionvm_selection.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "pefile.h"
#include "../third-party/tinyxml/tinyxml.h"

#include <cerrno>
#include <cstdlib>
#include <limits>
#include <utility>

namespace regionvm {
namespace {

using namespace project_xml;

void CaptureAttribute(const TiXmlElement &node, const char *name, std::string &value, std::string *selector = nullptr)
{
	const char *attribute = node.Attribute(name);
	if (!attribute)
		return;
	value = attribute;
	if (selector) {
		if (!selector->empty())
			*selector += ", ";
		*selector += std::string(name) + "=" + value;
	}
}

bool ReadProcedureUnsigned(const TiXmlElement &node, const char *name, uint32_t &value, uint32_t maximum = uint32_t(-1))
{
	const char *text = node.Attribute(name);
	return !text || ParseUnsigned(text, value, maximum);
}

bool ReadProcedureAddress(const char *text, uint64_t &candidate)
{
	if (!text)
		return true;
	char *end = nullptr;
	errno = 0;
	const auto value = std::strtoull(text, &end, 0);
	if (end == text || errno == ERANGE)
		return false;
	// Keep a valid prefix only for matching a malformed declaration to a selected owner.
	candidate = value;
	return *end == '\0' && *text >= '0' && *text <= '9';
}

ProcedureDeclaration CaptureProcedure(const TiXmlElement &node)
{
	ProcedureDeclaration procedure;
	procedure.location = Location(node);
	CaptureAttribute(node, "Architecture", procedure.architecture, &procedure.raw_selector);
	CaptureAttribute(node, "MapAddress", procedure.map_name, &procedure.raw_selector);
	CaptureAttribute(node, "Address", procedure.address_text, &procedure.raw_selector);
	CaptureAttribute(node, "Index", procedure.index_text, &procedure.raw_selector);
	CaptureAttribute(node, "CompilationType", procedure.type_text);
	CaptureAttribute(node, "IncludedInCompilation", procedure.included_text);
	CaptureAttribute(node, "Options", procedure.options_text);
	CaptureAttribute(node, "Folder", procedure.folder_text);
	CaptureAttribute(node, "BreakOffset", procedure.break_offset_text);
	for (auto child = node.FirstChildElement("ExtOffset"); child; child = child->NextSiblingElement("ExtOffset")) {
		const char *text = child->GetText();
		procedure.external_offsets.emplace_back(text ? text : "");
	}
	procedure.valid_address = ReadProcedureAddress(node.Attribute("Address"), procedure.address);
	procedure.compilation_type = ctVirtualization;
	procedure.valid_index = ReadProcedureUnsigned(node, "Index", procedure.map_index);
	procedure.valid_type = ReadProcedureUnsigned(node, "CompilationType", procedure.compilation_type, ctUltra);
	procedure.valid_options = ReadProcedureUnsigned(node, "Options", procedure.options);
	procedure.valid_folder = ReadProcedureUnsigned(node, "Folder", procedure.folder_index);
	procedure.valid_break_offset = ReadProcedureUnsigned(node, "BreakOffset", procedure.break_offset);
	procedure.valid_inclusion = node.QueryBoolAttribute("IncludedInCompilation", &procedure.included) != TIXML_WRONG_TYPE;
	return procedure;
}

const PEArchitecture *Win64Architecture(const IFile *image)
{
	const auto *pe = dynamic_cast<const PEFile *>(image);
	if (!pe || pe->count() != 1)
		return nullptr;
	const auto *architecture = dynamic_cast<const PEArchitecture *>(pe->item(0));
	if (!architecture || architecture->type() != IMAGE_FILE_MACHINE_AMD64 ||
		architecture->cpu_address_size() != osQWord || architecture->image_type() == itDriver || !architecture->visible())
		return nullptr;
	const auto *clr = architecture->command_list()->GetCommandByType(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR);
	return clr && clr->address() ? nullptr : architecture;
}

std::string RegionSelector(const Region &region, const Selector &selector)
{
	return "Region=" + region.id + ", " + selector.raw;
}

std::string SelectedLocation(const SelectedMember &member)
{
	return "Region=" + member.region_id + ", " + member.selector.raw + ", resolved RVA=" + FormatRva(member.rva);
}

bool MemberConflict(ProjectError &error, const SelectedMember &member, const std::string &detail)
{
	error.member_declaration = member.selector.location;
	return Fail(error, member.selector.location, "region-selection-conflict", detail, SelectedLocation(member));
}

bool IsCodeEntry(ObjectType type)
{
	return type == otCode || type == otExport || type == otMarker || type == otAPIMarker;
}

bool IsFileBackedCode(const IArchitecture &architecture, uint64_t address)
{
	const ISection *segment = architecture.segment_list()->GetSectionByAddress(address);
	if (!segment || address < segment->address() || !(segment->memory_type() & mtExecutable))
		return false;
	const uint64_t offset = address - segment->address();
	return offset < segment->physical_size() && uint64_t(segment->physical_offset()) + offset < architecture.size();
}

bool ResolveMember(const IArchitecture &architecture, const Region &region, const Selector &selector, SelectedMember &member, ProjectError &error)
{
	member.region_id = region.id;
	member.selector = selector;
	const auto *symbols = architecture.map_function_list();
	if (selector.map_address.empty()) {
		if (selector.rva > std::numeric_limits<uint64_t>::max() - architecture.image_base())
			return Fail(error, selector.location, "invalid-member-rva", "Member RVA overflows the input image base", RegionSelector(region, selector));
		member.address = architecture.image_base() + selector.rva;
	} else {
		member.map_candidates = symbols->GetAddressListByName(selector.map_address, true);
		if (member.map_candidates.empty()) {
			const bool data = !symbols->GetAddressListByName(selector.map_address, false).empty();
			return Fail(error, selector.location, data ? "non-code-member" : "unresolved-member",
				data ? "Member symbol is data" : "Member symbol was absent from the input code symbols", RegionSelector(region, selector));
		}
		if (!selector.has_index && member.map_candidates.size() != 1)
			return Fail(error, selector.location, "ambiguous-member", "Multiple code symbols match this member; specify a zero-based Index", RegionSelector(region, selector));
		if (selector.has_index && selector.index >= member.map_candidates.size())
			return Fail(error, selector.location, "unresolved-member", "Member Index is outside the code-symbol lookup", RegionSelector(region, selector));
		member.address = member.map_candidates[selector.has_index ? selector.index : 0];
	}

	if (member.address < architecture.image_base() || member.address - architecture.image_base() > std::numeric_limits<uint32_t>::max())
		return Fail(error, selector.location, "invalid-member-rva", "Member is outside the input image RVA range", RegionSelector(region, selector));
	member.rva = static_cast<uint32_t>(member.address - architecture.image_base());
	const auto *symbol = symbols->GetFunctionByAddress(member.address);
	if (symbol && !IsCodeEntry(symbol->type()))
		return Fail(error, selector.location, "non-code-member", "Member resolves to a data, string or import symbol", SelectedLocation(member));
	if (!IsFileBackedCode(architecture, member.address))
		return Fail(error, selector.location, "non-code-member", "Member RVA is outside file-backed executable bytes", SelectedLocation(member));

	const auto *runtime_function = architecture.runtime_function_list()->GetFunctionByAddress(member.address);
	if (!symbol && architecture.entry_point() != member.address && (!runtime_function || runtime_function->begin() != member.address))
		return Fail(error, selector.location, "unproven-member-entry", "Member RVA has no matching code symbol, image entry or runtime-function entry", SelectedLocation(member));
	if (symbol) {
		member.sdk_type = symbol->compilation_type();
		member.sdk_lock_to_key = symbol->lock_to_key();
	}
	if (member.sdk_type != ctNone && member.sdk_type != ctVirtualization)
		return MemberConflict(error, member, "SDK marker locks CompilationType=" + std::to_string(member.sdk_type) + "; RegionVM requires Virtualization");
	return true;
}

std::vector<uint64_t> ProcedureTargets(const IArchitecture &architecture, const ProcedureDeclaration &procedure)
{
	if (!procedure.architecture.empty() && procedure.architecture != architecture.name())
		return {};
	if (procedure.map_name.empty())
		return {procedure.address};
	const auto addresses = architecture.map_function_list()->GetAddressListByName(procedure.map_name, true);
	if (procedure.index_text.empty() || !procedure.valid_index)
		return addresses;
	if (procedure.map_index >= addresses.size())
		return {};
	return {addresses[procedure.map_index]};
}

bool ProcedureConflict(ProjectError &error, const SelectedMember &member, const ProcedureDeclaration &procedure, const std::string &detail)
{
	error.member_declaration = member.selector.location;
	return Fail(error, procedure.location, "region-selection-conflict",
		"Procedure [" + procedure.raw_selector + "] " + detail, SelectedLocation(member));
}

bool BindProcedure(const SelectionPlan &plan, size_t index, SelectedMember &member, ProjectError &error)
{
	const auto &procedure = plan.procedures[index];
	const struct {
		bool valid;
		const char *name;
		const std::string &text;
	} fields[] = {
		{procedure.valid_address, "Address", procedure.address_text},
		{procedure.valid_index, "Index", procedure.index_text},
		{procedure.valid_type, "CompilationType", procedure.type_text},
		{procedure.valid_inclusion, "IncludedInCompilation", procedure.included_text},
		{procedure.valid_options, "Options", procedure.options_text},
		{procedure.valid_folder, "Folder", procedure.folder_text},
		{procedure.valid_break_offset, "BreakOffset", procedure.break_offset_text},
	};
	for (const auto &field : fields) {
		if (!field.valid)
			return ProcedureConflict(error, member, procedure, "has invalid " + std::string(field.name) + "='" + field.text + "'");
	}
	if (!procedure.included || procedure.compilation_type != ctVirtualization) {
		return ProcedureConflict(error, member, procedure, "has CompilationType=" +
			(procedure.type_text.empty() ? "0 (default)" : procedure.type_text) + ", IncludedInCompilation=" +
			(procedure.included_text.empty() ? "true (default)" : procedure.included_text) + ", Options=" +
			(procedure.options_text.empty() ? "0 (default)" : procedure.options_text));
	}
	if (!procedure.folder_text.empty()) {
		if (member.folder_source != size_t(-1)) {
			const auto &first = plan.procedures[member.folder_source];
			if (first.folder_index != procedure.folder_index)
				return ProcedureConflict(error, member, procedure, "has Folder=" + procedure.folder_text +
					" conflicting with Folder=" + first.folder_text + " from Procedure [" + first.raw_selector + "]");
		}
		member.folder_source = index;
	}
	const uint32_t max_offset = std::numeric_limits<uint32_t>::max() - member.rva;
	if (procedure.break_offset) {
		if (procedure.break_offset > max_offset)
			return ProcedureConflict(error, member, procedure, "has BreakOffset outside the image RVA range: " + procedure.break_offset_text);
		if (member.break_source != size_t(-1)) {
			const auto &first = plan.procedures[member.break_source];
			if (first.break_offset != procedure.break_offset)
				return ProcedureConflict(error, member, procedure, "has BreakOffset=" + procedure.break_offset_text +
					" conflicting with BreakOffset=" + first.break_offset_text + " from Procedure [" + first.raw_selector + "]");
		}
		member.break_source = index;
	}
	for (const auto &text : procedure.external_offsets) {
		uint32_t offset;
		if (!ParseUnsigned(text.c_str(), offset, max_offset))
			return ProcedureConflict(error, member, procedure, "has invalid ExtOffset='" + text + "'");
		// Offset zero denotes the already selected function entry.
		if (offset)
			member.external_sources.emplace(offset, index);
	}
	member.procedure_indices.push_back(index);
	member.procedure_options |= procedure.options;
	return true;
}

bool BindProcedures(const IArchitecture &architecture, SelectionPlan &plan, const std::map<uint64_t, size_t> &owners, ProjectError &error)
{
	for (size_t index = 0; index < plan.procedures.size(); ++index) {
		const auto &procedure = plan.procedures[index];
		const auto targets = ProcedureTargets(architecture, procedure);
		for (uint64_t address : targets) {
			const auto owner = owners.find(address);
			if (owner == owners.end())
				continue;
			auto &member = plan.members[owner->second];
			if ((member.procedure_indices.empty() || member.procedure_indices.back() != index) &&
				!BindProcedure(plan, index, member, error)) {
				if (std::any_of(targets.begin(), targets.end(), [&](uint64_t target) { return target != address && owners.count(target); }))
					error.member_declaration = {};
				return false;
			}
		}
	}
	return true;
}

bool CheckEffectiveMember(const IArchitecture &architecture, const SelectedMember &member, const IFunction *function, ProjectError &error)
{
	if (!function)
		return MemberConflict(error, member, "Selected function is missing");
	if (!function->need_compile() || function->compilation_type() != ctVirtualization)
		return MemberConflict(error, member, "Effective function has CompilationType=" + std::to_string(function->compilation_type()) +
			", IncludedInCompilation=" + (function->need_compile() ? "true" : "false"));
	if (!IsCodeEntry(function->type()) || !function->entry() || function->entry()->address() != member.address) {
		error.member_declaration = member.selector.location;
		return Fail(error, member.selector.location, "unproven-member-entry", "Function reader could not establish the requested entry", SelectedLocation(member));
	}
	const auto *symbols = architecture.map_function_list();
	if (!member.selector.map_address.empty() && symbols->GetAddressListByName(member.selector.map_address, true) != member.map_candidates)
		return MemberConflict(error, member, "The original Member MapAddress lookup changed");
	const auto *symbol = symbols->GetFunctionByAddress(member.address);
	const uint32_t required_options = member.procedure_options | (member.sdk_lock_to_key ? coLockToKey : 0);
	if ((function->compilation_options() & required_options) != required_options || function->default_compilation_type() != member.sdk_type ||
		(symbol ? symbol->compilation_type() : ctNone) != member.sdk_type || (symbol && symbol->lock_to_key()) != member.sdk_lock_to_key)
		return MemberConflict(error, member, "Effective function lost a Procedure option or SDK compilation/LockToKey policy");
	return true;
}

bool ApplyProcedureMetadata(const SelectionPlan &plan, const SelectedMember &member, IFunction &function,
	const std::vector<Folder *> &project_folders, ProjectError &error)
{
	if (member.folder_source != size_t(-1)) {
		const auto &procedure = plan.procedures[member.folder_source];
		if (procedure.folder_index >= project_folders.size())
			return ProcedureConflict(error, member, procedure, "references a missing Folder=" + procedure.folder_text);
	}
	auto *entries = function.ext_command_list();
	for (const auto &source : member.external_sources) {
		const uint64_t address = member.address + source.first;
		if (!function.GetCommandByAddress(address))
			return ProcedureConflict(error, member, plan.procedures[source.second],
				"ExtOffset=" + std::to_string(source.first) + " is not a decoded instruction entry in the selected function");
	}
	// The legacy loader processes Procedure elements sequentially; restore the merged strict selection.
	function.set_compilation_options(member.procedure_options);
	if (member.folder_source != size_t(-1))
		function.set_folder(project_folders[plan.procedures[member.folder_source].folder_index]);
	if (member.break_source != size_t(-1))
		function.set_break_address(member.address + plan.procedures[member.break_source].break_offset);
	for (const auto &source : member.external_sources)
		entries->Add(member.address + source.first);
	if (!member.external_sources.empty())
		entries->Sort();
	return true;
}

EffectiveMemberSelection SnapshotEffective(const IFunction &function)
{
	EffectiveMemberSelection result;
	result.name = function.name();
	result.options = function.compilation_options();
	result.break_address = function.break_address();
	const auto *entries = function.ext_command_list();
	for (size_t i = 0; i < entries->count(); ++i)
		result.external_entries.push_back(entries->item(i)->address());
	return result;
}

} // namespace

SelectionRequest CaptureSelectionRequest(const ProjectConfig &config, const TiXmlDocument &document)
{
	SelectionRequest request;
	request.regions = config.regions;
	const auto *root = document.FirstChildElement("Document");
	const auto *protection = root ? root->FirstChildElement("Protection") : nullptr;
	if (protection) {
		for (const auto *list = protection->FirstChildElement("Procedures"); list; list = list->NextSiblingElement("Procedures")) {
			for (const auto *node = list->FirstChildElement("Procedure"); node; node = node->NextSiblingElement("Procedure"))
				request.procedures.push_back(CaptureProcedure(*node));
		}
	}
	return request;
}

bool ResolveSelections(const IFile *image, const SelectionRequest &request, SelectionPlan &result, ProjectError &error,
	std::vector<uint32_t> *resolved_members)
{
	if (resolved_members)
		resolved_members->clear();
	if (request.regions.empty())
		return Fail(error, SourceLocation(), "empty-region-selection", "RegionVM requires at least one region with a member");
	for (const auto &region : request.regions) {
		if (region.members.empty())
			return Fail(error, region.location, "empty-region-selection", "Region has no members", region.id);
	}
	const auto *architecture = Win64Architecture(image);
	if (!architecture) {
		const auto &region = request.regions.front();
		const auto &selector = region.members.front();
		return Fail(error, selector.location, "unsupported-regionvm-input", "RegionVM requires a native user-mode AMD64 PE32+ input", RegionSelector(region, selector));
	}
	SelectionPlan plan;
	plan.procedures = request.procedures;
	std::map<uint64_t, size_t> owners;
	for (const auto &region : request.regions) {
		for (const auto &selector : region.members) {
			SelectedMember member;
			if (!ResolveMember(*architecture, region, selector, member, error)) {
				error.member_declaration = selector.location;
				return false;
			}
			if (resolved_members)
				resolved_members->push_back(member.rva);
			const auto inserted = owners.emplace(member.address, plan.members.size());
			if (!inserted.second) {
				const auto &first = plan.members[inserted.first->second];
				return MemberConflict(error, member, "Same input address was already selected by [" + SelectedLocation(first) + "]");
			}
			plan.members.push_back(std::move(member));
		}
	}
	if (!BindProcedures(*architecture, plan, owners, error))
		return false;
	result = std::move(plan);
	return true;
}

bool MaterializeSelections(IFile &image, const SelectionPlan &plan, ProjectError &error,
	const std::vector<Folder *> &project_folders)
{
	const auto *architecture = Win64Architecture(&image);
	if (!architecture)
		return Fail(error, SourceLocation(), "unsupported-regionvm-input", "RegionVM requires a native user-mode AMD64 PE32+ input");
	std::vector<std::unique_ptr<IFunction>> added;
	for (const auto &member : plan.members) {
		auto *function = architecture->function_list()->GetFunctionByAddress(member.address);
		if (!function && member.procedure_indices.empty()) {
			function = architecture->function_list()->AddByAddress(member.address, ctVirtualization, 0, true, nullptr);
			if (function)
				added.emplace_back(function);
		}
		if (function && !member.procedure_indices.empty() && !ApplyProcedureMetadata(plan, member, *function, project_folders, error))
			return false;
		if (!CheckEffectiveMember(*architecture, member, function, error))
			return false;
	}
	for (auto &function : added)
		function.release();
	return true;
}

bool IsMemberOnlySelection(const SelectionPlan &plan, const IArchitecture &architecture, const IFunction &function)
{
	if (Win64Architecture(architecture.owner()) != &architecture)
		return false;
	return std::any_of(plan.members.begin(), plan.members.end(), [&function](const SelectedMember &member) {
		return member.procedure_indices.empty() && member.address == function.address();
	});
}

bool CaptureSelectionCheckpoint(const IArchitecture &architecture, const SelectionPlan &plan,
	SelectionCheckpoint &result, ProjectError &error)
{
	if (Win64Architecture(architecture.owner()) != &architecture)
		return Fail(error, SourceLocation(), "unsupported-regionvm-input", "Selection checkpoint requires the native Win64 architecture");
	SelectionCheckpoint checkpoint;
	for (const auto &member : plan.members) {
		const auto *function = architecture.function_list()->GetFunctionByAddress(member.address);
		if (!CheckEffectiveMember(architecture, member, function, error))
			return false;
		SelectionCheckpoint::Member snapshot;
		snapshot.object = function;
		snapshot.effective = SnapshotEffective(*function);
		checkpoint.members.push_back(std::move(snapshot));
	}
	result = std::move(checkpoint);
	return true;
}

void RecordSelectionRemoval(SelectionCheckpoint &checkpoint, const IFunction &function)
{
	for (auto &member : checkpoint.members) {
		if (member.object == &function)
			member.removed = true;
	}
}

bool ReconcileSelections(const IArchitecture &architecture, const SelectionPlan &plan,
	const SelectionCheckpoint &checkpoint, std::vector<EffectiveMemberSelection> &frozen, ProjectError &error)
{
	if (Win64Architecture(architecture.owner()) != &architecture)
		return Fail(error, SourceLocation(), "unsupported-regionvm-input", "Selection reconciliation requires the native Win64 architecture");
	if (checkpoint.members.size() != plan.members.size())
		return Fail(error, SourceLocation(), "region-selection-conflict", "Selection checkpoint does not cover the original requests");
	std::vector<EffectiveMemberSelection> result;
	for (size_t i = 0; i < plan.members.size(); ++i) {
		const auto &member = plan.members[i];
		const auto &before = checkpoint.members[i];
		const auto *function = architecture.function_list()->GetFunctionByAddress(member.address);
		if (before.removed || function != before.object)
			return MemberConflict(error, member, "Selected function was removed or replaced during the build hook");
		if (!CheckEffectiveMember(architecture, member, function, error))
			return false;
		EffectiveMemberSelection effective = SnapshotEffective(*function);
		if (effective.name != before.effective.name || effective.options != before.effective.options)
			return MemberConflict(error, member, "Build hook changed the selected function's identity or effective options");
		result.push_back(std::move(effective));
	}
	frozen = std::move(result);
	return true;
}

} // namespace regionvm
