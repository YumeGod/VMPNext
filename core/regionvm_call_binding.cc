#include "regionvm_call_binding.h"
#include "regionvm_selection.h"

#include <algorithm>
#include <limits>
#include <set>
#include <tuple>

namespace regionvm {
namespace {

using project_xml::Fail;

bool Floating(InterfaceType type)
{
	return type == InterfaceType::F32 || type == InterfaceType::F64;
}

uint8_t TypeWidth(InterfaceType type)
{
	switch (type) {
	case InterfaceType::Void: return 0;
	case InterfaceType::I8:
	case InterfaceType::U8: return 8;
	case InterfaceType::I16:
	case InterfaceType::U16: return 16;
	case InterfaceType::I32:
	case InterfaceType::U32:
	case InterfaceType::F32: return 32;
	case InterfaceType::I64:
	case InterfaceType::U64:
	case InterfaceType::F64:
	case InterfaceType::Pointer:
	case InterfaceType::FunctionPointer: return 64;
	}
	return 0;
}

bool SameAbi(const Win64CallShape &left, const Win64CallShape &right)
{
	if (left.returns != right.returns || left.variadic != right.variadic ||
		left.return_buffer_bytes != right.return_buffer_bytes || left.arguments.size() != right.arguments.size())
		return false;
	for (size_t i = 0; i < left.arguments.size(); ++i) {
		if (left.arguments[i].type != right.arguments[i].type)
			return false;
	}
	return true;
}

bool MatchesTarget(const CallDescriptor &call, const BoundCallTarget &target, bool explicit_site, size_t target_count)
{
	const ExternalTarget &declared = call.target;
	switch (declared.kind) {
	case ExternalTargetKind::CallSite:
		return explicit_site && target_count == 1;
	case ExternalTargetKind::Rva:
		return target.transport == CallTransport::ImageRva && declared.rva == target.edge_target_rva;
	case ExternalTargetKind::ImportName:
	case ExternalTargetKind::ImportOrdinal:
		if (target.transport == CallTransport::ImageRva || NormalizeImportModule(target.import.library) != NormalizeImportModule(declared.dll))
			return false;
		if (declared.kind == ExternalTargetKind::ImportOrdinal)
			return target.import.by_ordinal && target.import.ordinal == declared.ordinal;
		return !target.import.by_ordinal && target.import.name == declared.name;
	}
	return false;
}

bool IsImportEdge(SourceEdgeKind kind)
{
	return kind == SourceEdgeKind::ImportCall || kind == SourceEdgeKind::ImportJump;
}

using PhysicalEdges = std::map<uint32_t, std::vector<const SourceControlEdge *>>;

bool IdentifyCallTarget(const SourceControlEdge &edge, const SourceAnalysis &source, const PhysicalEdges &outgoing,
	BoundCallTarget &resolved)
{
	if (!edge.has_target)
		return false;
	resolved.edge_target_rva = edge.target_rva;
	resolved.table_slot_rva = edge.table_slot_rva;
	resolved.has_table_slot = edge.has_table_slot;
	uint32_t import_slot = 0;
	if (IsImportEdge(edge.kind)) {
		resolved.transport = CallTransport::ImportSlot;
		import_slot = edge.target_rva;
	} else {
		const auto thunk = outgoing.find(edge.target_rva);
		if (thunk == outgoing.end() || !source.instructions.count(edge.target_rva))
			return false;
		if (thunk->second.size() == 1 && thunk->second.front()->kind == SourceEdgeKind::ImportJump && thunk->second.front()->has_target) {
			resolved.transport = CallTransport::ImportThunk;
			import_slot = thunk->second.front()->target_rva;
		}
	}
	if (resolved.transport == CallTransport::ImageRva)
		return true;
	const auto found = source.imports_by_slot.find(import_slot);
	if (found == source.imports_by_slot.end())
		return false;
	resolved.import = found->second;
	return resolved.import.iat_rva == import_slot;
}

std::string SiteName(const std::string &region, uint32_t rva)
{
	return "Region=" + region + ", RVA=" + project_xml::FormatRva(rva);
}

const SelectedMember *FindCallbackMember(const CallbackDescriptor &callback, const SelectionPlan &selection)
{
	const Selector &entry = callback.entry;
	const SelectedMember *result = nullptr;
	for (const SelectedMember &member : selection.members) {
		if (member.region_id != callback.region)
			continue;
		const bool matches = entry.map_address.empty() ? member.rva == entry.rva :
			!(member.selector < entry) && !(entry < member.selector);
		if (!matches)
			continue;
		if (result)
			return nullptr;
		result = &member;
	}
	return result;
}

bool OwnsCodeAt(const RegionOwnershipPlan &ownership, const SourceAnalysis &source, uint32_t rva)
{
	auto entry = ownership.instructions.upper_bound(rva);
	if (entry == ownership.instructions.begin())
		return false;
	--entry;
	const auto instruction = source.instructions.find(entry->first);
	return instruction != source.instructions.end() && rva - entry->first < instruction->second.bytes.size();
}

bool MatchCallbacks(const InterfaceTable &interfaces, const SelectionPlan &selection,
	const RegionOwnershipPlan &ownership, InterfaceBindingPlan &plan, ProjectError &error)
{
	for (const CallbackDescriptor &descriptor : interfaces.callbacks) {
		const SelectedMember *member = FindCallbackMember(descriptor, selection);
		if (!member)
			return Fail(error, descriptor.entry.location, "invalid-callback-binding", "Callback must select a unique frozen member", descriptor.entry.raw);
		const auto entry = std::find_if(ownership.public_entries.begin(), ownership.public_entries.end(), [&](const RegionEntry &candidate) {
			return candidate.rva == member->rva && candidate.region_id == descriptor.region;
		});
		if (entry == ownership.public_entries.end()) {
			error.member_declaration = member->selector.location;
			return Fail(error, descriptor.entry.location, "unproved-callback-entry", "Callback has no approved public entry in the original code", descriptor.entry.raw);
		}
		BoundCallback callback;
		callback.descriptor_id = descriptor.id;
		callback.region_id = descriptor.region;
		callback.entry_rva = member->rva;
		callback.lifetime = descriptor.lifetime;
		if (!NormalizeWin64Signature(descriptor.signature, nullptr, callback.shape, error))
			return false;
		plan.callbacks.push_back(std::move(callback));
	}
	return true;
}

struct DeclaredSite {
	const CallSite *site;
	const CallDescriptor *descriptor;
};

struct SiteWork {
	std::string region;
	std::vector<const RegionControlEdge *> outward;
	std::vector<DeclaredSite> declarations;
};

bool MatchSite(uint32_t rva, const SiteWork &work, const InterfaceTable &interfaces, const SourceAnalysis &source,
	const PhysicalEdges &outgoing, InterfaceBindingPlan &plan, ProjectError &error)
{
	const std::string selector = SiteName(work.region, rva);
	const SourceLocation location = work.declarations.empty() ? SourceLocation() : work.declarations.front().site->location;
	BoundCallSite site;
	site.region_id = work.region;
	site.instruction_rva = rva;
	const auto physical = outgoing.find(rva);
	const auto instruction = source.instructions.find(rva);
	if (physical == outgoing.end() || instruction == source.instructions.end())
		return Fail(error, location, "unproved-external-call-target", "CallSite has no original instruction and control edge", selector);
	for (const SourceControlEdge *edge : physical->second) {
		if (edge->kind != SourceEdgeKind::CallContinuation)
			continue;
		if (site.has_continuation || !edge->has_target || !source.instructions.count(edge->target_rva) ||
			uint64_t(rva) + instruction->second.bytes.size() != edge->target_rva)
			return Fail(error, location, "unproved-call-continuation", "CallSite has no unique original continuation", selector);
		site.has_continuation = true;
		site.continuation_rva = edge->target_rva;
	}
	const bool expects_continuation = std::any_of(work.outward.begin(), work.outward.end(), [](const RegionControlEdge *edge) {
		return edge->kind == RegionEdgeKind::ExternalCall;
	});
	if (site.has_continuation != expects_continuation)
		return Fail(error, location, "unproved-call-continuation", "The original call or tail transfer has inconsistent continuation evidence", selector);
	std::set<uint32_t> physical_targets;
	for (const RegionControlEdge *edge : work.outward)
		physical_targets.insert(edge->source.target_rva);
	std::set<const CallSite *> matched;
	std::set<uint32_t> bound_targets;
	for (const RegionControlEdge *edge : work.outward) {
		BoundCallTarget target;
		if (!IdentifyCallTarget(edge->source, source, outgoing, target))
			return Fail(error, location, "unproved-external-call-target", "Cannot match the original transfer to a direct target or exact import slot", selector);
		std::vector<DeclaredSite> candidates;
		if (work.declarations.empty()) {
			for (const CallDescriptor &descriptor : interfaces.calls) {
				if (MatchesTarget(descriptor, target, false, physical_targets.size()))
					candidates.push_back({nullptr, &descriptor});
			}
		} else {
			for (const DeclaredSite &declared : work.declarations) {
				if (MatchesTarget(*declared.descriptor, target, true, physical_targets.size()))
					candidates.push_back(declared);
			}
		}
		if (candidates.size() != 1) {
			if (candidates.empty())
				return Fail(error, location, "missing-external-call-descriptor", "An original target has no matching descriptor", selector);
			return Fail(error, location, "ambiguous-external-call-descriptor", "An original target matches multiple descriptors", selector);
		}
		const DeclaredSite &selected = candidates.front();
		target.descriptor_id = selected.descriptor->id;
		if (!NormalizeWin64Signature(selected.descriptor->signature, selected.site, target.shape, error))
			return false;
		if (!site.targets.empty() && !SameAbi(site.targets.front().shape, target.shape))
			return Fail(error, location, "incompatible-call-target-abi", "Finite targets of one call require compatible Win64 shapes", selector);
		if (selected.site)
			matched.insert(selected.site);
		// Each slot remains in the original target proof. A repeated target
		// shares one ABI binding at this instruction.
		if (bound_targets.insert(target.edge_target_rva).second)
			site.targets.push_back(std::move(target));
	}
	for (const DeclaredSite &declaration : work.declarations) {
		if (!matched.count(declaration.site))
			return Fail(error, declaration.site->location, "call-site-target-mismatch", "CallSite descriptor has no corresponding original target", declaration.site->raw);
	}
	plan.sites.push_back(std::move(site));
	return true;
}

} // namespace

std::string NormalizeImportModule(std::string name)
{
	for (char &letter : name) {
		if (letter >= 'A' && letter <= 'Z')
			letter = static_cast<char>(letter - 'A' + 'a');
	}
	if (name.size() > 4 && name.compare(name.size() - 4, 4, ".dll") == 0)
		name.resize(name.size() - 4);
	return name;
}

bool NormalizeWin64Signature(const InterfaceSignature &signature, const CallSite *site,
	Win64CallShape &shape, ProjectError &error)
{
	const SourceLocation location = site ? site->location : SourceLocation();
	const std::string selector = site ? site->raw : std::string();
	if (signature.abi != InterfaceAbi::Win64 || (signature.sret_bytes && signature.returns != InterfaceType::Pointer))
		return Fail(error, location, "unsupported-call-shape", "Unsupported ABI or structure return declaration", selector);
	if (signature.var_args && (!site || signature.fixed_count != signature.arguments.size()))
		return Fail(error, location, "unsupported-call-shape", "Win64 varargs require explicit actual arguments and the fixed argument count", selector);
	const auto &actual = site && (signature.var_args || !site->arguments.empty()) ? site->arguments : signature.arguments;
	const size_t fixed = signature.arguments.size();
	if (actual.size() < fixed || (!signature.var_args && actual.size() != fixed))
		return Fail(error, location, "unsupported-call-shape", "CallSite argument count disagrees with the fixed signature", selector);
	const uint64_t count = uint64_t(actual.size()) + (signature.sret_bytes ? 1 : 0);
	const uint64_t outgoing_bytes = std::max<uint64_t>(4, count) * 8;
	if (outgoing_bytes > std::numeric_limits<uint32_t>::max())
		return Fail(error, location, "unsupported-call-shape", "Win64 argument stack size exceeds the supported range", selector);

	Win64CallShape normalized;
	normalized.returns = signature.returns;
	normalized.return_width = TypeWidth(signature.returns);
	normalized.variadic = signature.var_args;
	normalized.return_buffer_bytes = signature.sret_bytes;
	normalized.outgoing_bytes = static_cast<uint32_t>(outgoing_bytes);
	if (signature.sret_bytes) {
		Win64Argument hidden;
		hidden.type = InterfaceType::Pointer;
		hidden.width = 64;
		hidden.hidden_return_buffer = true;
		normalized.arguments.push_back(hidden);
	}
	for (size_t index = 0; index < actual.size(); ++index) {
		const InterfaceArgument &argument = actual[index];
		Win64Argument slot;
		slot.type = argument.type;
		slot.width = TypeWidth(argument.type);
		if (!slot.width || (index < fixed && (argument.type != signature.arguments[index].type ||
			argument.callback != signature.arguments[index].callback)) || (index >= fixed && (slot.width < 32 || argument.type == InterfaceType::F32)))
			return Fail(error, argument.location, "unsupported-call-shape", "CallSite has a mismatched or unpromoted argument", selector);
		if (slot.type == InterfaceType::FunctionPointer)
			slot.callback_descriptor_id = index < fixed ? signature.arguments[index].callback : argument.callback;
		const size_t position = normalized.arguments.size();
		if (position < 4) {
			slot.register_index = static_cast<uint8_t>(position);
			if (Floating(slot.type)) {
				slot.location = Win64ArgumentLocation::VectorRegister;
				slot.duplicate_to_integer_register = signature.var_args;
			}
		} else {
			slot.location = Win64ArgumentLocation::StackSlot;
			slot.stack_offset = static_cast<uint32_t>(position * 8);
		}
		normalized.arguments.push_back(std::move(slot));
	}
	shape = std::move(normalized);
	return true;
}

bool BindRegionInterfaces(const ProjectConfig &project, const SelectionPlan &selection, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, InterfaceBindingPlan &plan, ProjectError &error)
{
	plan = InterfaceBindingPlan();
	if (!ownership.accepted)
		return Fail(error, SourceLocation(), "unproved-source-ownership", "Call binding requires an accepted original ownership plan");
	std::map<std::string, const CallDescriptor *> descriptors;
	for (const CallDescriptor &descriptor : project.interfaces.calls) {
		if (descriptor.target.kind == ExternalTargetKind::Rva && OwnsCodeAt(ownership, source, descriptor.target.rva))
			return Fail(error, descriptor.location, "external-target-owned-by-region", "ExternalRVA designates an owned instruction", descriptor.id);
		descriptors.emplace(descriptor.id, &descriptor);
	}
	std::map<uint32_t, SiteWork> sites;
	std::set<uint32_t> internal_calls;
	for (const RegionControlEdge &edge : ownership.edges) {
		if (edge.kind == RegionEdgeKind::ExternalCall || edge.kind == RegionEdgeKind::ExternalJump) {
			SiteWork &site = sites[edge.source.from_rva];
			site.region = edge.source_region;
			site.outward.push_back(&edge);
		}
		if (edge.kind == RegionEdgeKind::PrivateCall || edge.kind == RegionEdgeKind::InterRegionCall)
			internal_calls.insert(edge.source.from_rva);
	}
	for (const Region &region : project.regions) {
		for (const CallSite &declaration : region.call_sites) {
			error.source.SetSite(region.id, declaration.rva);
			if (internal_calls.count(declaration.rva))
				return Fail(error, declaration.location, "external-target-owned-by-region", "CallSite overrides a call to owned code", declaration.raw);
			const auto site = sites.find(declaration.rva);
			if (site == sites.end() || site->second.region != region.id)
				return Fail(error, declaration.location, "invalid-region-call-site", "CallSite is outside the region's proved external transfers", declaration.raw);
			const auto descriptor = descriptors.find(declaration.descriptor);
			if (descriptor == descriptors.end())
				return Fail(error, declaration.location, "unknown-call-descriptor", "CallSite references an absent descriptor", declaration.raw);
			site->second.declarations.push_back({&declaration, descriptor->second});
		}
	}
	error.source = {};
	if (!MatchCallbacks(project.interfaces, selection, ownership, plan, error))
		return false;
	PhysicalEdges outgoing;
	for (const SourceControlEdge &edge : source.edges)
		outgoing[edge.from_rva].push_back(&edge);
	for (const auto &row : sites) {
		error.source.SetSite(row.second.region, row.first);
		if (internal_calls.count(row.first))
			return Fail(error, SourceLocation(), "incompatible-call-target-ownership", "One finite target set combines owned and external code", SiteName(row.second.region, row.first));
		if (!MatchSite(row.first, row.second, project.interfaces, source, outgoing, plan, error))
			return false;
		error.source = {};
	}
	plan.matched = true;
	return true;
}

} // namespace regionvm
