#include "regionvm_regions.h"
#include "regionvm_selection.h"

#include <algorithm>
#include <deque>
#include <set>
#include <tuple>

namespace regionvm {
namespace {

using EdgeList = std::vector<const SourceControlEdge *>;
using EdgeIndex = std::map<uint32_t, EdgeList>;
using MemberIndex = std::map<uint32_t, const SelectedMember *>;
using EntryIndex = std::map<uint32_t, RegionEntry>;
using TargetSetIndex = std::map<uint32_t, const SourceTargetSet *>;

bool IsIndirect(SourceEdgeKind kind)
{
	return kind == SourceEdgeKind::IndirectJump || kind == SourceEdgeKind::IndirectCall;
}

bool IsCall(SourceEdgeKind kind)
{
	return kind == SourceEdgeKind::DirectCall || kind == SourceEdgeKind::IndirectCall;
}

bool IsImport(SourceEdgeKind kind)
{
	return kind == SourceEdgeKind::ImportCall || kind == SourceEdgeKind::ImportJump;
}

bool HasCodeTarget(const SourceControlEdge &edge)
{
	return edge.has_target && !IsImport(edge.kind) && edge.kind != SourceEdgeKind::Return;
}

bool EdgeOrder(const SourceControlEdge *left, const SourceControlEdge *right)
{
	return std::tie(left->kind, left->has_target, left->target_rva, left->has_table_slot, left->table_slot_rva) <
		std::tie(right->kind, right->has_target, right->target_rva, right->has_table_slot, right->table_slot_rva);
}

const SourceInstruction *ContainingInstruction(const SourceAnalysis &source, uint32_t rva)
{
	auto candidate = source.instructions.lower_bound(rva);
	while (candidate != source.instructions.begin()) {
		--candidate;
		const uint32_t offset = rva - candidate->first;
		if (offset >= 15)
			break;
		if (offset < candidate->second.bytes.size())
			return &candidate->second;
	}
	return nullptr;
}

const SourceFunctionRange *FunctionRangeAt(const SourceAnalysis &source, uint32_t rva)
{
	for (const SourceFunctionRange &range : source.function_ranges) {
		if (range.begin_rva == rva)
			return &range;
	}
	return nullptr;
}

bool IsVerifiedEntry(const SourceAnalysis &source, uint32_t rva)
{
	const auto instruction = source.instructions.find(rva);
	return instruction != source.instructions.end() && instruction->second.rva == rva &&
		!instruction->second.bytes.empty() && instruction->second.bytes.size() <= 15 &&
		!ContainingInstruction(source, rva);
}

class OwnershipBuilder {
public:
	OwnershipBuilder(const SourceAnalysis &source, const SelectionPlan &selection,
		RegionOwnershipPlan &plan, ProjectError &error, SourceExceptionMode exceptions);
	bool Build();

private:
	bool Fail(const std::string &reason, const std::string &detail, uint32_t rva,
		const SelectedMember *member = nullptr, const uint32_t *conflict = nullptr);
	bool CheckMemberEntry(const SelectedMember &member);
	bool CheckExceptionPath(const SelectedMember &member, const SourceInstruction &instruction, const SourceExceptionHandler *local);
	bool CheckTargetSet(uint32_t dispatch_rva, const EdgeList &edges, const SelectedMember &member);
	bool ClaimFrom(const SelectedMember &member, uint32_t entry_rva);
	bool AddExplicitEntries();
	bool AddMetadataEntries();
	bool ClassifyEdges();
	bool ClaimPrivateUnwinds();
	bool ClaimCleanup(const LocalSourceCatch &witness, const std::string &region);
	void FindCycles();
	void AddEntry(uint32_t rva, const SourceRoot *root, const uint32_t *outside);
	bool IsOwnedTableSlot(const SourceRoot &root, const OwnedSourceInstruction &target) const;
	const OwnedSourceInstruction *FindOwner(uint32_t rva) const;

	const SourceAnalysis &source_;
	const SelectionPlan &selection_;
	RegionOwnershipPlan &plan_;
	ProjectError &error_;
	SourceExceptionMode exceptions_;
	EdgeIndex outgoing_;
	MemberIndex members_;
	EntryIndex public_entries_;
	TargetSetIndex target_sets_;
	std::map<uint32_t, const SourceControlEdge *> proved_slots_;
};

OwnershipBuilder::OwnershipBuilder(const SourceAnalysis &source, const SelectionPlan &selection,
	RegionOwnershipPlan &plan, ProjectError &error, SourceExceptionMode exceptions)
	: source_(source), selection_(selection), plan_(plan), error_(error), exceptions_(exceptions)
{
	for (const SourceControlEdge &edge : source_.edges)
		outgoing_[edge.from_rva].push_back(&edge);
	for (auto &entry : outgoing_)
		std::sort(entry.second.begin(), entry.second.end(), EdgeOrder);
}

bool OwnershipBuilder::Fail(const std::string &reason, const std::string &detail, uint32_t rva,
	const SelectedMember *member, const uint32_t *conflict)
{
	SourceDiagnostic diagnostic;
	diagnostic.reason = reason;
	diagnostic.detail = detail;
	diagnostic.source_rva = rva;
	diagnostic.has_source_rva = true;
	if (conflict) {
		diagnostic.conflicting_rva = *conflict;
		diagnostic.has_conflicting_rva = true;
	}
	plan_.diagnostics.push_back(diagnostic);
	std::string selector = "RVA=" + project_xml::FormatRva(rva);
	if (conflict)
		selector += ", related RVA=" + project_xml::FormatRva(*conflict);
	if (member)
		selector = "Region=" + member->region_id + ", " + member->selector.raw + ", " + selector;
	error_.source.SetSite(member ? member->region_id : std::string(), rva);
	return project_xml::Fail(error_, member ? member->selector.location : SourceLocation(), reason, detail, selector);
}

bool OwnershipBuilder::CheckMemberEntry(const SelectedMember &member)
{
	if (const auto *containing = ContainingInstruction(source_, member.rva)) {
		return Fail("member-not-instruction-boundary", "Member points inside an instruction decoded from the original image",
			member.rva, &member, &containing->rva);
	}
	for (const SourceDiagnostic &diagnostic : source_.diagnostics) {
		if (!diagnostic.has_source_rva || diagnostic.source_rva != member.rva)
			continue;
		if (diagnostic.has_conflicting_rva && diagnostic.conflicting_rva < member.rva &&
			member.rva - diagnostic.conflicting_rva < 15 &&
			(diagnostic.reason.find("overlap") != std::string::npos || diagnostic.reason.find("instruction-boundary") != std::string::npos)) {
			return Fail("member-not-instruction-boundary", "Member overlaps an instruction decoded from another entry",
				member.rva, &member, &diagnostic.conflicting_rva);
		}
	}
	if (!IsVerifiedEntry(source_, member.rva))
		return Fail("unproven-member-entry", "Member has no instruction decoded from the original image", member.rva, &member);
	return true;
}

bool OwnershipBuilder::CheckExceptionPath(const SelectedMember &member, const SourceInstruction &instruction,
	const SourceExceptionHandler *local)
{
	const uint32_t rva = instruction.rva;
	const uint64_t end = uint64_t(rva) + instruction.bytes.size();
	for (const auto &handler : source_.exception_handlers) {
		if (!handler.scopes_known && rva < handler.function_end_rva && end > handler.function_begin_rva)
			return Fail("unmodeled-source-exception-metadata", "The selected path reaches a Win64 function with unmodeled exception metadata",
				rva, &member, &handler.unwind_rva);
		for (const auto &scope : handler.scopes) {
			if (&handler == local && scope.kind != SourceExceptionScopeKind::Finally && rva == scope.handler_rva)
				continue;
			if (rva == scope.filter_rva || rva == scope.handler_rva)
				return Fail("unmodeled-source-exception-transfer", "The selected path reaches an original MSVC C filter or handler entry",
					rva, &member, &scope.record_rva);
			if (rva >= scope.end_rva || end <= scope.begin_rva)
				continue;
			if (&handler == local && rva >= scope.begin_rva && end <= scope.end_rva)
				continue;
			const char *detail = "The selected instruction is covered by an original MSVC C exception scope";
			if (exceptions_ == SourceExceptionMode::LocalReplay) {
				if (handler.scopes.size() > 1 || scope.kind == SourceExceptionScopeKind::Finally)
					detail = "The pending C cleanup lacks a proved exceptional fixed-frame body";
				else if (!scope.constant_accept)
					detail = "The original C filter does not have a proved constant execute-handler result";
				else
					detail = "The C catch requires one verified fixed frame and a whole instruction in its protected interval";
			}
			return Fail("unmodeled-source-exception-transfer", detail, rva, &member, &scope.record_rva);
		}
	}
	return true;
}

bool OwnershipBuilder::CheckTargetSet(uint32_t dispatch_rva, const EdgeList &edges, const SelectedMember &member)
{
	const auto proof = target_sets_.find(dispatch_rva);
	if (proof == target_sets_.end() || proof->second->targets.empty())
		return Fail("unresolved-indirect-target", "The selected region has an indirect transfer without a complete finite target proof", dispatch_rva, &member);
	const SourceTargetSet &set = *proof->second;
	if (set.slot_size != 8 || !IsVerifiedEntry(source_, set.guard_rva) || !IsVerifiedEntry(source_, set.index_definition_rva))
		return Fail("invalid-indirect-target-proof", "The bounded dispatch evidence does not identify original guard and index instructions", dispatch_rva, &member);
	if (set.index_mask && (!IsVerifiedEntry(source_, set.table_base_definition_rva) ||
		set.targets.size() != uint64_t(set.index_mask) + 1))
		return Fail("invalid-indirect-target-proof", "The masked dispatch does not cover its complete original table", dispatch_rva, &member);

	std::map<uint32_t, const SourceControlEdge *> slots;
	for (const SourceControlEdge *edge : edges) {
		if (!IsIndirect(edge->kind))
			continue;
		if (!edge->has_target || !edge->has_table_slot || !slots.emplace(edge->table_slot_rva, edge).second)
			return Fail("invalid-indirect-target-proof", "Each feasible table slot must have exactly one decoded target edge", dispatch_rva, &member);
	}
	if (slots.size() != set.targets.size())
		return Fail("invalid-indirect-target-proof", "The target edges do not cover the entire proved table", dispatch_rva, &member);
	for (size_t index = 0; index < set.targets.size(); ++index) {
		const uint64_t slot_rva = uint64_t(set.table_rva) + uint64_t(index) * set.slot_size;
		const auto slot = slot_rva <= uint32_t(-1) ? slots.find(static_cast<uint32_t>(slot_rva)) : slots.end();
		if (slot == slots.end() || slot->second->target_rva != set.targets[index])
			return Fail("invalid-indirect-target-proof", "A bounded table slot does not agree with its recorded target", dispatch_rva, &member);
		const auto inserted = proved_slots_.emplace(slot->first, slot->second);
		if (!inserted.second && inserted.first->second->from_rva != dispatch_rva)
			return Fail("shared-indirect-target-table", "The same table slot is used by distinct selected dispatches", dispatch_rva, &member);
	}
	return true;
}

const OwnedSourceInstruction *OwnershipBuilder::FindOwner(uint32_t rva) const
{
	const auto entry = plan_.instructions.find(rva);
	return entry == plan_.instructions.end() ? nullptr : &entry->second;
}

bool OwnershipBuilder::ClaimFrom(const SelectedMember &member, uint32_t entry_rva)
{
	const SourceFunctionRange *member_range = FunctionRangeAt(source_, member.rva);
	const SourceExceptionHandler *local = nullptr;
	if (exceptions_ == SourceExceptionMode::LocalReplay && member_range && entry_rva == member.rva) {
		for (const auto &handler : source_.exception_handlers) {
			if (handler.function_begin_rva == member.rva && handler.fixed_frame_bytes) {
				local = &handler;
				break;
			}
		}
	}
	const auto *local_scope = local ? &local->scopes.back() : nullptr;
	const auto *cleanup = local && local->scopes.size() == 2 ? &local->scopes.front() : nullptr;
	const SourceControlEdge *cross_frame = nullptr;
	bool reached_scope = false;
	std::deque<uint32_t> pending{entry_rva};
	std::set<uint32_t> visited;
	while (!pending.empty()) {
		const uint32_t rva = pending.front();
		pending.pop_front();
		if (!visited.insert(rva).second)
			continue;
		if (!IsVerifiedEntry(source_, rva)) {
			const auto *containing = ContainingInstruction(source_, rva);
			return Fail(containing ? "edge-not-instruction-boundary" : "undecoded-region-target",
				"A selected control path does not reach an original instruction boundary", rva, &member,
				containing ? &containing->rva : nullptr);
		}
		if (!CheckExceptionPath(member, source_.instructions.at(rva), local)) {
			if (member.rva == rva)
				error_.member_declaration = member.selector.location;
			return false;
		}
		if (local_scope && rva >= local_scope->begin_rva && rva < local_scope->end_rva) {
			reached_scope = true;
			const uint32_t first_cleanup = cleanup && rva >= cleanup->begin_rva && rva < cleanup->end_rva ?
				cleanup->cleanup_body.front().rva : 0;
			const LocalSourceCatch witness{member.rva, local_scope->handler_rva, local_scope->record_rva,
				local->fixed_frame_bytes, first_cleanup};
			plan_.local_catches.emplace(rva, witness);
			pending.push_back(local_scope->handler_rva);
		}
		if (reached_scope && cross_frame)
			return Fail("unmodeled-source-exception-frame", "Local C exception replay cannot cross a call or leave the original function frame",
				cross_frame->from_rva, &member, &local_scope->record_rva);

		OwnedSourceInstruction &claim = plan_.instructions[rva];
		if (!claim.region_id.empty() && claim.region_id != member.region_id) {
			return Fail("conflicting-region-ownership", "Original instruction is reachable from members of both " +
				claim.region_id + " and " + member.region_id, rva, &member, &claim.member_rvas.front());
		}
		claim.region_id = member.region_id;
		if (std::find(claim.member_rvas.begin(), claim.member_rvas.end(), member.rva) == claim.member_rvas.end())
			claim.member_rvas.push_back(member.rva);

		const auto row = outgoing_.find(rva);
		if (row == outgoing_.end() || row->second.empty()) {
			for (const SourceDiagnostic &diagnostic : source_.diagnostics) {
				if (diagnostic.has_source_rva && diagnostic.source_rva == rva && diagnostic.reason == "unsupported-source-transfer")
					return Fail(diagnostic.reason, diagnostic.detail, rva, &member);
			}
			return Fail("missing-region-successor", "The source analysis did not account for this selected instruction's successors", rva, &member);
		}
		const EdgeList &edges = row->second;
		if (std::any_of(edges.begin(), edges.end(), [](const SourceControlEdge *edge) { return IsIndirect(edge->kind); }) &&
			!CheckTargetSet(rva, edges, member))
			return false;

		for (const SourceControlEdge *edge : edges) {
			if (edge->kind == SourceEdgeKind::Return)
				continue;
			const auto selected = members_.find(edge->target_rva);
			const bool private_candidate = local_scope && edge->kind == SourceEdgeKind::DirectCall && edge->has_target &&
				rva >= local_scope->begin_rva && rva < local_scope->end_rva && selected != members_.end() &&
				selected->second != &member && selected->second->region_id == member.region_id;
			const bool callback_candidate = local_scope && edge->kind == SourceEdgeKind::ImportCall && edge->has_target &&
				rva >= local_scope->begin_rva && rva < local_scope->end_rva;
			if (callback_candidate) {
				const uint32_t resume = rva + static_cast<uint32_t>(source_.instructions.at(rva).bytes.size());
				const bool crosses_cleanup = cleanup && ((rva < cleanup->end_rva && rva >= cleanup->begin_rva) !=
					(resume < cleanup->end_rva && resume >= cleanup->begin_rva));
				if (resume >= local_scope->end_rva || crosses_cleanup || !IsVerifiedEntry(source_, resume) ||
					std::count_if(edges.begin(), edges.end(), [&](const SourceControlEdge *normal) {
						return normal->kind == SourceEdgeKind::CallContinuation && normal->has_target && normal->target_rva == resume;
					}) != 1)
					return Fail("unmodeled-source-exception-transfer", "The imported CALL and its original continuation must share a C exception scope",
						rva, &member, &resume);
				plan_.callback_catch_sites.insert(rva);
			}
			if (local_scope && !private_candidate && !callback_candidate && (IsCall(edge->kind) || IsImport(edge->kind) || !edge->has_target ||
				edge->target_rva < local->function_begin_rva || edge->target_rva >= local->function_end_rva)) {
				if (!cross_frame)
					cross_frame = edge;
				if (reached_scope)
					return Fail("unmodeled-source-exception-frame", "Local C exception replay cannot cross a call or leave the original function frame",
						cross_frame->from_rva, &member, &local_scope->record_rva);
			}
			if (local_scope && edge->has_target && edge->target_rva == local_scope->handler_rva)
				return Fail("unmodeled-source-exception-entry", "The original catch target also has an ordinary incoming transfer",
					rva, &member, &local_scope->handler_rva);
			if (!edge->has_target)
				return Fail("unresolved-region-edge", "A selected source instruction has an unresolved control edge", rva, &member);
			if (IsImport(edge->kind))
				continue;
			if (const auto *containing = ContainingInstruction(source_, edge->target_rva)) {
				return Fail("edge-not-instruction-boundary", "A selected edge targets the interior of an original instruction",
					edge->target_rva, &member, &containing->rva);
			}
			const auto target_member = members_.find(edge->target_rva);
			if (target_member != members_.end() && target_member->second != &member) {
				if (IsCall(edge->kind))
					continue;
				if (target_member->second->region_id != member.region_id)
					return Fail("cross-region-control-edge", "A non-call transfer enters a separately selected region",
						rva, &member, &edge->target_rva);
			}
			const bool local_call = member_range && edge->target_rva >= member_range->begin_rva &&
				edge->target_rva < member_range->end_rva;
			if (!IsCall(edge->kind) || local_call)
				pending.push_back(edge->target_rva);
		}
	}
	return true;
}

void OwnershipBuilder::AddEntry(uint32_t rva, const SourceRoot *root, const uint32_t *outside)
{
	RegionEntry &entry = public_entries_[rva];
	entry.region_id = plan_.instructions.at(rva).region_id;
	entry.rva = rva;
	if (root)
		entry.sources.push_back(*root);
	if (outside && std::find(entry.outside_predecessors.begin(), entry.outside_predecessors.end(), *outside) == entry.outside_predecessors.end())
		entry.outside_predecessors.push_back(*outside);
}

bool OwnershipBuilder::AddExplicitEntries()
{
	for (const SourceRoot &root : source_.roots) {
		if (root.kind != SourceRootKind::ExplicitExternalEntry)
			continue;
		const auto found = members_.find(root.origin_rva);
		if (found == members_.end())
			return Fail("unproven-external-entry", "The explicit entry has no selected member origin", root.rva, nullptr, &root.origin_rva);
		const SelectedMember &member = *found->second;
		error_.member_declaration = member.selector.location;
		if (!IsVerifiedEntry(source_, root.rva))
			return Fail("entry-not-instruction-boundary", "The explicit external entry is not an original instruction boundary", root.rva, &member);
		const OwnedSourceInstruction *owner = FindOwner(root.rva);
		const bool reachable_from_member = owner && std::find(owner->member_rvas.begin(), owner->member_rvas.end(), member.rva) != owner->member_rvas.end();
		const SourceFunctionRange *range = FunctionRangeAt(source_, member.rva);
		const bool inside_function_range = range && root.rva >= range->begin_rva && root.rva < range->end_rva;
		if (!reachable_from_member && !inside_function_range)
			return Fail("unproven-external-entry", "The explicit entry is outside the member's proven code", root.rva, &member);
		if (owner && owner->region_id != member.region_id)
			return Fail("conflicting-region-ownership", "The explicit entry targets code assigned to another region", root.rva, &member);
		error_.member_declaration = {};
		if (!reachable_from_member && !ClaimFrom(member, root.rva))
			return false;
		AddEntry(root.rva, &root, nullptr);
	}
	return true;
}

bool OwnershipBuilder::IsOwnedTableSlot(const SourceRoot &root, const OwnedSourceInstruction &target) const
{
	if (root.kind != SourceRootKind::BaseRelocation)
		return false;
	const auto slot = proved_slots_.find(root.origin_rva);
	if (slot == proved_slots_.end() || slot->second->target_rva != root.rva)
		return false;
	const auto proof = target_sets_.find(slot->second->from_rva);
	if (proof == target_sets_.end() || !proof->second->slots_only_proven_local)
		return false;
	const OwnedSourceInstruction *dispatch = FindOwner(slot->second->from_rva);
	return dispatch && dispatch->region_id == target.region_id;
}

bool OwnershipBuilder::AddMetadataEntries()
{
	for (const SourceRoot &root : source_.roots) {
		if (!root.external_ingress || root.kind == SourceRootKind::ExplicitExternalEntry)
			continue;
		if (const auto *containing = ContainingInstruction(source_, root.rva)) {
			if (FindOwner(containing->rva))
				return Fail("entry-not-instruction-boundary", "External metadata points into a selected instruction", root.rva, nullptr, &containing->rva);
		}
		const OwnedSourceInstruction *owner = FindOwner(root.rva);
		if (!owner || IsOwnedTableSlot(root, *owner))
			continue;
		if (!members_.count(root.rva) && !public_entries_.count(root.rva))
			return Fail("external-entry-into-private-code", "External metadata exposes a private instruction without an approved entry", root.rva, nullptr, &root.origin_rva);
		AddEntry(root.rva, &root, nullptr);
	}
	return true;
}

bool OwnershipBuilder::ClassifyEdges()
{
	for (const auto &outgoing : outgoing_) {
		const OwnedSourceInstruction *source_owner = FindOwner(outgoing.first);
		for (const SourceControlEdge *edge : outgoing.second) {
			const OwnedSourceInstruction *target_owner = HasCodeTarget(*edge) ? FindOwner(edge->target_rva) : nullptr;
			RegionControlEdge classified;
			classified.source = *edge;
			if (source_owner)
				classified.source_region = source_owner->region_id;
			if (target_owner)
				classified.target_region = target_owner->region_id;

			if (HasCodeTarget(*edge)) {
				if (const auto *containing = ContainingInstruction(source_, edge->target_rva)) {
					if (source_owner || FindOwner(containing->rva))
						return Fail("edge-not-instruction-boundary", "A direct or proved indirect edge targets the interior of a selected instruction",
							edge->target_rva, nullptr, &edge->from_rva);
				}
			}
			if (target_owner && (!source_owner || source_owner->region_id != target_owner->region_id)) {
				if (!members_.count(edge->target_rva) && !public_entries_.count(edge->target_rva))
					return Fail("external-edge-into-private-code", "A transfer from outside the region targets an instruction without an approved entry",
						edge->target_rva, nullptr, &edge->from_rva);
				if (edge->kind == SourceEdgeKind::Fallthrough || edge->kind == SourceEdgeKind::BranchNotTaken ||
					edge->kind == SourceEdgeKind::CallContinuation)
					return Fail("external-fallthrough-into-region", "An outside fallthrough does not establish a callable region entry",
						edge->target_rva, nullptr, &edge->from_rva);
				AddEntry(edge->target_rva, nullptr, &edge->from_rva);
				classified.kind = source_owner ? RegionEdgeKind::InterRegionCall : RegionEdgeKind::PublicIngress;
			} else if (source_owner) {
				if (edge->kind == SourceEdgeKind::Return)
					classified.kind = RegionEdgeKind::Return;
				else if (target_owner)
					classified.kind = IsCall(edge->kind) ? RegionEdgeKind::PrivateCall : RegionEdgeKind::PrivateControl;
				else if (edge->kind == SourceEdgeKind::ImportJump)
					classified.kind = RegionEdgeKind::ExternalJump;
				else if (edge->kind == SourceEdgeKind::ImportCall || (IsCall(edge->kind) && IsVerifiedEntry(source_, edge->target_rva)))
					classified.kind = RegionEdgeKind::ExternalCall;
				else
					return Fail("unproved-region-boundary", "A selected transfer has neither owned control flow nor an established external call target",
						edge->from_rva, nullptr, &edge->target_rva);
			} else if (!edge->has_target && edge->kind != SourceEdgeKind::Return) {
				classified.kind = RegionEdgeKind::UnresolvedOutside;
			}
			plan_.edges.push_back(std::move(classified));
		}
	}
	return true;
}

void OwnershipBuilder::FindCycles()
{
	std::map<uint32_t, std::vector<uint32_t>> forward, reverse;
	for (const RegionControlEdge &edge : plan_.edges) {
		if (edge.kind != RegionEdgeKind::PrivateControl)
			continue;
		forward[edge.source.from_rva].push_back(edge.source.target_rva);
		reverse[edge.source.target_rva].push_back(edge.source.from_rva);
	}
	std::vector<uint32_t> postorder;
	std::set<uint32_t> visited;
	for (const auto &instruction : plan_.instructions) {
		if (!visited.insert(instruction.first).second)
			continue;
		std::vector<std::pair<uint32_t, size_t>> stack{{instruction.first, 0}};
		while (!stack.empty()) {
			auto &frame = stack.back();
			const auto &next = forward[frame.first];
			if (frame.second == next.size()) {
				postorder.push_back(frame.first);
				stack.pop_back();
			} else {
				const uint32_t target = next[frame.second++];
				if (visited.insert(target).second)
					stack.emplace_back(target, 0);
			}
		}
	}

	std::map<uint32_t, size_t> cyclic_membership;
	visited.clear();
	for (auto root = postorder.rbegin(); root != postorder.rend(); ++root) {
		if (!visited.insert(*root).second)
			continue;
		RegionCycle component;
		component.region_id = plan_.instructions.at(*root).region_id;
		component.instruction_rvas.push_back(*root);
		for (size_t index = 0; index < component.instruction_rvas.size(); ++index) {
			for (uint32_t ancestor : reverse[component.instruction_rvas[index]]) {
				if (visited.insert(ancestor).second)
					component.instruction_rvas.push_back(ancestor);
			}
		}
		const auto &next = forward[*root];
		if (component.instruction_rvas.size() == 1 && std::find(next.begin(), next.end(), *root) == next.end())
			continue;
		std::sort(component.instruction_rvas.begin(), component.instruction_rvas.end());
		for (uint32_t rva : component.instruction_rvas)
			cyclic_membership.emplace(rva, plan_.cycles.size());
		plan_.cycles.push_back(std::move(component));
	}
	for (RegionControlEdge &edge : plan_.edges) {
		if (edge.kind != RegionEdgeKind::PrivateControl)
			continue;
		const auto from = cyclic_membership.find(edge.source.from_rva);
		const auto to = cyclic_membership.find(edge.source.target_rva);
		edge.within_cycle = from != cyclic_membership.end() && to != cyclic_membership.end() && from->second == to->second;
	}
}

bool OwnershipBuilder::ClaimCleanup(const LocalSourceCatch &witness, const std::string &region)
{
	const auto handler = std::find_if(source_.exception_handlers.begin(), source_.exception_handlers.end(),
		[&](const SourceExceptionHandler &item) { return item.function_begin_rva == witness.function_rva; });
	if (handler == source_.exception_handlers.end() || handler->scopes.size() != 2)
		return true;
	const auto &scope = handler->scopes.front();
	if (!std::any_of(plan_.local_catches.begin(), plan_.local_catches.end(), [&](const auto &site) {
		return site.second.function_rva == witness.function_rva && site.second.first_cleanup_rva;
	}))
		return true;
	std::map<uint32_t, uint32_t> fixed_values;
	for (const auto &copy : scope.cleanup_copies) {
		fixed_values.emplace(copy.exceptional_rva, copy.value);
		const auto *normal = FindOwner(copy.normal_rva);
		if (normal && normal->region_id == region)
			plan_.local_cleanups.emplace(copy.normal_rva,
				LocalSourceCleanup{scope.record_rva, 0, copy.frame_offset, copy.value, false, false, SourceCleanupAccess::Write, 32, true});
	}
	for (const auto &step : scope.cleanup_body) {
		if (FindOwner(step.rva) || !IsVerifiedEntry(source_, step.rva))
			return Fail("unmodeled-source-exception-cleanup", "The original exceptional C cleanup does not have exclusive local ownership",
				step.rva, nullptr, &scope.record_rva);
		plan_.instructions.emplace(step.rva, OwnedSourceInstruction{region, {witness.function_rva}});
		const auto known_value = fixed_values.find(step.rva);
		const uint32_t next = step.completes ? witness.handler_rva : 0;
		const uint32_t value = known_value == fixed_values.end() ? 0 : known_value->second;
		plan_.local_cleanups.emplace(step.rva, LocalSourceCleanup{scope.record_rva, next, step.frame_offset, value, true,
			step.completes, step.access, step.width, known_value != fixed_values.end()});
	}
	const uint32_t setup = scope.cleanup_setup_rva;
	const auto is_exceptional_step = [&](auto row) {
		return row != plan_.local_cleanups.end() && row->second.scope_rva == scope.record_rva && row->second.exceptional;
	};
	for (auto &edge : plan_.edges) {
		const auto from = plan_.local_cleanups.find(edge.source.from_rva);
		const auto to = plan_.local_cleanups.find(edge.source.target_rva);
		if (!edge.source.has_target || !is_exceptional_step(to))
			continue;
		if (!is_exceptional_step(from)) {
			if (edge.source.from_rva != setup || to->first != scope.cleanup_body.front().rva || edge.source.kind != SourceEdgeKind::Fallthrough)
				return Fail("unmodeled-source-exception-cleanup", "An original transfer bypasses the C cleanup's frame setup",
					edge.source.from_rva, nullptr, &scope.record_rva);
			continue;
		}
		edge.kind = RegionEdgeKind::PrivateControl;
		edge.source_region = region;
		edge.target_region = region;
		if (!from->second.next_rva && outgoing_.at(from->first).size() == 1)
			from->second.next_rva = to->first;
	}
	return true;
}

bool OwnershipBuilder::ClaimPrivateUnwinds()
{
	struct PendingCall {
		const RegionControlEdge *edge;
		uint32_t caller_rva;
		LocalSourceCatch handler;
	};
	const auto same_handler = [](const LocalSourceCatch &left, const LocalSourceCatch &right) {
		return left.function_rva == right.function_rva && left.scope_rva == right.scope_rva &&
			left.handler_rva == right.handler_rva && left.first_cleanup_rva == right.first_cleanup_rva;
	};

	std::map<uint32_t, std::vector<const RegionControlEdge *>> classified;
	std::deque<PendingCall> pending;
	for (const auto &edge : plan_.edges) {
		classified[edge.source.from_rva].push_back(&edge);
		const auto scope = plan_.local_catches.find(edge.source.from_rva);
		if (edge.kind == RegionEdgeKind::PrivateCall && scope != plan_.local_catches.end())
			pending.push_back({&edge, scope->second.function_rva, scope->second});
	}
	std::map<uint32_t, LocalSourceCatch> admitted;
	while (!pending.empty()) {
		const auto next = pending.front();
		pending.pop_front();
		const auto &call = next.edge->source;
		const auto *caller = FunctionRangeAt(source_, next.caller_rva);
		const auto *callee = FunctionRangeAt(source_, call.target_rva);
		const uint32_t continuation = call.from_rva + static_cast<uint32_t>(source_.instructions.at(call.from_rva).bytes.size());
		const auto &edges = outgoing_.at(call.from_rva);
		if (call.kind != SourceEdgeKind::DirectCall || !call.has_target || !caller || !caller->fixed_frame_bytes ||
			call.from_rva < caller->prologue_end_rva || continuation >= caller->end_rva || !IsVerifiedEntry(source_, continuation) ||
			std::count_if(edges.begin(), edges.end(), [&](const SourceControlEdge *edge) {
				return edge->kind == SourceEdgeKind::CallContinuation && edge->has_target && edge->target_rva == continuation;
			}) != 1)
			return Fail("unmodeled-source-exception-frame", "Private C unwind requires an original direct CALL and a continuation in its established frame",
				call.from_rva, nullptr, &continuation);
		if (next.caller_rva == next.handler.function_rva) {
			const auto resume = plan_.local_catches.find(continuation);
			if (resume == plan_.local_catches.end() || !same_handler(resume->second, next.handler))
				return Fail("unmodeled-source-exception-frame", "A private CALL and its continuation must share the original C exception scope",
					call.from_rva, nullptr, &continuation);
		}
		if (!callee || !callee->fixed_frame_bytes || callee->unwind_flags)
			return Fail("unmodeled-source-exception-frame", "Private C unwind requires a proved fixed callee frame without a language handler",
				call.from_rva, nullptr, &call.target_rva);
		plan_.private_unwind_calls.emplace(call.from_rva, PrivateUnwindCall{next.caller_rva, callee->begin_rva, continuation, caller->fixed_frame_bytes});
		const auto claim = admitted.emplace(callee->begin_rva, next.handler);
		if (!same_handler(claim.first->second, next.handler))
			return Fail("unmodeled-source-exception-frame", "Direct callers reach this private frame with different C handlers or cleanup scopes",
				call.from_rva, nullptr, &call.target_rva);
		if (!claim.second)
			continue;

		const auto in_callee = [&](uint32_t rva) { return rva >= callee->begin_rva && rva < callee->end_rva; };
		const auto entry = public_entries_.lower_bound(callee->begin_rva);
		if (entry != public_entries_.end() && in_callee(entry->first))
			return Fail("unmodeled-source-exception-frame", "The private unwind callee has an independent public entry",
				entry->first, nullptr, &call.from_rva);

		const auto first = plan_.instructions.lower_bound(callee->begin_rva);
		for (auto item = first; item != plan_.instructions.end() && in_callee(item->first); ++item) {
			const uint32_t rva = item->first;
			if (item->second.region_id != next.edge->source_region || item->second.member_rvas != std::vector<uint32_t>{callee->begin_rva})
				return Fail("unmodeled-source-exception-frame", "The callee does not have exclusive private ownership",
					rva, nullptr, &call.from_rva);
			bool returns = false;
			for (const auto *edge : classified.at(rva)) {
				if (edge->kind == RegionEdgeKind::Return) {
					returns = true;
				} else if (edge->kind == RegionEdgeKind::PrivateCall && edge->source.kind == SourceEdgeKind::DirectCall) {
					pending.push_back({edge, callee->begin_rva, next.handler});
				} else if (edge->kind != RegionEdgeKind::PrivateControl || !HasCodeTarget(edge->source) || !in_callee(edge->source.target_rva)) {
					return Fail("unmodeled-source-exception-frame", "The original private unwind callee has another frame transition",
						rva, nullptr, &call.from_rva);
				}
			}
			if (!returns) {
				auto witness = next.handler;
				witness.callee_rva = callee->begin_rva;
				witness.callee_stack_bytes = rva >= callee->prologue_end_rva ? callee->fixed_frame_bytes : 0;
				plan_.local_catches.emplace(rva, witness);
			}
		}
	}

	for (const auto &frame : admitted) {
		const auto *range = FunctionRangeAt(source_, frame.first);
		const auto inside = [&](uint32_t rva) { return rva >= range->begin_rva && rva < range->end_rva; };
		for (const auto &edge : plan_.edges) {
			if (!HasCodeTarget(edge.source) || !inside(edge.source.target_rva) || inside(edge.source.from_rva))
				continue;
			const auto approved = plan_.private_unwind_calls.find(edge.source.from_rva);
			if (edge.kind != RegionEdgeKind::PrivateCall || approved == plan_.private_unwind_calls.end() ||
				approved->second.callee_rva != frame.first || edge.source.target_rva != frame.first)
				return Fail("unmodeled-source-exception-frame", "A private unwind frame has an incoming transfer outside the proved CALL chain",
					edge.source.from_rva, nullptr, &frame.first);
		}
	}

	std::map<uint32_t, std::vector<uint32_t>> calls;
	std::map<uint32_t, size_t> incoming;
	for (const auto &entry : plan_.private_unwind_calls) {
		const auto &call = entry.second;
		calls[call.caller_rva].push_back(call.callee_rva);
		incoming.emplace(call.caller_rva, 0);
		++incoming[call.callee_rva];
	}
	std::deque<uint32_t> ready;
	for (const auto &entry : incoming) {
		if (!entry.second)
			ready.push_back(entry.first);
	}
	size_t completed = 0;
	while (!ready.empty()) {
		const uint32_t caller = ready.front();
		ready.pop_front();
		++completed;
		for (const uint32_t callee : calls[caller]) {
			if (!--incoming.at(callee))
				ready.push_back(callee);
		}
	}
	if (completed != incoming.size()) {
		const auto cycle = std::find_if(incoming.begin(), incoming.end(), [](const auto &entry) { return entry.second != 0; });
		return Fail("unmodeled-source-exception-frame", "Recursive private Win64 C unwind is outside the admitted fixed-frame call chain", cycle->first);
	}
	return true;
}

bool OwnershipBuilder::Build()
{
	for (const SelectedMember &member : selection_.members) {
		if (!members_.emplace(member.rva, &member).second)
			return Fail("duplicate-region-member", "The same original entry was selected twice", member.rva, &member);
	}
	if (members_.empty())
		return project_xml::Fail(error_, SourceLocation(), "empty-region-selection", "No selected members to plan");
	for (const auto &member : members_) {
		if (!CheckMemberEntry(*member.second)) {
			error_.member_declaration = member.second->selector.location;
			return false;
		}
	}
	for (const SourceTargetSet &set : source_.complete_target_sets) {
		if (!target_sets_.emplace(set.dispatch_rva, &set).second)
			return Fail("invalid-indirect-target-proof", "Two target proofs were supplied for a single dispatch", set.dispatch_rva);
	}
	for (const auto &member : members_) {
		if (!ClaimFrom(*member.second, member.first))
			return false;
	}
	if (!AddExplicitEntries() || !AddMetadataEntries() || !ClassifyEdges())
		return false;
	std::set<uint32_t> checked_catch_entries;
	for (const auto &catch_site : plan_.local_catches) {
		const auto &witness = catch_site.second;
		if (!checked_catch_entries.insert(witness.function_rva).second)
			continue;
		const auto *range = FunctionRangeAt(source_, witness.function_rva);
		const auto in_function = [&](uint32_t rva) { return rva >= range->begin_rva && rva < range->end_rva; };
		const auto &region = plan_.instructions.at(witness.function_rva).region_id;
		for (const auto &entry : public_entries_) {
			if (in_function(entry.first) && entry.first != witness.function_rva)
				return Fail("unmodeled-source-exception-entry", "Local C exception replay requires a single entry at the original function start",
					entry.first, nullptr, &witness.function_rva);
		}
		for (const auto &edge : plan_.edges) {
			if (edge.source_region == region && HasCodeTarget(edge.source) &&
				!in_function(edge.source.from_rva) && in_function(edge.source.target_rva))
				return Fail("unmodeled-source-exception-frame", "Local C exception replay cannot enter through a different selected frame",
					edge.source.from_rva, nullptr, &witness.function_rva);
		}
		if (!ClaimCleanup(witness, region))
			return false;
	}
	if (!ClaimPrivateUnwinds())
		return false;
	for (auto &entry : public_entries_)
		plan_.public_entries.push_back(std::move(entry.second));
	FindCycles();
	plan_.accepted = true;
	return true;
}

} // namespace

bool BuildRegionOwnership(const SourceAnalysis &source, const SelectionPlan &selection,
	RegionOwnershipPlan &plan, ProjectError &error, SourceExceptionMode exceptions)
{
	plan = RegionOwnershipPlan();
	return OwnershipBuilder(source, selection, plan, error, exceptions).Build();
}

const char *RegionEdgeKindName(RegionEdgeKind kind)
{
	switch (kind) {
	case RegionEdgeKind::Outside: return "outside";
	case RegionEdgeKind::UnresolvedOutside: return "unresolved-outside";
	case RegionEdgeKind::PrivateControl: return "private-control";
	case RegionEdgeKind::PrivateCall: return "private-call";
	case RegionEdgeKind::PublicIngress: return "public-ingress";
	case RegionEdgeKind::InterRegionCall: return "inter-region-call";
	case RegionEdgeKind::ExternalCall: return "external-call";
	case RegionEdgeKind::ExternalJump: return "external-jump";
	case RegionEdgeKind::Return: return "return";
	}
	return "unknown";
}

} // namespace regionvm
