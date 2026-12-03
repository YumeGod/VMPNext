#include "regionvm_predication.h"
#include "regionvm_project_xml.h"

#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>

namespace regionvm {
namespace {

struct Refusal : std::runtime_error {
	Refusal(uint32_t rva, const char *reason, const char *detail) : std::runtime_error(detail), rva(rva), reason(reason) {}
	uint32_t rva;
	const char *reason;
};

void Require(bool condition, uint32_t rva, const char *reason, const char *detail)
{
	if (!condition)
		throw Refusal(rva, reason, detail);
}

const SourceBlock &Block(const SourceRegionIR &source, SourceBlockId id, uint32_t origin)
{
	Require(id.index < source.blocks.size() && source.blocks[id.index].id == id, origin,
		"predication-source", "An original pure arm refers to an unknown source block");
	return source.blocks[id.index];
}

const SourceEdge &Edge(const SourceRegionIR &source, SourceEdgeId id, const SourceBlock &from)
{
	Require(id.index < source.edges.size() && source.edges[id.index].id == id &&
		source.edges[id.index].from.block == from.id &&
		source.edges[id.index].from.position <= from.values.size() + from.effects.size(), from.origin.instruction_rva,
		"predication-source", "An original pure arm refers to an unmatched source edge");
	return source.edges[id.index];
}

bool BlockTarget(const SourceEdge &edge)
{
	return edge.to.block.valid() && !edge.to.exit.valid() && edge.to.position == 0 && !edge.effect.valid();
}

bool TotalOperation(SourceOp operation)
{
	switch (operation) {
	case SourceOp::EntryValue: case SourceOp::Phi: case SourceOp::Constant: case SourceOp::Undefined:
	case SourceOp::Slice: case SourceOp::Insert: case SourceOp::ZeroExtend: case SourceOp::SignExtend:
	case SourceOp::Add: case SourceOp::Subtract: case SourceOp::And: case SourceOp::Or: case SourceOp::Xor:
	case SourceOp::MulLow:
	case SourceOp::Not: case SourceOp::ShiftLeft: case SourceOp::ShiftRight: case SourceOp::ShiftArithmetic:
	case SourceOp::Equal: case SourceOp::Select: case SourceOp::ArithmeticFlag: case SourceOp::ShiftFlag:
	case SourceOp::RotateLeft: case SourceOp::RotateRight: case SourceOp::RotateFlag:
		return true;
	default:
		return false;
	}
}

bool IsNegation(const SourceRegionIR &source, SourceValueId inverse, SourceValueId condition)
{
	if (inverse.index >= source.values.size() || condition.index >= source.values.size())
		return false;
	const auto &first = source.values[condition.index];
	const auto &second = source.values[inverse.index];
	return first.kind == SourceValueKind::Bits && first.bits == 1 && first.operation != SourceOp::Undefined &&
		second.kind == SourceValueKind::Bits && second.bits == 1 && second.operation == SourceOp::Not &&
		second.operands.size() == 1 && second.operands.front() == condition;
}

bool DefinedGuard(const SourceRegionIR &source, SourceValueId guard)
{
	std::map<SourceValueId, const SourcePhi *> phis;
	for (const auto &block : source.blocks) {
		for (const auto &phi : block.phis)
			phis.emplace(phi.value, &phi);
	}
	std::vector<SourceValueId> pending{guard};
	std::set<SourceValueId> seen;
	while (!pending.empty()) {
		const auto id = pending.back();
		pending.pop_back();
		if (!seen.insert(id).second)
			continue;
		if (id.index >= source.values.size())
			return false;
		const auto &value = source.values[id.index];
		if (value.kind != SourceValueKind::Bits || !TotalOperation(value.operation) ||
			value.operation == SourceOp::Undefined || value.operation == SourceOp::ShiftFlag || value.operation == SourceOp::RotateFlag)
			return false;
		if (value.operation == SourceOp::ArithmeticFlag &&
			static_cast<SourceArithmetic>(value.immediate >> 8) == SourceArithmetic::Logic &&
			static_cast<SourceFlag>(value.immediate & 255) == SourceFlag::Auxiliary)
			return false;
		if (value.operation == SourceOp::Phi) {
			const auto found = phis.find(id);
			if (found == phis.end() || found->second->incoming.empty())
				return false;
			for (const auto &input : found->second->incoming)
				pending.push_back(input.value);
		}
		pending.insert(pending.end(), value.operands.begin(), value.operands.end());
	}
	return true;
}

struct ArmPath {
	PredicatedArm path;
	SourceBlockId first_effect;
	bool cycles = false;
};

ArmPath TracePath(const SourceRegionIR &source, const SourceBlock &decision, const SourceEdge &selected)
{
	ArmPath traced;
	std::set<SourceBlockId> seen{decision.id};
	const SourceEdge *edge = &selected;
	while (BlockTarget(*edge)) {
		const auto &block = Block(source, edge->to.block, decision.origin.instruction_rva);
		if (!seen.insert(block.id).second) {
			traced.cycles = true;
			break;
		}
		traced.path.edges.push_back(edge->id);
		traced.path.blocks.push_back(block.id);
		if (!block.effects.empty() && !traced.first_effect.valid())
			traced.first_effect = block.id;
		if (block.outgoing.size() != 1)
			break;
		edge = &Edge(source, block.outgoing.front(), block);
		if (edge->role != SourceEdgeRole::Direct || edge->guard.valid())
			break;
		Require(edge->from.position == block.values.size() + block.effects.size(), block.origin.instruction_rva,
			"predication-source", "An arm transfer starts before the source block completes");
	}
	return traced;
}

void VerifyArm(const SourceRegionIR &source, const SourceBlock &decision, const PredicatedArm &arm,
	const std::map<SourceBlockId, std::vector<SourceEdgeId>> &incoming)
{
	for (size_t index = 0; index < arm.blocks.size(); ++index) {
		const auto &block = Block(source, arm.blocks[index], 0);
		Require(block.effects.empty(), block.origin.instruction_rva, "predication-effect-arm",
			"A candidate arm contains a real memory, call, fault or synchronization effect before the join");
		Require(block.origin.unwind_rva == decision.origin.unwind_rva, block.origin.instruction_rva,
			"predication-unwind-arm", "A candidate arm crosses the original unwind scope of its decision");
		const auto refs = incoming.find(block.id);
		Require(refs != incoming.end() && refs->second.size() == 1 && refs->second.front() == arm.edges[index],
			block.origin.instruction_rva, "predication-arm-entry", "A candidate arm has an independent incoming control edge");
		for (const auto value : block.values) {
			Require(value.index < source.values.size(), block.origin.instruction_rva, "predication-source",
				"An original arm has a missing scalar value");
			const auto &item = source.values[value.index];
			Require(item.kind == SourceValueKind::Bits && item.bits && item.bits <= 64 && TotalOperation(item.operation),
				block.origin.instruction_rva, "predication-nontotal-arm", "A candidate arm contains an operation without a total pure value model");
		}
	}
}

PredicatedPhi JoinPhi(const SourceRegionIR &source, const SourceBlock &join, const SourcePhi &phi,
	const std::array<PredicatedArm, 2> &arms)
{
	Require(phi.value.index < source.values.size() && source.values[phi.value.index].operation == SourceOp::Phi,
		join.origin.instruction_rva, "predication-phi", "The common join does not define its original phi value");
	const auto &result = source.values[phi.value.index];
	PredicatedPhi original;
	original.result = phi.value;
	for (size_t arm = 0; arm < arms.size(); ++arm) {
		const SourceEdgeId edge = arms[arm].edges.back();
		const auto matches = [edge](const SourcePhiInput &item) { return item.edge == edge; };
		const auto incoming = std::find_if(phi.incoming.begin(), phi.incoming.end(), matches);
		Require(incoming != phi.incoming.end() && incoming->value.index < source.values.size() &&
			std::none_of(incoming + 1, phi.incoming.end(), matches),
			join.origin.instruction_rva, "predication-phi", "The common join lacks one exact phi input per original arm");
		const auto &value = source.values[incoming->value.index];
		Require(value.kind == result.kind && value.bits == result.bits,
			join.origin.instruction_rva, "predication-phi", "A join phi changes the original input kind or width");
		original.incoming[arm] = incoming->value;
	}
	return original;
}

PredicationPlan Prove(const SourceRegionIR &source, SourceBlockId decision_id)
{
	const auto &decision = Block(source, decision_id, 0);
	const uint32_t rva = decision.origin.instruction_rva;
	Require(decision.effects.empty() && decision.outgoing.size() == 2, rva, "predication-decision",
		"The original decision must have two pure source exits");
	std::array<const SourceEdge *, 2> branch{};
	for (const auto id : decision.outgoing) {
		const auto &edge = Edge(source, id, decision);
		Require((edge.role == SourceEdgeRole::Taken || edge.role == SourceEdgeRole::NotTaken) && BlockTarget(edge),
			rva, "predication-decision", "The original decision has a nonlocal, nonbranch or effect-owned edge");
		branch[edge.role == SourceEdgeRole::Taken ? 1 : 0] = &edge;
	}
	Require(branch[0] && branch[1] && IsNegation(source, branch[0]->guard, branch[1]->guard),
		rva, "predication-guard", "The original paths do not have complementary SSA predicates");
	const std::array<ArmPath, 2> paths{TracePath(source, decision, *branch[0]), TracePath(source, decision, *branch[1])};
	PredicationPlan plan;
	plan.decision = decision.id;
	plan.predicate = branch[1]->guard;
	constexpr size_t absent = size_t(-1);
	std::vector<size_t> right_positions(source.blocks.size(), absent);
	for (size_t index = 0; index < paths[1].path.blocks.size(); ++index)
		right_positions[paths[1].path.blocks[index].index] = index;
	for (size_t left = 0; left < paths[0].path.blocks.size(); ++left) {
		const auto candidate = paths[0].path.blocks[left];
		const size_t right = right_positions[candidate.index];
		if (right == absent)
			continue;
		plan.join = candidate;
		const std::array<size_t, 2> position{left, right};
		for (size_t arm = 0; arm < position.size(); ++arm) {
			plan.arms[arm].blocks.assign(paths[arm].path.blocks.begin(), paths[arm].path.blocks.begin() + position[arm]);
			plan.arms[arm].edges.assign(paths[arm].path.edges.begin(), paths[arm].path.edges.begin() + position[arm] + 1);
		}
		break;
	}
	if (!plan.join.valid()) {
		for (const auto &path : paths) {
			if (path.first_effect.valid())
				throw Refusal(Block(source, path.first_effect, rva).origin.instruction_rva,
					"predication-effect-arm", "An original arm reaches an effect before a common join");
		}
		Require(!paths[0].cycles && !paths[1].cycles, rva, "predication-nonterminating-arm",
			"An original arm reaches a source cycle without a finite path to the common join");
		throw Refusal(rva, "predication-no-join", "The original conditional has no common join on two closed pure paths");
	}
	std::map<SourceBlockId, std::vector<SourceEdgeId>> incoming;
	for (const auto &edge : source.edges) {
		if (edge.to.block.valid())
			incoming[edge.to.block].push_back(edge.id);
	}
	for (const auto &arm : plan.arms)
		VerifyArm(source, decision, arm, incoming);
	Require(DefinedGuard(source, branch[1]->guard), rva, "predication-guard-definedness",
		"The original guard can observe a value whose definedness was not proved");
	const auto &join = Block(source, plan.join, rva);
	for (const auto &phi : join.phis)
		plan.phis.push_back(JoinPhi(source, join, phi, plan.arms));
	return plan;
}

} // namespace

bool ProvePredication(const SourceRegionIR &source, SourceBlockId decision, PredicationPlan &plan, ProjectError &error)
{
	try {
		plan = Prove(source, decision);
		return true;
	} catch (const Refusal &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	}
}

bool SamePredication(const PredicationPlan &left, const PredicationPlan &right)
{
	return left.decision == right.decision && left.predicate == right.predicate && left.join == right.join &&
		std::equal(left.arms.begin(), left.arms.end(), right.arms.begin(),
			[](const PredicatedArm &a, const PredicatedArm &b) { return a.blocks == b.blocks && a.edges == b.edges; }) &&
		std::equal(left.phis.begin(), left.phis.end(), right.phis.begin(), right.phis.end(),
			[](const PredicatedPhi &a, const PredicatedPhi &b) { return a.result == b.result && a.incoming == b.incoming; });
}

bool VerifyPredication(const SourceRegionIR &source, const PredicationPlan &plan, ProjectError &error)
{
	PredicationPlan expected;
	if (!ProvePredication(source, plan.decision, expected, error))
		return false;
	if (!SamePredication(expected, plan))
		return project_xml::Fail(error, SourceLocation(), "predication-witness-changed",
			"The planned native arms and join do not reproduce the original source graph", source.region_id);
	return true;
}

} // namespace regionvm
