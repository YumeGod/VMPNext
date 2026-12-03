#include "precompiled.h"
#include "regionvm_private_object.h"
#include "regionvm_encoding.h"
#include "regionvm_project_xml.h"
#include "regionvm_regions.h"
#include "regionvm_transition.h"
#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

namespace regionvm {
namespace {

constexpr uint8_t no_register = 0xff;

struct PrivateObjectError : std::runtime_error {
	PrivateObjectError(uint32_t rva, const char *reason, const char *detail)
		: std::runtime_error(detail), rva(rva), reason(reason) {}
	uint32_t rva;
	const char *reason;
};

void Require(bool condition, uint32_t rva, const char *reason, const char *detail)
{
	if (!condition)
		throw PrivateObjectError(rva, reason, detail);
}

bool Register(const SourceOperand &operand, uint8_t reg, uint16_t width)
{
	return operand.native_kind == otRegistr && operand.reg == reg && operand.width == width;
}

bool Literal(const SourceOperand &operand, uint64_t value)
{
	return operand.native_kind == otValue && operand.value == value && !operand.has_relocation;
}

bool UsesStackBase(const SourceOperand &operand)
{
	return (operand.native_kind & (otMemory | otBaseRegistr)) == (otMemory | otBaseRegistr) &&
		operand.base_reg == regESP && operand.address_width == 64 && !operand.has_absolute_address && !operand.has_relocation;
}

bool BoundedWidth(uint16_t width)
{
	return width == 8 || width == 16 || width == 32 || width == 64;
}

bool PrivateMemoryEffect(const SourceEffect &effect, uint16_t width, bool write)
{
	const auto &contract = effect.contract;
	return BoundedWidth(width) && contract.width == width && contract.required_alignment == 1 &&
		contract.reads_memory != write && contract.writes_memory == write && contract.requires_write_access == write &&
		!contract.conditional_byte_replacement && contract.order == SourceMemoryOrder::ProgramOrder &&
		contract.may_fault && contract.fault == SourceFaultKind::Memory && !contract.may_reenter &&
		effect.kind == (write ? SourceEffectKind::Store : SourceEffectKind::Load);
}

bool ConditionCode(const SourceInstruction &instruction, uint8_t condition)
{
	const auto &bytes = instruction.bytes;
	return (bytes.size() == 2 && bytes[0] == (0x70 | condition)) ||
		(bytes.size() == 6 && bytes[0] == 0x0f && bytes[1] == (0x80 | condition));
}

using Instructions = std::map<uint32_t, const SourceInstruction *>;
using Edges = std::map<uint32_t, std::vector<const SourceControlEdge *>>;

struct Guard {
	const SourceInstruction *cmp = nullptr;
	const SourceControlEdge *accept = nullptr;
};

class StackProof {
public:
	StackProof(const SourceAnalysis &image, const RegionOwnershipPlan &ownership, const SourceRegionIR &source)
		: source_(source)
	{
		for (const auto &member : ownership.instructions) {
			if (member.second.region_id == source.region_id) {
				Require(member.second.member_rvas.size() == 1, member.first, "private-object-ownership",
					"The original stack object has no single member owner");
				instructions_.emplace(member.first, &image.instructions.at(member.first));
			}
		}
		for (const auto &edge : image.edges) {
			if (!instructions_.count(edge.from_rva))
				continue;
			Require((edge.kind == SourceEdgeKind::Return && !edge.has_target) ||
				((edge.kind == SourceEdgeKind::Fallthrough || edge.kind == SourceEdgeKind::BranchTaken ||
					edge.kind == SourceEdgeKind::BranchNotTaken || edge.kind == SourceEdgeKind::DirectJump) &&
					edge.has_target && instructions_.count(edge.target_rva)),
				edge.from_rva, "private-object-escape", "A private stack member can call or transfer to another owner");
			edges_[edge.from_rva].push_back(&edge);
			if (edge.has_target)
				++incoming_[edge.target_rva];
		}
	}

	PrivateObjectPlan Establish(const SourceAnalysis &image, const RegionOwnershipPlan &ownership);

private:
	const SourceControlEdge *Next(uint32_t from, SourceEdgeKind kind) const;
	bool Reaches(uint32_t target, const SourceControlEdge *excluded = nullptr) const;
	bool Dominates(const SourceControlEdge *edge, uint32_t target) const;
	uint32_t FindFrame();
	void MatchEffects(PrivateObjectPlan &plan) const;
	bool RegisterStable(uint8_t reg, uint32_t definition = uint32_t(-1)) const;
	Guard BoundGuard(const SourceInstruction &compare, uint8_t condition, SourceEdgeKind accepted) const;
	void ProveDynamic(PrivateObjectPlan &plan) const;

	const SourceRegionIR &source_;
	Instructions instructions_;
	Edges edges_;
	std::map<uint32_t, size_t> incoming_;
	uint32_t entry_ = 0;
	uint32_t release_ = 0;
	uint32_t ret_ = 0;
};

const SourceControlEdge *StackProof::Next(uint32_t from, SourceEdgeKind kind) const
{
	const auto outgoing = edges_.find(from);
	if (outgoing == edges_.end())
		return nullptr;
	const auto next = std::find_if(outgoing->second.begin(), outgoing->second.end(), [kind](const SourceControlEdge *edge) {
		return edge->kind == kind && edge->has_target;
	});
	return next == outgoing->second.end() ? nullptr : *next;
}

bool StackProof::Reaches(uint32_t target, const SourceControlEdge *excluded) const
{
	std::set<uint32_t> visited;
	std::vector<uint32_t> pending{entry_};
	while (!pending.empty()) {
		const auto current = pending.back();
		pending.pop_back();
		if (current == target)
			return true;
		if (!visited.insert(current).second)
			continue;
		const auto outgoing = edges_.find(current);
		if (outgoing == edges_.end())
			continue;
		for (const auto *edge : outgoing->second) {
			if (edge != excluded && edge->has_target)
				pending.push_back(edge->target_rva);
		}
	}
	return false;
}

bool StackProof::Dominates(const SourceControlEdge *edge, uint32_t target) const
{
	return edge && !Reaches(target, edge);
}

uint32_t StackProof::FindFrame()
{
	const auto &entry = *instructions_.at(entry_);
	const auto &size = entry.operands[1];
	Require(entry.opcode == cmSub && Register(entry.operands[0], regESP, 64) && size.native_kind == otValue &&
		!size.has_relocation && size.value && size.value <= UINT32_MAX && !incoming_.count(entry_),
		entry_, "private-object-frame", "The original member does not begin with one fixed Win64 stack allocation");
	bool released = false;
	for (const auto &item : instructions_) {
		const auto &instruction = *item.second;
		if (instruction.opcode == cmRet) {
			Require(!ret_ && instruction.bytes.size() == 1 && instruction.bytes.front() == 0xc3,
				instruction.rva, "private-object-frame", "The stack object requires a single original leaf return");
			ret_ = instruction.rva;
		}
		if (instruction.rva == entry_)
			continue;
		if (instruction.opcode == cmAdd && Register(instruction.operands[0], regESP, 64) && Literal(instruction.operands[1], size.value)) {
			Require(!released, instruction.rva, "private-object-frame", "The original stack frame is released more than once");
			released = true;
			release_ = instruction.rva;
			continue;
		}
		for (const auto &operand : instruction.operands) {
			if (operand.native_kind & otMemory) {
				Require((instruction.opcode != cmLea || !UsesStackBase(operand)) &&
					(!(operand.native_kind & otRegistr) || operand.reg != regESP),
					instruction.rva, "private-object-escape", "The original stack address is computed or used as a general index");
			} else {
				Require(operand.native_kind != otRegistr || operand.reg != regESP, instruction.rva,
					"private-object-escape", "The original stack pointer can escape its private memory domain");
			}
		}
	}
	const auto *after_release = Next(release_, SourceEdgeKind::Fallthrough);
	Require(released && ret_ && after_release && after_release->target_rva == ret_ && Dominates(after_release, ret_),
		entry_, "private-object-frame", "The original fixed stack release does not dominate the leaf return");
	for (const auto &block : source_.blocks) {
		const auto rva = block.origin.instruction_rva;
		Require(block.input.registers[regESP] == block.output.registers[regESP] || rva == entry_ || rva == release_ || rva == ret_,
			rva, "private-object-frame", "An original effect changes the stack outside the proved lifecycle");
	}
	return static_cast<uint32_t>(size.value);
}

bool StackProof::RegisterStable(uint8_t reg, uint32_t definition) const
{
	return std::none_of(source_.blocks.begin(), source_.blocks.end(), [&](const SourceBlock &block) {
		return block.origin.instruction_rva != definition && block.input.registers[reg] != block.output.registers[reg];
	});
}

Guard StackProof::BoundGuard(const SourceInstruction &compare, uint8_t condition, SourceEdgeKind accepted) const
{
	if (compare.opcode != cmCmp || compare.operands[0].native_kind != otRegistr || compare.operands[0].width != 32)
		return {};
	const auto *flag_use = Next(compare.rva, SourceEdgeKind::Fallthrough);
	if (!flag_use)
		return {};
	const auto *instruction = instructions_.at(flag_use->target_rva);
	const auto predecessors = incoming_.find(instruction->rva);
	if (predecessors == incoming_.end() || predecessors->second != 1 ||
		instruction->rva != compare.rva + compare.bytes.size() || !ConditionCode(*instruction, condition))
		return {};
	const auto *keep = Next(instruction->rva, accepted);
	return keep ? Guard{&compare, keep} : Guard{};
}

void StackProof::MatchEffects(PrivateObjectPlan &plan) const
{
	std::set<uint32_t> matched;
	const auto *allocated = Next(entry_, SourceEdgeKind::Fallthrough);
	Require(Dominates(allocated, release_), release_, "private-object-frame",
		"The original fixed stack release can be entered without its allocation");
	for (const auto &effect : source_.effects) {
		const auto rva = effect.origin.instruction_rva;
		if (rva == ret_) {
			Require(effect.kind == SourceEffectKind::Load && effect.contract.width == 64,
				rva, "private-object-effect", "The original return has an undescribed stack effect");
			continue;
		}
		const auto &instruction = *instructions_.at(rva);
		const auto memory = std::find_if(instruction.operands.begin(), instruction.operands.end(), UsesStackBase);
		Require(memory != instruction.operands.end() && instruction.opcode != cmLea &&
			(instruction.segment == segDefault || instruction.segment == segSS) &&
			PrivateMemoryEffect(effect, memory->width, effect.kind == SourceEffectKind::Store) &&
			Reaches(rva) && Dominates(allocated, rva) &&
			matched.insert(rva).second, rva, "private-object-effect",
			"The source effect does not describe one proved private stack access");
		const bool indexed = (memory->native_kind & otRegistr) != 0;
		Require(memory->scale_shift == 0 && (!indexed || memory->value == 0) &&
			(memory->native_kind & ~(otMemory | otBaseRegistr | otRegistr | otValue)) == 0,
			rva, "private-object-address", "The original stack operand does not use an admitted byte offset");
		PrivateObjectAccess access;
		access.effect = effect.id;
		access.source_rva = rva;
		access.bytes = static_cast<uint8_t>(memory->width / 8);
		access.write = effect.kind == SourceEffectKind::Store;
		access.dynamic_offset = indexed;
		if (indexed) {
			Require(memory->reg < 16 && (plan.offset_register == no_register || memory->reg == plan.offset_register),
				rva, "private-object-address", "Indexed accesses do not share the same original logical offset");
			plan.offset_register = memory->reg;
		} else {
			Require(memory->value < plan.frame_bytes && access.bytes <= plan.frame_bytes - memory->value,
				rva, "private-object-address", "A fixed stack access lies outside the original allocation");
			access.fixed_offset = static_cast<uint32_t>(memory->value);
			plan.capacity_bytes = std::max(plan.capacity_bytes, access.fixed_offset + access.bytes);
		}
		plan.accesses.push_back(access);
	}
	for (const auto &item : instructions_) {
		const auto &instruction = *item.second;
		if (instruction.opcode == cmLea)
			continue;
		const bool memory = std::any_of(instruction.operands.begin(), instruction.operands.end(), [](const SourceOperand &operand) {
			return (operand.native_kind & otMemory) != 0;
		});
		Require(!memory || matched.count(instruction.rva) == 1,
			instruction.rva, "private-object-effect", "An original memory instruction is missing its owned effect");
	}
}

void StackProof::ProveDynamic(PrivateObjectPlan &plan) const
{
	if (plan.offset_register == no_register)
		return;
	const auto index = plan.offset_register;
	const auto require = [&](bool valid, uint32_t rva) {
		Require(valid, rva, "private-object-range",
			"Original guards do not establish the unsigned index, access width and logical-length bounds");
	};
	const auto covers = [&](const SourceControlEdge *edge) {
		return edge && std::all_of(plan.accesses.begin(), plan.accesses.end(), [&](const PrivateObjectAccess &access) {
			return !access.dynamic_offset || Dominates(edge, access.source_rva);
		});
	};
	std::vector<Guard> above, above_or_equal, equal, unequal;
	const SourceControlEdge *index_definition = nullptr;
	for (const auto &item : instructions_) {
		const auto &instruction = *item.second;
		const auto &operands = instruction.operands;
		for (const auto &candidate : {std::make_pair(uint8_t(7), &above), std::make_pair(uint8_t(3), &above_or_equal),
			std::make_pair(uint8_t(4), &equal), std::make_pair(uint8_t(5), &unequal)}) {
			const auto accepted = candidate.first == 4 ? SourceEdgeKind::BranchTaken : SourceEdgeKind::BranchNotTaken;
			const Guard guard = BoundGuard(instruction, candidate.first, accepted);
			if (guard.accept)
				candidate.second->push_back(guard);
		}
		if (instruction.opcode == cmMov && Register(operands[0], index, 32) && Register(operands[1], index, 32) &&
			RegisterStable(index, instruction.rva))
			index_definition = Next(instruction.rva, SourceEdgeKind::Fallthrough);
	}
	require(uint64_t(plan.capacity_bytes - 1) + 8 <= UINT32_MAX && covers(index_definition), entry_);
	const auto length_guard = std::find_if(above.begin(), above.end(), [&](const Guard &guard) {
		return Literal(guard.cmp->operands[1], plan.capacity_bytes) &&
			RegisterStable(guard.cmp->operands[0].reg) && covers(guard.accept);
	});
	require(length_guard != above.end(), entry_);
	const auto length = length_guard->cmp->operands[0].reg;
	const auto index_guard = std::find_if(above_or_equal.begin(), above_or_equal.end(), [&](const Guard &guard) {
		return Register(guard.cmp->operands[0], index, 32) && Register(guard.cmp->operands[1], length, 32) &&
			Dominates(index_definition, guard.cmp->rva) && covers(guard.accept);
	});
	require(index_guard != above_or_equal.end(), entry_);
	const SourceInstruction *sum = nullptr;
	Guard width_bound, sum_bound;
	uint8_t width_reg = no_register;
	for (const auto &item : instructions_) {
		const auto &instruction = *item.second;
		const auto &output = instruction.operands[0];
		const auto &address = instruction.operands[1];
		if (instruction.opcode != cmLea || output.native_kind != otRegistr || output.width != 32 ||
			address.native_kind != (otMemory | otBaseRegistr | otRegistr) || address.address_width != 64 ||
			address.has_absolute_address || address.has_relocation || address.scale_shift ||
			(address.reg != index && address.base_reg != index) || !RegisterStable(output.reg, instruction.rva) ||
			!Dominates(index_definition, instruction.rva))
			continue;
		const uint8_t width = address.reg == index ? address.base_reg : address.reg;
		if (width == index || !RegisterStable(width))
			continue;
		for (const auto &bound : above) {
			if (Register(bound.cmp->operands[0], width, 32) && Literal(bound.cmp->operands[1], 8) && covers(bound.accept))
				width_bound = bound;
			if (Register(bound.cmp->operands[0], output.reg, 32) && Register(bound.cmp->operands[1], length, 32) &&
				Dominates(Next(instruction.rva, SourceEdgeKind::Fallthrough), bound.cmp->rva) && covers(bound.accept))
				sum_bound = bound;
		}
		if (width_bound.accept && sum_bound.accept) {
			width_reg = width;
			sum = &instruction;
			break;
		}
		width_bound = {};
		sum_bound = {};
	}
	require(sum && width_reg != no_register, entry_);
	equal.insert(equal.end(), unequal.begin(), unequal.end());
	plan.range_guard_rvas = {index_definition->from_rva, length_guard->accept->from_rva, index_guard->accept->from_rva,
		width_bound.accept->from_rva, sum_bound.accept->from_rva, sum->rva};
	for (const auto &access : plan.accesses) {
		if (!access.dynamic_offset)
			continue;
		const auto exact = std::find_if(equal.begin(), equal.end(), [&](const Guard &guard) {
			return Register(guard.cmp->operands[0], width_reg, 32) && Literal(guard.cmp->operands[1], access.bytes) &&
				Dominates(guard.accept, access.source_rva);
		});
		require(exact != equal.end(), access.source_rva);
		plan.range_guard_rvas.push_back(exact->accept->from_rva);
	}
	std::sort(plan.range_guard_rvas.begin(), plan.range_guard_rvas.end());
	plan.range_guard_rvas.erase(std::unique(plan.range_guard_rvas.begin(), plan.range_guard_rvas.end()), plan.range_guard_rvas.end());
	plan.logical_length_register = length;
}

PrivateObjectPlan StackProof::Establish(const SourceAnalysis &image, const RegionOwnershipPlan &ownership)
{
	Require(ownership.accepted && source_.entries.size() == 1 && !instructions_.empty(),
		0, "private-object-ownership", "The source stack proof requires a single owned public entry");
	entry_ = source_.entries.front().rva;
	Require(instructions_.count(entry_) == 1, entry_, "private-object-ownership", "The private stack frame has no owned source entry");
	PrivateObjectPlan plan;
	plan.entry_rva = entry_;
	plan.frame_bytes = FindFrame();
	const auto range = std::find_if(image.function_ranges.begin(), image.function_ranges.end(), [&](const SourceFunctionRange &candidate) {
		return candidate.begin_rva == entry_ && candidate.end_rva > instructions_.rbegin()->first;
	});
	Require(range != image.function_ranges.end() && !range->unwind_flags,
		entry_, "private-object-unwind", "The original frame has unknown, chained or language-handler unwind metadata");
	MatchEffects(plan);
	Require(!plan.accesses.empty() && plan.capacity_bytes, entry_, "private-object-capacity",
		"The original stack accesses do not establish a finite private backing range");
	ProveDynamic(plan);
	return plan;
}

constexpr uint32_t stored_byte_bits = 16;

struct AccessShape {
	uint32_t storage = 0;
	uint32_t offset = 0;
	uint32_t value = 0;
	uint32_t auxiliary = 0;
};

AccessShape Shape(const PrivateObjectPlan &plan, const PrivateObjectAccess &access, PrivateObjectAccessMode mode)
{
	Require(plan.capacity_bytes && BoundedWidth(access.bytes * 8) && access.bytes <= plan.capacity_bytes &&
		(access.dynamic_offset || access.fixed_offset <= plan.capacity_bytes - access.bytes),
		access.source_rva, "private-object-range", "A native private access exceeds its original bounded object");
	const bool scan = mode == PrivateObjectAccessMode::Scan;
	Require(scan || mode == PrivateObjectAccessMode::Direct,
		access.source_rva, "private-object-mode", "Unknown private object access mode");
	AccessShape shape;
	shape.value = access.bytes * stored_byte_bits;
	if (scan) {
		for (uint32_t high = plan.capacity_bytes - 1; high; high >>= 1)
			++shape.offset;
	}
	shape.auxiliary = shape.offset + (access.write ? shape.value : 0);
	const auto stored_bytes = scan ? plan.capacity_bytes : access.bytes;
	const uint64_t stored_bits = uint64_t(stored_bytes) * stored_byte_bits;
	Require(stored_bits + shape.auxiliary <= static_cast<uint64_t>(INT32_MAX),
		access.source_rva, "private-object-size", "The private storage bits exceed the representable machine frame");
	shape.storage = static_cast<uint32_t>(stored_bits);
	return shape;
}

std::vector<BooleanValueId> PositionSelectors(BooleanBuilder &builder, const PrivateObjectPlan &plan,
	const PrivateObjectAccess &access, const AccessShape &shape)
{
	std::vector<BooleanValueId> selected;
	for (uint32_t at = 0; at <= plan.capacity_bytes - access.bytes; ++at) {
		auto predicate = builder.One();
		for (uint32_t bit = 0; bit < shape.offset; ++bit) {
			const auto actual = builder.Input(shape.storage + bit);
			const auto required = (at >> bit) & 1 ? actual : builder.Xor(actual, builder.One());
			predicate = builder.And(predicate, required);
		}
		selected.push_back(predicate);
	}
	return selected;
}

BooleanNetwork BuildAccess(const PrivateObjectPlan &plan, const PrivateObjectAccess &access,
	PrivateObjectAccessMode mode, const AccessShape &shape)
{
	BooleanBuilder builder(shape.storage + shape.auxiliary);
	std::vector<BooleanValueId> outputs;
	const uint32_t replacement = shape.storage + shape.offset;
	if (mode == PrivateObjectAccessMode::Direct) {
		const uint32_t first = access.write ? replacement : 0;
		for (uint32_t bit = 0; bit < shape.value; ++bit)
			outputs.push_back(builder.Input(first + bit));
		return builder.Finish(std::move(outputs));
	}
	const auto selectors = PositionSelectors(builder, plan, access, shape);
	if (access.write) {
		for (uint32_t byte = 0; byte < plan.capacity_bytes; ++byte) {
			for (uint32_t bit = 0; bit < stored_byte_bits; ++bit) {
				auto updated = builder.Input(byte * stored_byte_bits + bit);
				for (uint32_t lane = 0; lane < access.bytes && lane <= byte; ++lane) {
					const uint32_t start = byte - lane;
					if (start >= selectors.size())
						continue;
					const auto value = builder.Input(replacement + lane * stored_byte_bits + bit);
					updated = builder.Xor(updated, builder.And(selectors[start], builder.Xor(updated, value)));
				}
				outputs.push_back(updated);
			}
		}
	} else {
		for (uint32_t lane = 0; lane < access.bytes; ++lane) {
			for (uint32_t bit = 0; bit < stored_byte_bits; ++bit) {
				auto value = builder.Zero();
				for (uint32_t start = 0; start < selectors.size(); ++start) {
					const auto current = builder.Input((start + lane) * stored_byte_bits + bit);
					value = builder.Xor(value, builder.And(selectors[start], current));
				}
				outputs.push_back(value);
			}
		}
	}
	return builder.Finish(std::move(outputs));
}

const PrivateObjectAccess &FindAccess(const PrivateObjectPlan &plan, SourceEffectId effect)
{
	const auto access = std::find_if(plan.accesses.begin(), plan.accesses.end(), [effect](const PrivateObjectAccess &candidate) {
		return candidate.effect == effect;
	});
	Require(effect.valid() && access != plan.accesses.end(), plan.entry_rva,
		"private-object-effect", "The private native operation has no proved original effect identity");
	return *access;
}

void VerifyStorage(const PrivateObjectAccess &access, const AccessShape &shape, PrivateObjectAccessMode mode,
	const std::vector<NativeBooleanInstruction> &instructions)
{
	const uint32_t expected_loads = mode == PrivateObjectAccessMode::Scan || !access.write ? shape.storage : 0;
	const uint32_t expected_stores = access.write ? shape.storage : shape.value;
	uint32_t next_read = 0, next_write = 0;
	for (const auto &instruction : instructions) {
		if (instruction.operation == NativeBooleanOperation::LoadInput) {
			Require(instruction.operand == next_read++, access.source_rva, "private-object-scan",
				"A native private access does not read its physical slots exactly once in order");
		} else if (instruction.operation == NativeBooleanOperation::Publish) {
			Require(instruction.operand == next_write++, access.source_rva, "private-object-scan",
				"A native private access does not publish its destination slots exactly once in order");
		}
	}
	Require(next_read == expected_loads && next_write == expected_stores,
		access.source_rva, "private-object-scan", "A native private access omits a physical source or destination slot");
}

bool SamePoint(const SourcePoint &first, const SourcePoint &second)
{
	return first.block == second.block && first.position == second.position;
}

bool SameBoundary(const Win64PrivateEffectBoundary &left, const Win64PrivateEffectBoundary &right)
{
	return left.effect == right.effect && SamePoint(left.point, right.point) && SamePoint(left.normal_resume, right.normal_resume) &&
		left.normal_edge == right.normal_edge && left.fault_edge == right.fault_edge && left.fault_exit == right.fault_exit &&
		left.original_address == right.original_address && left.logical_length == right.logical_length && left.byte_offset == right.byte_offset &&
		left.store_value == right.store_value && left.load_result == right.load_result && left.original_rva == right.original_rva &&
		left.fixed_offset == right.fixed_offset && left.bytes == right.bytes;
}

bool HasValue(const SourceRegionIR &source, SourceValueId id, SourceValueKind kind, uint16_t bits)
{
	return id.index < source.values.size() && source.values[id.index].kind == kind && source.values[id.index].bits == bits;
}

Win64PrivateEffectBoundary EffectBoundary(const SourceRegionIR &source, const PrivateObjectPlan &plan, const PrivateObjectAccess &access)
{
	const auto require = [&](bool valid, const char *detail) {
		Require(valid, access.source_rva, "private-object-boundary", detail);
	};
	require(access.effect.index < source.effects.size(), "The private effect has no original SSA record");
	const auto &effect = source.effects[access.effect.index];
	const auto &contract = effect.contract;
	require(effect.id == access.effect && effect.origin.instruction_rva == access.source_rva &&
		effect.point.block.index < source.blocks.size() && effect.point.position != UINT32_MAX &&
		PrivateMemoryEffect(effect, access.bytes * 8, access.write) &&
		HasValue(source, effect.address, SourceValueKind::Bits, 64),
		"The private operation does not have its original memory address, width and fault contract");
	const auto &block = source.blocks[effect.point.block.index];
	require(block.id == effect.point.block && block.effects.size() == 1 && block.effects.front() == effect.id &&
		effect.outcomes.size() == 2 && effect.arguments.size() == (access.write ? 1u : 0u),
		"The private thunk requires one original effect with a normal and fault outcome");
	const auto normal = std::find_if(effect.outcomes.begin(), effect.outcomes.end(),
		[](const SourceEffectOutcome &outcome) { return outcome.kind == SourceOutcome::Normal; });
	const auto fault = std::find_if(effect.outcomes.begin(), effect.outcomes.end(),
		[](const SourceEffectOutcome &outcome) { return outcome.kind == SourceOutcome::Fault; });
	require(normal != effect.outcomes.end() && fault != effect.outcomes.end() &&
		normal->edge.index < source.edges.size() && fault->edge.index < source.edges.size() &&
		HasValue(source, normal->token, SourceValueKind::EffectToken, 0) && HasValue(source, fault->token, SourceValueKind::EffectToken, 0) &&
		!normal->condition.valid() && !fault->condition.valid(),
		"The private memory outcome has no exact original effect-token continuation");
	const auto &success_edge = source.edges[normal->edge.index];
	const auto &failure_edge = source.edges[fault->edge.index];
	require(success_edge.id == normal->edge && failure_edge.id == fault->edge &&
		success_edge.effect == effect.id && failure_edge.effect == effect.id &&
		SamePoint(success_edge.from, effect.point) && SamePoint(failure_edge.from, effect.point) &&
		success_edge.role == SourceEdgeRole::EffectNormal && success_edge.to.block == block.id &&
		success_edge.to.position == effect.point.position + 1 && !success_edge.to.exit.valid() &&
		failure_edge.role == SourceEdgeRole::Fault && !failure_edge.to.block.valid() &&
		failure_edge.to.exit.index < source.exits.size(),
		"The private access does not resume the exact original post-effect step or fault exit");
	const auto &failed = source.exits[failure_edge.to.exit.index];
	require(failed.kind == SourceExitKind::Fault && failed.state.token == fault->token &&
		failed.origin.instruction_rva == access.source_rva && fault->results.empty() &&
		normal->results.size() == (access.write ? 0u : 1u),
		"The original fault and normal results do not match the private effect contract");

	Win64PrivateEffectBoundary boundary;
	boundary.effect = effect.id;
	boundary.point = effect.point;
	boundary.normal_resume = {success_edge.to.block, success_edge.to.position};
	boundary.normal_edge = success_edge.id;
	boundary.fault_edge = failure_edge.id;
	boundary.fault_exit = failure_edge.to.exit;
	boundary.original_address = effect.address;
	boundary.original_rva = access.source_rva;
	boundary.fixed_offset = access.fixed_offset;
	boundary.bytes = access.bytes;
	if (access.dynamic_offset) {
		require(plan.offset_register < block.input.registers.size() && plan.logical_length_register < block.input.registers.size(),
			"The original index and length are unavailable at the private source cut");
		boundary.byte_offset = block.input.registers[plan.offset_register];
		boundary.logical_length = block.input.registers[plan.logical_length_register];
		require(HasValue(source, boundary.byte_offset, SourceValueKind::Bits, 64) &&
			HasValue(source, boundary.logical_length, SourceValueKind::Bits, 64), "A private index or length has an unknown Win64 source width");
	}
	if (access.write) {
		boundary.store_value = effect.arguments.front();
		require(HasValue(source, boundary.store_value, SourceValueKind::Bits, contract.width),
			"The original store does not supply the full little-endian value and definedness");
	} else {
		boundary.load_result = normal->results.front();
		require(HasValue(source, boundary.load_result, SourceValueKind::Bits, contract.width) &&
			source.values[boundary.load_result.index].operation == SourceOp::EffectResult,
			"The original load has no matching result value at its post-effect step");
	}
	return boundary;
}

uint32_t FindProjectionBit(const EncodingPlan &layout, SourceValueId source, StateBitKind kind, uint32_t bit, uint32_t rva)
{
	const auto matches = [&](const StateBit &candidate) {
		return candidate.source == source && candidate.kind == kind && candidate.bit == bit;
	};
	const auto found = std::find_if(layout.logical_bits.begin(), layout.logical_bits.end(), matches);
	Require(found != layout.logical_bits.end() && std::none_of(found + 1, layout.logical_bits.end(), matches),
		rva, "private-object-projection", "The original effect's live bit has no unique encoded source port");
	return static_cast<uint32_t>(found - layout.logical_bits.begin());
}

BooleanNetwork EffectProjection(const SourceRegionIR &source, const PrivateObjectPlan &plan, const Win64PrivateEffectThunk &thunk,
	const EncodingPlan &layout, CircuitFamily family, uint32_t &offset_bits, uint32_t &auxiliary_start)
{
	const auto &access = FindAccess(plan, thunk.boundary.effect);
	const auto boundary = EffectBoundary(source, plan, access);
	const auto shape = Shape(plan, access, thunk.mode);
	const bool scan = thunk.mode == PrivateObjectAccessMode::Scan;
	Require(SameBoundary(boundary, thunk.boundary) && layout.cut == boundary.point.block &&
		(!layout.source_position || SamePoint(layout.point(), boundary.point)) && VerifyEncodingPlan(layout) &&
		thunk.native.offset_bits == shape.offset && thunk.native.storage_bits == shape.storage &&
		thunk.native.code.auxiliary_bits == shape.auxiliary,
		boundary.original_rva, "private-object-projection", "The private projection does not originate at the verified effect cut");
	offset_bits = shape.offset;
	if (access.dynamic_offset && !scan)
		for (uint32_t high = plan.capacity_bytes - 1; high; high >>= 1)
			++offset_bits;
	auxiliary_start = scan ? 0 : offset_bits;
	std::vector<uint32_t> requested;
	if (access.dynamic_offset) {
		for (uint32_t bit = 0; bit < offset_bits; ++bit)
			requested.push_back(FindProjectionBit(layout, boundary.byte_offset, StateBitKind::Value, bit, boundary.original_rva));
	}
	if (access.write) {
		for (uint32_t byte = 0; byte < access.bytes; ++byte) {
			for (const auto kind : {StateBitKind::Value, StateBitKind::Definedness}) {
				for (uint32_t bit = 0; bit < 8; ++bit)
					requested.push_back(FindProjectionBit(layout, boundary.store_value, kind, byte * 8 + bit, boundary.original_rva));
			}
		}
	}
	BooleanBuilder builder(static_cast<unsigned>(layout.logical_bits.size()));
	std::vector<BooleanValueId> raw, outputs;
	if (!requested.empty()) {
		BooleanNetwork projected;
		Require(BuildBoundaryProjection(layout, requested, family, projected), boundary.original_rva,
			"private-object-projection", "The requested private effect bits cannot be projected from the encoded state");
		std::vector<BooleanValueId> physical;
		for (uint32_t bit = 0; bit < projected.input_bits; ++bit)
			physical.push_back(builder.Input(bit));
		raw = builder.Inline(projected, physical);
	}
	for (uint32_t bit = 0; bit < offset_bits; ++bit) {
		const auto fixed = (boundary.fixed_offset >> bit) & 1;
		outputs.push_back(access.dynamic_offset ? raw.at(bit) : (fixed ? builder.One() : builder.Zero()));
	}
	if (access.write) {
		BooleanNetwork low, high;
		Require(BuildTileEncoding(thunk.native.storage_code.low, family, low) && BuildTileEncoding(thunk.native.storage_code.high, family, high),
			boundary.original_rva, "private-object-projection", "The store value has no verified private object tile encoding");
		const uint32_t first = access.dynamic_offset ? offset_bits : 0;
		for (uint32_t word = 0; word < shape.value / 4; ++word) {
			const auto input = raw.begin() + first + word * 4;
			const auto encoded = builder.Inline(word % 2 ? high : low, std::vector<BooleanValueId>(input, input + 4));
			outputs.insert(outputs.end(), encoded.begin(), encoded.end());
		}
	}
	Require(outputs.size() == auxiliary_start + shape.auxiliary, boundary.original_rva,
		"private-object-projection", "The encoded private operand does not match the thunk's Win64 argument buffers");
	return builder.Finish(std::move(outputs));
}

class PrivateResumeCircuit {
public:
	PrivateResumeCircuit(const SourceRegionIR &source, const Win64PrivateEffectThunk &thunk, const Win64PrivateResumePlan &plan,
		const LayoutRoll &roll, CircuitFamily family)
		: source_(source), thunk_(thunk), plan_(plan), roll_(roll), family_(family),
		  circuit_(static_cast<unsigned>(plan.entry->logical_bits.size() + (thunk.boundary.load_result.valid() ? thunk.native.value_bits : 0)))
	{
		for (uint32_t bit = 0; bit < plan.entry->logical_bits.size(); ++bit)
			physical_.push_back(circuit_.Input(bit));
	}
	BooleanNetwork Build();

private:
	BooleanValueId Constant(bool value) const { return value ? circuit_.One() : circuit_.Zero(); }
	BooleanValueId Prior(SourceValueId id, StateBitKind kind, uint32_t bit);
	BooleanValueId Data(SourceValueId id, StateBitKind kind, uint32_t bit);
	std::vector<BooleanValueId> Rolling();
	const SourceRegionIR &source_;
	const Win64PrivateEffectThunk &thunk_;
	const Win64PrivateResumePlan &plan_;
	const LayoutRoll &roll_;
	CircuitFamily family_;
	BooleanBuilder circuit_;
	std::vector<BooleanValueId> physical_;
	std::map<uint32_t, BooleanValueId> prior_;
	std::map<uint32_t, std::vector<BooleanValueId>> loaded_;
};

BooleanValueId PrivateResumeCircuit::Prior(SourceValueId id, StateBitKind kind, uint32_t bit)
{
	const uint32_t location = FindProjectionBit(*plan_.entry, id, kind, bit, thunk_.boundary.original_rva);
	const auto existing = prior_.find(location);
	if (existing != prior_.end())
		return existing->second;
	BooleanNetwork projection;
	Require(BuildBoundaryProjection(*plan_.entry, {location}, family_, projection), thunk_.boundary.original_rva,
		"private-object-resume", "The original live bit cannot be projected across the private effect");
	return prior_.emplace(location, circuit_.Inline(projection, physical_).front()).first->second;
}

BooleanValueId PrivateResumeCircuit::Data(SourceValueId id, StateBitKind kind, uint32_t bit)
{
	if (!thunk_.boundary.load_result.valid() || id != thunk_.boundary.load_result)
		return Prior(id, kind, bit);
	Require(bit < thunk_.boundary.bytes * 8u, thunk_.boundary.original_rva, "private-object-resume",
		"The post-effect layout asks for a bit outside the original loaded value");
	const uint32_t offset = (bit / 8) * 16 + (kind == StateBitKind::Definedness ? 8 : 0) + bit % 8;
	const uint32_t nibble = offset / 4;
	auto found = loaded_.find(nibble);
	if (found == loaded_.end()) {
		const auto &code = nibble % 2 ? thunk_.native.storage_code.high : thunk_.native.storage_code.low;
		const TileCode inverse{code.inverse, code.forward};
		BooleanNetwork decoder;
		Require(BuildTileEncoding(inverse, family_, decoder), thunk_.boundary.original_rva,
			"private-object-resume", "The original load result cannot be decoded from its verified object storage");
		std::vector<BooleanValueId> input;
		for (uint32_t position = 0; position < 4; ++position)
			input.push_back(circuit_.Input(static_cast<uint32_t>(physical_.size()) + nibble * 4 + position));
		found = loaded_.emplace(nibble, circuit_.Inline(decoder, input)).first;
	}
	return found->second[offset % 4];
}

std::vector<BooleanValueId> PrivateResumeCircuit::Rolling()
{
	std::vector<BooleanValueId> sum, fold(32, circuit_.Zero()), output;
	auto carry = circuit_.Zero();
	for (uint32_t bit = 0; bit < 32; ++bit) {
		const auto before = Prior({}, StateBitKind::Rolling, bit);
		const bool addend = ((roll_.addend >> bit) & 1) != 0;
		const auto pair = circuit_.Xor(before, carry);
		sum.push_back(circuit_.Xor(pair, Constant(addend)));
		carry = addend ? circuit_.Xor(pair, circuit_.And(before, carry)) : circuit_.And(before, carry);
	}
	if (plan_.rolling_input.valid()) {
		Require(plan_.rolling_input.index < source_.values.size(), thunk_.boundary.original_rva,
			"private-object-resume", "The resume rolling input has no original SSA value");
		const auto &value = source_.values[plan_.rolling_input.index];
		Require(value.kind == SourceValueKind::Bits && value.bits && value.bits <= 64, thunk_.boundary.original_rva,
			"private-object-resume", "The resume rolling input has an unsupported width");
		auto defined = circuit_.One();
		for (uint32_t bit = 0; bit < value.bits; ++bit) {
			const auto data = Data(plan_.rolling_input, StateBitKind::Value, bit);
			defined = circuit_.And(defined, Data(plan_.rolling_input, StateBitKind::Definedness, bit));
			fold[bit % 32] = circuit_.Xor(fold[bit % 32], data);
		}
		for (auto &bit : fold)
			bit = circuit_.And(bit, defined);
	}
	for (uint32_t bit = 0; bit < 32; ++bit)
		output.push_back(circuit_.Xor(sum[(bit + 25) % 32], circuit_.Xor(fold[bit], Constant((roll_.xor_mask >> bit) & 1))));
	return output;
}

BooleanNetwork PrivateResumeCircuit::Build()
{
	const auto &next = *plan_.resume;
	const auto rolling = Rolling();
	std::vector<BooleanValueId> local;
	for (size_t group = 0; group < next.tiles.size(); ++group) {
		std::vector<BooleanValueId> input;
		for (unsigned bit = 0; bit < 4; ++bit) {
			const auto &target = next.logical_bits[next.packing[group * 4 + bit]];
			switch (target.kind) {
			case StateBitKind::Value: case StateBitKind::Definedness:
				input.push_back(Data(target.source, target.kind, target.bit));
				break;
			case StateBitKind::Rolling: input.push_back(rolling.at(target.bit)); break;
			case StateBitKind::Continuation: input.push_back(Constant(target.bit < 32 && ((plan_.continuation >> target.bit) & 1))); break;
			case StateBitKind::Phase: input.push_back(Constant(target.bit < 2 && ((next.phase >> target.bit) & 1))); break;
			case StateBitKind::Padding: input.push_back(circuit_.Zero()); break;
			default: throw std::logic_error("The post-effect layout contains an unknown state bit");
			}
		}
		BooleanNetwork tile;
		Require(BuildTileEncoding(next.tiles[group], family_, tile), thunk_.boundary.original_rva,
			"private-object-resume", "A post-effect tile cannot publish its encoded word");
		const auto word = circuit_.Inline(tile, input);
		local.insert(local.end(), word.begin(), word.end());
	}
	BooleanNetwork coupling;
	Require(BuildBoundaryCoupling(next, family_, coupling), thunk_.boundary.original_rva,
		"private-object-resume", "The post-effect layout has no verified coupling");
	return circuit_.Finish(circuit_.Inline(coupling, local));
}

bool ResumeEncoding(const SourceRegionIR &source, const PrivateObjectPlan &object, const Win64PrivateEffectThunk &thunk,
	const Win64PrivateResumePlan &plan, const std::array<uint8_t, 32> &seed, const std::string &input_sha256, uint32_t candidate,
	CircuitFamily family, LayoutRoll &roll, BooleanNetwork &network, uint32_t &auxiliary, ProjectError &error)
{
	const auto &access = FindAccess(object, thunk.boundary.effect);
	const auto boundary = EffectBoundary(source, object, access);
	Require(SameBoundary(boundary, thunk.boundary) && plan.entry && plan.resume && SamePoint(plan.point, boundary.normal_resume) &&
		plan.entry->cut == boundary.point.block && (!plan.entry->source_position || SamePoint(plan.entry->point(), boundary.point)) &&
		SamePoint(plan.resume->point(), plan.point) && plan.entry->id != plan.resume->id &&
		plan.continuation <= (UINT32_MAX - 3) / 4 && plan.resume->id.index == plan.continuation * 4 + plan.resume->phase &&
		VerifyEncodingPlan(*plan.entry) && VerifyEncodingPlan(*plan.resume),
		boundary.original_rva, "private-object-resume", "The resume layout does not match the original post-effect source position");
	auxiliary = boundary.load_result.valid() ? access.bytes * stored_byte_bits : 0;
	Require(uint64_t(plan.entry->logical_bits.size()) + auxiliary <= uint64_t(INT32_MAX) &&
		(!auxiliary || thunk.native.value_bits == auxiliary), boundary.original_rva, "private-object-resume",
		"The resume leaf cannot address the verified input layout and load result");
	if (!BuildLayoutRoll(source, boundary.normal_edge, plan.entry->phase, candidate, seed, input_sha256, roll, error))
		return false;
	Require(plan.resume->phase == (plan.entry->phase + roll.phase_step) % 4, boundary.original_rva,
		"private-object-resume", "The post-effect layout uses a different phase from the original normal edge");
	network = PrivateResumeCircuit(source, thunk, plan, roll, family).Build();
	return true;
}

} // namespace

bool ProvePrivateStackObject(const SourceAnalysis &image, const RegionOwnershipPlan &ownership,
	const SourceRegionIR &source, PrivateObjectPlan &plan, ProjectError &error)
{
	try {
		plan = StackProof(image, ownership, source).Establish(image, ownership);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-source", "Cannot reconcile the private object with its original source effects");
	}
}

bool EmitPrivateObjectAccess(const PrivateObjectPlan &plan, SourceEffectId effect, PrivateObjectAccessMode mode,
	const PrivateObjectByteCode &code, PrivateObjectFragment &fragment, ProjectError &error)
{
	try {
		const auto &access = FindAccess(plan, effect);
		const auto shape = Shape(plan, access, mode);
		Require(VerifyTileCode(code.low) && VerifyTileCode(code.high), access.source_rva,
			"private-object-encoding", "The private byte code has no verified forward and inverse tile mappings");
		PrivateObjectFragment result;
		result.storage_code = code;
		result.storage_bits = shape.storage;
		result.offset_bits = shape.offset;
		result.value_bits = shape.value;
		const auto graph = BuildAccess(plan, access, mode, shape);
		if (!EmitNativeBooleanFragment(graph, shape.auxiliary, result.code, error))
			return false;
		std::vector<NativeBooleanInstruction> decoded;
		if (!VerifyNativeBooleanFragment(graph, shape.auxiliary, result.code, decoded, error))
			return false;
		VerifyStorage(access, shape, mode, decoded);
		fragment = std::move(result);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-encoding", "Cannot assemble the native private byte access");
	}
}

bool VerifyPrivateObjectAccess(const PrivateObjectPlan &plan, SourceEffectId effect, PrivateObjectAccessMode mode,
	const PrivateObjectFragment &fragment, std::vector<NativeBooleanInstruction> &instructions, ProjectError &error)
{
	try {
		const auto &access = FindAccess(plan, effect);
		const auto shape = Shape(plan, access, mode);
		Require(fragment.storage_bits == shape.storage && fragment.offset_bits == shape.offset && fragment.value_bits == shape.value &&
			VerifyTileCode(fragment.storage_code.low) && VerifyTileCode(fragment.storage_code.high), access.source_rva,
			"private-object-encoding", "Native private storage or byte encoding differs from the planned effect");
		const auto graph = BuildAccess(plan, access, mode, shape);
		std::vector<NativeBooleanInstruction> decoded;
		if (!VerifyNativeBooleanFragment(graph, shape.auxiliary, fragment.code, decoded, error))
			return false;
		VerifyStorage(access, shape, mode, decoded);
		instructions = std::move(decoded);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-encoding", "Cannot independently decode the native private byte access");
	}
}

bool BuildWin64PrivateEffectThunk(const SourceRegionIR &source, const PrivateObjectPlan &plan, SourceEffectId effect,
	PrivateObjectAccessMode mode, const PrivateObjectByteCode &code, Win64PrivateEffectThunk &thunk, ProjectError &error)
{
	try {
		Win64PrivateEffectThunk result;
		result.boundary = EffectBoundary(source, plan, FindAccess(plan, effect));
		result.mode = mode;
		if (!EmitPrivateObjectAccess(plan, effect, mode, code, result.native, error))
			return false;
		thunk = std::move(result);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	}
}

bool VerifyWin64PrivateEffectThunk(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, ProjectError &error)
{
	try {
		const auto &access = FindAccess(plan, thunk.boundary.effect);
		const auto expected = EffectBoundary(source, plan, access);
		Require(SameBoundary(expected, thunk.boundary), access.source_rva, "private-object-boundary",
			"The native private thunk does not preserve the original success and fault bindings");
		std::vector<NativeBooleanInstruction> instructions;
		return VerifyPrivateObjectAccess(plan, access.effect, thunk.mode, thunk.native, instructions, error);
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	}
}

bool BuildWin64PrivateEffectProjection(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, const EncodingPlan &entry, CircuitFamily family,
	Win64PrivateEffectProjection &projection, ProjectError &error)
{
	try {
		Win64PrivateEffectProjection result;
		const auto network = EffectProjection(source, plan, thunk, entry, family, result.offset_bits, result.auxiliary_start);
		if (!network.outputs.empty() && !EmitNativeBooleanFragment(network, result.native, error))
			return false;
		projection = std::move(result);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-projection", "Cannot assemble the original private input projection");
	}
}

bool VerifyWin64PrivateEffectProjection(const SourceRegionIR &source, const PrivateObjectPlan &plan,
	const Win64PrivateEffectThunk &thunk, const EncodingPlan &entry, CircuitFamily family,
	const Win64PrivateEffectProjection &projection, ProjectError &error)
{
	try {
		uint32_t offset_bits = 0, auxiliary_start = 0;
		const auto network = EffectProjection(source, plan, thunk, entry, family, offset_bits, auxiliary_start);
		Require(offset_bits == projection.offset_bits && auxiliary_start == projection.auxiliary_start,
			thunk.boundary.original_rva, "private-object-projection", "The projection passes an incorrect private index or R9 input");
		if (network.outputs.empty()) {
			Require(projection.native.bytes.empty() && !projection.native.input_bits && !projection.native.output_bits &&
				!projection.native.frame_bytes && !projection.native.auxiliary_bits,
				thunk.boundary.original_rva, "private-object-projection", "A fixed direct read has an undescribed private input projection");
			return true;
		}
		std::vector<NativeBooleanInstruction> instructions;
		return VerifyNativeBooleanFragment(network, projection.native, instructions, error);
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-projection", "Cannot verify the native private input projection");
	}
}

bool BuildWin64PrivateEffectResume(const SourceRegionIR &source, const PrivateObjectPlan &object,
	const Win64PrivateEffectThunk &thunk, const Win64PrivateResumePlan &resume, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, CircuitFamily family, Win64PrivateEffectResume &result, ProjectError &error)
{
	try {
		Win64PrivateEffectResume built;
		BooleanNetwork network;
		uint32_t auxiliary = 0;
		if (!ResumeEncoding(source, object, thunk, resume, seed, input_sha256, candidate, family, built.roll, network, auxiliary, error) ||
			!EmitNativeBooleanFragment(network, auxiliary, built.native, error))
			return false;
		result = std::move(built);
		return true;
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-resume", "Cannot assemble the native post-effect layout");
	}
}

bool VerifyWin64PrivateEffectResume(const SourceRegionIR &source, const PrivateObjectPlan &object,
	const Win64PrivateEffectThunk &thunk, const Win64PrivateResumePlan &resume, const std::array<uint8_t, 32> &seed,
	const std::string &input_sha256, uint32_t candidate, CircuitFamily family, const Win64PrivateEffectResume &result, ProjectError &error)
{
	try {
		LayoutRoll roll;
		BooleanNetwork network;
		uint32_t auxiliary = 0;
		if (!ResumeEncoding(source, object, thunk, resume, seed, input_sha256, candidate, family, roll, network, auxiliary, error))
			return false;
		Require(roll.source_edge == result.roll.source_edge && roll.phase_step == result.roll.phase_step &&
			roll.addend == result.roll.addend && roll.xor_mask == result.roll.xor_mask,
			thunk.boundary.original_rva, "private-object-resume", "The native resume fragment uses a different original edge roll");
		std::vector<NativeBooleanInstruction> instructions;
		return VerifyNativeBooleanFragment(network, auxiliary, result.native, instructions, error);
	} catch (const PrivateObjectError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), project_xml::FormatRva(failure.rva));
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "private-object-resume", "Cannot verify the native post-effect layout");
	}
}

} // namespace regionvm
