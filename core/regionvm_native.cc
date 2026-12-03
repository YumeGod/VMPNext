#include "precompiled.h"
#include "regionvm_native.h"
#include "regionvm_encoding.h"
#include "regionvm_project_xml.h"
#include "regionvm_rewrite.h"
#include "regionvm_transition.h"
#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <tuple>

namespace regionvm {
namespace {

constexpr uint32_t no_slot = uint32_t(-1);
constexpr uint32_t largest_displacement = uint32_t(std::numeric_limits<int32_t>::max());
constexpr size_t no_use = std::numeric_limits<size_t>::max();

class NativeError : public std::runtime_error {
public:
	NativeError(const char *reason, const char *detail) : std::runtime_error(detail), reason(reason) {}
	const char *reason;
};

void Require(bool valid, const char *reason, const char *detail)
{
	if (!valid)
		throw NativeError(reason, detail);
}

void VerifyInput(const BooleanNetwork &network)
{
	Require(network.input_bits <= largest_displacement && !network.outputs.empty() &&
		network.outputs.size() <= largest_displacement && network.nodes.size() < no_slot,
		"native-boolean-size", "The Boolean network exceeds addressable native fragment limits");
	for (size_t index = 0; index < network.nodes.size(); ++index) {
		const auto &node = network.nodes[index];
		switch (node.operation) {
		case BooleanOperation::Input:
			Require(node.literal < network.input_bits, "native-boolean-input", "A Boolean node indexes a missing input bit");
			break;
		case BooleanOperation::Constant:
			Require(node.literal <= 1, "native-boolean-literal", "A Boolean constant is not a bit");
			break;
		case BooleanOperation::And:
		case BooleanOperation::Xor:
			Require(node.left.index < index && node.right.index < index, "native-boolean-dependency",
				"A Boolean operation reads an unavailable SSA value");
			break;
		default:
			throw NativeError("native-boolean-operation", "The Boolean operation has no admitted instruction shape");
		}
	}
	for (const auto output : network.outputs)
		Require(output.index < network.nodes.size(), "native-boolean-output", "An output indexes a missing Boolean value");
}

IntelOperand Memory(uint8_t base, uint32_t offset)
{
	IntelOperand result(otMemory | otRegistr | (offset ? otValue : 0), osByte, base, offset);
	result.address_size = osQWord;
	return result;
}

void Instruction(NativeBooleanFragment &fragment, IntelCommandType opcode, IntelOperand first = {}, IntelOperand second = {})
{
	IntelCommand command(nullptr, osQWord, opcode, first, second);
	command.CompileToNative();
	const auto length = command.dump_size();
	Require(length && length <= 15 && length <= uint32_t(-1) - fragment.bytes.size(), "native-boolean-encoding",
		"The native instruction or resulting fragment exceeds the representable span");
	for (size_t position = 0; position < length; ++position)
		fragment.bytes.push_back(command.dump(position));
}

std::vector<size_t> LastUses(const BooleanNetwork &network)
{
	std::vector<size_t> last(network.nodes.size(), no_use);
	Require(network.outputs.size() < no_use - network.nodes.size(), "native-boolean-size", "Boolean use positions overflow");
	for (size_t index = 0; index < network.outputs.size(); ++index)
		last[network.outputs[index].index] = network.nodes.size() + index;
	for (size_t index = network.nodes.size(); index-- > 0;) {
		const auto &node = network.nodes[index];
		if (last[index] == no_use || (node.operation != BooleanOperation::And && node.operation != BooleanOperation::Xor))
			continue;
		for (const auto operand : {node.left, node.right}) {
			if (last[operand.index] == no_use)
				last[operand.index] = index;
		}
	}
	return last;
}

void EmitValue(NativeBooleanFragment &fragment, const BooleanNode &node, const std::vector<uint32_t> &slots)
{
	const IntelOperand accumulator(otRegistr, osDWord, regEAX);
	const IntelOperand low(otRegistr, osByte, regEAX);
	if (node.operation == BooleanOperation::Input) {
		const uint32_t primary = fragment.input_bits - fragment.auxiliary_bits;
		if (node.literal < primary)
			Instruction(fragment, cmMovzx, accumulator, Memory(regECX, node.literal));
		else
			Instruction(fragment, cmMovzx, accumulator, Memory(regR9, node.literal - primary));
	} else if (node.operation == BooleanOperation::Constant) {
		Instruction(fragment, cmMov, accumulator, IntelOperand(otValue, osDWord, 0, node.literal));
	} else {
		Instruction(fragment, cmMovzx, accumulator, Memory(regR8, slots[node.left.index]));
		Instruction(fragment, node.operation == BooleanOperation::And ? cmAnd : cmXor, low, Memory(regR8, slots[node.right.index]));
	}
}

void Publish(NativeBooleanFragment &fragment, const std::vector<uint32_t> &slots, uint32_t selector = no_slot)
{
	const IntelOperand accumulator(otRegistr, osDWord, regEAX);
	const IntelOperand low(otRegistr, osByte, regEAX);
	for (size_t index = 0; index < slots.size(); ++index) {
		Instruction(fragment, cmMovzx, accumulator, Memory(regR8, slots[index]));
		Instruction(fragment, cmMov, Memory(regEDX, static_cast<uint32_t>(index)), low);
	}
	if (selector != no_slot)
		Instruction(fragment, cmMovzx, accumulator, Memory(regR8, selector));
	Instruction(fragment, cmRet);
}

void Emit(const BooleanNetwork &network, NativeBooleanFragment &fragment)
{
	const IntelOperand low(otRegistr, osByte, regEAX);
	const auto last = LastUses(network);
	std::vector<uint32_t> slots(network.nodes.size(), no_slot);
	std::set<uint32_t> available;
	const auto retire = [&](BooleanValueId id, size_t position) {
		if (last[id.index] == position && slots[id.index] != no_slot) {
			available.insert(slots[id.index]);
			slots[id.index] = no_slot;
		}
	};
	for (size_t index = 0; index < network.nodes.size(); ++index) {
		if (last[index] == no_use)
			continue;
		const auto &node = network.nodes[index];
		EmitValue(fragment, node, slots);
		if (node.operation == BooleanOperation::And || node.operation == BooleanOperation::Xor) {
			retire(node.left, index);
			retire(node.right, index);
		}
		if (available.empty()) {
			Require(fragment.frame_bytes < largest_displacement, "native-boolean-frame", "The scratch frame exceeds an x64 displacement");
			slots[index] = fragment.frame_bytes++;
		} else {
			slots[index] = *available.begin();
			available.erase(available.begin());
		}
		Instruction(fragment, cmMov, Memory(regR8, slots[index]), low);
	}
	std::vector<uint32_t> publication;
	for (const auto value : network.outputs)
		publication.push_back(slots[value.index]);
	Publish(fragment, publication);
}

class DecodeBytes {
public:
	explicit DecodeBytes(const std::vector<uint8_t> &bytes) : bytes_(bytes) {}
	bool finished() const { return position_ == bytes_.size(); }
	NativeBooleanInstruction Next();

private:
	uint8_t Byte()
	{
		Require(!finished(), "native-boolean-decode", "The machine instruction is truncated");
		return bytes_[position_++];
	}
	uint32_t Dword()
	{
		uint32_t word = 0;
		for (unsigned offset = 0; offset < 32; offset += 8)
			word |= uint32_t(Byte()) << offset;
		return word;
	}
	uint32_t MemoryOperand(bool extended, uint8_t &base);
	const std::vector<uint8_t> &bytes_;
	size_t position_ = 0;
};

uint32_t DecodeBytes::MemoryOperand(bool extended, uint8_t &base)
{
	const uint8_t byte = Byte();
	const uint8_t mode = byte >> 6;
	const uint8_t rm = byte & 7;
	base = rm + (extended ? 8 : 0);
	Require(mode < 3 && (byte & 0x38) == 0 && (base == 1 || base == 2 || base == 8 || base == 9),
		"native-boolean-address", "Machine bytes use a different register or memory addressing form");
	uint32_t displacement = 0;
	if (mode == 1) {
		displacement = Byte();
		Require(displacement < 128, "native-boolean-address", "The fragment reads a negative byte displacement");
	} else if (mode == 2) {
		displacement = Dword();
		Require(displacement <= largest_displacement, "native-boolean-address", "The fragment reads a negative dword displacement");
	}
	return displacement;
}

NativeBooleanInstruction DecodeBytes::Next()
{
	NativeBooleanInstruction result;
	result.offset = static_cast<uint32_t>(position_);
	uint8_t opcode = Byte();
	const bool extended = opcode == 0x41;
	if (extended)
		opcode = Byte();
	uint8_t base = 0;
	switch (opcode) {
	case 0x0f:
		Require(Byte() == 0xb6, "native-boolean-decode", "Only MOVZX may read a native Boolean byte");
		result.operand = MemoryOperand(extended, base);
		Require(base != 2, "native-boolean-address", "A Boolean load did not use input or scratch");
		result.operation = base == 8 ? NativeBooleanOperation::LoadFrame :
			(base == 9 ? NativeBooleanOperation::LoadAuxiliary : NativeBooleanOperation::LoadInput);
		break;
	case 0x22: case 0x32:
		result.operand = MemoryOperand(extended, base);
		Require(base == 8, "native-boolean-address", "A Boolean instruction read outside private scratch");
		result.operation = opcode == 0x22 ? NativeBooleanOperation::AndFrame : NativeBooleanOperation::XorFrame;
		break;
	case 0x88:
		result.operand = MemoryOperand(extended, base);
		Require(base == 2 || base == 8, "native-boolean-address", "A Boolean store did not use output or scratch");
		result.operation = base == 2 ? NativeBooleanOperation::Publish : NativeBooleanOperation::SaveFrame;
		break;
	case 0xb8:
		Require(!extended, "native-boolean-decode", "A constant used a different destination register");
		result.operand = Dword();
		Require(result.operand <= 1, "native-boolean-literal", "A native constant is not a bit");
		result.operation = NativeBooleanOperation::Constant;
		break;
	case 0xc3:
		Require(!extended, "native-boolean-decode", "Return has an unexpected prefix");
		result.operation = NativeBooleanOperation::Return;
		break;
	default:
		throw NativeError("native-boolean-decode", "Machine bytes contain an instruction outside the Boolean leaf format");
	}
	result.size = static_cast<uint32_t>(position_ - result.offset);
	return result;
}

class BooleanExpressions {
public:
	size_t Literal(BooleanOperation operation, uint32_t operand)
	{
		return Intern(std::make_tuple(operation, operand, 0, 0));
	}
	size_t Combine(BooleanOperation operation, size_t left, size_t right)
	{
		return Intern(std::make_tuple(operation, 0, std::min(left, right), std::max(left, right)));
	}
	std::vector<size_t> Values(const BooleanNetwork &network);

private:
	using Key = std::tuple<BooleanOperation, uint32_t, size_t, size_t>;
	size_t Intern(const Key &key)
	{
		return values_.emplace(key, values_.size()).first->second;
	}
	std::map<Key, size_t> values_;
};

std::vector<size_t> BooleanExpressions::Values(const BooleanNetwork &network)
{
	std::vector<size_t> values;
	values.reserve(network.nodes.size());
	for (const auto &node : network.nodes) {
		if (node.operation == BooleanOperation::Constant || node.operation == BooleanOperation::Input)
			values.push_back(Literal(node.operation, node.literal));
		else
			values.push_back(Combine(node.operation, values[node.left.index], values[node.right.index]));
	}
	return values;
}

void VerifyBytes(const BooleanNetwork &network, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, uint32_t selector = no_slot, uint32_t auxiliary_bits = 0)
{
	Require(fragment.input_bits == network.input_bits && fragment.auxiliary_bits == auxiliary_bits &&
		auxiliary_bits <= fragment.input_bits && fragment.output_bits == network.outputs.size() &&
		fragment.bytes.size() <= uint32_t(-1) && fragment.frame_bytes <= largest_displacement,
		"native-boolean-size", "The machine fragment dimensions differ from the Boolean network");
	BooleanExpressions expressions;
	const auto values = expressions.Values(network);
	const uint32_t primary_bits = fragment.input_bits - auxiliary_bits;
	std::map<uint32_t, size_t> frame;
	uint32_t high_water_mark = 0;
	const auto frame_value = [&](uint32_t slot) {
		const auto entry = frame.find(slot);
		Require(entry != frame.end(), "native-boolean-frame", "A machine instruction reads uninitialized scratch");
		return entry->second;
	};
	DecodeBytes decoder(fragment.bytes);
	size_t accumulator = no_use, published = 0;
	while (!decoder.finished()) {
		const auto now = decoder.Next();
		instructions.push_back(now);
		const auto operand = now.operand;
		const bool publish_phase = published != 0;
		switch (now.operation) {
		case NativeBooleanOperation::LoadInput:
			Require(!publish_phase && operand < primary_bits,
				"native-boolean-input", "A published machine result is followed by a fresh input read");
			accumulator = expressions.Literal(BooleanOperation::Input, operand);
			break;
		case NativeBooleanOperation::LoadAuxiliary:
			Require(!publish_phase && operand < auxiliary_bits, "native-boolean-input", "A machine instruction reads an unproved auxiliary input");
			accumulator = expressions.Literal(BooleanOperation::Input, primary_bits + operand);
			break;
		case NativeBooleanOperation::Constant:
			Require(!publish_phase, "native-boolean-publication", "The fragment computes a constant after publishing its outputs");
			accumulator = expressions.Literal(BooleanOperation::Constant, operand);
			break;
		case NativeBooleanOperation::LoadFrame:
			accumulator = frame_value(operand);
			break;
		case NativeBooleanOperation::AndFrame:
		case NativeBooleanOperation::XorFrame:
			Require(!publish_phase && accumulator != no_use, "native-boolean-value", "A Boolean operation has no live accumulator");
			accumulator = expressions.Combine(now.operation == NativeBooleanOperation::AndFrame ? BooleanOperation::And : BooleanOperation::Xor,
				accumulator, frame_value(operand));
			break;
		case NativeBooleanOperation::SaveFrame:
			Require(!publish_phase && accumulator != no_use && operand < fragment.frame_bytes,
				"native-boolean-frame", "A machine store writes outside the admitted live scratch schedule");
			frame[operand] = accumulator;
			high_water_mark = std::max(high_water_mark, operand + 1);
			break;
		case NativeBooleanOperation::Publish:
			Require(published < network.outputs.size() && operand == published &&
				accumulator == values[network.outputs[published].index],
				"native-boolean-equivalence", "The native output does not implement its Boolean expression or publication order");
			++published;
			break;
		case NativeBooleanOperation::Return:
			Require(decoder.finished() && published == network.outputs.size() && high_water_mark == fragment.frame_bytes,
				"native-boolean-return", "The leaf returns before its outputs or has undescribed trailing bytes");
			Require(selector == no_slot || accumulator == values[selector],
				"native-transition-selector", "The native return does not select the proven source edge");
			return;
		}
	}
	throw NativeError("native-boolean-return", "The machine fragment has no verified leaf return");
}

TransitionSchedule CheckedSchedule(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms,
	const TransitionNetwork &network)
{
	VerifyInput(network.boolean);
	Require(network.published_bits == network.boolean.outputs && network.published_arm.index < network.boolean.nodes.size() &&
		VerifyTransitionNetwork(entry, arms, network), "native-transition-network",
		"The typed transition does not prove its word operations, triggers and publication");
	TransitionSchedule schedule;
	Require(BuildTransitionSchedule(network, schedule) &&
		schedule.peak_slots && schedule.peak_slots <= largest_displacement &&
		schedule.publication_slots.size() == network.boolean.outputs.size(),
		"native-transition-schedule", "The typed transition has no addressable frame schedule");
	return schedule;
}

std::vector<uint32_t> CheckFramePlacement(const TransitionNetwork &network, const TransitionSchedule &schedule)
{
	std::vector<uint32_t> slots(network.boolean.nodes.size(), no_slot);
	std::vector<uint32_t> owners(schedule.peak_slots, no_slot);
	const auto live = [&](BooleanValueId value) {
		const uint32_t slot = slots[value.index];
		return slot != no_slot && owners[slot] == value.index;
	};
	for (const auto &step : schedule.evaluation) {
		const auto index = step.value.index;
		Require(index < slots.size() && slots[index] == no_slot && step.frame_slot < owners.size(),
			"native-transition-schedule", "A scheduled Boolean value redefines an SSA identity or writes outside the frame");
		const auto &node = network.boolean.nodes[index];
		if (node.operation == BooleanOperation::And || node.operation == BooleanOperation::Xor)
			Require(live(node.left) && live(node.right), "native-transition-schedule",
				"A scheduled Boolean operation reads a retired or uninitialized version");
		slots[index] = step.frame_slot;
		owners[step.frame_slot] = index;
	}
	for (size_t index = 0; index < schedule.publication_slots.size(); ++index) {
		const auto value = network.published_bits[index];
		Require(live(value) && slots[value.index] == schedule.publication_slots[index],
			"native-transition-schedule", "The publication would read from the wrong frame version");
	}
	Require(live(network.published_arm) && slots[network.published_arm.index] == schedule.selector_slot,
		"native-transition-schedule", "The selector would read from the wrong frame version");
	return slots;
}

void EmitTransition(const TransitionNetwork &network, const TransitionSchedule &schedule,
	const std::vector<uint32_t> &slots, NativeBooleanFragment &fragment)
{
	const IntelOperand low(otRegistr, osByte, regEAX);
	for (const auto &step : schedule.evaluation) {
		EmitValue(fragment, network.boolean.nodes[step.value.index], slots);
		Instruction(fragment, cmMov, Memory(regR8, step.frame_slot), low);
	}
	Publish(fragment, schedule.publication_slots, schedule.selector_slot);
}

void CheckNativeSchedule(const TransitionNetwork &network, const TransitionSchedule &schedule, const std::vector<uint32_t> &slots,
	const NativeBooleanFragment &fragment, std::vector<NativeBooleanInstruction> &decoded)
{
	Require(fragment.frame_bytes == schedule.peak_slots,
		"native-transition-schedule", "The native fragment reserves a different scratch frame from the checked schedule");
	VerifyBytes(network.boolean, fragment, decoded, network.published_arm.index);
	size_t position = 0;
	const auto require_instruction = [&](NativeBooleanOperation operation, uint32_t operand) {
		Require(position < decoded.size() && decoded[position].operation == operation && decoded[position].operand == operand,
			"native-transition-schedule", "A native read, write or publication differs from its scheduled frame assignment");
		++position;
	};
	for (const auto &step : schedule.evaluation) {
		const auto &node = network.boolean.nodes[step.value.index];
		if (node.operation == BooleanOperation::Input) {
			require_instruction(NativeBooleanOperation::LoadInput, node.literal);
		} else if (node.operation == BooleanOperation::Constant) {
			require_instruction(NativeBooleanOperation::Constant, node.literal);
		} else {
			require_instruction(NativeBooleanOperation::LoadFrame, slots[node.left.index]);
			require_instruction(node.operation == BooleanOperation::And ? NativeBooleanOperation::AndFrame :
				NativeBooleanOperation::XorFrame, slots[node.right.index]);
		}
		require_instruction(NativeBooleanOperation::SaveFrame, step.frame_slot);
	}
	for (size_t index = 0; index < schedule.publication_slots.size(); ++index) {
		require_instruction(NativeBooleanOperation::LoadFrame, schedule.publication_slots[index]);
		require_instruction(NativeBooleanOperation::Publish, static_cast<uint32_t>(index));
	}
	require_instruction(NativeBooleanOperation::LoadFrame, schedule.selector_slot);
	require_instruction(NativeBooleanOperation::Return, 0);
}

constexpr uint32_t bundle_alignment = 16;
constexpr uint8_t bundle_padding = 0x90;
constexpr uint8_t selector_erasure_bytes = 9;

using RegionViews = std::map<LayoutId, const NativeRegionTransitionView *>;
using RegionOffsets = std::map<LayoutId, uint32_t>;

struct RegionRoute {
	LayoutId target;
	bool returns = false;
};

RegionViews IndexRegionViews(const std::vector<NativeRegionTransitionView> &transitions)
{
	Require(!transitions.empty(), "native-region-empty", "The region bundle requires at least one proved transition");
	RegionViews indexed;
	for (const auto &view : transitions) {
		Require(view.entry && view.entry->id.valid() && view.arms && view.network, "native-region-transition",
			"A region transition is missing its originating layout, graph or edge plans");
		Require(indexed.emplace(view.entry->id, &view).second, "native-region-transition",
			"Two native transitions claim the same entry layout");
	}
	return indexed;
}

bool SourcePredicateMatches(const SourceRegionIR &source, const SourceEdge &edge,
	const TransitionArmPlan &arm, const EncodingPlan &entry)
{
	if (arm.trigger == TransitionTriggerKind::Always)
		return !edge.guard.valid();
	if (arm.trigger != TransitionTriggerKind::PurePredicate || edge.guard.index >= source.values.size() ||
		arm.predicate_bit >= entry.logical_bits.size())
		return false;
	const auto &bit = entry.logical_bits[arm.predicate_bit];
	if (bit.kind != StateBitKind::Value || bit.bit != 0 || bit.source.index >= source.values.size() ||
		source.values[bit.source.index].bits != 1)
		return false;
	if (arm.predicate_when_set)
		return edge.guard == bit.source;
	const auto &guard = source.values[edge.guard.index];
	return guard.bits == 1 && guard.operation == SourceOp::Not &&
		guard.operands.size() == 1 && guard.operands.front() == bit.source;
}

const SourceBlock &GetSourceCut(const SourceRegionIR &source, SourceBlockId id)
{
	Require(id.index < source.blocks.size() && source.blocks[id.index].id == id,
		"native-region-cut", "A transition is missing an original cut");
	const auto &cut = source.blocks[id.index];
	Require(cut.effects.empty(), "native-region-effect", "The native trial container has no bridge for this source cut's effects");
	return cut;
}

const SourceBlock &FindWindowExit(const SourceRegionIR &source, const RegionViews &indexed, const NativeRegionTransitionView &view)
{
	const SourceBlock *cut = &GetSourceCut(source, view.entry->cut);
	if (!view.preceding_edges)
		return *cut;
	std::set<SourceBlockId> visited{cut->id};
	for (const auto edge_id : *view.preceding_edges) {
		Require(cut->outgoing.size() == 1 && cut->outgoing.front() == edge_id && edge_id.index < source.edges.size(),
			"native-region-window", "A merged transition cuts across a source fork or missing edge");
		const auto &edge = source.edges[edge_id.index];
		Require(edge.id == edge_id && edge.from.block == cut->id && edge.role == SourceEdgeRole::Direct &&
			!edge.guard.valid() && !edge.effect.valid() && edge.to.block.valid() && !edge.to.exit.valid() &&
			edge.to.position == 0 && visited.insert(edge.to.block).second,
			"native-region-window", "A merged transition does not follow a single total pure path");
		Require(std::count_if(source.edges.begin(), source.edges.end(), [&](const SourceEdge &incoming) {
			return incoming.to.block == edge.to.block;
		}) == 1 && std::none_of(indexed.begin(), indexed.end(), [&](const RegionViews::value_type &entry) {
			return entry.second->entry->cut == edge.to.block;
		}), "native-region-window", "A merged transition bypasses another original or installed entry");
		cut = &GetSourceCut(source, edge.to.block);
	}
	return *cut;
}

bool CheckSourceAttachment(const SourceRegionIR &source, const NativeRegionTransitionView &view, const NativeRegionBindings *bindings)
{
	if (!bindings)
		return false;
	const RegionCandidate *candidate = bindings->candidate;
	const RegionTransition *transition = view.source_transition;
	Require(candidate && transition && &transition->network == view.network && transition->entry == view.entry->id &&
		view.preceding_edges && !transition->arms.empty() && transition->arms.front().witness.preceding_edges == *view.preceding_edges &&
		std::any_of(candidate->transitions.begin(), candidate->transitions.end(), [&](const RegionTransition &member) { return &member == transition; }),
		"native-region-source", "The native fragment is missing its original source transition and edge witness");
	const EncodingPlan *expected_entry = FindCandidateLayout(*candidate, transition->entry);
	Require(expected_entry && SameEncodingPlan(*view.entry, *expected_entry) && transition->arms.size() == view.arms->size(),
		"native-region-source", "The native fragment's entry or edge count differs from the recovered transition");
	for (size_t index = 0; index < view.arms->size(); ++index) {
		const TransitionArmPlan &arm = view.arms->at(index);
		const OwnedTransitionArm &original = transition->arms[index];
		const EncodingPlan *expected = FindCandidateLayout(*candidate, original.target);
		Require(expected && arm.exit && SameEncodingPlan(*arm.exit, *expected) && arm.edge == original.logic.edge &&
			arm.trigger == original.logic.trigger && arm.predicate_bit == original.logic.predicate_bit &&
			arm.predicate_when_set == original.logic.predicate_when_set,
			"native-region-source", "A native arm changes the original edge ordering, guard or layout");
	}
	ProjectError error;
	Require(VerifyCandidateSourceBinding(source, bindings->seed, bindings->input_sha256, *candidate, *transition, error),
		"native-region-source", "The native fragment's guard and values cannot be recovered from its original source window");
	return true;
}

bool EndsAtReturnHandoff(const SourceRegionIR &source, const NativeRegionBindings *bindings, const SourceEdge &edge,
	const EncodingPlan &exit)
{
	if (!bindings || !edge.to.block.valid())
		return false;
	const auto &handoffs = bindings->return_handoffs;
	const auto found = std::find_if(handoffs.begin(), handoffs.end(), [&](const NativeRegionHandoff &item) { return item.layout == exit.id; });
	if (found == handoffs.end())
		return false;
	Require(found->cut == exit.cut && found->cut == edge.to.block && found->cut.index < source.blocks.size() &&
		found->effect.index < source.effects.size(), "native-region-handoff", "A return handoff differs from its original source cut");
	const SourceBlock &cut = source.blocks[found->cut.index];
	const SourceEffect &effect = source.effects[found->effect.index];
	Require(cut.effects.size() == 1 && cut.effects.front() == found->effect &&
		effect.kind == SourceEffectKind::Load && effect.contract.width == 64 && effect.address == cut.input.registers[4],
		"native-region-handoff", "The return handoff requires the original source stack load");
	const EncodingPlan *expected = FindCandidateLayout(*bindings->candidate, exit.id);
	Require(expected && SameEncodingPlan(exit, *expected), "native-region-handoff", "The handoff layout differs from the candidate's source frame");
	return true;
}

std::vector<RegionRoute> RegionRoutes(const SourceRegionIR &source, const RegionViews &indexed, const NativeRegionTransitionView &view,
	const NativeRegionBindings *bindings)
{
	const auto &block = FindWindowExit(source, indexed, view);
	const bool source_attached = CheckSourceAttachment(source, view, bindings);
	const PredicationPlan *predication = nullptr;
	if (source_attached && view.source_transition->predication.decision.valid()) {
		predication = &view.source_transition->predication;
		ProjectError invalid;
		Require(predication->decision == block.id && VerifyPredication(source, *predication, invalid),
			"native-region-predication", "A native two-arm window does not reproduce its original decision and common join");
		for (const auto &arm : predication->arms) {
			Require(std::none_of(indexed.begin(), indexed.end(), [&](const RegionViews::value_type &entry) {
				return std::find(arm.blocks.begin(), arm.blocks.end(), entry.second->entry->cut) != arm.blocks.end();
			}), "native-region-predication", "A closed native two-arm window also installs an entry in a folded source arm");
		}
	}
	Require(!view.arms->empty() && view.arms->size() <= 2 && view.arms->size() == block.outgoing.size(),
		"native-region-edge", "The native transition does not cover every source edge of its cut");
	std::set<SourceEdgeId> found;
	std::vector<RegionRoute> routes;
	for (size_t index = 0; index < view.arms->size(); ++index) {
		const auto &arm = view.arms->at(index);
		const PredicatedArm *pure = predication ? &predication->arms.at(index) : nullptr;
		const auto from = pure && !pure->blocks.empty() ? pure->blocks.back() : block.id;
		Require(arm.exit && arm.exit->id.valid() && arm.edge.index < source.edges.size() &&
			(pure ? arm.edge == pure->edges.back() : std::find(block.outgoing.begin(), block.outgoing.end(), arm.edge) != block.outgoing.end()) &&
			found.insert(arm.edge).second,
			"native-region-edge", "A native arm has an unknown or duplicate source edge");
		const auto &edge = source.edges[arm.edge.index];
		Require(edge.id == arm.edge && edge.from.block == from && !edge.effect.valid() &&
			(source_attached || SourcePredicateMatches(source, edge, arm, *view.entry)),
			"native-region-trigger", "The native arm does not establish the original source edge's trigger");
		if (pure) {
			Require(edge.to.block == predication->join && arm.trigger == TransitionTriggerKind::PurePredicate &&
				arm.predicate_when_set == (index == 1),
				"native-region-predication", "A predicated native arm does not end at the original shared successor");
		}
		if (edge.role == SourceEdgeRole::Exit && !edge.to.block.valid() && edge.to.exit.index < source.exits.size() &&
			source.exits[edge.to.exit.index].kind == SourceExitKind::Return) {
			Require(indexed.count(arm.exit->id) == 0, "native-region-return", "The return layout is also installed as an internal transition");
			routes.push_back({arm.exit->id, true});
			continue;
		}
		Require((edge.role == SourceEdgeRole::Direct || edge.role == SourceEdgeRole::Taken || edge.role == SourceEdgeRole::NotTaken) &&
			edge.to.block.valid() && !edge.to.exit.valid() && edge.to.position == 0,
			"native-region-edge", "The native region cannot link this source effect, call or exit");
		if (EndsAtReturnHandoff(source, bindings, edge, *arm.exit)) {
			Require(indexed.count(arm.exit->id) == 0, "native-region-handoff", "The return handoff is also installed as an internal transition");
			routes.push_back({arm.exit->id, true});
			continue;
		}
		const auto target = indexed.find(arm.exit->id);
		Require(target != indexed.end() && target->second->entry->cut == edge.to.block &&
			SameEncodingPlan(*arm.exit, *target->second->entry), "native-region-link",
			"The native arm does not target the matching source cut and encoding layout");
		routes.push_back({arm.exit->id, false});
	}
	return routes;
}

struct RegionFixup {
	uint32_t offset;
	LayoutId target;
};

uint32_t BundleOffset(const std::vector<uint8_t> &bytes)
{
	Require(bytes.size() <= uint32_t(-1), "native-region-range", "The trial layout exceeds the PE RVA range");
	return static_cast<uint32_t>(bytes.size());
}

uint32_t AlignBundleOffset(uint32_t offset)
{
	Require(offset <= uint32_t(-1) - (bundle_alignment - 1), "native-region-range", "The fragment alignment exceeds the PE RVA range");
	return (offset + bundle_alignment - 1) & ~(bundle_alignment - 1);
}

void WriteRegionWord(std::vector<uint8_t> &bytes, uint32_t word)
{
	for (unsigned shift = 0; shift < 32; shift += 8)
		bytes.push_back(static_cast<uint8_t>(word >> shift));
}

void AppendRegionTail(NativeRegionBundle &bundle, const std::vector<RegionRoute> &routes,
	uint32_t selector_slot, std::vector<RegionFixup> &fixups)
{
	auto &bytes = bundle.bytes;
	bytes.insert(bytes.end(), {0x48, 0x89, 0xd1}); // MOV RCX, RDX
	if (routes.size() == 2) {
		const uint8_t clear_size = selector_erasure_bytes + (routes.front().returns ? 6 : 5);
		bytes.insert(bytes.end(), {0x84, 0xc0, 0x75, clear_size}); // TEST AL, AL; JNZ alternate arm
	}
	for (const auto &route : routes) {
		if (routes.size() == 2) {
			// The branch no longer needs the selector in AL, the defined flags or its scratch byte.
			bytes.insert(bytes.end(), {0x31, 0xc0, 0x41, 0x88, 0x80}); // XOR EAX,EAX; MOV [R8+disp32],AL
			WriteRegionWord(bytes, selector_slot);
		}
		if (route.returns) {
			bytes.push_back(0xb8); // MOV EAX, imm32
			WriteRegionWord(bytes, route.target.index);
			bytes.push_back(0xc3);
		} else {
			bytes.push_back(0xe9);
			fixups.push_back({BundleOffset(bytes), route.target});
			WriteRegionWord(bytes, 0);
		}
	}
}

void PatchRegionBranches(NativeRegionBundle &bundle, const RegionOffsets &offsets, const std::vector<RegionFixup> &fixups)
{
	for (const auto &fixup : fixups) {
		const int64_t displacement = int64_t(offsets.at(fixup.target)) - (int64_t(fixup.offset) + 4);
		Require(displacement >= std::numeric_limits<int32_t>::min() && displacement <= std::numeric_limits<int32_t>::max(),
			"native-region-range", "A direct native transfer exceeds its signed rel32 range");
		const auto encoded = static_cast<uint32_t>(displacement);
		for (unsigned index = 0; index < 4; ++index)
			bundle.bytes.at(fixup.offset + index) = static_cast<uint8_t>(encoded >> (index * 8));
	}
}

void VerifyRegionTail(const NativeRegionBundle &bundle, const NativeRegionSpan &span, const RegionOffsets &offsets,
	const std::vector<RegionRoute> &routes, VerifiedNativePcSpan *verified)
{
	uint32_t position = span.offset + span.body_bytes;
	const uint32_t limit = span.offset + span.size;
	const auto next = [&]() {
		Require(position < limit, "native-region-decode", "The native routing tail is truncated");
		return bundle.bytes[position++];
	};
	const auto expect = [&](uint8_t opcode) {
		Require(next() == opcode, "native-region-decode", "The native routing tail has an undescribed operation");
	};
	const auto word = [&]() {
		uint32_t value = 0;
		for (unsigned shift = 0; shift < 32; shift += 8)
			value |= uint32_t(next()) << shift;
		return value;
	};
	expect(0x48);
	expect(0x89);
	expect(0xd1);
	uint32_t instruction_count = 1;
	uint32_t selected = 0;
	if (routes.size() == 2) {
		if (verified)
			verified->control_begin = span.offset + span.body_bytes;
		expect(0x84);
		expect(0xc0);
		expect(0x75);
		const uint8_t skip = next();
		Require(skip <= limit - position, "native-region-target", "The selected-arm transfer leaves its routing tail");
		selected = position + skip;
		instruction_count += 2;
		if (verified)
			verified->control_end = position;
	}
	for (size_t index = 0; index < routes.size(); ++index) {
		const auto &route = routes[index];
		if (index == 1)
			Require(position == selected, "native-region-target", "The selected-arm transfer does not reach the second arm");
		if (routes.size() == 2) {
			if (verified)
				verified->control_erasures.push_back(position);
			for (uint8_t opcode : {0x31, 0xc0, 0x41, 0x88, 0x80})
				expect(opcode);
			Require(word() == span.selector_slot, "native-region-control-lifetime", "The selected arm leaves a selector in the wrong scratch slot");
			instruction_count += 2;
		}
		if (route.returns) {
			expect(0xb8);
			Require(word() == route.target.index, "native-region-return", "The native return reads an incorrect exit layout ID");
			expect(0xc3);
			instruction_count += 2;
		} else {
			expect(0xe9);
			const uint32_t encoded = word();
			const int64_t delta = encoded <= largest_displacement ? encoded : int64_t(encoded) - (int64_t(1) << 32);
			Require(int64_t(position) + delta == offsets.at(route.target), "native-region-target",
				"A direct native transfer does not reach the verified target fragment's entry");
			++instruction_count;
		}
	}
	Require(position == limit, "native-region-decode", "The native routing tail contains unverified trailing bytes");
	if (verified)
		verified->route_instructions = instruction_count;
}

void VerifyBundle(const SourceRegionIR &source, const RegionViews &indexed, const NativeRegionBundle &bundle,
	const NativeRegionBindings *bindings, bool decode_bodies = true, std::vector<VerifiedNativePcSpan> *verified_pcs = nullptr)
{
	const auto byte_count = BundleOffset(bundle.bytes);
	Require(bundle.spans.size() == indexed.size(),
		"native-region-spans", "The native bundle and the proved transition set have different fragment counts");
	RegionOffsets offsets;
	uint32_t end = 0, state_bytes = 0, scratch_bytes = 0;
	auto span = bundle.spans.begin();
	for (const auto &item : indexed) {
		Require(span->entry == item.first && span->offset == AlignBundleOffset(end) && span->offset <= byte_count &&
			span->body_bytes && span->body_bytes < span->size && span->size <= byte_count - span->offset,
			"native-region-spans", "The native trial layout has an invalid, overlapping or unaligned fragment");
		Require(std::all_of(bundle.bytes.begin() + end, bundle.bytes.begin() + span->offset,
			[](uint8_t byte) { return byte == bundle_padding; }),
			"native-region-spans", "Undescribed bytes occur between aligned native fragments");
		offsets.emplace(span->entry, span->offset);
		state_bytes = std::max(state_bytes, span->output_bits);
		scratch_bytes = std::max(scratch_bytes, span->scratch_bytes);
		end = span->offset + span->size;
		++span;
	}
	Require(end == byte_count && state_bytes == bundle.state_bytes && scratch_bytes == bundle.scratch_bytes,
		"native-region-spans", "The native bundle has an incorrect frame size or unmapped trailing bytes");
	span = bundle.spans.begin();
	for (const auto &item : indexed) {
		const auto &view = *item.second;
		const auto routes = RegionRoutes(source, indexed, view, bindings);
		VerifiedNativePcSpan verified;
		verified.entry = span->entry;
		verified.offset = span->offset;
		verified.size = span->size;
		if (decode_bodies) {
			const auto schedule = CheckedSchedule(*view.entry, *view.arms, *view.network);
			Require(span->selector_slot == schedule.selector_slot, "native-region-control-lifetime",
				"The physical selector erasure does not use the verified transition slot");
			const auto slots = CheckFramePlacement(*view.network, schedule);
			NativeBooleanFragment body;
			body.input_bits = span->input_bits;
			body.output_bits = span->output_bits;
			body.frame_bytes = span->scratch_bytes;
			const auto begin = bundle.bytes.begin() + span->offset;
			body.bytes.assign(begin, begin + span->body_bytes);
			body.bytes.push_back(0xc3);
			std::vector<NativeBooleanInstruction> decoded;
			CheckNativeSchedule(*view.network, schedule, slots, body, decoded);
			verified.body_instructions = static_cast<uint32_t>(decoded.size() - 1);
		}
		VerifyRegionTail(bundle, *span, offsets, routes, verified_pcs ? &verified : nullptr);
		if (verified_pcs)
			verified_pcs->push_back(std::move(verified));
		++span;
	}
}

void CandidateViews(const SourceRegionIR &source, const NativeRegionBindings &bindings,
	std::vector<std::vector<TransitionArmPlan>> &arms, std::vector<NativeRegionTransitionView> &views)
{
	Require(bindings.candidate && !source.entries.empty(), "native-region-entry", "An accepted native region requires its source candidate and real ingress");
	const RegionCandidate &candidate = *bindings.candidate;
	std::map<LayoutId, const RegionTransition *> by_entry;
	for (const RegionTransition &transition : candidate.transitions) {
		Require(by_entry.emplace(transition.entry, &transition).second, "native-region-entry", "A candidate has repeated entry layouts");
	}
	std::set<LayoutId> handoffs;
	for (const NativeRegionHandoff &handoff : bindings.return_handoffs) {
		Require(handoff.layout.valid() && handoffs.insert(handoff.layout).second && !by_entry.count(handoff.layout),
			"native-region-handoff", "A return handoff has an invalid or multiply bound layout");
	}
	std::vector<LayoutId> pending;
	for (const SourceEntry &entry : source.entries) {
		Require(entry.edge.index < source.edges.size(), "native-region-entry", "An ingress has no source edge");
		const SourceEdge &edge = source.edges[entry.edge.index];
		Require(edge.role == SourceEdgeRole::Entry && edge.to.position == 0 && edge.to.block.index < source.blocks.size(),
			"native-region-entry", "The original ingress is missing a source entry cut");
		pending.push_back(LayoutId(edge.to.block.index * 4));
	}
	std::set<LayoutId> visited;
	arms.reserve(by_entry.size());
	views.reserve(by_entry.size());
	while (!pending.empty()) {
		const LayoutId id = pending.back();
		pending.pop_back();
		if (!visited.insert(id).second)
			continue;
		auto known = by_entry.find(id);
		Require(known != by_entry.end(), "native-region-entry", "A reachable source layout has no native transition");
		const RegionTransition &transition = *known->second;
		arms.emplace_back();
		const EncodingPlan *entry = FindCandidateLayout(candidate, id);
		Require(entry && !transition.arms.empty() && ResolveTransitionArms(candidate, transition, arms.back()),
			"native-region-entry", "A reachable transition has an unresolved source or target layout");
		views.push_back({entry, &arms.back(), &transition.network, &transition.arms.front().witness.preceding_edges, &transition});
		for (const OwnedTransitionArm &arm : transition.arms) {
			Require(arm.witness.edge.index < source.edges.size(), "native-region-edge", "An arm has no original source edge");
			const auto &target = source.edges[arm.witness.edge.index].to;
			if (target.block.valid() && !handoffs.count(arm.target))
				pending.push_back(arm.target);
		}
	}
}

} // namespace

bool EmitNativeBooleanFragment(const BooleanNetwork &network, NativeBooleanFragment &fragment, ProjectError &error)
{
	return EmitNativeBooleanFragment(network, 0, fragment, error);
}

bool EmitNativeBooleanFragment(const BooleanNetwork &network, uint32_t auxiliary_bits,
	NativeBooleanFragment &fragment, ProjectError &error)
{
	try {
		VerifyInput(network);
		Require(auxiliary_bits <= network.input_bits, "native-boolean-input", "The auxiliary Win64 input is wider than the Boolean network");
		NativeBooleanFragment generated;
		generated.input_bits = network.input_bits;
		generated.auxiliary_bits = auxiliary_bits;
		generated.output_bits = static_cast<uint32_t>(network.outputs.size());
		Emit(network, generated);
		std::vector<NativeBooleanInstruction> native;
		VerifyBytes(network, generated, native, no_slot, auxiliary_bits);
		fragment = std::move(generated);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-boolean-encoding", "Could not assemble or verify the Boolean leaf");
	}
}

bool VerifyNativeBooleanFragment(const BooleanNetwork &network, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error)
{
	return VerifyNativeBooleanFragment(network, 0, fragment, instructions, error);
}

bool VerifyNativeBooleanFragment(const BooleanNetwork &network, uint32_t auxiliary_bits, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error)
{
	try {
		VerifyInput(network);
		std::vector<NativeBooleanInstruction> decoded;
		VerifyBytes(network, fragment, decoded, no_slot, auxiliary_bits);
		instructions = std::move(decoded);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-boolean-decode", "Could not independently decode the Boolean leaf");
	}
}

bool EmitNativeTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms,
	const TransitionNetwork &network, NativeBooleanFragment &fragment, ProjectError &error)
{
	try {
		const auto schedule = CheckedSchedule(entry, arms, network);
		const auto slots = CheckFramePlacement(network, schedule);
		NativeBooleanFragment generated;
		generated.input_bits = network.boolean.input_bits;
		generated.output_bits = static_cast<uint32_t>(network.published_bits.size());
		generated.frame_bytes = schedule.peak_slots;
		EmitTransition(network, schedule, slots, generated);
		std::vector<NativeBooleanInstruction> decoded;
		CheckNativeSchedule(network, schedule, slots, generated, decoded);
		fragment = std::move(generated);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-transition-encoding", "Could not assemble or verify the typed transition");
	}
}

bool VerifyNativeTransitionNetwork(const EncodingPlan &entry, const std::vector<TransitionArmPlan> &arms,
	const TransitionNetwork &network, const NativeBooleanFragment &fragment,
	std::vector<NativeBooleanInstruction> &instructions, ProjectError &error)
{
	try {
		const auto schedule = CheckedSchedule(entry, arms, network);
		const auto slots = CheckFramePlacement(network, schedule);
		std::vector<NativeBooleanInstruction> decoded;
		CheckNativeSchedule(network, schedule, slots, fragment, decoded);
		instructions = std::move(decoded);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-transition-decode", "Could not independently decode the typed transition");
	}
}

bool EmitNativeRegionBundle(const SourceRegionIR &source, const std::vector<NativeRegionTransitionView> &transitions,
	NativeRegionBundle &bundle, ProjectError &error, const NativeRegionBindings *bindings)
{
	try {
		const auto indexed = IndexRegionViews(transitions);
		NativeRegionBundle generated;
		RegionOffsets offsets;
		std::vector<RegionFixup> fixups;
		for (const auto &item : indexed) {
			const auto &view = *item.second;
			const auto routes = RegionRoutes(source, indexed, view, bindings);
			const auto schedule = CheckedSchedule(*view.entry, *view.arms, *view.network);
			const auto slots = CheckFramePlacement(*view.network, schedule);
			NativeBooleanFragment leaf;
			leaf.input_bits = view.network->boolean.input_bits;
			leaf.output_bits = static_cast<uint32_t>(view.network->published_bits.size());
			leaf.frame_bytes = schedule.peak_slots;
			EmitTransition(*view.network, schedule, slots, leaf);
			std::vector<NativeBooleanInstruction> decoded;
			CheckNativeSchedule(*view.network, schedule, slots, leaf, decoded);
			NativeRegionSpan span;
			span.entry = item.first;
			span.offset = AlignBundleOffset(BundleOffset(generated.bytes));
			span.body_bytes = BundleOffset(leaf.bytes) - 1;
			span.input_bits = leaf.input_bits;
			span.output_bits = leaf.output_bits;
			span.scratch_bytes = leaf.frame_bytes;
			span.selector_slot = schedule.selector_slot;
			uint32_t tail_bytes = routes.size() == 2 ? 7 : 3;
			for (const auto &route : routes)
				tail_bytes += route.returns ? 6 : 5;
			if (routes.size() == 2)
				tail_bytes += 2 * selector_erasure_bytes;
			Require(uint64_t(span.offset) + span.body_bytes + tail_bytes <= uint32_t(-1), "native-region-range",
				"The native fragment and its direct routing tail exceed the PE RVA range");
			generated.bytes.resize(span.offset, bundle_padding);
			generated.bytes.insert(generated.bytes.end(), leaf.bytes.begin(), leaf.bytes.end() - 1);
			offsets.emplace(span.entry, span.offset);
			AppendRegionTail(generated, routes, span.selector_slot, fixups);
			span.size = BundleOffset(generated.bytes) - span.offset;
			generated.spans.push_back(span);
			generated.state_bytes = std::max(generated.state_bytes, span.output_bits);
			generated.scratch_bytes = std::max(generated.scratch_bytes, span.scratch_bytes);
		}
		PatchRegionBranches(generated, offsets, fixups);
		// The verified leaf bytes were copied directly. Linking patches only the routing tails.
		VerifyBundle(source, indexed, generated, bindings, false);
		bundle = std::move(generated);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-region-encoding", "Could not assemble or verify the trial region bundle");
	}
}

bool VerifyNativeRegionBundle(const SourceRegionIR &source, const std::vector<NativeRegionTransitionView> &transitions,
	const NativeRegionBundle &bundle, ProjectError &error, const NativeRegionBindings *bindings,
	std::vector<VerifiedNativePcSpan> *verified_pcs)
{
	if (verified_pcs)
		verified_pcs->clear();
	try {
		const auto indexed = IndexRegionViews(transitions);
		std::vector<VerifiedNativePcSpan> decoded;
		VerifyBundle(source, indexed, bundle, bindings, true, verified_pcs ? &decoded : nullptr);
		if (verified_pcs)
			*verified_pcs = std::move(decoded);
		return true;
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what());
	} catch (const std::exception &) {
		return project_xml::Fail(error, SourceLocation(), "native-region-decode", "Could not independently decode the trial region bundle");
	}
}

bool EmitCandidateNativeRegion(const SourceRegionIR &source, const NativeRegionBindings &bindings,
	NativeRegionBundle &bundle, ProjectError &error)
{
	try {
		std::vector<std::vector<TransitionArmPlan>> arms;
		std::vector<NativeRegionTransitionView> views;
		CandidateViews(source, bindings, arms, views);
		return EmitNativeRegionBundle(source, views, bundle, error, &bindings);
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), source.region_id);
	}
}

bool VerifyCandidateNativeRegion(const SourceRegionIR &source, const NativeRegionBindings &bindings,
	const NativeRegionBundle &bundle, ProjectError &error, std::vector<VerifiedNativePcSpan> *verified_pcs)
{
	try {
		std::vector<std::vector<TransitionArmPlan>> arms;
		std::vector<NativeRegionTransitionView> views;
		CandidateViews(source, bindings, arms, views);
		return VerifyNativeRegionBundle(source, views, bundle, error, &bindings, verified_pcs);
	} catch (const NativeError &failure) {
		return project_xml::Fail(error, SourceLocation(), failure.reason, failure.what(), source.region_id);
	}
}

} // namespace regionvm
