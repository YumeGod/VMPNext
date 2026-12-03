#include "precompiled.h"
#include "regionvm_abi_win64.h"
#include "regionvm_selection.h"

#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <set>

namespace regionvm {
namespace {

using project_xml::Fail;
constexpr int64_t maximum_frame = int64_t(1) << 30;
const std::array<uint8_t, 4> argument_registers{{regECX, regEDX, regR8, regR9}};

struct Value {
	Win64ValueOrigin origin = Win64ValueOrigin::RegisterValue;
	int64_t stack_offset = 0;
	uint32_t code_rva = 0;
	uint32_t definition_rva = 0;
	uint8_t width = 0;
};

bool FrameDisplacement(uint64_t encoded, int64_t &offset)
{
	if (encoded <= maximum_frame) {
		offset = static_cast<int64_t>(encoded);
		return true;
	}
	if (encoded >= uint64_t(-maximum_frame)) {
		offset = -static_cast<int64_t>(~encoded + 1);
		return true;
	}
	return false;
}

bool Overlaps(int64_t left, int64_t left_size, int64_t right, int64_t right_size)
{
	return left < right + right_size && right < left + left_size;
}

class FrameState {
public:
	FrameState();
	bool Observe(const SourceInstruction &instruction, const std::map<uint32_t, uint32_t> &code_addresses);
	Value Argument(const Win64Argument &where) const;
	int64_t stack() const { return stack_; }

private:
	bool StackAddress(const SourceOperand &operand, int64_t &offset) const;
	bool Move(const SourceInstruction &instruction);
	bool MoveStack(int64_t offset);
	bool DefineScalar(const SourceOperand &destination, uint32_t rva);
	void Store(int64_t stack_offset, const Value &value);
	int64_t stack_ = 0;
	std::array<Value, 16> registers_{};
	std::map<int64_t, Value> stack_slots_;
};

FrameState::FrameState()
{
	for (Value &reg : registers_)
		reg.origin = Win64ValueOrigin::IncomingRegister;
}

bool FrameState::StackAddress(const SourceOperand &operand, int64_t &offset) const
{
	if (!(operand.native_kind & otMemory) || operand.has_relocation || operand.address_width != 64)
		return false;
	const uint16_t simple = operand.native_kind & ~(otMemory | otValue);
	if (simple != otBaseRegistr && simple != otRegistr)
		return false;
	const uint8_t base = simple == otBaseRegistr ? operand.base_reg : operand.reg;
	if (base >= registers_.size() || (simple == otRegistr && operand.scale_shift != 0))
		return false;
	const Value &value = registers_[base];
	if (base != regESP && value.origin != Win64ValueOrigin::SourceStackAddress)
		return false;
	int64_t displacement = 0;
	if ((operand.native_kind & otValue) && !FrameDisplacement(operand.value, displacement))
		return false;
	offset = (base == regESP ? stack_ : value.stack_offset) + displacement;
	return offset >= -maximum_frame && offset <= maximum_frame;
}

void FrameState::Store(int64_t stack_offset, const Value &value)
{
	for (auto slot = stack_slots_.begin(); slot != stack_slots_.end();) {
		if (Overlaps(stack_offset, value.width / 8, slot->first, slot->second.width / 8))
			slot = stack_slots_.erase(slot);
		else
			++slot;
	}
	stack_slots_[stack_offset] = value;
}

bool FrameState::MoveStack(int64_t offset)
{
	if (offset < -maximum_frame || offset > 0)
		return false;
	if (offset > stack_)
		stack_slots_.erase(stack_slots_.begin(), stack_slots_.lower_bound(offset));
	stack_ = offset;
	return true;
}

bool FrameState::DefineScalar(const SourceOperand &destination, uint32_t rva)
{
	if (destination.native_kind != otRegistr || destination.reg >= registers_.size() || destination.reg == regESP ||
		!destination.width || destination.width > 64)
		return false;
	registers_[destination.reg] = {Win64ValueOrigin::RegisterValue, 0, 0, rva, static_cast<uint8_t>(destination.width)};
	return true;
}

bool FrameState::Move(const SourceInstruction &instruction)
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (!destination.width || destination.width > 64)
		return false;
	Value value;
	if (source.native_kind == otRegistr && source.reg < registers_.size() && source.width == 64 && destination.width == 64) {
		value = registers_[source.reg];
		if (source.reg == regESP) {
			value.origin = Win64ValueOrigin::SourceStackAddress;
			value.stack_offset = stack_;
		}
	} else if (source.native_kind & otMemory) {
		int64_t offset = 0;
		if (StackAddress(source, offset)) {
			const auto prior = stack_slots_.find(offset);
			if (prior != stack_slots_.end() && prior->second.width == 64 && destination.width == 64)
				value = prior->second;
		}
	}
	value.width = static_cast<uint8_t>(destination.width);
	value.definition_rva = instruction.rva;
	if (destination.native_kind == otRegistr && destination.reg < registers_.size()) {
		if (destination.reg == regESP)
			return value.origin == Win64ValueOrigin::SourceStackAddress && MoveStack(value.stack_offset);
		registers_[destination.reg] = value;
		return true;
	}
	int64_t offset = 0;
	if (!StackAddress(destination, offset) || offset < stack_)
		return false;
	Store(offset, value);
	return true;
}

bool FrameState::Observe(const SourceInstruction &instruction, const std::map<uint32_t, uint32_t> &code_addresses)
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (instruction.segment == segFS || instruction.segment == segGS || (instruction.options & roLockPrefix))
		return false;
	switch (instruction.opcode) {
	case cmMov:
	case cmMovsx:
	case cmMovsxd:
	case cmMovzx:
		return Move(instruction);
	case cmAdd:
	case cmSub: {
		int64_t displacement = 0;
		const bool known_delta = destination.width == 64 && source.native_kind == otValue &&
			!source.has_relocation && FrameDisplacement(source.value, displacement);
		if (instruction.opcode == cmSub)
			displacement = -displacement;
		if (destination.native_kind == otRegistr && destination.reg == regESP) {
			return known_delta && MoveStack(stack_ + displacement);
		}
		if (known_delta && destination.native_kind == otRegistr && destination.reg < registers_.size()) {
			Value &target = registers_[destination.reg];
			if (target.origin == Win64ValueOrigin::SourceStackAddress &&
				target.stack_offset + displacement >= -maximum_frame && target.stack_offset + displacement <= maximum_frame) {
				target.stack_offset += displacement;
				target.definition_rva = instruction.rva;
				return true;
			}
		}
		return DefineScalar(destination, instruction.rva);
	}
	case cmAnd:
	case cmOr:
	case cmXor:
	case cmInc:
	case cmDec:
		return DefineScalar(destination, instruction.rva);
	case cmLea: {
		if (destination.native_kind != otRegistr || destination.reg >= registers_.size() || destination.width != 64)
			return false;
		Value value;
		value.width = 64;
		value.definition_rva = instruction.rva;
		if (StackAddress(source, value.stack_offset)) {
			value.origin = Win64ValueOrigin::SourceStackAddress;
		} else {
			const auto code = code_addresses.find(instruction.rva);
			if (code != code_addresses.end()) {
				value.origin = Win64ValueOrigin::PublicCodeAddress;
				value.code_rva = code->second;
			}
		}
		if (destination.reg == regESP)
			return value.origin == Win64ValueOrigin::SourceStackAddress && MoveStack(value.stack_offset);
		registers_[destination.reg] = value;
		return true;
	}
	case cmPush: {
		if (destination.width != 64 && destination.width != 32)
			return false;
		Value value;
		if (destination.native_kind == otRegistr && destination.reg < registers_.size())
			value = registers_[destination.reg];
		value.width = 64;
		value.definition_rva = instruction.rva;
		if (!MoveStack(stack_ - 8))
			return false;
		Store(stack_, value);
		return true;
	}
	case cmCmp:
	case cmTest:
	case cmNop:
	case cmJmp:
	case cmJmpWithFlag:
	case cmJCXZ:
		return true;
	default:
		return false;
	}
}

Value FrameState::Argument(const Win64Argument &where) const
{
	if (where.location == Win64ArgumentLocation::IntegerRegister)
		return registers_.at(argument_registers.at(where.register_index));
	if (where.location == Win64ArgumentLocation::StackSlot) {
		const auto slot = stack_slots_.find(stack_ + where.stack_offset);
		if (slot != stack_slots_.end())
			return slot->second;
	}
	return Value();
}

using Predecessors = std::map<uint32_t, std::set<uint32_t>>;

bool FindFramePath(const BoundCallSite &site, const SelectionPlan &selection, const SourceAnalysis &source,
	const std::set<uint32_t> &public_entries, const Predecessors &predecessors, Win64CallFrame &frame)
{
	std::set<uint32_t> visited;
	uint32_t pc = site.instruction_rva;
	while (visited.insert(pc).second) {
		const auto member = std::find_if(selection.members.begin(), selection.members.end(), [&](const SelectedMember &selected) {
			return selected.rva == pc && selected.region_id == site.region_id;
		});
		if (member != selection.members.end()) {
			const auto root = std::find_if(source.roots.begin(), source.roots.end(), [&](const SourceRoot &entry) {
				return entry.rva == pc && entry.is_code && entry.function_entry;
			});
			if (root == source.roots.end() || root->kind == SourceRootKind::ExplicitExternalEntry)
				return false;
			const auto incoming = predecessors.find(pc);
			if (incoming != predecessors.end() && !incoming->second.empty())
				return false;
			frame.entry_rva = pc;
			std::reverse(frame.original_path.begin(), frame.original_path.end());
			return true;
		}
		if (public_entries.count(pc))
			return false;
		const auto incoming = predecessors.find(pc);
		if (incoming == predecessors.end() || incoming->second.size() != 1)
			return false;
		pc = *incoming->second.begin();
		frame.original_path.push_back(pc);
	}
	return false;
}

bool CheckFrameArgument(const CallDescriptor &call, const BoundCallTarget &target, const InterfaceBindingPlan &bindings,
	const FrameState &frame, size_t index, Win64ArgumentWitness &witness, ProjectError &error, const std::string &selector)
{
	const Win64Argument &slot = target.shape.arguments[index];
	const Value actual = frame.Argument(slot);
	const bool passed_through = !actual.width && actual.origin == Win64ValueOrigin::IncomingRegister &&
		slot.location == Win64ArgumentLocation::IntegerRegister;
	if (!passed_through && (slot.width != actual.width || !actual.width))
		return Fail(error, call.location, "unproved-call-argument-width", "The declared argument width disagrees with a uniquely proved original write", selector);
	witness.origin = actual.origin;
	witness.definition_rva = actual.definition_rva;
	witness.machine_write_width = actual.width;
	const InterfaceArgument *argument = nullptr;
	if (!slot.hidden_return_buffer) {
		const size_t position = index - (target.shape.return_buffer_bytes ? 1 : 0);
		if (position < call.signature.arguments.size())
			argument = &call.signature.arguments[position];
	}
	if (slot.type == InterfaceType::FunctionPointer) {
		const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &entry) {
			return argument && entry.descriptor_id == argument->callback && entry.entry_rva == actual.code_rva;
		});
		if (actual.origin != Win64ValueOrigin::PublicCodeAddress || callback == bindings.callbacks.end())
			return Fail(error, call.location, "unproved-callback-target", "Original argument does not prove the declared callback address", selector);
		witness.callback_entry_rva = actual.code_rva;
	}
	if (slot.type != InterfaceType::Pointer || actual.origin != Win64ValueOrigin::SourceStackAddress) {
		if (argument && argument->relocatable_sync_borrow)
			return Fail(error, argument->location, "unverified-effect-claim", "StackBorrow lacks a proved original local address", selector);
		if (slot.type == InterfaceType::Pointer && actual.origin != Win64ValueOrigin::IncomingRegister)
			return Fail(error, call.location, "unproved-call-pointer-origin", "Cannot distinguish the argument's original host object from a source-local address", selector);
		return true;
	}
	if (!slot.hidden_return_buffer && (!argument || !argument->relocatable_sync_borrow))
		return Fail(error, call.location, "unknown-stack-borrow-contract", "Original argument takes a local stack address without a StackBorrow contract", selector);
	const uint32_t size = slot.hidden_return_buffer ? target.shape.return_buffer_bytes : argument->bytes;
	if (!size || actual.stack_offset < frame.stack() || actual.stack_offset + size > 0)
		return Fail(error, call.location, "unverified-effect-claim", "A declared stack object does not prove its range in the active original frame", selector);
	if (Overlaps(actual.stack_offset, size, frame.stack(), target.shape.outgoing_bytes))
		return Fail(error, call.location, "stack-outgoing-alias", "An original local object overlaps Win64 home space or outgoing arguments", selector);
	if (argument && argument->alignment && (argument->alignment > 16 || (actual.stack_offset + 8) % argument->alignment))
		return Fail(error, call.location, "unverified-effect-claim", "Original stack address does not prove the declared alignment", selector);
	witness.source_stack_offset = actual.stack_offset;
	witness.source_stack_extent = size;
	return true;
}

} // namespace

bool ProveWin64CallFrames(const ProjectConfig &project, const SelectionPlan &selection, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings, std::vector<Win64CallFrame> &frames, ProjectError &error)
{
	frames.clear();
	if (!bindings.matched)
		return Fail(error, SourceLocation(), "unproved-external-call-target", "Win64 frame proof requires an original call binding");
	std::map<std::string, const CallDescriptor *> descriptors;
	for (const CallDescriptor &call : project.interfaces.calls)
		descriptors.emplace(call.id, &call);
	Predecessors predecessors;
	for (const RegionControlEdge &edge : ownership.edges) {
		if (edge.kind == RegionEdgeKind::PrivateControl)
			predecessors[edge.source.target_rva].insert(edge.source.from_rva);
	}
	std::map<uint32_t, uint32_t> code_addresses;
	for (const SourceRoot &root : source.roots) {
		if (root.kind == SourceRootKind::RipCodeAddress)
			code_addresses.emplace(root.origin_rva, root.rva);
	}
	std::set<uint32_t> public_entries;
	for (const RegionEntry &entry : ownership.public_entries)
		public_entries.insert(entry.rva);
	for (const BoundCallSite &site : bindings.sites) {
		const std::string selector = "Region=" + site.region_id + ", RVA=" + project_xml::FormatRva(site.instruction_rva);
		Win64CallFrame ground;
		ground.call_rva = site.instruction_rva;
		if (!site.has_continuation || !FindFramePath(site, selection, source, public_entries, predecessors, ground))
			return Fail(error, SourceLocation(), "unproved-win64-call-frame", "No unique original call path establishes the entry stack contract", selector);
		FrameState frame;
		for (uint32_t pc : ground.original_path) {
			const auto instruction = source.instructions.find(pc);
			if (instruction == source.instructions.end() || !frame.Observe(instruction->second, code_addresses))
				return Fail(error, SourceLocation(), "unproved-win64-call-frame", "Stack and argument definitions cannot be established through RVA=" + project_xml::FormatRva(pc), selector);
		}
		ground.stack_offset = frame.stack();
		for (const BoundCallTarget &target : site.targets) {
			const auto descriptor = descriptors.find(target.descriptor_id);
			if (descriptor == descriptors.end())
				return Fail(error, SourceLocation(), "unknown-call-descriptor", "Frame proof has no matching descriptor", selector);
			if ((frame.stack() + 8) % 16 || frame.stack() + target.shape.outgoing_bytes > 0)
				return Fail(error, descriptor->second->location, "invalid-win64-outgoing-frame", "Original call does not establish 16-byte alignment and its complete outgoing frame", selector);
			Win64CallFrame witness = ground;
			witness.descriptor_id = target.descriptor_id;
			for (size_t index = 0; index < target.shape.arguments.size(); ++index) {
				Win64ArgumentWitness argument;
				if (!CheckFrameArgument(*descriptor->second, target, bindings, frame, index, argument, error,
					selector + ", parameter=" + std::to_string(index)))
					return false;
				witness.arguments.push_back(argument);
			}
			frames.push_back(std::move(witness));
		}
	}
	return true;
}

} // namespace regionvm
