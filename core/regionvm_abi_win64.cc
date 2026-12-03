#include "precompiled.h"
#include "regionvm_abi_win64.h"
#include "regionvm_selection.h"
#include "regionvm_source_ir.h"

#include "../runtime/common.h"
#include "../runtime/crypto.h"
#include "objects.h"
#include "osutils.h"
#include "streams.h"
#include "files.h"
#include "processors.h"
#include "intel.h"

#include <algorithm>
#include <deque>
#include <set>

namespace regionvm {
namespace {

using project_xml::Fail;
constexpr int64_t maximum_frame = int64_t(1) << 30;
constexpr int64_t first_incoming_stack_argument = 40;
const std::array<uint8_t, 4> argument_registers{{regECX, regEDX, regR8, regR9}};
const std::array<uint8_t, 7> volatile_registers{{regEAX, regECX, regEDX, regR8, regR9, regR10, regR11}};
constexpr uint8_t no_register = uint8_t(-1);

struct Value {
	Win64ValueOrigin origin = Win64ValueOrigin::RegisterValue;
	int64_t stack_offset = 0;
	uint32_t code_rva = 0;
	uint32_t definition_rva = 0;
	uint8_t width = 0;
	uint8_t incoming_register = no_register;
	bool may_be_null = false;
	bool local_dependency = false;
	bool xmm_width_unproved = false;
	bool bounded_offset = false;
	uint64_t offset_limit = 0;
};

bool IsCallerAddress(const Value &value)
{
	return value.origin == Win64ValueOrigin::CallerAddress ||
		(value.origin == Win64ValueOrigin::IncomingRegister &&
			std::find(argument_registers.begin(), argument_registers.end(), value.incoming_register) != argument_registers.end());
}

bool IsOwnStackAddress(const Value &value)
{
	// The incoming home and argument slots belong to the real caller.
	return value.origin == Win64ValueOrigin::SourceStackAddress && value.stack_offset < 8;
}

bool SameValue(const Value &left, const Value &right)
{
	return left.origin == right.origin && left.stack_offset == right.stack_offset && left.code_rva == right.code_rva &&
		left.definition_rva == right.definition_rva && left.width == right.width && left.incoming_register == right.incoming_register &&
		left.may_be_null == right.may_be_null && left.local_dependency == right.local_dependency &&
		left.xmm_width_unproved == right.xmm_width_unproved &&
		left.bounded_offset == right.bounded_offset && left.offset_limit == right.offset_limit;
}

Value MergeValue(const Value &left, const Value &right)
{
	if (SameValue(left, right))
		return left;
	Value result;
	result.local_dependency = left.local_dependency || right.local_dependency;
	result.xmm_width_unproved = left.xmm_width_unproved || right.xmm_width_unproved;
	if (left.width != right.width)
		return result;
	result.width = left.width;
	result.definition_rva = left.definition_rva == right.definition_rva ? left.definition_rva : 0;
	const bool same_origin = left.origin == right.origin && left.stack_offset == right.stack_offset &&
		left.code_rva == right.code_rva && left.incoming_register == right.incoming_register;
	if (same_origin) {
		result.origin = left.origin;
		result.stack_offset = left.stack_offset;
		result.code_rva = left.code_rva;
		result.incoming_register = left.incoming_register;
		result.may_be_null = left.may_be_null || right.may_be_null;
	} else {
		const Value &address = left.origin == Win64ValueOrigin::NullAddress ? right : left;
		const bool null_or_same_caller = left.origin == Win64ValueOrigin::NullAddress || right.origin == Win64ValueOrigin::NullAddress ||
			(IsCallerAddress(left) && IsCallerAddress(right) && left.incoming_register == right.incoming_register);
		if (null_or_same_caller && IsCallerAddress(address)) {
			result.origin = Win64ValueOrigin::CallerAddress;
			result.incoming_register = address.incoming_register;
			result.may_be_null = left.may_be_null || right.may_be_null ||
				left.origin == Win64ValueOrigin::NullAddress || right.origin == Win64ValueOrigin::NullAddress;
		}
	}
	if (left.bounded_offset && right.bounded_offset) {
		result.bounded_offset = true;
		result.offset_limit = std::max(left.offset_limit, right.offset_limit);
	}
	return result;
}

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

enum class ObservedStackUse { None, AddressValue, ReturnSlot };

class FrameState {
public:
	explicit FrameState(uint16_t caller_objects = 0);
	bool Observe(const SourceInstruction &instruction, const std::map<uint32_t, uint32_t> &code_addresses, bool leaf = false);
	Value Argument(const Win64Argument &where) const;
	const Value *IntegerDuplicate(const Win64Argument &where) const;
	bool Merge(const FrameState &incoming, bool &changed);
	void ApplyCall(uint32_t outgoing_bytes, bool frame_escaped);
	ObservedStackUse StackObservation(const SourceInstruction &instruction, bool memory_access) const;
	bool ForgetUnprovedChanges(const SourceBlock &block, bool writes_memory);
	bool RestoredNonvolatile() const;
	int64_t stack() const { return stack_; }

private:
	bool StackAddress(const SourceOperand &operand, int64_t &offset) const;
	bool CallerMemory(const SourceOperand &operand) const;
	bool StackXmmWidthUnproved(int64_t offset, uint16_t width) const;
	Value Read(const SourceOperand &operand) const;
	bool Move(const SourceInstruction &instruction, bool leaf);
	bool MoveScalarXmm(const SourceInstruction &instruction, bool leaf);
	bool MoveXmmQwordToGpr(const SourceInstruction &instruction);
	void SetRegister(uint8_t reg, const Value &value, uint8_t xmm_copies = 0);
	void SetXmm(uint8_t reg, const Value &value, uint8_t copied_from = no_register);
	bool MoveStack(int64_t offset);
	bool Scalar(const SourceInstruction &instruction);
	void Store(int64_t stack_offset, const Value &value);
	void ForgetStack(int64_t start, int64_t size);
	int64_t stack_ = 0;
	uint16_t caller_objects_ = 0;
	bool local_value_lost_ = false;
	bool incoming_stack_modified_ = false;
	std::array<Value, 16> registers_{};
	std::array<Value, 6> volatile_xmm_{};
	// Each GPR records which current XMM low qwords are proved to be its copies.
	std::array<uint8_t, 16> xmm_copies_{};
	std::map<int64_t, Value> stack_slots_;
	// Exact-slot witnesses can be forgotten even when some of their bytes
	// retain an unproved XMM source. Track those bytes across stores and joins.
	std::set<int64_t> unproved_xmm_stack_bytes_;
};

FrameState::FrameState(uint16_t caller_objects) : caller_objects_(caller_objects)
{
	for (size_t index = 0; index < registers_.size(); ++index) {
		registers_[index].origin = Win64ValueOrigin::IncomingRegister;
		registers_[index].incoming_register = static_cast<uint8_t>(index);
	}
}

void FrameState::SetRegister(uint8_t reg, const Value &value, uint8_t xmm_copies)
{
	registers_[reg] = value;
	xmm_copies_[reg] = xmm_copies;
}

void FrameState::SetXmm(uint8_t reg, const Value &value, uint8_t copied_from)
{
	const uint8_t bit = uint8_t(1) << reg;
	const uint8_t original = copied_from == no_register ? 0 : uint8_t(1) << copied_from;
	for (auto &copies : xmm_copies_)
		copies = (copies & original) ? copies | bit : copies & ~bit;
	volatile_xmm_[reg] = value;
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

bool FrameState::CallerMemory(const SourceOperand &operand) const
{
	if (!(operand.native_kind & otMemory) || operand.has_relocation || operand.address_width != 64)
		return false;
	const uint16_t addressing = operand.native_kind & ~(otMemory | otValue);
	const auto caller_object = [this](uint8_t reg) {
		if (reg >= registers_.size())
			return false;
		const Value &base = registers_[reg];
		return IsCallerAddress(base) && base.incoming_register < registers_.size() &&
			(caller_objects_ & (uint16_t(1) << base.incoming_register));
	};
	if (addressing == otRegistr)
		return operand.scale_shift == 0 && caller_object(operand.reg);
	if (addressing != otBaseRegistr && addressing != (otBaseRegistr | otRegistr))
		return false;
	if (!caller_object(operand.base_reg))
		return false;
	return addressing == otBaseRegistr || (operand.reg < registers_.size() && operand.scale_shift <= 3 &&
		registers_[operand.reg].bounded_offset && !registers_[operand.reg].local_dependency &&
		registers_[operand.reg].offset_limit <= (uint64_t(INT64_MAX) >> operand.scale_shift));
}

bool FrameState::StackXmmWidthUnproved(int64_t offset, uint16_t width) const
{
	const auto byte = unproved_xmm_stack_bytes_.lower_bound(offset);
	return byte != unproved_xmm_stack_bytes_.end() && *byte < offset + width / 8;
}

Value FrameState::Read(const SourceOperand &operand) const
{
	if (operand.native_kind == otRegistr && operand.reg < registers_.size()) {
		Value value = registers_[operand.reg];
		if (operand.reg == regESP) {
			value.origin = Win64ValueOrigin::SourceStackAddress;
			value.stack_offset = stack_;
			value.local_dependency = true;
		}
		return value;
	}
	if (operand.native_kind == otHiPartRegistr && operand.reg < registers_.size()) {
		Value fragment;
		fragment.local_dependency = registers_[operand.reg].local_dependency;
		fragment.xmm_width_unproved = registers_[operand.reg].xmm_width_unproved;
		return fragment;
	}
	if (operand.native_kind == otValue && !operand.has_relocation) {
		Value value;
		if (operand.value == 0)
			value.origin = Win64ValueOrigin::NullAddress;
		value.bounded_offset = operand.value <= UINT32_MAX;
		value.offset_limit = value.bounded_offset ? operand.value : 0;
		return value;
	}
	Value unknown;
	int64_t offset = 0;
	if (StackAddress(operand, offset)) {
		unknown.xmm_width_unproved = StackXmmWidthUnproved(offset, operand.width);
		const auto prior = stack_slots_.find(offset);
		if (prior != stack_slots_.end() && prior->second.width == operand.width) {
			Value value = prior->second;
			value.xmm_width_unproved |= unknown.xmm_width_unproved;
			return value;
		}
		for (const auto &slot : stack_slots_) {
			if (slot.second.local_dependency && Overlaps(offset, operand.width / 8, slot.first, slot.second.width / 8)) {
				unknown.local_dependency = true;
				return unknown;
			}
		}
		if (!incoming_stack_modified_ && operand.width == 64 && offset >= first_incoming_stack_argument && offset % 8 == 0) {
			unknown.origin = Win64ValueOrigin::IncomingStackValue;
			unknown.stack_offset = offset;
			return unknown;
		}
	}
	unknown.local_dependency = local_value_lost_;
	return unknown;
}

void FrameState::ForgetStack(int64_t start, int64_t size)
{
	for (auto slot = stack_slots_.begin(); slot != stack_slots_.end();) {
		if (Overlaps(start, size, slot->first, slot->second.width / 8)) {
			if (slot->second.local_dependency && (slot->first < start || slot->first + slot->second.width / 8 > start + size))
				local_value_lost_ = true;
			slot = stack_slots_.erase(slot);
		} else {
			++slot;
		}
	}
}

void FrameState::Store(int64_t stack_offset, const Value &value)
{
	const int64_t bytes = value.width / 8;
	const int64_t end = stack_offset + bytes;
	incoming_stack_modified_ |= end > first_incoming_stack_argument;
	ForgetStack(stack_offset, bytes);
	// Only a definite write clears these byte facts. A call that may clobber
	// a slot discards its exact witness without proving that the bytes changed.
	if (value.xmm_width_unproved) {
		for (int64_t byte = stack_offset; byte < end; ++byte)
			unproved_xmm_stack_bytes_.insert(byte);
	} else {
		unproved_xmm_stack_bytes_.erase(unproved_xmm_stack_bytes_.lower_bound(stack_offset),
			unproved_xmm_stack_bytes_.lower_bound(end));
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

bool FrameState::Scalar(const SourceInstruction &instruction)
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (destination.native_kind != otRegistr || destination.reg >= registers_.size() || destination.reg == regESP ||
		!destination.width || destination.width > 64)
		return false;
	const Value prior = Read(destination);
	const Value input = Read(source);
	Value value;
	value.definition_rva = instruction.rva;
	value.width = static_cast<uint8_t>(destination.width);
	value.local_dependency = prior.local_dependency || input.local_dependency;
	value.xmm_width_unproved = prior.xmm_width_unproved || input.xmm_width_unproved;
	const bool clears = destination.width >= 32 && instruction.opcode == cmXor &&
		source.native_kind == otRegistr && source.reg == destination.reg;
	if (clears) {
		value.origin = Win64ValueOrigin::NullAddress;
		value.local_dependency = false;
		value.xmm_width_unproved = false;
		value.bounded_offset = true;
	} else if (destination.width == 32 && !value.local_dependency) {
		value.bounded_offset = true;
		value.offset_limit = UINT32_MAX;
	}
	SetRegister(destination.reg, value);
	return true;
}

bool FrameState::Move(const SourceInstruction &instruction, bool leaf)
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (!destination.width || destination.width > 64 || destination.width % 8)
		return false;
	Value value = Read(source);
	const bool pointer_value = value.origin != Win64ValueOrigin::RegisterValue && value.origin != Win64ValueOrigin::NullAddress;
	if (pointer_value && (destination.width != 64 || source.width != 64)) {
		const bool local = value.local_dependency;
		const bool xmm_width_unproved = value.xmm_width_unproved;
		value = {};
		value.local_dependency = local;
		value.xmm_width_unproved = xmm_width_unproved;
	}
	if (destination.width < 32 && destination.native_kind == otRegistr && destination.reg < registers_.size()) {
		value.local_dependency = value.local_dependency || registers_[destination.reg].local_dependency;
		value.xmm_width_unproved = value.xmm_width_unproved || registers_[destination.reg].xmm_width_unproved;
		value.origin = Win64ValueOrigin::RegisterValue;
		value.bounded_offset = false;
		value.offset_limit = 0;
	}
	if (instruction.opcode == cmMovsx || instruction.opcode == cmMovsxd) {
		value.bounded_offset = value.origin == Win64ValueOrigin::NullAddress;
		value.offset_limit = 0;
	}
	if (destination.width == 32 && !value.local_dependency && !value.bounded_offset) {
		value.bounded_offset = true;
		value.offset_limit = UINT32_MAX;
	}
	value.width = static_cast<uint8_t>(destination.width);
	value.definition_rva = instruction.rva;
	if (destination.native_kind == otRegistr && destination.reg < registers_.size()) {
		if (destination.reg == regESP)
			return value.origin == Win64ValueOrigin::SourceStackAddress && MoveStack(value.stack_offset);
		const bool full_register_copy = instruction.opcode == cmMov && destination.width == 64 &&
			source.native_kind == otRegistr && source.width == 64 && source.reg < registers_.size();
		SetRegister(destination.reg, value, full_register_copy ? xmm_copies_[source.reg] : 0);
		return true;
	}
	int64_t offset = 0;
	if (!StackAddress(destination, offset)) {
		if (leaf || value.local_dependency || !CallerMemory(destination))
			return false;
		incoming_stack_modified_ = true;
		return true;
	}
	const int64_t end = offset + destination.width / 8;
	if (offset < stack_ || Overlaps(offset, destination.width / 8, 0, 8) || (leaf && end > 40))
		return false;
	Store(offset, value);
	return true;
}

bool FrameState::MoveScalarXmm(const SourceInstruction &instruction, bool leaf)
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (instruction.options & roVexPrefix)
		return false;
	const uint8_t width = instruction.opcode == cmMovss ? 32 : 64;
	int64_t stack_offset = 0;
	if (destination.native_kind & otMemory) {
		if (destination.width != width || source.native_kind != otXMMRegistr || source.reg >= volatile_xmm_.size() ||
			!StackAddress(destination, stack_offset) || stack_offset < stack_ ||
			Overlaps(stack_offset, width / 8, 0, 8) || (leaf && stack_offset + width / 8 > 40))
			return false;
		Value value = volatile_xmm_[source.reg];
		// A store establishes the byte range, but cannot prove the source width.
		value.xmm_width_unproved |= value.width != width;
		value.width = width;
		value.definition_rva = instruction.rva;
		Store(stack_offset, value);
		return true;
	}
	if (destination.native_kind != otXMMRegistr || destination.reg >= volatile_xmm_.size())
		return false;
	Value value;
	uint8_t copied_from = no_register;
	if (source.native_kind == otXMMRegistr) {
		if (source.reg < volatile_xmm_.size()) {
			if (volatile_xmm_[source.reg].width == width)
				value = volatile_xmm_[source.reg];
			if (width == 64)
				copied_from = source.reg;
		}
	} else {
		if (source.width != width)
			return false;
		if (StackAddress(source, stack_offset)) {
			value = Read(source);
		} else {
			if (source.native_kind != (otMemory | otValue) || !source.has_absolute_address ||
				source.has_relocation || source.address_width != 64)
				return false;
			value.width = width;
		}
	}
	if (value.width)
		value.definition_rva = instruction.rva;
	SetXmm(destination.reg, value, copied_from);
	return true;
}

bool FrameState::MoveXmmQwordToGpr(const SourceInstruction &instruction)
{
	const auto &destination = instruction.operands[0];
	const auto &source = instruction.operands[1];
	if (!IsLowXmmQwordToGpr(instruction) || source.reg >= volatile_xmm_.size() || destination.reg == regESP)
		return false;
	Value value = volatile_xmm_[source.reg];
	value.xmm_width_unproved |= value.width != 64;
	value.width = 64;
	value.definition_rva = instruction.rva;
	SetRegister(destination.reg, value, value.xmm_width_unproved ? 0 : uint8_t(1) << source.reg);
	return true;
}

bool FrameState::Observe(const SourceInstruction &instruction, const std::map<uint32_t, uint32_t> &code_addresses, bool leaf)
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
		return Move(instruction, leaf);
	case cmMovss:
	case cmMovsd:
		return MoveScalarXmm(instruction, leaf);
	case cmMovd:
		return MoveXmmQwordToGpr(instruction);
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
				xmm_copies_[destination.reg] = 0;
				return true;
			}
		}
		if (instruction.opcode == cmAdd && destination.native_kind == otRegistr && destination.reg < registers_.size() &&
			destination.width == 64 && source.width == 64) {
			Value &target = registers_[destination.reg];
			const Value offset = Read(source);
			if (IsCallerAddress(target) && !target.may_be_null && offset.bounded_offset && !offset.local_dependency) {
				target.origin = Win64ValueOrigin::CallerAddress;
				target.definition_rva = instruction.rva;
				target.width = 64;
				xmm_copies_[destination.reg] = 0;
				return true;
			}
		}
		return Scalar(instruction);
	}
	case cmImul: {
		const Value input = Read(source);
		if (!source.native_kind || !Scalar(instruction))
			return false;
		const SourceOperand &multiplier = instruction.operands[2];
		Value &value = registers_[destination.reg];
		if (multiplier.native_kind != otValue || multiplier.has_relocation || multiplier.value > INT32_MAX)
			return true;
		value.local_dependency = input.local_dependency;
		if (!input.bounded_offset || input.local_dependency)
			return true;
		const uint64_t limit = destination.width == 32 ? UINT32_MAX : uint64_t(INT64_MAX);
		if (multiplier.value && input.offset_limit > limit / multiplier.value)
			return true;
		value.bounded_offset = true;
		value.offset_limit = input.offset_limit * multiplier.value;
		return true;
	}
	case cmAnd:
	case cmOr:
	case cmXor:
	case cmInc:
	case cmDec:
	case cmShl:
	case cmShr:
	case cmSar:
	case cmRol:
	case cmRor:
		return Scalar(instruction);
	case cmLea: {
		if (destination.native_kind != otRegistr || destination.reg >= registers_.size() ||
			(destination.width != 32 && destination.width != 64))
			return false;
		Value value;
		value.width = static_cast<uint8_t>(destination.width);
		value.definition_rva = instruction.rva;
		if (destination.width == 64 && StackAddress(source, value.stack_offset)) {
			value.origin = Win64ValueOrigin::SourceStackAddress;
			value.local_dependency = true;
		} else {
			const auto code = code_addresses.find(instruction.rva);
			if (destination.width == 64 && code != code_addresses.end()) {
				value.origin = Win64ValueOrigin::PublicCodeAddress;
				value.code_rva = code->second;
			} else {
				const bool has_base = (source.native_kind & otBaseRegistr) && source.base_reg < registers_.size();
				const bool has_index = (source.native_kind & otRegistr) && source.reg < registers_.size();
				value.local_dependency = (has_base && (source.base_reg == regESP || registers_[source.base_reg].local_dependency)) ||
					(has_index && (source.reg == regESP || registers_[source.reg].local_dependency));
			}
		}
		if (destination.width == 32 && !value.local_dependency) {
			value.bounded_offset = true;
			value.offset_limit = UINT32_MAX;
		}
		if (destination.reg == regESP)
			return value.origin == Win64ValueOrigin::SourceStackAddress && MoveStack(value.stack_offset);
		SetRegister(destination.reg, value);
		return true;
	}
	case cmPush: {
		if (destination.width != 64 && destination.width != 32)
			return false;
		if (destination.native_kind != otRegistr && destination.native_kind != otValue)
			return false;
		Value value = Read(destination);
		value.width = 64;
		value.definition_rva = instruction.rva;
		if (!MoveStack(stack_ - 8))
			return false;
		Store(stack_, value);
		return true;
	}
	case cmPop: {
		if (destination.native_kind != otRegistr || destination.reg >= registers_.size() || destination.reg == regESP ||
			destination.width != 64 || stack_ >= 0)
			return false;
		const auto prior = stack_slots_.find(stack_);
		Value value;
		if (prior != stack_slots_.end() && prior->second.width == 64)
			value = prior->second;
		else
			value.local_dependency = local_value_lost_;
		value.xmm_width_unproved |= StackXmmWidthUnproved(stack_, 64);
		value.width = 64;
		value.definition_rva = instruction.rva;
		SetRegister(destination.reg, value);
		return MoveStack(stack_ + 8);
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
	if (where.location == Win64ArgumentLocation::VectorRegister)
		return volatile_xmm_.at(where.register_index);
	const int64_t offset = stack_ + where.stack_offset;
	const auto slot = stack_slots_.find(offset);
	Value value;
	if (slot != stack_slots_.end())
		value = slot->second;
	else
		value.local_dependency = local_value_lost_;
	value.xmm_width_unproved |= StackXmmWidthUnproved(offset, where.width);
	return value;
}

const Value *FrameState::IntegerDuplicate(const Win64Argument &where) const
{
	const uint8_t reg = argument_registers.at(where.register_index);
	const uint8_t xmm = uint8_t(1) << where.register_index;
	return where.width == 64 && registers_[reg].width == 64 && (xmm_copies_[reg] & xmm) ? &registers_[reg] : nullptr;
}

bool FrameState::Merge(const FrameState &incoming, bool &changed)
{
	if (stack_ != incoming.stack_)
		return false;
	const bool had_local_value_lost = local_value_lost_;
	changed |= !incoming_stack_modified_ && incoming.incoming_stack_modified_;
	incoming_stack_modified_ |= incoming.incoming_stack_modified_;
	local_value_lost_ |= incoming.local_value_lost_;
	const size_t unproved_bytes = unproved_xmm_stack_bytes_.size();
	unproved_xmm_stack_bytes_.insert(incoming.unproved_xmm_stack_bytes_.begin(), incoming.unproved_xmm_stack_bytes_.end());
	changed |= unproved_bytes != unproved_xmm_stack_bytes_.size();
	for (size_t i = 0; i < registers_.size(); ++i) {
		const Value combined = MergeValue(registers_[i], incoming.registers_[i]);
		changed |= !SameValue(registers_[i], combined);
		const uint8_t copies_on_all_paths = xmm_copies_[i] & incoming.xmm_copies_[i];
		changed |= copies_on_all_paths != xmm_copies_[i];
		SetRegister(static_cast<uint8_t>(i), combined, copies_on_all_paths);
	}
	for (size_t i = 0; i < volatile_xmm_.size(); ++i) {
		const Value combined = MergeValue(volatile_xmm_[i], incoming.volatile_xmm_[i]);
		changed |= !SameValue(volatile_xmm_[i], combined);
		volatile_xmm_[i] = combined;
	}
	for (auto slot = stack_slots_.begin(); slot != stack_slots_.end();) {
		const auto other = incoming.stack_slots_.find(slot->first);
		if (other == incoming.stack_slots_.end() || slot->second.width != other->second.width) {
			local_value_lost_ |= slot->second.local_dependency;
			if (other != incoming.stack_slots_.end())
				local_value_lost_ |= other->second.local_dependency;
			slot = stack_slots_.erase(slot);
			changed = true;
		} else {
			const Value combined = MergeValue(slot->second, other->second);
			changed |= !SameValue(slot->second, combined);
			slot->second = combined;
			++slot;
		}
	}
	for (const auto &slot : incoming.stack_slots_) {
		if (!stack_slots_.count(slot.first))
			local_value_lost_ |= slot.second.local_dependency;
	}
	changed |= had_local_value_lost != local_value_lost_;
	return true;
}

void FrameState::ApplyCall(uint32_t outgoing_bytes, bool frame_escaped)
{
	for (uint8_t reg : volatile_registers) {
		registers_[reg] = {};
		registers_[reg].local_dependency = frame_escaped;
	}
	volatile_xmm_ = {};
	xmm_copies_ = {};
	if (frame_escaped) {
		stack_slots_.clear();
		local_value_lost_ = true;
		incoming_stack_modified_ = true;
	} else {
		ForgetStack(stack_, outgoing_bytes);
	}
}

bool FrameState::RestoredNonvolatile() const
{
	for (uint8_t reg : { regEBX, regEBP, regESI, regEDI, regR12, regR13, regR14, regR15 }) {
		const Value &value = registers_[reg];
		if (value.origin != Win64ValueOrigin::IncomingRegister || value.incoming_register != reg)
			return false;
	}
	return stack_ == 0;
}

ObservedStackUse FrameState::StackObservation(const SourceInstruction &instruction, bool memory_access) const
{
	const SourceOperand &destination = instruction.operands[0];
	const SourceOperand &source = instruction.operands[1];
	if (instruction.opcode == cmRet)
		return ObservedStackUse::None;
	if (memory_access) {
		for (const SourceOperand &operand : instruction.operands) {
			int64_t offset = 0;
			if (operand.width >= 8 && StackAddress(operand, offset) && Overlaps(offset, operand.width / 8, 0, 8))
				return ObservedStackUse::ReturnSlot;
		}
		if ((instruction.opcode == cmPop || instruction.opcode == cmPopf) && stack_ == 0)
			return ObservedStackUse::ReturnSlot;
	}
	if (instruction.opcode == cmSub && !(destination.native_kind == otRegistr && destination.reg == regESP)) {
		const Value left = Read(destination);
		const Value right = Read(source);
		if (IsOwnStackAddress(left) || IsOwnStackAddress(right)) {
			const bool constant_adjustment = destination.width == 64 && IsOwnStackAddress(left) &&
				source.native_kind == otValue && !source.has_relocation;
			// Offsets within the same active local range share the slab base.
			const bool same_local_range = IsOwnStackAddress(left) && IsOwnStackAddress(right) &&
				(left.stack_offset == right.stack_offset ||
					(left.stack_offset >= stack_ && left.stack_offset < 0 && right.stack_offset >= stack_ && right.stack_offset < 0));
			if (!constant_adjustment && !same_local_range)
				return ObservedStackUse::AddressValue;
		}
	}
	if (instruction.opcode == cmMov && IsOwnStackAddress(Read(source))) {
		int64_t offset = 0;
		const bool exposed_store = (destination.native_kind & otMemory) &&
			(!StackAddress(destination, offset) || offset < stack_ || offset + destination.width / 8 > 0);
		if (exposed_store)
			return ObservedStackUse::AddressValue;
	}
	return ObservedStackUse::None;
}

bool FrameState::ForgetUnprovedChanges(const SourceBlock &block, bool writes_memory)
{
	if (block.input.registers[regESP] != block.output.registers[regESP])
		return false;
	for (size_t index = 0; index < registers_.size(); ++index) {
		if (block.input.registers[index] != block.output.registers[index])
			SetRegister(static_cast<uint8_t>(index), {});
	}
	for (size_t index = 0; index < volatile_xmm_.size(); ++index) {
		if (block.input.xmm[index].low != block.output.xmm[index].low)
			SetXmm(static_cast<uint8_t>(index), {});
	}
	if (writes_memory)
		stack_slots_.clear();
	return true;
}

using Predecessors = std::map<uint32_t, std::set<uint32_t>>;
using EdgeList = std::vector<const RegionControlEdge *>;

struct FrameGraph {
	FrameGraph(const SourceAnalysis &source, const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings);
	const EdgeList &Successors(uint32_t pc) const;
	bool Owns(uint32_t pc, const std::string &region) const;
	const RegionOwnershipPlan &ownership;
	std::map<uint32_t, EdgeList> outgoing;
	Predecessors predecessors;
	std::map<uint32_t, uint32_t> code_addresses;
	std::map<uint32_t, const BoundCallSite *> calls;
	std::map<uint32_t, uint16_t> caller_objects;
	std::set<uint32_t> function_entries;
	std::set<uint32_t> public_entries;
};

FrameGraph::FrameGraph(const SourceAnalysis &source, const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings)
	: ownership(ownership)
{
	for (const RegionControlEdge &edge : ownership.edges) {
		outgoing[edge.source.from_rva].push_back(&edge);
		if (edge.kind == RegionEdgeKind::PrivateControl && edge.source.has_target)
			predecessors[edge.source.target_rva].insert(edge.source.from_rva);
	}
	for (const SourceRoot &root : source.roots) {
		if (root.is_code && root.function_entry && root.kind != SourceRootKind::ExplicitExternalEntry)
			function_entries.insert(root.rva);
		if (root.kind == SourceRootKind::RipCodeAddress)
			code_addresses.emplace(root.origin_rva, root.rva);
	}
	for (const RegionEntry &entry : ownership.public_entries)
		public_entries.insert(entry.rva);
	for (const BoundCallSite &site : bindings.sites)
		calls.emplace(site.instruction_rva, &site);
	for (const BoundCallback &callback : bindings.callbacks) {
		uint16_t objects = 0;
		for (const Win64Argument &argument : callback.shape.arguments) {
			if (argument.type == InterfaceType::Pointer && argument.location == Win64ArgumentLocation::IntegerRegister)
				objects |= uint16_t(1) << argument_registers.at(argument.register_index);
		}
		const auto shape = caller_objects.emplace(callback.entry_rva, objects);
		shape.first->second &= objects;
	}
}

const EdgeList &FrameGraph::Successors(uint32_t pc) const
{
	static const EdgeList empty;
	const auto found = outgoing.find(pc);
	return found == outgoing.end() ? empty : found->second;
}

bool FrameGraph::Owns(uint32_t pc, const std::string &region) const
{
	const auto instruction = ownership.instructions.find(pc);
	return instruction != ownership.instructions.end() && instruction->second.region_id == region;
}

bool FindFrameNodes(const BoundCallSite &site, const SelectionPlan &selection, const FrameGraph &graph,
	std::set<uint32_t> &nodes, Win64CallFrame &frame, uint32_t &failed_pc)
{
	std::set<uint32_t> candidates;
	for (const SelectedMember &member : selection.members) {
		if (member.region_id == site.region_id)
			candidates.insert(member.rva);
	}
	std::vector<uint32_t> pending{site.instruction_rva};
	bool found_entry = false;
	while (!pending.empty()) {
		const uint32_t pc = pending.back();
		pending.pop_back();
		if (!nodes.insert(pc).second)
			continue;
		failed_pc = pc;
		if (!graph.Owns(pc, site.region_id))
			return false;
		const auto incoming = graph.predecessors.find(pc);
		if (candidates.count(pc)) {
			if (!graph.function_entries.count(pc) || incoming != graph.predecessors.end() || found_entry)
				return false;
			found_entry = true;
			frame.entry_rva = pc;
			continue;
		}
		if (graph.public_entries.count(pc) || graph.function_entries.count(pc) || incoming == graph.predecessors.end())
			return false;
		pending.insert(pending.end(), incoming->second.begin(), incoming->second.end());
		if (incoming->second.size() > 1)
			frame.merge_rvas.push_back(pc);
	}
	frame.original_frame_rvas.assign(nodes.begin(), nodes.end());
	std::sort(frame.merge_rvas.begin(), frame.merge_rvas.end());
	return found_entry;
}

struct FrameFlow {
	std::map<uint32_t, FrameState> before;
	std::map<uint32_t, uint32_t> first_predecessor;
	uint32_t failed_pc = 0;
	bool inconsistent_stack = false;
};

// The call continuation can return to the same call. Use the pre-state only
// after the states from all incoming paths have reached a fixed point.
template <typename Transfer>
bool FollowFrames(uint32_t entry, const FrameState &entry_state, FrameFlow &flow, Transfer transfer)
{
	std::deque<uint32_t> pending{entry};
	std::set<uint32_t> queued{entry};
	flow.before.emplace(entry, entry_state);
	while (!pending.empty()) {
		const uint32_t pc = pending.front();
		pending.pop_front();
		queued.erase(pc);
		FrameState after = flow.before.at(pc);
		std::vector<uint32_t> next;
		if (!transfer(pc, after, next)) {
			flow.failed_pc = pc;
			return false;
		}
		for (uint32_t target : next) {
			const auto state = flow.before.emplace(target, after);
			bool changed = state.second;
			if (state.second) {
				flow.first_predecessor.emplace(target, pc);
			} else if (!state.first->second.Merge(after, changed)) {
				flow.failed_pc = target;
				flow.inconsistent_stack = true;
				return false;
			}
			if (changed && queued.insert(target).second)
				pending.push_back(target);
		}
	}
	return true;
}

bool ProveLocalLeaf(uint32_t entry, const std::string &region, const SourceAnalysis &source, const FrameGraph &graph)
{
	bool has_return = false;
	FrameFlow flow;
	if (!graph.function_entries.count(entry) || graph.predecessors.count(entry))
		return false;
	const bool proved = FollowFrames(entry, FrameState(), flow, [&](uint32_t pc, FrameState &state, std::vector<uint32_t> &next) {
		const auto found = source.instructions.find(pc);
		if (found == source.instructions.end() || !graph.Owns(pc, region) ||
			(pc != entry && (graph.public_entries.count(pc) || graph.function_entries.count(pc))))
			return false;
		const SourceInstruction &instruction = found->second;
		const EdgeList &edges = graph.Successors(pc);
		if (instruction.opcode == cmRet) {
			has_return = true;
			return edges.size() == 1 && edges.front()->kind == RegionEdgeKind::Return &&
				!instruction.operands[0].native_kind && state.RestoredNonvolatile();
		}
		if (edges.empty() || !state.Observe(instruction, graph.code_addresses, true))
			return false;
		for (const auto *edge : edges) {
			if (edge->kind != RegionEdgeKind::PrivateControl || !edge->source.has_target)
				return false;
			next.push_back(edge->source.target_rva);
		}
		return true;
	});
	return proved && has_return;
}

bool ObserveCall(uint32_t pc, uint32_t continuation, const std::string &region, const SourceAnalysis &source,
	const FrameGraph &graph, std::map<uint32_t, bool> &leaves, FrameState &frame)
{
	uint32_t outgoing_bytes = 32;
	bool frame_escaped = false;
	const auto existing = graph.calls.find(pc);
	if (existing != graph.calls.end()) {
		const BoundCallSite &call = *existing->second;
		if (!call.has_continuation || call.continuation_rva != continuation || call.targets.empty())
			return false;
		for (const BoundCallTarget &target : call.targets) {
			outgoing_bytes = std::max(outgoing_bytes, target.shape.outgoing_bytes);
			for (const Win64Argument &argument : target.shape.arguments) {
				const Value actual = frame.Argument(argument);
				frame_escaped |= actual.local_dependency || (argument.type == InterfaceType::Pointer &&
					!IsCallerAddress(actual) && actual.origin != Win64ValueOrigin::NullAddress && actual.origin != Win64ValueOrigin::IncomingStackValue);
			}
		}
	} else {
		const EdgeList &edges = graph.Successors(pc);
		const auto target = std::find_if(edges.begin(), edges.end(), [](const RegionControlEdge *edge) {
			return edge->kind == RegionEdgeKind::PrivateCall && edge->source.has_target && edge->source.kind == SourceEdgeKind::DirectCall;
		});
		if (edges.size() != 2 || target == edges.end())
			return false;
		const uint32_t entry = (*target)->source.target_rva;
		const auto proof = leaves.emplace(entry, false);
		if (proof.second)
			proof.first->second = ProveLocalLeaf(entry, region, source, graph);
		if (!proof.first->second)
			return false;
	}
	if ((frame.stack() + 8) % 16 || frame.stack() + outgoing_bytes > 0)
		return false;
	frame.ApplyCall(outgoing_bytes, frame_escaped);
	return true;
}

bool ProveFrameFlow(const BoundCallSite &site, const SourceAnalysis &source, const FrameGraph &graph,
	const std::set<uint32_t> &nodes, Win64CallFrame &witness, FrameFlow &flow)
{
	std::map<uint32_t, bool> leaves;
	const auto entry_objects = graph.caller_objects.find(witness.entry_rva);
	const FrameState entry_state(entry_objects == graph.caller_objects.end() ? 0 : entry_objects->second);
	const bool proved = FollowFrames(witness.entry_rva, entry_state, flow, [&](uint32_t pc, FrameState &state, std::vector<uint32_t> &next) {
		const auto instruction = source.instructions.find(pc);
		if (instruction == source.instructions.end())
			return false;
		const RegionControlEdge *continuation = nullptr;
		for (const auto *edge : graph.Successors(pc)) {
			if (edge->kind != RegionEdgeKind::PrivateControl || !edge->source.has_target || !nodes.count(edge->source.target_rva))
				continue;
			next.push_back(edge->source.target_rva);
			if (edge->source.kind == SourceEdgeKind::CallContinuation)
				continuation = edge;
		}
		if (instruction->second.opcode == cmCall) {
			if (pc == site.instruction_rva && next.empty())
				return true;
			return continuation && next.size() == 1 && ObserveCall(pc, continuation->source.target_rva, site.region_id, source, graph, leaves, state);
		}
		return !continuation && state.Observe(instruction->second, graph.code_addresses);
	});
	if (!proved)
		return false;
	if (flow.before.size() != nodes.size() || !flow.before.count(site.instruction_rva)) {
		flow.failed_pc = site.instruction_rva;
		return false;
	}
	for (uint32_t pc = site.instruction_rva; pc != witness.entry_rva;) {
		pc = flow.first_predecessor.at(pc);
		witness.original_path.push_back(pc);
	}
	std::reverse(witness.original_path.begin(), witness.original_path.end());
	return true;
}

bool CheckFrameArgument(const CallDescriptor &call, const BoundCallTarget &target, const InterfaceBindingPlan &bindings,
	const FrameState &frame, size_t index, Win64ArgumentWitness &witness, ProjectError &error, const std::string &selector)
{
	const Win64Argument &slot = target.shape.arguments[index];
	const Value actual = frame.Argument(slot);
	const bool passed_through = !actual.width && actual.origin == Win64ValueOrigin::IncomingRegister &&
		slot.location == Win64ArgumentLocation::IntegerRegister;
	if (actual.xmm_width_unproved || (!passed_through && (slot.width != actual.width || !actual.width)))
		return Fail(error, call.location, "unproved-call-argument-width", "The declared argument width disagrees with a uniquely proved original write", selector);
	if (slot.duplicate_to_integer_register) {
		const auto *duplicate = frame.IntegerDuplicate(slot);
		if (!duplicate)
			return Fail(error, call.location, "unproved-varargs-float-duplicate", "The original floating argument has no proved identical Win64 integer-register copy", selector);
		witness.integer_duplicate_proved = true;
		witness.integer_duplicate_definition_rva = duplicate->definition_rva;
	}
	witness.origin = actual.origin;
	witness.definition_rva = actual.definition_rva;
	witness.machine_write_width = actual.width;
	witness.incoming_register = actual.incoming_register;
	witness.may_be_null = actual.may_be_null || actual.origin == Win64ValueOrigin::NullAddress;
	if (actual.origin == Win64ValueOrigin::IncomingStackValue)
		witness.incoming_stack_offset = actual.stack_offset;
	const InterfaceArgument *argument = nullptr;
	if (!slot.hidden_return_buffer) {
		const size_t position = index - (target.shape.return_buffer_bytes ? 1 : 0);
		if (position < call.signature.arguments.size())
			argument = &call.signature.arguments[position];
	}
	if (slot.type == InterfaceType::FunctionPointer) {
		const auto callback = std::find_if(bindings.callbacks.begin(), bindings.callbacks.end(), [&](const BoundCallback &entry) {
			return entry.descriptor_id == slot.callback_descriptor_id && entry.entry_rva == actual.code_rva;
		});
		if (actual.origin != Win64ValueOrigin::PublicCodeAddress || callback == bindings.callbacks.end())
			return Fail(error, call.location, "unproved-callback-target", "Original argument does not prove the declared callback address", selector);
		witness.callback_entry_rva = actual.code_rva;
	}
	if (slot.type != InterfaceType::Pointer || actual.origin != Win64ValueOrigin::SourceStackAddress) {
		if (IsOwnStackAddress(actual) && slot.type != InterfaceType::FunctionPointer)
			return Fail(error, call.location, "stack-address-observed", "The original call passes a source stack address as a value", selector);
		if (argument && argument->relocatable_sync_borrow)
			return Fail(error, argument->location, "unverified-effect-claim", "StackBorrow lacks a proved original local address", selector);
		if (slot.type == InterfaceType::Pointer && (actual.local_dependency ||
			(!IsCallerAddress(actual) && actual.origin != Win64ValueOrigin::NullAddress && actual.origin != Win64ValueOrigin::IncomingStackValue)))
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

bool RejectWin64StackObservations(const SourceAnalysis &source, const RegionOwnershipPlan &ownership,
	const std::vector<SourceRegionIR> &regions, ProjectError &error)
{
	struct InstructionFacts {
		const SourceBlock *block = nullptr;
		bool accesses_memory = false;
		bool writes_memory = false;
	};
	std::map<uint32_t, InstructionFacts> facts;
	for (const SourceRegionIR &region : regions) {
		for (const SourceBlock &block : region.blocks) {
			InstructionFacts &row = facts[block.origin.instruction_rva];
			row.block = &block;
			for (const SourceEffectId id : block.effects) {
				const auto &contract = region.effects.at(id.index).contract;
				row.accesses_memory |= contract.reads_memory || contract.writes_memory;
				row.writes_memory |= contract.writes_memory;
			}
		}
	}
	const FrameGraph graph(source, ownership, InterfaceBindingPlan());
	for (const uint32_t entry : graph.function_entries) {
		const auto owner = ownership.instructions.find(entry);
		if (owner == ownership.instructions.end() || !facts.count(entry))
			continue;
		const std::string &region = owner->second.region_id;
		FrameFlow flow;
		auto observation = ObservedStackUse::None;
		FollowFrames(entry, FrameState(), flow, [&](uint32_t pc, FrameState &state, std::vector<uint32_t> &next) {
			const auto &instruction = source.instructions.at(pc);
			const auto &row = facts.at(pc);
			observation = state.StackObservation(instruction, row.accesses_memory);
			if (observation != ObservedStackUse::None)
				return false;
			if (instruction.opcode == cmRet)
				return true;
			for (const RegionControlEdge *edge : graph.Successors(pc)) {
				if (edge->kind == RegionEdgeKind::PrivateControl && edge->source.has_target &&
					graph.Owns(edge->source.target_rva, region) && facts.count(edge->source.target_rva))
					next.push_back(edge->source.target_rva);
			}
			if (next.empty())
				return true;
			if (instruction.opcode == cmCall) {
				// The continuation uses the caller coordinate. Private callees
				// are independently anchored at their true function entries.
				state.ApplyCall(0, true);
			} else {
				FrameState proved = state;
				if (proved.Observe(instruction, graph.code_addresses))
					state = std::move(proved);
				else if (!state.ForgetUnprovedChanges(*row.block, row.writes_memory))
					next.clear();
			}
			return true;
		});
		if (observation != ObservedStackUse::None) {
			error.source.SetSite(region, flow.failed_pc);
			const std::string selector = "Region=" + region + ", RVA=" + project_xml::FormatRva(flow.failed_pc);
			if (observation == ObservedStackUse::ReturnSlot)
				return Fail(error, SourceLocation(), "stack-return-address-observed",
					"An original instruction accesses the Win64 entry return slot as data", selector);
			return Fail(error, SourceLocation(), "stack-address-observed",
				"An original instruction exposes a source stack address outside its relocatable local range", selector);
		}
	}
	return true;
}

bool ProveWin64CallFrames(const ProjectConfig &project, const SelectionPlan &selection, const SourceAnalysis &source,
	const RegionOwnershipPlan &ownership, const InterfaceBindingPlan &bindings, std::vector<Win64CallFrame> &frames, ProjectError &error)
{
	frames.clear();
	if (!bindings.matched)
		return Fail(error, SourceLocation(), "unproved-external-call-target", "Win64 frame proof requires an original call binding");
	std::map<std::string, const CallDescriptor *> descriptors;
	for (const CallDescriptor &call : project.interfaces.calls)
		descriptors.emplace(call.id, &call);
	const FrameGraph graph(source, ownership, bindings);
	for (const BoundCallSite &site : bindings.sites) {
		error.source.SetSite(site.region_id, site.instruction_rva);
		const std::string selector = "Region=" + site.region_id + ", RVA=" + project_xml::FormatRva(site.instruction_rva);
		Win64CallFrame ground;
		ground.call_rva = site.instruction_rva;
		std::set<uint32_t> nodes;
		uint32_t failed_pc = site.instruction_rva;
		if (!site.has_continuation || !FindFrameNodes(site, selection, graph, nodes, ground, failed_pc))
			return Fail(error, SourceLocation(), "unproved-win64-call-frame",
				"No single function entry establishes all original call paths through RVA=" + project_xml::FormatRva(failed_pc), selector);
		FrameFlow flow;
		if (!ProveFrameFlow(site, source, graph, nodes, ground, flow)) {
			const std::string detail = flow.inconsistent_stack ? "Paths disagree on the original stack pointer at RVA=" :
				"Stack and argument definitions cannot be established through RVA=";
			return Fail(error, SourceLocation(), "unproved-win64-call-frame", detail + project_xml::FormatRva(flow.failed_pc), selector);
		}
		const FrameState &frame = flow.before.at(site.instruction_rva);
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
		error.source = {};
	}
	return true;
}

} // namespace regionvm
