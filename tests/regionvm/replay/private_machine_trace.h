#ifndef REGIONVM_PRIVATE_MACHINE_TRACE_H
#define REGIONVM_PRIVATE_MACHINE_TRACE_H

#include "../../../core/regionvm_private_object.h"

#include <algorithm>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <windows.h>
#include <intrin.h>

namespace regionvm {
namespace private_machine {

struct ReleaseMachine {
	void operator()(void *address) const { VirtualFree(address, 0, MEM_RELEASE); }
};

struct MemoryEvent {
	uint32_t instruction_offset = 0;
	uint32_t backing_offset = 0;
	bool write = false;
};

struct PrivateTrace {
	const NativeBooleanFragment *leaf = nullptr;
	const std::vector<NativeBooleanInstruction> *instructions = nullptr;
	uintptr_t first_instruction = 0;
	uintptr_t backing = 0;
	size_t backing_bytes = 0;
	bool entered = false;
	bool complete = false;
	bool unexpected = false;
	uint32_t return_offset = uint32_t(-1);
	std::vector<MemoryEvent> events;
};

inline PrivateTrace *&ActiveTrace()
{
	static thread_local PrivateTrace *active = nullptr;
	return active;
}

inline LONG CALLBACK RecordPrivateAddresses(EXCEPTION_POINTERS *exception)
{
	auto &active = ActiveTrace();
	if (!active || exception->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
		return EXCEPTION_CONTINUE_SEARCH;
	auto &trace = *active;
	auto &state = *exception->ContextRecord;
	if (state.Rip >= trace.first_instruction && state.Rip - trace.first_instruction < trace.leaf->bytes.size()) {
		trace.entered = true;
		const auto offset = static_cast<uint32_t>(state.Rip - trace.first_instruction);
		const auto decoded = std::lower_bound(trace.instructions->begin(), trace.instructions->end(), offset,
			[](const NativeBooleanInstruction &instruction, uint32_t offset) { return instruction.offset < offset; });
		const auto record = [&](uintptr_t address, bool write) {
			if (trace.events.size() >= trace.events.capacity())
				trace.unexpected = true;
			else
				trace.events.push_back({offset, static_cast<uint32_t>(address - trace.backing), write});
		};
		if (decoded == trace.instructions->end() || decoded->offset != offset) {
			trace.unexpected = true;
		} else if (decoded->operation == NativeBooleanOperation::LoadInput) {
			const auto address = state.Rcx + decoded->operand;
			if (address < trace.backing || address - trace.backing >= trace.backing_bytes)
				trace.unexpected = true;
			else
				record(address, false);
		} else if (decoded->operation == NativeBooleanOperation::Publish) {
			const auto address = state.Rdx + decoded->operand;
			if (address >= trace.backing && address - trace.backing < trace.backing_bytes)
				record(address, true);
		} else if (decoded->operation == NativeBooleanOperation::Return) {
			trace.return_offset = offset;
		}
	} else if (trace.entered) {
		trace.complete = trace.return_offset != uint32_t(-1);
		state.EFlags &= ~0x100u;
		active = nullptr;
	}
	if (active)
		state.EFlags |= 0x100u;
	return EXCEPTION_CONTINUE_EXECUTION;
}

struct TraceHandler {
	TraceHandler() : handle(AddVectoredExceptionHandler(1, RecordPrivateAddresses)) {}
	~TraceHandler() { if (handle) RemoveVectoredExceptionHandler(handle); }
	void *handle;
};

class ExecutableAccess {
public:
	explicit ExecutableAccess(const NativeBooleanFragment &fragment)
		: memory_(VirtualAlloc(nullptr, fragment.bytes.size(), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))
	{
		if (!memory_)
			throw std::runtime_error("Cannot allocate a native private access");
		std::memcpy(memory_.get(), fragment.bytes.data(), fragment.bytes.size());
		DWORD previous = 0;
		if (!VirtualProtect(memory_.get(), fragment.bytes.size(), PAGE_EXECUTE_READ, &previous) ||
			!FlushInstructionCache(GetCurrentProcess(), memory_.get(), fragment.bytes.size()))
			throw std::runtime_error("Cannot map a native private access as executable");
	}

	void *address() const { return memory_.get(); }

private:
	std::unique_ptr<void, ReleaseMachine> memory_;
};

inline PrivateTrace RunPrivateAccess(const ExecutableAccess &executable, const PrivateObjectFragment &fragment,
	const std::vector<NativeBooleanInstruction> &decoded, std::vector<uint8_t> &backing, uint32_t offset,
	std::vector<uint8_t> &result, const std::vector<uint8_t> &auxiliary)
{
	std::vector<uint8_t> scratch(fragment.code.frame_bytes);
	PrivateTrace trace;
	trace.leaf = &fragment.code;
	trace.instructions = &decoded;
	trace.first_instruction = reinterpret_cast<uintptr_t>(executable.address());
	trace.backing = reinterpret_cast<uintptr_t>(backing.data());
	trace.backing_bytes = backing.size();
	trace.events.reserve(2 * backing.size());
	ActiveTrace() = &trace;
	__writeeflags(__readeflags() | 0x100);
	using Entry = void (*)(const uint8_t *, uint8_t *, uint8_t *, const uint8_t *);
	reinterpret_cast<Entry>(executable.address())(backing.data() + offset,
		result.empty() ? backing.data() + offset : result.data(), scratch.data(), auxiliary.data());
	__writeeflags(__readeflags() & ~0x100);
	ActiveTrace() = nullptr;
	return trace;
}

inline PrivateTrace RunPrivateAccess(const PrivateObjectFragment &fragment, const std::vector<NativeBooleanInstruction> &decoded,
	std::vector<uint8_t> &backing, uint32_t offset, std::vector<uint8_t> &result, const std::vector<uint8_t> &auxiliary)
{
	const ExecutableAccess executable(fragment.code);
	return RunPrivateAccess(executable, fragment, decoded, backing, offset, result, auxiliary);
}

} // namespace private_machine
} // namespace regionvm

#endif
